/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This software may be used and distributed according to the terms of the
 * GNU General Public License version 2.
 */

#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <fcntl.h>
#include <gtest/gtest.h>
#include <linux/ethtool.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/sockios.h>
#include <linux/udp.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <map>
#include <memory>
#include <numeric>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "bpfdns/dns.shared.h"
#include "bpfdns/dns.tc.skel.h"
#include "bpfdns/dns.xdp.skel.h"

namespace {

// DNS wire format sizes (matching dns.types.h but C++-safe)
constexpr size_t kDnsHeaderSize = 12; // struct header: 6 x uint16_t
constexpr size_t kDnsQueryInfoSize = 4; // struct domain_info: type + class
constexpr size_t kMaxSupportedFqdnLen = MAX_SUPPORTED_FQDN_LEN;

constexpr uint16_t kDnsPort = 53;
constexpr uint16_t kClientPort = 12345;
constexpr uint16_t kDnsQueryTypeA = 1;
constexpr uint16_t kDnsQueryTypeAAAA = 28;
constexpr uint16_t kDnsQueryTypeMX = 15;
constexpr uint16_t kDnsClassIN = 1;
constexpr uint16_t kDnsClassCH = 3;
constexpr uint16_t kDnsFlagQR = 1 << 15;
constexpr int kDnsOpcodeShift = 11;
constexpr uint16_t kDnsFlagAA = 1 << 10;
constexpr uint16_t kDnsFlagRD = 1 << 8;
constexpr uint16_t kDnsFlagAD = 1 << 5;
constexpr uint16_t kDnsRcodeNxDomain = 3;
constexpr uint16_t kDnsPointer = 0xc00c;
constexpr uint32_t kDnsTTL = 12345;
// struct answer_v4 (packed): pointer(2) + type(2) + class(2) + ttl(4) +
// datalen(2) + addr(4) = 16
constexpr size_t kAnswerV4Size = 16;
// struct answer_v6 (packed): pointer(2) + type(2) + class(2) + ttl(4) +
// datalen(2) + addr(16) = 28
constexpr size_t kAnswerV6Size = 28;
// EDNS OPT record (11) holding one option header (4), without option data
constexpr size_t kEdnsOptSize = 15;
// The OPT record of a reply, without options
constexpr size_t kOptSize = 11;
constexpr uint64_t kNsPerSec = 1000000000;

uint64_t monotonicNs() {
  struct timespec ts = {};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec * kNsPerSec + ts.tv_nsec;
}

bool kernelAtLeast(int major, int minor) {
  struct utsname name = {};
  int kernelMajor = 0;
  int kernelMinor = 0;
  return uname(&name) == 0 &&
      sscanf(name.release, "%d.%d", &kernelMajor, &kernelMinor) == 2 &&
      (kernelMajor > major || (kernelMajor == major && kernelMinor >= minor));
}

// Encode a domain name in DNS wire format.
// "example.com" -> "\x07""example""\x03""com""\x00"
std::vector<uint8_t> encodeDnsName(const std::string& domain) {
  std::vector<uint8_t> result;
  size_t pos = 0;
  while (pos < domain.size()) {
    size_t dot = domain.find('.', pos);
    if (dot == std::string::npos) {
      dot = domain.size();
    }
    uint8_t labelLen = static_cast<uint8_t>(dot - pos);
    result.push_back(labelLen);
    for (size_t i = pos; i < dot; i++) {
      result.push_back(static_cast<uint8_t>(domain[i]));
    }
    pos = dot + 1;
  }
  result.push_back(0); // null terminator
  return result;
}

// Write a DNS header into a buffer at the given offset
void writeDnsHeader(
    std::vector<uint8_t>& pkt,
    size_t off,
    uint16_t transId,
    uint16_t flags,
    uint16_t qdcount,
    uint16_t ancount,
    uint16_t nscount,
    uint16_t arcount) {
  auto put16 = [&](size_t o, uint16_t v) {
    v = htons(v);
    memcpy(pkt.data() + o, &v, 2);
  };
  put16(off + 0, transId);
  put16(off + 2, flags);
  put16(off + 4, qdcount);
  put16(off + 6, ancount);
  put16(off + 8, nscount);
  put16(off + 10, arcount);
}

// Write DNS query info (type + class) into a buffer
void writeDnsQueryInfo(
    std::vector<uint8_t>& pkt,
    size_t off,
    uint16_t qtype,
    uint16_t qclass) {
  uint16_t v = htons(qtype);
  memcpy(pkt.data() + off, &v, 2);
  v = htons(qclass);
  memcpy(pkt.data() + off + 2, &v, 2);
}

// Build a DNS query packet: Eth + IPv6 + UDP + DNS header + domain + query
// info, followed by an EDNS OPT record with ednsPadding bytes of padding if
// non-zero.
std::vector<uint8_t> buildDnsQueryPacket(
    const std::string& domain,
    uint16_t queryType,
    uint16_t ednsPadding = 0) {
  auto dnsName = encodeDnsName(domain);
  uint32_t dname_len = static_cast<uint32_t>(dnsName.size());
  uint32_t optLen = ednsPadding ? kEdnsOptSize + ednsPadding : 0;

  uint32_t dnsPayloadLen =
      kDnsHeaderSize + dname_len + kDnsQueryInfoSize + optLen;
  uint32_t udpPayloadLen = sizeof(struct udphdr) + dnsPayloadLen;

  std::vector<uint8_t> pkt(
      sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + udpPayloadLen, 0);

  // Ethernet header, between unicast addresses
  auto* eth = reinterpret_cast<struct ethhdr*>(pkt.data());
  memset(eth->h_dest, 0x12, ETH_ALEN);
  memset(eth->h_source, 0x22, ETH_ALEN);
  eth->h_proto = htons(ETH_P_IPV6);

  // IPv6 header
  auto* ip6h =
      reinterpret_cast<struct ipv6hdr*>(pkt.data() + sizeof(struct ethhdr));
  ip6h->version = 6;
  ip6h->payload_len = htons(udpPayloadLen);
  ip6h->nexthdr = IPPROTO_UDP;
  ip6h->hop_limit = 64;
  inet_pton(AF_INET6, "fd00::1", &ip6h->saddr);
  inet_pton(AF_INET6, "fd00::2", &ip6h->daddr);

  // UDP header
  size_t udpOff = sizeof(struct ethhdr) + sizeof(struct ipv6hdr);
  auto* udp = reinterpret_cast<struct udphdr*>(pkt.data() + udpOff);
  udp->source = htons(kClientPort);
  udp->dest = htons(kDnsPort);
  udp->len = htons(udpPayloadLen);
  udp->check = 0;

  // DNS header
  size_t dnsOff = udpOff + sizeof(struct udphdr);
  writeDnsHeader(pkt, dnsOff, 0x1234, 0, 1, 0, 0, ednsPadding ? 1 : 0);

  // Domain name
  size_t nameOff = dnsOff + kDnsHeaderSize;
  memcpy(pkt.data() + nameOff, dnsName.data(), dname_len);

  // Query info (type + class)
  writeDnsQueryInfo(pkt, nameOff + dname_len, queryType, kDnsClassIN);

  if (ednsPadding) {
    // OPT record: root name, TYPE 41, CLASS 4096 (UDP size), TTL 0, RDLENGTH,
    // holding a padding option (CODE 12) of zero bytes.
    size_t optOff = nameOff + dname_len + kDnsQueryInfoSize;
    auto put16 = [&](size_t o, uint16_t v) {
      v = htons(v);
      memcpy(pkt.data() + optOff + o, &v, 2);
    };
    put16(1, 41);
    put16(3, 4096);
    put16(9, 4 + ednsPadding);
    put16(11, 12);
    put16(13, ednsPadding);
  }

  return pkt;
}

std::vector<uint8_t> buildNonIPv6Packet() {
  std::vector<uint8_t> pkt(64, 0);
  auto* eth = reinterpret_cast<struct ethhdr*>(pkt.data());
  eth->h_proto = htons(ETH_P_IP);
  return pkt;
}

std::vector<uint8_t> buildIPv6TcpPacket() {
  std::vector<uint8_t> pkt(
      sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + 20, 0);
  auto* eth = reinterpret_cast<struct ethhdr*>(pkt.data());
  eth->h_proto = htons(ETH_P_IPV6);
  auto* ip6h =
      reinterpret_cast<struct ipv6hdr*>(pkt.data() + sizeof(struct ethhdr));
  ip6h->version = 6;
  ip6h->nexthdr = IPPROTO_TCP;
  ip6h->payload_len = htons(20);
  ip6h->hop_limit = 64;
  return pkt;
}

std::vector<uint8_t> buildNonDnsPortPacket() {
  std::vector<uint8_t> pkt(
      sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct udphdr),
      0);
  auto* eth = reinterpret_cast<struct ethhdr*>(pkt.data());
  eth->h_proto = htons(ETH_P_IPV6);
  auto* ip6h =
      reinterpret_cast<struct ipv6hdr*>(pkt.data() + sizeof(struct ethhdr));
  ip6h->version = 6;
  ip6h->nexthdr = IPPROTO_UDP;
  ip6h->payload_len = htons(sizeof(struct udphdr));
  ip6h->hop_limit = 64;
  auto* udp = reinterpret_cast<struct udphdr*>(
      pkt.data() + sizeof(struct ethhdr) + sizeof(struct ipv6hdr));
  udp->source = htons(kClientPort);
  udp->dest = htons(8080);
  udp->len = htons(sizeof(struct udphdr));
  return pkt;
}

// Read a uint16_t from network byte order at offset
uint16_t readU16(const std::vector<uint8_t>& data, size_t off) {
  uint16_t v;
  memcpy(&v, data.data() + off, 2);
  return ntohs(v);
}

// Write a uint16_t in network byte order at offset
void writeU16(std::vector<uint8_t>& data, size_t off, uint16_t v) {
  v = htons(v);
  memcpy(data.data() + off, &v, 2);
}

// Ones' complement sum of len bytes at off, added to sum.
uint16_t onesComplementSum(
    const std::vector<uint8_t>& pkt,
    size_t off,
    size_t len,
    uint32_t sum = 0) {
  for (size_t i = 0; i < len; i += 2) {
    sum += pkt[off + i] << 8 | (i + 1 < len ? pkt[off + i + 1] : 0);
  }
  while (sum >> 16) {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  return static_cast<uint16_t>(sum);
}

// Ones' complement sum of the pseudo-header and the UDP datagram. It is 0xffff
// when the UDP checksum is correct.
uint16_t udpChecksumSum(const std::vector<uint8_t>& pkt, size_t l3Len) {
  const size_t udpOff = sizeof(struct ethhdr) + l3Len;
  const uint16_t udpLen = readU16(pkt, udpOff + 4);
  // Both IP versions end their header with the source and destination address.
  const size_t addrsLen = l3Len == sizeof(struct iphdr) ? 8 : 32;
  uint16_t sum =
      onesComplementSum(pkt, udpOff - addrsLen, addrsLen, udpLen + IPPROTO_UDP);
  return onesComplementSum(pkt, udpOff, udpLen, sum);
}

// The same query over IPv4: replace the IPv6 header with an IPv4 one.
std::vector<uint8_t> toIpv4(std::vector<uint8_t> pkt) {
  struct iphdr iph = {};
  iph.version = 4;
  iph.ihl = 5;
  iph.tot_len = htons(
      pkt.size() - sizeof(struct ethhdr) - sizeof(struct ipv6hdr) +
      sizeof(iph));
  iph.ttl = 64;
  iph.protocol = IPPROTO_UDP;
  inet_pton(AF_INET, "10.0.0.1", &iph.saddr);
  inet_pton(AF_INET, "10.0.0.2", &iph.daddr);
  reinterpret_cast<struct ethhdr*>(pkt.data())->h_proto = htons(ETH_P_IP);
  auto l3 = pkt.begin() + sizeof(struct ethhdr);
  l3 = pkt.erase(l3, l3 + sizeof(struct ipv6hdr));
  const auto* bytes = reinterpret_cast<const uint8_t*>(&iph);
  pkt.insert(l3, bytes, bytes + sizeof(iph));
  return pkt;
}

} // namespace

class DnsBpfTest : public ::testing::Test {
 protected:
  void SetUp() override {
    if (geteuid() != 0) {
      GTEST_SKIP() << "BPF_PROG_TEST_RUN needs root";
    }

    // Bump RLIMIT_MEMLOCK for BPF program loading
    struct rlimit rlim = {RLIM_INFINITY, RLIM_INFINITY};
    setrlimit(RLIMIT_MEMLOCK, &rlim);

    if (!kernelAtLeast(6, 4)) {
      GTEST_SKIP() << "dns_xdp needs Linux 6.4 or newer";
    }
    skel_ = dns_xdp_bpf__open_and_load();
    ASSERT_NE(skel_, nullptr) << "Failed to load dns_xdp: " << strerror(errno);
    if (!kernelAtLeast(6, 6)) {
      return; // TCX needs Linux 6.6
    }
    // tcx_dns shares the maps of dns_xdp, so every test runs both programs.
    tcSkel_ = dns_tc_bpf__open();
    ASSERT_NE(tcSkel_, nullptr)
        << "Failed to open tcx_dns: " << strerror(errno);
    struct bpf_map* map = nullptr;
    bpf_object__for_each_map(map, tcSkel_->obj) {
      if (!bpf_map__is_internal(map)) {
        const auto* xdpMap =
            bpf_object__find_map_by_name(skel_->obj, bpf_map__name(map));
        ASSERT_EQ(bpf_map__reuse_fd(map, bpf_map__fd(xdpMap)), 0)
            << bpf_map__name(map);
      }
    }
    ASSERT_EQ(dns_tc_bpf__load(tcSkel_), 0) << "Failed to load tcx_dns";
  }

  void TearDown() override {
    if (tcSkel_) {
      dns_tc_bpf__destroy(tcSkel_);
      tcSkel_ = nullptr;
    }
    if (skel_) {
      dns_xdp_bpf__destroy(skel_);
      skel_ = nullptr;
    }
  }

  void addDnsRecord(
      const std::string& domain,
      const std::vector<uint32_t>& aRecords,
      const std::vector<std::array<uint8_t, 16>>& aaaaRecords,
      uint32_t ttl = kDnsTTL,
      uint32_t flags = 0) {
    auto dnsName = encodeDnsName(domain);
    char key[kMaxSupportedFqdnLen] = {0};
    memcpy(key, dnsName.data(), dnsName.size());

    struct dns_record value = {};
    value.a_count = static_cast<__u32>(aRecords.size());
    value.aaaa_count = static_cast<__u32>(aaaaRecords.size());
    value.ttl = ttl;
    value.flags = flags;
    for (size_t i = 0; i < aRecords.size() && i < MAX_RECORDS; i++) {
      value.a_records[i] = aRecords[i];
    }
    for (size_t i = 0; i < aaaaRecords.size() && i < MAX_RECORDS; i++) {
      memcpy(value.aaaa_records[i], aaaaRecords[i].data(), 16);
    }

    int mapFd = bpf_map__fd(skel_->maps.dns_map);
    int rc = bpf_map_update_elem(mapFd, &key, &value, BPF_ANY);
    ASSERT_EQ(rc, 0) << "Failed to add DNS record: " << strerror(errno);
  }

  void setExpiresNs(uint64_t expiresNs) {
    const uint32_t key = 0;
    struct dns_config config = {};
    config.expires_ns = expiresNs;
    int rc = bpf_map_update_elem(
        bpf_map__fd(skel_->maps.dns_config), &key, &config, BPF_ANY);
    ASSERT_EQ(rc, 0) << "Failed to set expires_ns: " << strerror(errno);
  }

  void filterServers(const std::vector<std::string>& servers) {
    const uint8_t listed = 1;
    for (const auto& server : servers) {
      struct in6_addr address = {};
      ASSERT_EQ(inet_pton(AF_INET6, server.c_str(), &address), 1) << server;
      int rc = bpf_map_update_elem(
          bpf_map__fd(skel_->maps.dns_servers), &address, &listed, BPF_ANY);
      ASSERT_EQ(rc, 0) << "Failed to add DNS server: " << strerror(errno);
    }
    const uint32_t key = 0;
    struct dns_config config = {};
    config.filter_servers = 1;
    int rc = bpf_map_update_elem(
        bpf_map__fd(skel_->maps.dns_config), &key, &config, BPF_ANY);
    ASSERT_EQ(rc, 0) << "Failed to set filter_servers: " << strerror(errno);
  }

  void setZone(const std::string& zone, uint64_t expiresNs = 0) {
    const auto name = encodeDnsName(zone);
    const uint32_t key = 0;
    struct dns_config config = {};
    config.expires_ns = expiresNs;
    config.zone_len = static_cast<__u32>(name.size());
    memcpy(config.zone, name.data(), name.size());
    int rc = bpf_map_update_elem(
        bpf_map__fd(skel_->maps.dns_config), &key, &config, BPF_ANY);
    ASSERT_EQ(rc, 0) << "Failed to set the zone: " << strerror(errno);
  }

  struct RunResult {
    int retval;
    std::vector<uint8_t> data_out;
  };

  // tcx_dns must reach the same verdict as dns_xdp and leave the same bytes.
  RunResult runProgram(const std::vector<uint8_t>& pkt) {
    auto result = testRun(bpf_program__fd(skel_->progs.dns_xdp), pkt);
    if (tcSkel_) {
      auto tc = testRun(bpf_program__fd(tcSkel_->progs.tcx_dns), pkt);
      EXPECT_EQ(
          tc.retval, result.retval == XDP_TX ? TC_ACT_REDIRECT : TC_ACT_UNSPEC)
          << "tcx_dns";
      EXPECT_EQ(tc.data_out, result.data_out) << "tcx_dns";
    }
    return result;
  }

  static RunResult
  testRun(int progFd, const std::vector<uint8_t>& pkt, __u32 flags = 0) {
    EXPECT_GT(progFd, 0);

    std::vector<uint8_t> out(pkt.size() + 4096, 0);

    struct bpf_test_run_opts opts = {};
    opts.sz = sizeof(opts);
    opts.data_in = pkt.data();
    opts.data_size_in = static_cast<__u32>(pkt.size());
    opts.data_out = out.data();
    opts.data_size_out = static_cast<__u32>(out.size());
    opts.repeat = 1;
    opts.flags = flags;

    int rc = bpf_prog_test_run_opts(progFd, &opts);
    EXPECT_EQ(rc, 0) << "bpf_prog_test_run failed: " << strerror(errno);

    out.resize(opts.data_size_out);
    return {static_cast<int>(opts.retval), std::move(out)};
  }

  // BPF_PROG_TEST_RUN takes less than a page of skb data, so longer packets run
  // through dns_xdp only.
  RunResult runXdp(const std::vector<uint8_t>& pkt) {
    return testRun(bpf_program__fd(skel_->progs.dns_xdp), pkt);
  }

  // For replies that XDP's headroom limit cuts short
  RunResult runTc(const std::vector<uint8_t>& pkt, __u32 flags = 0) {
    return testRun(bpf_program__fd(tcSkel_->progs.tcx_dns), pkt, flags);
  }

  // The answers' addresses in order, from a reply to an IPv6 query
  static std::vector<std::vector<uint8_t>> answerAddresses(
      const std::vector<uint8_t>& response,
      size_t dnameLen) {
    std::vector<std::vector<uint8_t>> addresses;
    const size_t addrLen =
        readU16(response, kDnsOff + kDnsHeaderSize + dnameLen) == kDnsQueryTypeA
        ? 4
        : 16;
    size_t off = kDnsOff + kDnsHeaderSize + dnameLen + kDnsQueryInfoSize;
    for (uint16_t i = 0; i < readU16(response, kDnsOff + 6); i++) {
      const auto start = response.begin() + off + 12;
      addresses.emplace_back(start, start + addrLen);
      off += 12 + addrLen;
    }
    return addresses;
  }

  // Offsets within a response packet
  static constexpr size_t kUdpOff =
      sizeof(struct ethhdr) + sizeof(struct ipv6hdr);
  static constexpr size_t kDnsOff = kUdpOff + sizeof(struct udphdr);
  static constexpr size_t kDnsFlagsOff = kDnsOff + 2;

  void verifyDnsResponse(
      const std::vector<uint8_t>& response,
      uint16_t expectedQueryType,
      uint32_t expectedAnswerCount,
      uint32_t dname_len,
      size_t l3Len = sizeof(struct ipv6hdr),
      uint16_t expectedRcode = 0,
      uint16_t expectedAdditionalCount = 0) {
    const size_t udpOff = sizeof(struct ethhdr) + l3Len;
    const size_t dnsOff = udpOff + sizeof(struct udphdr);
    ASSERT_GE(response.size(), dnsOff + kDnsHeaderSize);
    ASSERT_GE(response.size(), udpOff + readU16(response, udpOff + 4));
    EXPECT_EQ(udpChecksumSum(response, l3Len), 0xffff) << "Bad UDP checksum";

    EXPECT_EQ(
        readU16(response, dnsOff + 2), kDnsFlagQR | kDnsFlagAA | expectedRcode);
    EXPECT_EQ(readU16(response, dnsOff + 4), 1); // qdcount
    EXPECT_EQ(readU16(response, dnsOff + 6), expectedAnswerCount);
    EXPECT_EQ(readU16(response, dnsOff + 8), 0); // nscount
    EXPECT_EQ(readU16(response, dnsOff + 10), expectedAdditionalCount);

    // Verify query section type and class in response
    size_t queryInfoOff = dnsOff + kDnsHeaderSize + dname_len;
    EXPECT_EQ(readU16(response, queryInfoOff), expectedQueryType);
    EXPECT_EQ(readU16(response, queryInfoOff + 2), kDnsClassIN);

    // Verify answer records
    size_t ansOff = dnsOff + kDnsHeaderSize + dname_len + kDnsQueryInfoSize;
    size_t answerSize =
        (expectedQueryType == kDnsQueryTypeA) ? kAnswerV4Size : kAnswerV6Size;
    for (uint32_t i = 0; i < expectedAnswerCount; i++) {
      ASSERT_GE(response.size(), ansOff + answerSize);
      EXPECT_EQ(readU16(response, ansOff), kDnsPointer);
      EXPECT_EQ(readU16(response, ansOff + 2), expectedQueryType);
      uint32_t ttl;
      memcpy(&ttl, response.data() + ansOff + 6, 4);
      EXPECT_EQ(ntohl(ttl), kDnsTTL);
      ansOff += answerSize;
    }
  }

  void verifySwappedAddresses(
      const std::vector<uint8_t>& query,
      const std::vector<uint8_t>& response) {
    // MAC addresses swapped
    const auto* queryEth = reinterpret_cast<const struct ethhdr*>(query.data());
    const auto* respEth =
        reinterpret_cast<const struct ethhdr*>(response.data());
    EXPECT_EQ(memcmp(queryEth->h_source, respEth->h_dest, ETH_ALEN), 0);
    EXPECT_EQ(memcmp(queryEth->h_dest, respEth->h_source, ETH_ALEN), 0);

    // IPv6 addresses swapped
    size_t ip6Off = sizeof(struct ethhdr);
    const auto* queryIp =
        reinterpret_cast<const struct ipv6hdr*>(query.data() + ip6Off);
    const auto* respIp =
        reinterpret_cast<const struct ipv6hdr*>(response.data() + ip6Off);
    EXPECT_EQ(
        memcmp(&queryIp->saddr, &respIp->daddr, sizeof(struct in6_addr)), 0);
    EXPECT_EQ(
        memcmp(&queryIp->daddr, &respIp->saddr, sizeof(struct in6_addr)), 0);

    // UDP ports swapped
    const auto* queryUdp =
        reinterpret_cast<const struct udphdr*>(query.data() + kUdpOff);
    const auto* respUdp =
        reinterpret_cast<const struct udphdr*>(response.data() + kUdpOff);
    EXPECT_EQ(queryUdp->source, respUdp->dest);
    EXPECT_EQ(queryUdp->dest, respUdp->source);
  }

  void verifyIpv4Header(
      const std::vector<uint8_t>& query,
      const std::vector<uint8_t>& response) {
    const size_t ipOff = sizeof(struct ethhdr);
    ASSERT_GE(response.size(), ipOff + sizeof(struct iphdr));
    EXPECT_EQ(onesComplementSum(response, ipOff, sizeof(struct iphdr)), 0xffff)
        << "Bad IPv4 header checksum";
    const auto* queryIp =
        reinterpret_cast<const struct iphdr*>(query.data() + ipOff);
    const auto* respIp =
        reinterpret_cast<const struct iphdr*>(response.data() + ipOff);
    EXPECT_EQ(ntohs(respIp->tot_len), response.size() - ipOff);
    EXPECT_EQ(respIp->saddr, queryIp->daddr);
    EXPECT_EQ(respIp->daddr, queryIp->saddr);
  }

  struct dns_xdp_bpf* skel_ = nullptr;
  struct dns_tc_bpf* tcSkel_ = nullptr;
};

// --- Pass-through tests ---

TEST_F(DnsBpfTest, PassThrough_NonIPv6) {
  auto pkt = buildNonIPv6Packet();
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_PASS);
}

TEST_F(DnsBpfTest, PassThrough_NonUDP) {
  auto pkt = buildIPv6TcpPacket();
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_PASS);
}

TEST_F(DnsBpfTest, PassThrough_NonDNSPort) {
  auto pkt = buildNonDnsPortPacket();
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_PASS);
}

TEST_F(DnsBpfTest, PassThrough_UnknownDomain) {
  auto pkt = buildDnsQueryPacket("unknown.com", kDnsQueryTypeA);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_PASS);
}

TEST_F(DnsBpfTest, PassThrough_UnsupportedType) {
  addDnsRecord("google.com", {0x01020304}, {});
  auto pkt = buildDnsQueryPacket("google.com", kDnsQueryTypeMX);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_PASS);
}

TEST_F(DnsBpfTest, PassThrough_BroadcastAndMulticastMac) {
  addDnsRecord("example.com", {htonl(0xC0A80001)}, {});
  auto pkt = buildDnsQueryPacket("example.com", kDnsQueryTypeA);
  auto* eth = reinterpret_cast<struct ethhdr*>(pkt.data());
  memset(eth->h_dest, 0xff, ETH_ALEN);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_PASS);
  EXPECT_EQ(result.data_out, pkt);

  // IPv6 all-nodes multicast
  const uint8_t multicast[ETH_ALEN] = {0x33, 0x33, 0, 0, 0, 1};
  memcpy(eth->h_dest, multicast, ETH_ALEN);
  EXPECT_EQ(runProgram(pkt).retval, XDP_PASS);
}

// --- A record response tests with varying dname_len alignments ---

TEST_F(DnsBpfTest, Response_A_Aligned4) {
  // "google.com" -> dname_len=12 (12%4==0)
  uint32_t ip = htonl(0xC0A80001);
  addDnsRecord("google.com", {ip}, {});
  auto pkt = buildDnsQueryPacket("google.com", kDnsQueryTypeA);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_TX);

  auto dnsName = encodeDnsName("google.com");
  verifyDnsResponse(
      result.data_out,
      kDnsQueryTypeA,
      1,
      static_cast<uint32_t>(dnsName.size()));
}

TEST_F(DnsBpfTest, Response_A_Mod4_Eq1) {
  // "example.com" -> dname_len=13 (13%4==1)
  uint32_t ip = htonl(0x0A000001);
  addDnsRecord("example.com", {ip}, {});
  auto pkt = buildDnsQueryPacket("example.com", kDnsQueryTypeA);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_TX);

  auto dnsName = encodeDnsName("example.com");
  verifyDnsResponse(
      result.data_out,
      kDnsQueryTypeA,
      1,
      static_cast<uint32_t>(dnsName.size()));
}

TEST_F(DnsBpfTest, Response_A_Mod4_Eq2) {
  // "facebook.com" -> dname_len=14 (14%4==2)
  uint32_t ip = htonl(0xAC100001);
  addDnsRecord("facebook.com", {ip}, {});
  auto pkt = buildDnsQueryPacket("facebook.com", kDnsQueryTypeA);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_TX);

  auto dnsName = encodeDnsName("facebook.com");
  verifyDnsResponse(
      result.data_out,
      kDnsQueryTypeA,
      1,
      static_cast<uint32_t>(dnsName.size()));
}

TEST_F(DnsBpfTest, Response_A_Mod4_Eq3) {
  // "apple.com" -> dname_len=11 (11%4==3)
  uint32_t ip = htonl(0xC0A80101);
  addDnsRecord("apple.com", {ip}, {});
  auto pkt = buildDnsQueryPacket("apple.com", kDnsQueryTypeA);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_TX);

  auto dnsName = encodeDnsName("apple.com");
  verifyDnsResponse(
      result.data_out,
      kDnsQueryTypeA,
      1,
      static_cast<uint32_t>(dnsName.size()));
}

TEST_F(DnsBpfTest, Response_A_LongestName) {
  // The longest DNS name: dname_len=255 (255%4==3)
  const std::string domain = std::string(63, 'a') + "." + std::string(63, 'b') +
      "." + std::string(63, 'c') + "." + std::string(61, 'd');
  auto dnsName = encodeDnsName(domain);
  ASSERT_EQ(dnsName.size(), 255u);
  uint32_t ip = htonl(0x0A000001);
  addDnsRecord(domain, {ip}, {});
  auto pkt = buildDnsQueryPacket(domain, kDnsQueryTypeA);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_TX);

  verifyDnsResponse(
      result.data_out,
      kDnsQueryTypeA,
      1,
      static_cast<uint32_t>(dnsName.size()));
}

TEST_F(DnsBpfTest, PassThrough_NameAtBufferSize) {
  const std::string domain = std::string(63, 'a') + "." + std::string(63, 'b') +
      "." + std::string(63, 'c') + "." + std::string(62, 'd');
  ASSERT_EQ(encodeDnsName(domain).size(), 256u);
  addDnsRecord(domain, {htonl(0x0A000001)}, {});
  auto pkt = buildDnsQueryPacket(domain, kDnsQueryTypeA);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_PASS);
  EXPECT_EQ(result.data_out, pkt);
}

TEST_F(DnsBpfTest, PassThrough_NameBeyondBufferSize) {
  const std::string domain = std::string(63, 'a') + "." + std::string(63, 'b') +
      "." + std::string(63, 'c') + "." + std::string(63, 'd');
  ASSERT_EQ(encodeDnsName(domain).size(), 257u);
  auto pkt = buildDnsQueryPacket(domain, kDnsQueryTypeA);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_PASS);
  EXPECT_EQ(result.data_out, pkt);
}

// --- AAAA record response test ---

TEST_F(DnsBpfTest, Response_AAAA_SingleRecord) {
  std::array<uint8_t, 16> ipv6Addr = {};
  inet_pton(AF_INET6, "2001:db8::1", ipv6Addr.data());
  addDnsRecord("google.com", {}, {ipv6Addr});
  auto pkt = buildDnsQueryPacket("google.com", kDnsQueryTypeAAAA);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_TX);

  auto dnsName = encodeDnsName("google.com");
  verifyDnsResponse(
      result.data_out,
      kDnsQueryTypeAAAA,
      1,
      static_cast<uint32_t>(dnsName.size()));
}

// --- Multiple records tests ---

TEST_F(DnsBpfTest, Response_A_MultipleRecords) {
  uint32_t ip1 = htonl(0xC0A80001);
  uint32_t ip2 = htonl(0xC0A80002);
  addDnsRecord("example.com", {ip1, ip2}, {});
  auto pkt = buildDnsQueryPacket("example.com", kDnsQueryTypeA);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_TX);

  auto dnsName = encodeDnsName("example.com");
  verifyDnsResponse(
      result.data_out,
      kDnsQueryTypeA,
      2,
      static_cast<uint32_t>(dnsName.size()));
}

TEST_F(DnsBpfTest, Response_AAAA_MultipleRecords) {
  std::array<uint8_t, 16> ipv6Addr1 = {};
  std::array<uint8_t, 16> ipv6Addr2 = {};
  inet_pton(AF_INET6, "2001:db8::1", ipv6Addr1.data());
  inet_pton(AF_INET6, "2001:db8::2", ipv6Addr2.data());
  addDnsRecord("facebook.com", {}, {ipv6Addr1, ipv6Addr2});
  auto pkt = buildDnsQueryPacket("facebook.com", kDnsQueryTypeAAAA);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_TX);

  auto dnsName = encodeDnsName("facebook.com");
  verifyDnsResponse(
      result.data_out,
      kDnsQueryTypeAAAA,
      2,
      static_cast<uint32_t>(dnsName.size()));
}

// --- Per-name TTL ---

TEST_F(DnsBpfTest, Response_A_RecordTtl) {
  addDnsRecord("example.com", {htonl(0xC0A80001)}, {}, 30);
  auto pkt = buildDnsQueryPacket("example.com", kDnsQueryTypeA);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_TX);

  // The answer's TTL follows its name pointer, type and class.
  size_t ttlOff = kDnsOff + kDnsHeaderSize +
      encodeDnsName("example.com").size() + kDnsQueryInfoSize + 6;
  ASSERT_GE(result.data_out.size(), ttlOff + 4);
  uint32_t ttl;
  memcpy(&ttl, result.data_out.data() + ttlOff, 4);
  EXPECT_EQ(ntohl(ttl), 30u);
}

// --- Known names without records of the asked type ---

TEST_F(DnsBpfTest, Response_AAAA_NoData) {
  addDnsRecord("example.com", {htonl(0xC0A80001)}, {});
  auto pkt = buildDnsQueryPacket("example.com", kDnsQueryTypeAAAA);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_TX);

  auto dnsName = encodeDnsName("example.com");
  verifyDnsResponse(
      result.data_out,
      kDnsQueryTypeAAAA,
      0,
      static_cast<uint32_t>(dnsName.size()));
}

TEST_F(DnsBpfTest, Response_A_NoData) {
  std::array<uint8_t, 16> ipv6Addr = {};
  inet_pton(AF_INET6, "2001:db8::1", ipv6Addr.data());
  addDnsRecord("facebook.com", {}, {ipv6Addr});
  auto pkt = buildDnsQueryPacket("facebook.com", kDnsQueryTypeA);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_TX);

  auto dnsName = encodeDnsName("facebook.com");
  verifyDnsResponse(
      result.data_out,
      kDnsQueryTypeA,
      0,
      static_cast<uint32_t>(dnsName.size()));
}

// --- Response shorter than the query ---

TEST_F(DnsBpfTest, Response_A_ShorterThanQuery) {
  // 100 bytes of EDNS padding make the query 88 bytes longer than the reply,
  // which ends with an OPT record without options.
  addDnsRecord("example.com", {htonl(0xC0A80001)}, {});
  auto pkt = buildDnsQueryPacket("example.com", kDnsQueryTypeA, 100);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_TX);

  auto dnsName = encodeDnsName("example.com");
  verifyDnsResponse(
      result.data_out,
      kDnsQueryTypeA,
      1,
      static_cast<uint32_t>(dnsName.size()),
      sizeof(struct ipv6hdr),
      0,
      1);
  EXPECT_EQ(
      result.data_out.size(),
      kDnsOff + kDnsHeaderSize + dnsName.size() + kDnsQueryInfoSize +
          kAnswerV4Size + kOptSize);
}

TEST_F(DnsBpfTest, Response_A_ShorterThanQueryByResizeLimit) {
  // 0x100b bytes of EDNS padding make the query 0xfff bytes longer than the
  // reply, the most that TC can shrink a packet by.
  addDnsRecord("example.com", {htonl(0xC0A80001)}, {});
  auto pkt = buildDnsQueryPacket("example.com", kDnsQueryTypeA, 0x100b);
  auto result = runXdp(pkt);
  EXPECT_EQ(result.retval, XDP_TX);
  EXPECT_EQ(result.data_out.size(), pkt.size() - 0xfff);

  auto dnsName = encodeDnsName("example.com");
  verifyDnsResponse(
      result.data_out,
      kDnsQueryTypeA,
      1,
      static_cast<uint32_t>(dnsName.size()),
      sizeof(struct ipv6hdr),
      0,
      1);
}

TEST_F(DnsBpfTest, PassThrough_QueryFarLongerThanReply) {
  // TC cannot shrink a packet by more than 0xfff bytes, so neither program
  // answers a query that much longer than its reply.
  addDnsRecord("example.com", {htonl(0xC0A80001)}, {});
  auto pkt = buildDnsQueryPacket("example.com", kDnsQueryTypeA, 0x100c);
  auto result = runXdp(pkt);
  EXPECT_EQ(result.retval, XDP_PASS);
  EXPECT_EQ(result.data_out, pkt);
}

// --- UDP checksum ---

TEST_F(DnsBpfTest, Response_ZeroUdpChecksumSentAsAllOnes) {
  addDnsRecord("example.com", {htonl(0xC0A80001)}, {});
  auto pkt = buildDnsQueryPacket("example.com", kDnsQueryTypeA);
  auto result = runProgram(pkt);
  ASSERT_EQ(result.retval, XDP_TX);

  // The reply echoes the transaction ID, so adding the reply's checksum to the
  // ID (in ones' complement) makes the next reply's checksum compute to 0.
  const size_t checkOff = kUdpOff + offsetof(struct udphdr, check);
  const uint32_t sum =
      readU16(pkt, kDnsOff) + readU16(result.data_out, checkOff);
  const uint16_t transId =
      htons(static_cast<uint16_t>((sum & 0xffff) + (sum >> 16)));
  memcpy(pkt.data() + kDnsOff, &transId, sizeof(transId));
  result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_TX);
  EXPECT_EQ(readU16(result.data_out, checkOff), 0xffff);
}

// --- IPv4 ---

TEST_F(DnsBpfTest, Response_A_Ipv4) {
  addDnsRecord("example.com", {htonl(0xC0A80001)}, {});
  auto pkt = toIpv4(buildDnsQueryPacket("example.com", kDnsQueryTypeA));
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_TX);

  auto dnsName = encodeDnsName("example.com");
  verifyDnsResponse(
      result.data_out,
      kDnsQueryTypeA,
      1,
      static_cast<uint32_t>(dnsName.size()),
      sizeof(struct iphdr));
  verifyIpv4Header(pkt, result.data_out);
}

TEST_F(DnsBpfTest, Response_AAAA_Ipv4) {
  std::array<uint8_t, 16> ipv6Addr1 = {};
  std::array<uint8_t, 16> ipv6Addr2 = {};
  inet_pton(AF_INET6, "2001:db8::1", ipv6Addr1.data());
  inet_pton(AF_INET6, "2001:db8::2", ipv6Addr2.data());
  addDnsRecord("facebook.com", {}, {ipv6Addr1, ipv6Addr2});
  auto pkt = toIpv4(buildDnsQueryPacket("facebook.com", kDnsQueryTypeAAAA));
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_TX);

  auto dnsName = encodeDnsName("facebook.com");
  verifyDnsResponse(
      result.data_out,
      kDnsQueryTypeAAAA,
      2,
      static_cast<uint32_t>(dnsName.size()),
      sizeof(struct iphdr));
  verifyIpv4Header(pkt, result.data_out);
}

TEST_F(DnsBpfTest, PassThrough_Ipv4OptionsAndFragments) {
  addDnsRecord("example.com", {htonl(0xC0A80001)}, {});
  auto withOptions = toIpv4(buildDnsQueryPacket("example.com", kDnsQueryTypeA));
  withOptions[sizeof(struct ethhdr)] = 0x46; // version 4, IHL 6
  EXPECT_EQ(runProgram(withOptions).retval, XDP_PASS);

  auto fragment = toIpv4(buildDnsQueryPacket("example.com", kDnsQueryTypeA));
  reinterpret_cast<struct iphdr*>(fragment.data() + sizeof(struct ethhdr))
      ->frag_off = htons(0x2000); // More Fragments
  EXPECT_EQ(runProgram(fragment).retval, XDP_PASS);
}

// --- Answer counters ---

TEST_F(DnsBpfTest, Stats_CountRepliesPerType) {
  // DNS_QUERY_STATS_V4_KEY and DNS_QUERY_STATS_V6_KEY
  constexpr uint32_t v4Key = 0;
  constexpr uint32_t v6Key = 1;
  const int nrCpus = libbpf_num_possible_cpus();
  ASSERT_GT(nrCpus, 0);
  const int statsFd = bpf_map__fd(skel_->maps.dns_stats);
  // Each CPU starts at 2^32 - 1, so its next reply carries into the upper half.
  constexpr uint64_t start = 0xffffffff;
  std::vector<uint64_t> perCpu(nrCpus, start);
  for (const uint32_t key : {v4Key, v6Key}) {
    ASSERT_EQ(bpf_map_update_elem(statsFd, &key, perCpu.data(), BPF_ANY), 0);
  }
  std::array<uint8_t, 16> ipv6Addr = {};
  inet_pton(AF_INET6, "2001:db8::1", ipv6Addr.data());
  addDnsRecord("example.com", {htonl(0xC0A80001)}, {ipv6Addr});

  auto pkt = buildDnsQueryPacket("example.com", kDnsQueryTypeA);
  EXPECT_EQ(runProgram(pkt).retval, XDP_TX);
  pkt = buildDnsQueryPacket("example.com", kDnsQueryTypeAAAA);
  EXPECT_EQ(runProgram(pkt).retval, XDP_TX);
  EXPECT_EQ(runProgram(pkt).retval, XDP_TX);
  pkt = buildDnsQueryPacket("unknown.com", kDnsQueryTypeA);
  EXPECT_EQ(runProgram(pkt).retval, XDP_PASS);

  const auto total = [&](uint32_t key) {
    EXPECT_EQ(bpf_map_lookup_elem(statsFd, &key, perCpu.data()), 0);
    uint64_t sum = 0;
    for (const uint64_t value : perCpu) {
      sum += value;
    }
    return sum;
  };
  // Each query ran through every loaded program, and they share dns_stats.
  const uint64_t programs = tcSkel_ ? 2 : 1;
  EXPECT_EQ(total(v4Key), nrCpus * start + programs);
  EXPECT_EQ(total(v6Key), nrCpus * start + 2 * programs);
}

// --- Address/port swapping verification ---

TEST_F(DnsBpfTest, Response_VerifySwappedAddresses) {
  uint32_t ip = htonl(0xC0A80001);
  addDnsRecord("google.com", {ip}, {});
  auto pkt = buildDnsQueryPacket("google.com", kDnsQueryTypeA);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_TX);
  verifySwappedAddresses(pkt, result.data_out);
}

// --- DNS header fields verification ---

TEST_F(DnsBpfTest, Response_VerifyDNSFields) {
  uint32_t ip = htonl(0x0A000001);
  addDnsRecord("apple.com", {ip}, {});
  auto pkt = buildDnsQueryPacket("apple.com", kDnsQueryTypeA);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_TX);

  auto dnsName = encodeDnsName("apple.com");
  verifyDnsResponse(
      result.data_out,
      kDnsQueryTypeA,
      1,
      static_cast<uint32_t>(dnsName.size()));

  // Verify non-zero UDP checksum
  const auto* respUdp =
      reinterpret_cast<const struct udphdr*>(result.data_out.data() + kUdpOff);
  EXPECT_NE(respUdp->check, 0) << "UDP checksum should be non-zero";
}

// --- Header flags and class ---

TEST_F(DnsBpfTest, Response_AuthoritativeCopiesRecursionDesired) {
  addDnsRecord("example.com", {htonl(0xC0A80001)}, {});
  auto pkt = buildDnsQueryPacket("example.com", kDnsQueryTypeA);
  // dig's default flags; only RD is echoed, as CoreDNS does.
  writeU16(pkt, kDnsFlagsOff, kDnsFlagRD | kDnsFlagAD);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_TX);
  EXPECT_EQ(
      readU16(result.data_out, kDnsFlagsOff),
      kDnsFlagQR | kDnsFlagAA | kDnsFlagRD);

  writeU16(pkt, kDnsFlagsOff, 0);
  result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_TX);
  EXPECT_EQ(readU16(result.data_out, kDnsFlagsOff), kDnsFlagQR | kDnsFlagAA);
}

TEST_F(DnsBpfTest, PassThrough_Response) {
  addDnsRecord("example.com", {htonl(0xC0A80001)}, {});
  auto pkt = buildDnsQueryPacket("example.com", kDnsQueryTypeA);
  writeU16(pkt, kDnsFlagsOff, kDnsFlagQR);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_PASS);
  EXPECT_EQ(result.data_out, pkt);
}

TEST_F(DnsBpfTest, PassThrough_NonQueryOpcode) {
  addDnsRecord("example.com", {htonl(0xC0A80001)}, {});
  auto pkt = buildDnsQueryPacket("example.com", kDnsQueryTypeA);
  // Each bit of the 4-bit opcode field
  for (const int opcode : {1, 2, 4, 8}) {
    writeU16(
        pkt, kDnsFlagsOff, static_cast<uint16_t>(opcode << kDnsOpcodeShift));
    auto result = runProgram(pkt);
    EXPECT_EQ(result.retval, XDP_PASS) << "opcode " << opcode;
    EXPECT_EQ(result.data_out, pkt) << "opcode " << opcode;
  }
}

TEST_F(DnsBpfTest, PassThrough_ClassChaos) {
  addDnsRecord("example.com", {htonl(0xC0A80001)}, {});
  auto pkt = buildDnsQueryPacket("example.com", kDnsQueryTypeA);
  writeDnsQueryInfo(
      pkt,
      kDnsOff + kDnsHeaderSize + encodeDnsName("example.com").size(),
      kDnsQueryTypeA,
      kDnsClassCH);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_PASS);
  EXPECT_EQ(result.data_out, pkt);
}

// --- Case of the query name ---

TEST_F(DnsBpfTest, Response_A_MixedCaseQueryRepeatedAsAsked) {
  addDnsRecord("example.com", {htonl(0xC0A80001)}, {});
  const auto pkt = buildDnsQueryPacket("ExAmple.COM", kDnsQueryTypeA);
  const auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_TX);

  const auto dnsName = encodeDnsName("ExAmple.COM");
  verifyDnsResponse(
      result.data_out,
      kDnsQueryTypeA,
      1,
      static_cast<uint32_t>(dnsName.size()));
  ASSERT_GE(result.data_out.size(), kDnsOff + kDnsHeaderSize + dnsName.size());
  EXPECT_TRUE(
      std::equal(
          dnsName.begin(),
          dnsName.end(),
          result.data_out.begin() + kDnsOff + kDnsHeaderSize));
}

TEST_F(DnsBpfTest, CaseFolding_OnlyAsciiLetters) {
  // '@' and '[' border 'A' to 'Z', and 0xc1 has the low 7 bits of 'A'. Adding
  // 0x20 to them would make '`', '{' and 0xe1.
  addDnsRecord("@[\xc1.example", {htonl(0xC0A80001)}, {});
  EXPECT_EQ(
      runProgram(buildDnsQueryPacket("@[\xc1.EXAMPLE", kDnsQueryTypeA)).retval,
      XDP_TX);
  EXPECT_EQ(
      runProgram(buildDnsQueryPacket("`{\xe1.example", kDnsQueryTypeA)).retval,
      XDP_PASS);
}

// --- Answer expiry ---

TEST_F(DnsBpfTest, Response_ExpiryOff) {
  addDnsRecord("example.com", {htonl(0xC0A80001)}, {});
  setExpiresNs(0);
  auto pkt = buildDnsQueryPacket("example.com", kDnsQueryTypeA);
  EXPECT_EQ(runProgram(pkt).retval, XDP_TX);
}

TEST_F(DnsBpfTest, Response_BeforeExpiry) {
  addDnsRecord("example.com", {htonl(0xC0A80001)}, {});
  setExpiresNs(monotonicNs() + 60 * kNsPerSec);
  auto pkt = buildDnsQueryPacket("example.com", kDnsQueryTypeA);
  EXPECT_EQ(runProgram(pkt).retval, XDP_TX);
}

TEST_F(DnsBpfTest, PassThrough_AfterExpiry) {
  addDnsRecord("example.com", {htonl(0xC0A80001)}, {});
  setExpiresNs(monotonicNs() - kNsPerSec);
  auto pkt = buildDnsQueryPacket("example.com", kDnsQueryTypeA);
  auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_PASS);
  EXPECT_EQ(result.data_out, pkt);
}

// --- DNS server filter ---

TEST_F(DnsBpfTest, Response_ListedServer) {
  addDnsRecord("example.com", {htonl(0xC0A80001)}, {});
  filterServers({"fd00::2", "::ffff:10.0.0.2"});
  auto pkt = buildDnsQueryPacket("example.com", kDnsQueryTypeA);
  EXPECT_EQ(runProgram(pkt).retval, XDP_TX);
  EXPECT_EQ(runProgram(toIpv4(pkt)).retval, XDP_TX);
}

TEST_F(DnsBpfTest, PassThrough_UnlistedServer) {
  addDnsRecord("example.com", {htonl(0xC0A80001)}, {});
  // The queries' source addresses, which must not count as a match
  filterServers({"fd00::1", "::ffff:10.0.0.1"});
  const auto ipv6 = buildDnsQueryPacket("example.com", kDnsQueryTypeA);
  for (const auto& pkt : {ipv6, toIpv4(ipv6)}) {
    auto result = runProgram(pkt);
    EXPECT_EQ(result.retval, XDP_PASS);
    EXPECT_EQ(result.data_out, pkt);
  }
}

// --- Zones ---

TEST_F(DnsBpfTest, Response_NxDomain_UnlistedNameInZone) {
  setZone("example.internal");
  addDnsRecord("www.example.internal", {htonl(0xC0A80001)}, {});
  const auto dnsName = encodeDnsName("ftp.example.internal");
  for (const uint16_t type :
       {kDnsQueryTypeA, kDnsQueryTypeAAAA, kDnsQueryTypeMX}) {
    SCOPED_TRACE(type);
    const auto pkt = buildDnsQueryPacket("ftp.example.internal", type);
    const auto result = runProgram(pkt);
    EXPECT_EQ(result.retval, XDP_TX);
    verifyDnsResponse(
        result.data_out,
        type,
        0,
        static_cast<uint32_t>(dnsName.size()),
        sizeof(struct ipv6hdr),
        kDnsRcodeNxDomain);
    verifySwappedAddresses(pkt, result.data_out);
    EXPECT_EQ(
        result.data_out.size(),
        kDnsOff + kDnsHeaderSize + dnsName.size() + kDnsQueryInfoSize);
  }
}

TEST_F(DnsBpfTest, Response_NxDomain_MixedCaseIpv4) {
  setZone("example.internal");
  const auto pkt =
      toIpv4(buildDnsQueryPacket("FTP.Example.INTERNAL", kDnsQueryTypeA));
  const auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_TX);
  verifyDnsResponse(
      result.data_out,
      kDnsQueryTypeA,
      0,
      static_cast<uint32_t>(encodeDnsName("FTP.Example.INTERNAL").size()),
      sizeof(struct iphdr),
      kDnsRcodeNxDomain);
  verifyIpv4Header(pkt, result.data_out);
}

TEST_F(DnsBpfTest, Response_ZoneNameWithoutRecords_NoData) {
  setZone("example.internal");
  addDnsRecord("example.internal", {}, {});
  const auto result =
      runProgram(buildDnsQueryPacket("example.internal", kDnsQueryTypeAAAA));
  EXPECT_EQ(result.retval, XDP_TX);
  verifyDnsResponse(
      result.data_out,
      kDnsQueryTypeAAAA,
      0,
      static_cast<uint32_t>(encodeDnsName("example.internal").size()));
}

TEST_F(DnsBpfTest, PassThrough_NotInZone) {
  setZone("example.internal");
  // Outside the zone, above it, and a label that only ends with the bytes of
  // the zone
  for (const std::string name :
       {"ftp.example.com",
        "internal",
        "a\x07"
        "example.internal"}) {
    SCOPED_TRACE(name);
    const auto pkt = buildDnsQueryPacket(name, kDnsQueryTypeA);
    const auto result = runProgram(pkt);
    EXPECT_EQ(result.retval, XDP_PASS);
    EXPECT_EQ(result.data_out, pkt);
  }
}

TEST_F(DnsBpfTest, PassThrough_PassNameInZone) {
  setZone("example.internal");
  addDnsRecord("ext.example.internal", {}, {}, kDnsTTL, DNS_RECORD_PASS);
  for (const uint16_t type :
       {kDnsQueryTypeA, kDnsQueryTypeAAAA, kDnsQueryTypeMX}) {
    SCOPED_TRACE(type);
    const auto pkt = buildDnsQueryPacket("ext.example.internal", type);
    const auto result = runProgram(pkt);
    EXPECT_EQ(result.retval, XDP_PASS);
    EXPECT_EQ(result.data_out, pkt);
  }
  // Other names in the zone, including names under it, still get NXDOMAIN.
  for (const std::string name :
       {"ftp.example.internal", "www.ext.example.internal"}) {
    SCOPED_TRACE(name);
    const auto result = runProgram(buildDnsQueryPacket(name, kDnsQueryTypeA));
    ASSERT_EQ(result.retval, XDP_TX);
    EXPECT_EQ(readU16(result.data_out, kDnsOff + 2) & 0xf, kDnsRcodeNxDomain);
  }
}

TEST_F(DnsBpfTest, PassThrough_ZoneAfterExpiry) {
  setZone("example.internal", monotonicNs() - kNsPerSec);
  const auto pkt = buildDnsQueryPacket("ftp.example.internal", kDnsQueryTypeA);
  EXPECT_EQ(runProgram(pkt).retval, XDP_PASS);
}

TEST_F(DnsBpfTest, Stats_CountNxDomainReplies) {
  // DNS_QUERY_STATS_NXDOMAIN_KEY
  constexpr uint32_t nxdomainKey = 2;
  const int nrCpus = libbpf_num_possible_cpus();
  ASSERT_GT(nrCpus, 0);
  setZone("example.internal");
  const auto pkt = buildDnsQueryPacket("ftp.example.internal", kDnsQueryTypeA);
  ASSERT_EQ(runProgram(pkt).retval, XDP_TX);
  std::vector<uint64_t> perCpu(nrCpus);
  ASSERT_EQ(
      bpf_map_lookup_elem(
          bpf_map__fd(skel_->maps.dns_stats), &nxdomainKey, perCpu.data()),
      0);
  // Each query runs through every loaded program.
  EXPECT_EQ(
      std::accumulate(perCpu.begin(), perCpu.end(), uint64_t{0}),
      tcSkel_ ? 2u : 1u);
}

// --- Names with many addresses ---

namespace {

std::vector<std::array<uint8_t, 16>> ipv6Addresses(int count) {
  std::vector<std::array<uint8_t, 16>> addresses(count);
  for (int i = 0; i < count; i++) {
    const auto text = "2001:db8::" + std::to_string(i + 1);
    inet_pton(AF_INET6, text.c_str(), addresses[i].data());
  }
  return addresses;
}

std::vector<uint8_t> toBytes(const std::array<uint8_t, 16>& address) {
  return {address.begin(), address.end()};
}

} // namespace

TEST_F(DnsBpfTest, Response_A_AllAddressesFrom_TransactionIdOnward) {
  std::vector<uint32_t> addresses;
  for (uint32_t i = 1; i <= 8; i++) {
    addresses.push_back(htonl(0xC0A80000 + i));
  }
  addDnsRecord("web.ns.svc.cluster.local", addresses, {});
  const auto pkt =
      buildDnsQueryPacket("web.ns.svc.cluster.local", kDnsQueryTypeA);
  const auto result = runProgram(pkt);
  ASSERT_EQ(result.retval, XDP_TX);
  const auto dnameLen = encodeDnsName("web.ns.svc.cluster.local").size();
  verifyDnsResponse(
      result.data_out, kDnsQueryTypeA, 8, static_cast<uint32_t>(dnameLen));
  // The query's transaction ID, 0x1234, is 4 modulo 8.
  std::vector<std::vector<uint8_t>> expected;
  for (uint32_t i = 0; i < 8; i++) {
    const uint32_t address = addresses[(4 + i) % 8];
    const auto* bytes = reinterpret_cast<const uint8_t*>(&address);
    expected.emplace_back(bytes, bytes + 4);
  }
  EXPECT_EQ(answerAddresses(result.data_out, dnameLen), expected);
}

TEST_F(DnsBpfTest, Response_AAAA_MoreThanFit_SubsetWithin512Bytes) {
  if (!tcSkel_) {
    GTEST_SKIP() << "tcx_dns needs Linux 6.6 or newer";
  }
  const auto addresses = ipv6Addresses(MAX_RECORDS);
  addDnsRecord("web.ns.svc.cluster.local", {}, addresses);
  auto pkt = buildDnsQueryPacket("web.ns.svc.cluster.local", kDnsQueryTypeAAAA);
  const auto dnameLen = encodeDnsName("web.ns.svc.cluster.local").size();
  // (512 - 12 - 26 - 4) / 28: 16 answers fill the 512-byte message.
  auto result = runTc(pkt);
  ASSERT_EQ(result.retval, TC_ACT_REDIRECT);
  verifyDnsResponse(
      result.data_out, kDnsQueryTypeAAAA, 16, static_cast<uint32_t>(dnameLen));
  EXPECT_LE(result.data_out.size() - kDnsOff, 512u);
  // From the transaction ID, 0x1234, which is 20 modulo 32, onward
  auto answers = answerAddresses(result.data_out, dnameLen);
  ASSERT_EQ(answers.size(), 16u);
  EXPECT_EQ(answers.front(), toBytes(addresses[20]));
  EXPECT_EQ(answers.back(), toBytes(addresses[3]));

  // Another transaction ID starts elsewhere.
  writeU16(pkt, kDnsOff, 1);
  result = runTc(pkt);
  ASSERT_EQ(result.retval, TC_ACT_REDIRECT);
  answers = answerAddresses(result.data_out, dnameLen);
  ASSERT_EQ(answers.size(), 16u);
  EXPECT_EQ(answers.front(), toBytes(addresses[1]));
}

TEST_F(DnsBpfTest, Response_AAAA_XdpWithinHeadroom) {
  addDnsRecord("web.ns.svc.cluster.local", {}, ipv6Addresses(MAX_RECORDS));
  const auto pkt =
      buildDnsQueryPacket("web.ns.svc.cluster.local", kDnsQueryTypeAAAA);
  const auto result = runXdp(pkt);
  ASSERT_EQ(result.retval, XDP_TX);
  // 192 bytes of growth hold 6 answers of 28 bytes.
  verifyDnsResponse(
      result.data_out,
      kDnsQueryTypeAAAA,
      6,
      static_cast<uint32_t>(encodeDnsName("web.ns.svc.cluster.local").size()));
  EXPECT_EQ(result.data_out.size(), pkt.size() + 6 * kAnswerV6Size);
}

// --- EDNS ---

namespace {

// The OPT record of a reply: root name, type 41, 1232 bytes, version 0
const std::vector<uint8_t> kReplyOpt{0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0};

// The offset of the OPT record that buildDnsQueryPacket adds to a query
size_t queryOptOff(const std::string& domain) {
  return sizeof(struct ethhdr) + sizeof(struct ipv6hdr) +
      sizeof(struct udphdr) + kDnsHeaderSize + encodeDnsName(domain).size() +
      kDnsQueryInfoSize;
}

} // namespace

TEST_F(DnsBpfTest, Response_AAAA_Edns_AllAnswersAndOpt) {
  if (!tcSkel_) {
    GTEST_SKIP() << "tcx_dns needs Linux 6.6 or newer";
  }
  const std::string name = "web.ns.svc.cluster.local";
  const auto addresses = ipv6Addresses(MAX_RECORDS);
  addDnsRecord(name, {}, addresses);
  // Advertises 4096 bytes, of which bpfdns uses 1232
  const auto pkt = buildDnsQueryPacket(name, kDnsQueryTypeAAAA, 1);
  const auto result = runTc(pkt);
  ASSERT_EQ(result.retval, TC_ACT_REDIRECT);
  const auto dnameLen = encodeDnsName(name).size();
  verifyDnsResponse(
      result.data_out,
      kDnsQueryTypeAAAA,
      MAX_RECORDS,
      static_cast<uint32_t>(dnameLen),
      sizeof(struct ipv6hdr),
      0,
      1);
  EXPECT_EQ(
      result.data_out.size(),
      kDnsOff + kDnsHeaderSize + dnameLen + kDnsQueryInfoSize +
          MAX_RECORDS * kAnswerV6Size + kOptSize);
  EXPECT_TRUE(
      std::equal(
          kReplyOpt.begin(),
          kReplyOpt.end(),
          result.data_out.end() - kOptSize));
  // From the transaction ID, 0x1234, which is 20 modulo 32, onward
  EXPECT_EQ(
      answerAddresses(result.data_out, dnameLen).front(),
      toBytes(addresses[20]));
}

TEST_F(DnsBpfTest, Response_AAAA_Edns_ClientUdpSize) {
  if (!tcSkel_) {
    GTEST_SKIP() << "tcx_dns needs Linux 6.6 or newer";
  }
  const std::string name = "web.ns.svc.cluster.local";
  addDnsRecord(name, {}, ipv6Addresses(MAX_RECORDS));
  auto pkt = buildDnsQueryPacket(name, kDnsQueryTypeAAAA, 1);
  const auto dnameLen = static_cast<uint32_t>(encodeDnsName(name).size());
  // (700 - 12 - 26 - 4 - 11) / 28 answers fit in 700 bytes, and sizes below
  // 512 count as 512.
  for (const auto& [udpSize, answers] :
       std::vector<std::pair<uint16_t, uint32_t>>{{700, 23}, {100, 16}}) {
    SCOPED_TRACE(udpSize);
    writeU16(pkt, queryOptOff(name) + 3, udpSize);
    const auto result = runTc(pkt);
    ASSERT_EQ(result.retval, TC_ACT_REDIRECT);
    verifyDnsResponse(
        result.data_out,
        kDnsQueryTypeAAAA,
        answers,
        dnameLen,
        sizeof(struct ipv6hdr),
        0,
        1);
  }
}

TEST_F(DnsBpfTest, Response_NxDomain_Edns) {
  setZone("example.internal");
  const auto pkt =
      buildDnsQueryPacket("ftp.example.internal", kDnsQueryTypeA, 1);
  const auto result = runProgram(pkt);
  ASSERT_EQ(result.retval, XDP_TX);
  const auto dnameLen = encodeDnsName("ftp.example.internal").size();
  verifyDnsResponse(
      result.data_out,
      kDnsQueryTypeA,
      0,
      static_cast<uint32_t>(dnameLen),
      sizeof(struct ipv6hdr),
      kDnsRcodeNxDomain,
      1);
  EXPECT_EQ(
      result.data_out.size(),
      kDnsOff + kDnsHeaderSize + dnameLen + kDnsQueryInfoSize + kOptSize);
}

TEST_F(DnsBpfTest, PassThrough_EdnsVersion1) {
  addDnsRecord("example.com", {htonl(0xC0A80001)}, {});
  auto pkt = buildDnsQueryPacket("example.com", kDnsQueryTypeA, 1);
  // The version follows the root name, type, UDP size and extended RCODE.
  pkt[queryOptOff("example.com") + 6] = 1;
  const auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_PASS);
  EXPECT_EQ(result.data_out, pkt);
}

// --- Rrsets ---

namespace {

constexpr uint16_t kDnsTypeCname = 5;
constexpr uint16_t kDnsTypeSrv = 33;
const std::string kSrvName = "_http._tcp.web.ns.svc.cluster.local";

// A record with the question's name as owner, class IN and TTL 30
std::vector<uint8_t> rrsetRecord(
    uint16_t type,
    const std::vector<uint8_t>& rdata,
    uint16_t owner = kDnsPointer) {
  std::vector<uint8_t> rr{
      static_cast<uint8_t>(owner >> 8),
      static_cast<uint8_t>(owner),
      static_cast<uint8_t>(type >> 8),
      static_cast<uint8_t>(type),
      0,
      1,
      0,
      0,
      0,
      30,
      static_cast<uint8_t>(rdata.size() >> 8),
      static_cast<uint8_t>(rdata.size())};
  rr.insert(rr.end(), rdata.begin(), rdata.end());
  return rr;
}

// An SRV record to port on target, which is not compressed
std::vector<uint8_t> srvRecord(
    uint16_t port,
    const std::string& target = "web.ns.svc.cluster.local") {
  std::vector<uint8_t> rdata{
      0, 0, 0, 10, static_cast<uint8_t>(port >> 8), static_cast<uint8_t>(port)};
  const auto name = encodeDnsName(target);
  rdata.insert(rdata.end(), name.begin(), name.end());
  return rrsetRecord(kDnsTypeSrv, rdata);
}

std::vector<uint8_t> concat(const std::vector<std::vector<uint8_t>>& parts) {
  std::vector<uint8_t> all;
  for (const auto& part : parts) {
    all.insert(all.end(), part.begin(), part.end());
  }
  return all;
}

} // namespace

class DnsRrsetTest : public DnsBpfTest {
 protected:
  void addRrset(
      const std::string& name,
      uint16_t type,
      const std::vector<std::vector<uint8_t>>& records) {
    dns_rrset_key key{};
    const auto wire = encodeDnsName(name);
    std::copy(wire.begin(), wire.end(), key.name);
    key.type = type;
    dns_rrset rrset{};
    uint32_t len = 0;
    for (const auto& rr : records) {
      std::copy(rr.begin(), rr.end(), rrset.data + len);
      len += rr.size();
      rrset.ends[rrset.count++] = len;
    }
    ASSERT_EQ(
        bpf_map_update_elem(
            bpf_map__fd(skel_->maps.dns_rrsets), &key, &rrset, BPF_ANY),
        0);
  }

  // The answers of a reply, after checking the rest of its DNS message
  static std::vector<uint8_t> answers(
      const std::vector<uint8_t>& reply,
      const std::string& name,
      uint16_t qtype,
      uint16_t ancount,
      uint16_t arcount = 0) {
    EXPECT_EQ(udpChecksumSum(reply, sizeof(struct ipv6hdr)), 0xffff);
    EXPECT_EQ(readU16(reply, kDnsOff + 2), kDnsFlagQR | kDnsFlagAA);
    EXPECT_EQ(readU16(reply, kDnsOff + 6), ancount);
    EXPECT_EQ(readU16(reply, kDnsOff + 10), arcount);
    const size_t off = kDnsOff + kDnsHeaderSize + encodeDnsName(name).size() +
        kDnsQueryInfoSize;
    EXPECT_EQ(readU16(reply, off - kDnsQueryInfoSize), qtype);
    return {reply.begin() + off, reply.end() - (arcount ? kOptSize : 0)};
  }
};

TEST_F(DnsRrsetTest, Response_Srv) {
  const std::vector<std::vector<uint8_t>> records{
      srvRecord(80), srvRecord(8080)};
  addRrset(kSrvName, kDnsTypeSrv, records);
  const auto result = runProgram(buildDnsQueryPacket(kSrvName, kDnsTypeSrv));
  ASSERT_EQ(result.retval, XDP_TX);
  EXPECT_EQ(
      answers(result.data_out, kSrvName, kDnsTypeSrv, 2), concat(records));
}

TEST_F(DnsRrsetTest, Response_Cname_ForEveryType) {
  const std::string name = "ext.ns.svc.cluster.local";
  const auto cname =
      rrsetRecord(kDnsTypeCname, encodeDnsName("db.example.com"));
  addRrset(name, DNS_RRSET_ANY_TYPE, {cname});
  for (const uint16_t type :
       {kDnsQueryTypeA, kDnsQueryTypeAAAA, kDnsQueryTypeMX}) {
    SCOPED_TRACE(type);
    const auto result = runProgram(buildDnsQueryPacket(name, type));
    ASSERT_EQ(result.retval, XDP_TX);
    EXPECT_EQ(answers(result.data_out, name, type, 1), cname);
  }
}

TEST_F(DnsRrsetTest, Response_Cname_RrsetOfTheTypeFirst) {
  const std::string name = "ext.ns.svc.cluster.local";
  const auto cname =
      rrsetRecord(kDnsTypeCname, encodeDnsName("web.ns.svc.cluster.local"));
  // The target's address, owned by the CNAME's target
  const uint16_t target = 0xc000 |
      (kDnsHeaderSize + encodeDnsName(name).size() + kDnsQueryInfoSize + 12);
  const auto address = rrsetRecord(kDnsQueryTypeA, {10, 96, 0, 10}, target);
  addRrset(name, kDnsQueryTypeA, {cname, address});
  addRrset(name, DNS_RRSET_ANY_TYPE, {cname});
  auto result = runProgram(buildDnsQueryPacket(name, kDnsQueryTypeA));
  ASSERT_EQ(result.retval, XDP_TX);
  EXPECT_EQ(
      answers(result.data_out, name, kDnsQueryTypeA, 2),
      concat({cname, address}));
  result = runProgram(buildDnsQueryPacket(name, kDnsQueryTypeAAAA));
  ASSERT_EQ(result.retval, XDP_TX);
  EXPECT_EQ(answers(result.data_out, name, kDnsQueryTypeAAAA, 1), cname);
}

TEST_F(DnsRrsetTest, Response_RecordsThatFit) {
  if (!tcSkel_) {
    GTEST_SKIP() << "tcx_dns needs Linux 6.6 or newer";
  }
  // 32 records of 31 bytes
  std::vector<std::vector<uint8_t>> records;
  for (int i = 0; i < MAX_RRSET_RRS; i++) {
    records.push_back(srvRecord(80, "pod-" + std::to_string(10 + i) + ".test"));
  }
  addRrset(kSrvName, kDnsTypeSrv, records);
  // (512 - 12 - 37 - 4) / 31 records fit without EDNS.
  auto result = runTc(buildDnsQueryPacket(kSrvName, kDnsTypeSrv));
  ASSERT_EQ(result.retval, TC_ACT_REDIRECT);
  EXPECT_EQ(
      answers(result.data_out, kSrvName, kDnsTypeSrv, 14),
      concat({records.begin(), records.begin() + 14}));
  // All of them fit in an EDNS reply, whose tail is longer than 512 bytes.
  result = runTc(buildDnsQueryPacket(kSrvName, kDnsTypeSrv, 1));
  ASSERT_EQ(result.retval, TC_ACT_REDIRECT);
  EXPECT_EQ(
      answers(result.data_out, kSrvName, kDnsTypeSrv, MAX_RRSET_RRS, 1),
      concat(records));
}

TEST_F(DnsRrsetTest, Response_Edns_CutShort_ValidChecksum) {
  if (!tcSkel_) {
    GTEST_SKIP() << "tcx_dns needs Linux 6.6 or newer";
  }
  const std::string name = "ext.ns.svc.cluster.local";
  const uint16_t owner = 0xc000 |
      (kDnsHeaderSize + encodeDnsName(name).size() + kDnsQueryInfoSize + 12);
  // CNAME records of 38 and 39 bytes, then addresses of 16 bytes, so that the
  // records that fit end 2 and 3 bytes past a multiple of 4. The address that
  // follows them in the rrset must not get into the checksum.
  for (const auto* target :
       {"web.ns.svc.cluster.local", "web1.ns.svc.cluster.local"}) {
    SCOPED_TRACE(target);
    std::vector<std::vector<uint8_t>> records{
        rrsetRecord(kDnsTypeCname, encodeDnsName(target))};
    for (uint8_t i = 1; i < MAX_RRSET_RRS; i++) {
      records.push_back(rrsetRecord(kDnsQueryTypeA, {192, 0, 2, i}, owner));
    }
    addRrset(name, kDnsQueryTypeA, records);
    // XDP's growth leaves 197 bytes for answers, which hold 9 addresses.
    auto pkt = buildDnsQueryPacket(name, kDnsQueryTypeA, 1);
    auto result = runXdp(pkt);
    ASSERT_EQ(result.retval, XDP_TX);
    EXPECT_EQ(
        answers(result.data_out, name, kDnsQueryTypeA, 10, 1),
        concat({records.begin(), records.begin() + 10}));
    // A 512-byte reply leaves 459, which hold 26.
    writeU16(pkt, queryOptOff(name) + 3, 512);
    result = runTc(pkt);
    ASSERT_EQ(result.retval, TC_ACT_REDIRECT);
    EXPECT_EQ(
        answers(result.data_out, name, kDnsQueryTypeA, 27, 1),
        concat({records.begin(), records.begin() + 27}));
  }
}

TEST_F(DnsRrsetTest, PassThrough_FirstRecordDoesNotFit) {
  const auto longestName = [](char letter) {
    return std::string(63, letter) + "." + std::string(63, letter) + "." +
        std::string(63, letter) + "." + std::string(61, letter);
  };
  // A CNAME record of 267 bytes between the longest names, for which a 512-byte
  // reply has 241 bytes of room, and XDP 192
  const std::string name = longestName('a');
  addRrset(
      name,
      DNS_RRSET_ANY_TYPE,
      {rrsetRecord(kDnsTypeCname, encodeDnsName(longestName('b')))});
  const auto pkt = buildDnsQueryPacket(name, kDnsQueryTypeA);
  const auto result = runProgram(pkt);
  EXPECT_EQ(result.retval, XDP_PASS);
  EXPECT_EQ(result.data_out, pkt);
}

TEST_F(DnsRrsetTest, Response_EmptyRrset_NoData) {
  // As the loader writes for an empty list of SRV records
  addRrset(kSrvName, kDnsTypeSrv, {});
  const auto result = runProgram(buildDnsQueryPacket(kSrvName, kDnsTypeSrv));
  ASSERT_EQ(result.retval, XDP_TX);
  EXPECT_TRUE(answers(result.data_out, kSrvName, kDnsTypeSrv, 0).empty());
}

TEST_F(DnsRrsetTest, Response_NoDataForOtherTypesInZone) {
  // DNS_QUERY_STATS_OTHER_KEY
  constexpr uint32_t otherKey = 3;
  const int nrCpus = libbpf_num_possible_cpus();
  ASSERT_GT(nrCpus, 0);
  setZone("example.internal");
  addDnsRecord("www.example.internal", {htonl(0xC0A80001)}, {});
  const auto result =
      runProgram(buildDnsQueryPacket("www.example.internal", kDnsQueryTypeMX));
  ASSERT_EQ(result.retval, XDP_TX);
  EXPECT_TRUE(
      answers(result.data_out, "www.example.internal", kDnsQueryTypeMX, 0)
          .empty());
  std::vector<uint64_t> perCpu(nrCpus);
  ASSERT_EQ(
      bpf_map_lookup_elem(
          bpf_map__fd(skel_->maps.dns_stats), &otherKey, perCpu.data()),
      0);
  EXPECT_EQ(
      std::accumulate(perCpu.begin(), perCpu.end(), uint64_t{0}),
      tcSkel_ ? 2u : 1u);
}

TEST_F(DnsRrsetTest, Response_NxDomain_UnlistedSrvNameInZone) {
  setZone("example.internal");
  const std::string name = "_http._tcp.www.example.internal";
  const auto result = runProgram(buildDnsQueryPacket(name, kDnsTypeSrv));
  ASSERT_EQ(result.retval, XDP_TX);
  EXPECT_EQ(readU16(result.data_out, kDnsOff + 2) & 0xf, kDnsRcodeNxDomain);
  EXPECT_EQ(readU16(result.data_out, kDnsOff + 6), 0);
}

// --- Redirect ---

#ifndef BPF_F_TEST_SKB_CHECKSUM_COMPLETE
#define BPF_F_TEST_SKB_CHECKSUM_COMPLETE (1U << 2)
#endif

namespace {

constexpr uint16_t kTargetPort = 5353;
// The keys of dns_redirect_stats
enum RedirectStat : uint32_t {
  kRedirected,
  kRestored,
  kUnmatched,
  kTruncated,
  kFragmented,
};
constexpr uint16_t kDnsTypeTxt = 16;
// A server and the queries to it without a reply
using Flow = std::pair<std::string, uint32_t>;

size_t l3LenOf(const std::vector<uint8_t>& pkt) {
  return readU16(pkt, offsetof(struct ethhdr, h_proto)) == ETH_P_IP
      ? sizeof(struct iphdr)
      : sizeof(struct ipv6hdr);
}

// Sets the IPv4 header checksum, and the UDP checksum if udp is set.
std::vector<uint8_t> withChecksums(std::vector<uint8_t> pkt, bool udp = true) {
  const size_t l3Len = l3LenOf(pkt);
  if (l3Len == sizeof(struct iphdr)) {
    const size_t off = sizeof(struct ethhdr) + offsetof(struct iphdr, check);
    writeU16(pkt, off, 0);
    writeU16(pkt, off, ~onesComplementSum(pkt, sizeof(struct ethhdr), l3Len));
  }
  if (udp) {
    const size_t off =
        sizeof(struct ethhdr) + l3Len + offsetof(struct udphdr, check);
    writeU16(pkt, off, 0);
    const uint16_t check = ~udpChecksumSum(pkt, l3Len);
    writeU16(pkt, off, check ? check : 0xffff);
  }
  return pkt;
}

std::vector<uint8_t> query(const std::string& name, uint16_t type = 1) {
  return withChecksums(buildDnsQueryPacket(name, type));
}

// The packet from (side 0) or to (side 1) another address and port, with new
// checksums, except for a UDP checksum of 0
std::vector<uint8_t> readdressed(
    std::vector<uint8_t> pkt,
    int side,
    const std::string& address,
    uint16_t port) {
  const size_t udpOff = sizeof(struct ethhdr) + l3LenOf(pkt);
  const bool v4 = l3LenOf(pkt) == sizeof(struct iphdr);
  const size_t addrLen = v4 ? 4 : 16;
  // Both IP headers end with the source and destination addresses.
  const size_t addrOff = udpOff - (2 - side) * addrLen;
  EXPECT_EQ(
      inet_pton(v4 ? AF_INET : AF_INET6, address.c_str(), &pkt[addrOff]), 1);
  writeU16(pkt, udpOff + 2 * side, port);
  return withChecksums(pkt, readU16(pkt, udpOff + 6) != 0);
}

} // namespace

class DnsRedirectTest : public DnsRrsetTest {
 protected:
  void SetUp() override {
    DnsRrsetTest::SetUp();
    if (!tcSkel_) {
      GTEST_SKIP() << "TCX needs Linux 6.6";
    }
  }

  // Sends names under example.net to 192.0.2.53 and 2001:db8::53 on port.
  static dns_redirect_config redirectConfig(uint16_t port = kTargetPort) {
    dns_redirect_config config{};
    const auto suffix = encodeDnsName("example.net");
    config.suffix_len = suffix.size();
    std::copy(suffix.begin(), suffix.end(), config.suffix);
    inet_pton(AF_INET6, "::ffff:192.0.2.53", config.targets[0].addr);
    inet_pton(AF_INET6, "2001:db8::53", config.targets[1].addr);
    for (auto& target : config.targets) {
      target.port = htons(port);
      target.up = 1;
    }
    return config;
  }

  void setRedirect(const dns_redirect_config& config, bpf_map* map = nullptr) {
    const uint32_t key = 0;
    const int fd = bpf_map__fd(map ? map : skel_->maps.dns_redirect);
    ASSERT_EQ(bpf_map_update_elem(fd, &key, &config, BPF_ANY), 0);
  }

  // Runs tcx_dns on a CHECKSUM_NONE skb and, where the kernel checks skb->csum,
  // on a CHECKSUM_COMPLETE one, without the flow of the first run.
  RunResult runChecked(const std::vector<uint8_t>& pkt) {
    auto result = runTc(pkt);
    if (checksumComplete_) {
      const int fd = bpf_map__fd(skel_->maps.dns_redirect_flows);
      dns_redirect_key key{};
      while (bpf_map_get_next_key(fd, nullptr, &key) == 0) {
        EXPECT_EQ(bpf_map_delete_elem(fd, &key), 0);
      }
      const auto complete = runTc(pkt, BPF_F_TEST_SKB_CHECKSUM_COMPLETE);
      EXPECT_EQ(complete.retval, result.retval) << "CHECKSUM_COMPLETE";
      EXPECT_EQ(complete.data_out, result.data_out) << "CHECKSUM_COMPLETE";
    }
    return result;
  }

  // Only the destination changes, to the target of the query's family.
  void expectRedirected(
      const std::vector<uint8_t>& pkt,
      int retval = TC_ACT_UNSPEC) {
    const auto result = runChecked(pkt);
    EXPECT_EQ(result.retval, retval);
    const bool v4 = l3LenOf(pkt) == sizeof(struct iphdr);
    const auto target = v4 ? "192.0.2.53" : "2001:db8::53";
    EXPECT_EQ(result.data_out, readdressed(pkt, 1, target, kTargetPort));
  }

  // Also leaves the flow map as it was, so a new key gets no entry.
  void expectPassed(const std::vector<uint8_t>& pkt) {
    const auto flows = flowEntries();
    const auto result = runTc(pkt);
    EXPECT_EQ(result.retval, TC_ACT_UNSPEC);
    EXPECT_EQ(result.data_out, pkt);
    EXPECT_EQ(flowEntries(), flows);
  }

  // The raw keys and values of the flow map
  std::map<std::string, std::string> flowEntries() {
    const int fd = bpf_map__fd(skel_->maps.dns_redirect_flows);
    std::map<std::string, std::string> entries;
    dns_redirect_key key{};
    dns_redirect_flow flow{};
    for (int rc = bpf_map_get_next_key(fd, nullptr, &key); rc == 0;
         rc = bpf_map_get_next_key(fd, &key, &key)) {
      EXPECT_EQ(bpf_map_lookup_elem(fd, &key, &flow), 0);
      entries.emplace(
          std::string(reinterpret_cast<const char*>(&key), sizeof(key)),
          std::string(reinterpret_cast<const char*>(&flow), sizeof(flow)));
    }
    return entries;
  }

  // The flow from client port 12345 with ID 0x1234
  std::optional<Flow> flowOf(const std::string& client) {
    dns_redirect_key key{};
    inet_pton(AF_INET6, client.c_str(), key.client);
    key.client_port = htons(kClientPort);
    key.trans_id = htons(0x1234);
    dns_redirect_flow flow{};
    if (bpf_map_lookup_elem(
            bpf_map__fd(skel_->maps.dns_redirect_flows), &key, &flow)) {
      return std::nullopt;
    }
    char server[INET6_ADDRSTRLEN] = {};
    inet_ntop(AF_INET6, flow.server, server, sizeof(server));
    return Flow{server, flow.outstanding};
  }

  static uint64_t redirectStat(struct bpf_map* stats, RedirectStat key) {
    std::vector<uint64_t> perCpu(libbpf_num_possible_cpus());
    EXPECT_EQ(bpf_map_lookup_elem(bpf_map__fd(stats), &key, perCpu.data()), 0);
    return std::accumulate(perCpu.begin(), perCpu.end(), uint64_t{0});
  }

  const bool checksumComplete_ = kernelAtLeast(6, 11);
};

TEST_F(DnsRedirectTest, Redirect_Ipv6AndIpv4_Reroute) {
  setRedirect(redirectConfig());
  const auto ipv6 = query("www.example.net");
  expectRedirected(ipv6);
  EXPECT_EQ(flowOf("fd00::1"), Flow("fd00::2", 1));
  expectRedirected(withChecksums(toIpv4(ipv6)));
  EXPECT_EQ(flowOf("::ffff:10.0.0.1"), Flow("::ffff:10.0.0.2", 1));
  auto config = redirectConfig();
  config.reroute = 1;
  setRedirect(config);
  expectRedirected(ipv6, TC_ACT_REDIRECT);
}

TEST_F(DnsRedirectTest, Redirect_Ipv4ZeroUdpChecksumStaysZero) {
  setRedirect(redirectConfig());
  expectRedirected(withChecksums(
      toIpv4(buildDnsQueryPacket("www.example.net", kDnsQueryTypeA)), false));
}

TEST_F(DnsRedirectTest, Redirect_NamesUnderSuffixOnly) {
  setRedirect(redirectConfig());
  for (const std::string name :
       {"example.net", "WWW.Example.NET", "a.b.c.d.example.net"}) {
    SCOPED_TRACE(name);
    expectRedirected(query(name));
  }
  for (const std::string name :
       {"xexample.net", "example.net.org", "net", "a\007example.net"}) {
    SCOPED_TRACE(name);
    expectPassed(query(name));
  }
}

TEST_F(DnsRedirectTest, Redirect_AfterListedNamesAndRrsets) {
  setRedirect(redirectConfig());
  addDnsRecord("www.example.net", {htonl(0xC0000201)}, {});
  addRrset("_http._tcp.www.example.net", kDnsTypeSrv, {srvRecord(80)});
  EXPECT_EQ(runProgram(query("www.example.net")).retval, XDP_TX);
  EXPECT_EQ(
      runProgram(query("_http._tcp.www.example.net", kDnsTypeSrv)).retval,
      XDP_TX);
  expectRedirected(query("www.example.net", kDnsQueryTypeMX));
}

TEST_F(DnsRedirectTest, Redirect_AfterZone) {
  setRedirect(redirectConfig());
  setZone("example.net");
  EXPECT_EQ(runProgram(query("www.example.net")).retval, XDP_TX);
  setZone("example.internal");
  expectRedirected(query("www.example.net"));
}

TEST_F(DnsRedirectTest, Redirect_QueriesWithoutAnswers) {
  setRedirect(redirectConfig());
  setZone("example.net");
  addDnsRecord("ext.example.net", {}, {}, kDnsTTL, DNS_RECORD_PASS);
  expectRedirected(query("ext.example.net"));
  // No record of the rrset fits in a reply.
  const std::vector<uint8_t> text(500, 'x');
  addRrset("txt.example.net", kDnsTypeTxt, {rrsetRecord(kDnsTypeTxt, text)});
  expectRedirected(query("txt.example.net", kDnsTypeTxt));
  addDnsRecord("www.example.net", {htonl(0xC0000201)}, {});
  auto edns = buildDnsQueryPacket("www.example.net", kDnsQueryTypeA, 1);
  edns[queryOptOff("www.example.net") + 6] = 1; // EDNS version 1
  expectRedirected(withChecksums(edns));
  setExpiresNs(monotonicNs() - kNsPerSec);
  expectRedirected(query("www.example.net"));
  expectPassed(query("www.example.com"));
}

TEST_F(DnsRedirectTest, PassThrough_RedirectOff) {
  const auto pkt = query("www.example.net");
  std::vector<dns_redirect_config> configs(3, redirectConfig());
  configs[0].targets[1].port = 0;
  configs[1].targets[1].up = 0;
  configs[2].expires_ns = monotonicNs() - kNsPerSec;
  for (const auto& config : configs) {
    setRedirect(config);
    expectPassed(pkt);
  }
  setRedirect(configs[0]);
  expectRedirected(withChecksums(toIpv4(pkt)));
  setRedirect(redirectConfig());
  filterServers({"fd00::3"});
  expectPassed(pkt);
}

TEST_F(DnsRedirectTest, PassThrough_FromOrToTarget) {
  setRedirect(redirectConfig());
  const auto pkt = query("www.example.net");
  expectPassed(readdressed(pkt, 0, "2001:db8::53", kClientPort));
  // To the target's address on another port than the target's
  const auto toTargetAddress = readdressed(pkt, 1, "2001:db8::53", kDnsPort);
  expectRedirected(toTargetAddress);
  EXPECT_EQ(flowOf("fd00::1"), Flow("2001:db8::53", 1));
  setRedirect(redirectConfig(kDnsPort));
  expectPassed(toTargetAddress);
}

TEST_F(DnsRedirectTest, Redirect_AgedEntryReplaced) {
  setRedirect(redirectConfig());
  const auto pkt = query("www.example.net");
  ASSERT_EQ(runTc(pkt).retval, TC_ACT_UNSPEC);
  const int fd = bpf_map__fd(skel_->maps.dns_redirect_flows);
  dns_redirect_key key{};
  dns_redirect_flow flow{};
  ASSERT_EQ(bpf_map_get_next_key(fd, nullptr, &key), 0);
  ASSERT_EQ(bpf_map_lookup_elem(fd, &key, &flow), 0);
  inet_pton(AF_INET6, "fd00::3", flow.server);
  flow.outstanding = 3;
  flow.created_ns = monotonicNs() - 11 * kNsPerSec;
  ASSERT_EQ(bpf_map_update_elem(fd, &key, &flow, BPF_EXIST), 0);
  ASSERT_EQ(runTc(pkt).retval, TC_ACT_UNSPEC);
  EXPECT_EQ(flowOf("fd00::1"), Flow("fd00::2", 1));
}

TEST_F(DnsRedirectTest, Redirect_SameKeyTwice_BothCount_NotByXdp) {
  setRedirect(redirectConfig());
  const auto pkt = query("www.example.net");
  EXPECT_EQ(runTc(pkt).retval, TC_ACT_UNSPEC);
  EXPECT_EQ(runTc(pkt).retval, TC_ACT_UNSPEC);
  expectPassed(query("www.example.com"));
  EXPECT_EQ(flowOf("fd00::1"), Flow("fd00::2", 2));
  EXPECT_EQ(redirectStat(skel_->maps.dns_redirect_stats, kRedirected), 2);
  const auto xdp = runXdp(pkt);
  EXPECT_EQ(xdp.retval, XDP_PASS);
  EXPECT_EQ(xdp.data_out, pkt);
}

// A loader on the host device, with maps of its own, after one in the pod
TEST_F(DnsRedirectTest, PassThrough_HostLoaderAfterPodLoader) {
  for (const uint16_t port : {kTargetPort, kDnsPort}) {
    SCOPED_TRACE(port);
    std::unique_ptr<dns_tc_bpf, decltype(&dns_tc_bpf__destroy)> host(
        dns_tc_bpf__open_and_load(), dns_tc_bpf__destroy);
    ASSERT_NE(host, nullptr);
    auto config = redirectConfig(port);
    setRedirect(config);
    config.reroute = 1;
    setRedirect(config, host->maps.dns_redirect);
    const auto pod = runTc(query("www.example.net"));
    ASSERT_EQ(pod.retval, TC_ACT_UNSPEC);
    const int hostFd = bpf_program__fd(host->progs.tcx_dns);
    const auto result = testRun(hostFd, pod.data_out);
    EXPECT_EQ(result.retval, TC_ACT_UNSPEC);
    EXPECT_EQ(result.data_out, pod.data_out);
    EXPECT_EQ(
        testRun(hostFd, query("www.example.net")).retval, TC_ACT_REDIRECT);
    EXPECT_EQ(redirectStat(host->maps.dns_redirect_stats, kRedirected), 1);
  }
}

// --- Restored replies ---

namespace {

constexpr uint16_t kDnsFlagTC = 1 << 9;

size_t dnsOffOf(const std::vector<uint8_t>& pkt) {
  return sizeof(struct ethhdr) + l3LenOf(pkt) + sizeof(struct udphdr);
}

// The target's reply to a query, with QR and flags set
std::vector<uint8_t> replyTo(
    const std::vector<uint8_t>& query,
    uint16_t flags = 0) {
  const bool v4 = l3LenOf(query) == sizeof(struct iphdr);
  auto pkt = query;
  const size_t flagsOff = dnsOffOf(pkt) + 2;
  writeU16(pkt, flagsOff, readU16(pkt, flagsOff) | kDnsFlagQR | flags);
  pkt = readdressed(pkt, 1, v4 ? "10.0.0.1" : "fd00::1", kClientPort);
  return readdressed(pkt, 0, v4 ? "192.0.2.53" : "2001:db8::53", kTargetPort);
}

// The reply as if from the query's server
std::vector<uint8_t> fromServer(const std::vector<uint8_t>& reply) {
  const bool v4 = l3LenOf(reply) == sizeof(struct iphdr);
  return readdressed(reply, 0, v4 ? "10.0.0.2" : "fd00::2", kDnsPort);
}

} // namespace

class DnsReplyTest : public DnsRedirectTest {
 protected:
  void SetUp() override {
    DnsRedirectTest::SetUp();
    if (!IsSkipped() && !HasFatalFailure()) {
      setRedirect(redirectConfig());
    }
  }

  RunResult runReply(const std::vector<uint8_t>& pkt, __u32 flags = 0) {
    return testRun(bpf_program__fd(tcSkel_->progs.tcx_dns_reply), pkt, flags);
  }

  // Redirects the query and runs the reply on a CHECKSUM_NONE skb and, where
  // the kernel checks skb->csum, after the query again on a CHECKSUM_COMPLETE
  // one.
  void expectRestored(
      const std::vector<uint8_t>& query,
      const std::vector<uint8_t>& reply) {
    ASSERT_EQ(runTc(query).retval, TC_ACT_UNSPEC);
    const auto result = runReply(reply);
    EXPECT_EQ(result.retval, TC_ACT_UNSPEC);
    EXPECT_EQ(result.data_out, fromServer(reply));
    if (checksumComplete_) {
      ASSERT_EQ(runTc(query).retval, TC_ACT_UNSPEC);
      const auto complete = runReply(reply, BPF_F_TEST_SKB_CHECKSUM_COMPLETE);
      EXPECT_EQ(complete.retval, result.retval) << "CHECKSUM_COMPLETE";
      EXPECT_EQ(complete.data_out, result.data_out) << "CHECKSUM_COMPLETE";
    }
  }

  void expectReplyPassed(const std::vector<uint8_t>& reply) {
    const auto result = runReply(reply);
    EXPECT_EQ(result.retval, TC_ACT_UNSPEC);
    EXPECT_EQ(result.data_out, reply);
  }

  uint64_t replyStat(RedirectStat key) {
    return redirectStat(skel_->maps.dns_redirect_stats, key);
  }
};

TEST_F(DnsReplyTest, Restore_Ipv6AndIpv4_Once) {
  const auto ipv6 = query("www.example.net");
  for (const auto& pkt : {ipv6, withChecksums(toIpv4(ipv6))}) {
    const auto reply = replyTo(pkt);
    expectRestored(pkt, reply);
    expectReplyPassed(reply);
  }
  EXPECT_EQ(flowOf("fd00::1"), std::nullopt);
  EXPECT_EQ(flowOf("::ffff:10.0.0.1"), std::nullopt);
  EXPECT_EQ(replyStat(kUnmatched), 2);
}

TEST_F(DnsReplyTest, Restore_Ipv4ZeroUdpChecksumStaysZero) {
  const auto pkt = withChecksums(
      toIpv4(buildDnsQueryPacket("www.example.net", kDnsQueryTypeA)), false);
  const auto reply = replyTo(pkt);
  ASSERT_EQ(readU16(reply, dnsOffOf(reply) - 2), 0);
  expectRestored(pkt, reply);
}

TEST_F(DnsReplyTest, Restore_SameKeyTwice_ThirdReplyUnmatched) {
  const auto pkt = query("www.example.net");
  const auto reply = replyTo(pkt);
  ASSERT_EQ(runTc(pkt).retval, TC_ACT_UNSPEC);
  ASSERT_EQ(runTc(pkt).retval, TC_ACT_UNSPEC);
  EXPECT_EQ(runReply(reply).data_out, fromServer(reply));
  EXPECT_EQ(flowOf("fd00::1"), Flow("fd00::2", 1));
  EXPECT_EQ(runReply(reply).data_out, fromServer(reply));
  EXPECT_EQ(flowOf("fd00::1"), std::nullopt);
  expectReplyPassed(reply);
  EXPECT_EQ(replyStat(kRestored), 2);
  EXPECT_EQ(replyStat(kUnmatched), 1);
}

TEST_F(DnsReplyTest, PassThrough_OtherReplies) {
  const auto pkt = query("www.example.net");
  ASSERT_EQ(runTc(pkt).retval, TC_ACT_UNSPEC);
  const auto reply = replyTo(pkt);
  auto otherId = reply;
  writeU16(otherId, kDnsOff, 0x4321);
  auto qrClear = reply;
  writeU16(qrClear, kDnsFlagsOff, 0);
  auto tcp = reply;
  tcp[sizeof(struct ethhdr) + offsetof(struct ipv6hdr, nexthdr)] = IPPROTO_TCP;
  const std::vector<std::vector<uint8_t>> replies = {
      withChecksums(otherId),
      readdressed(reply, 1, "fd00::1", kClientPort + 1),
      readdressed(reply, 0, "2001:db8::54", kTargetPort),
      readdressed(reply, 0, "2001:db8::53", kDnsPort),
      withChecksums(qrClear),
      tcp,
  };
  for (size_t i = 0; i < replies.size(); i++) {
    SCOPED_TRACE(i);
    expectReplyPassed(replies[i]);
  }
  EXPECT_EQ(flowOf("fd00::1"), Flow("fd00::2", 1));
  EXPECT_EQ(replyStat(kUnmatched), 2);
}

TEST_F(DnsReplyTest, PassThrough_AgedEntryDeleted) {
  const auto pkt = query("www.example.net");
  ASSERT_EQ(runTc(pkt).retval, TC_ACT_UNSPEC);
  const int fd = bpf_map__fd(skel_->maps.dns_redirect_flows);
  dns_redirect_key key{};
  dns_redirect_flow flow{};
  ASSERT_EQ(bpf_map_get_next_key(fd, nullptr, &key), 0);
  ASSERT_EQ(bpf_map_lookup_elem(fd, &key, &flow), 0);
  flow.created_ns = monotonicNs() - 11 * kNsPerSec;
  ASSERT_EQ(bpf_map_update_elem(fd, &key, &flow, BPF_EXIST), 0);
  expectReplyPassed(replyTo(pkt));
  EXPECT_EQ(flowOf("fd00::1"), std::nullopt);
  EXPECT_EQ(replyStat(kUnmatched), 1);
}

TEST_F(DnsReplyTest, PassThrough_LocalAnswer) {
  addDnsRecord("www.example.net", {htonl(0xC0000201)}, {});
  const auto answer = runTc(query("www.example.net"));
  ASSERT_EQ(answer.retval, TC_ACT_REDIRECT);
  expectReplyPassed(answer.data_out);
  EXPECT_EQ(replyStat(kUnmatched), 0);
}

TEST_F(DnsReplyTest, PassThrough_Fragments_Counted) {
  const auto ipv6 = query("www.example.net");
  ASSERT_EQ(runTc(ipv6).retval, TC_ACT_UNSPEC);
  auto reply = replyTo(ipv6);
  reply[sizeof(struct ethhdr) + offsetof(struct ipv6hdr, nexthdr)] =
      IPPROTO_FRAGMENT;
  expectReplyPassed(reply);
  const auto ipv4 = withChecksums(toIpv4(ipv6));
  ASSERT_EQ(runTc(ipv4).retval, TC_ACT_UNSPEC);
  reply = replyTo(ipv4);
  // More Fragments
  writeU16(
      reply, sizeof(struct ethhdr) + offsetof(struct iphdr, frag_off), 0x2000);
  expectReplyPassed(withChecksums(reply, false));
  EXPECT_EQ(replyStat(kFragmented), 2);
  EXPECT_EQ(flowOf("::ffff:10.0.0.1"), Flow("::ffff:10.0.0.2", 1));
}

TEST_F(DnsReplyTest, Restore_AfterLeaseExpiredAndWhileDown) {
  const auto pkt = query("www.example.net");
  const auto reply = replyTo(pkt);
  std::vector<dns_redirect_config> configs(2, redirectConfig());
  configs[0].expires_ns = monotonicNs() - kNsPerSec;
  configs[1].targets[1].up = 0;
  for (const auto& config : configs) {
    setRedirect(redirectConfig());
    ASSERT_EQ(runTc(pkt).retval, TC_ACT_UNSPEC);
    setRedirect(config);
    EXPECT_EQ(runReply(reply).data_out, fromServer(reply));
  }
}

TEST_F(DnsReplyTest, Restore_CountsTruncated) {
  const auto pkt = query("www.example.net");
  ASSERT_EQ(runTc(pkt).retval, TC_ACT_UNSPEC);
  ASSERT_EQ(runTc(pkt).retval, TC_ACT_UNSPEC);
  const auto truncated = replyTo(pkt, kDnsFlagTC);
  EXPECT_EQ(runReply(truncated).data_out, fromServer(truncated));
  EXPECT_EQ(runReply(replyTo(pkt)).data_out, fromServer(replyTo(pkt)));
  EXPECT_EQ(replyStat(kRestored), 2);
  EXPECT_EQ(replyStat(kTruncated), 1);
}

// The reply program of a loader on the host device, with maps of its own
TEST_F(DnsReplyTest, PassThrough_HostLoaderReplyProgram) {
  std::unique_ptr<dns_tc_bpf, decltype(&dns_tc_bpf__destroy)> host(
      dns_tc_bpf__open_and_load(), dns_tc_bpf__destroy);
  ASSERT_NE(host, nullptr);
  setRedirect(redirectConfig(), host->maps.dns_redirect);
  const auto pkt = query("www.example.net");
  ASSERT_EQ(runTc(pkt).retval, TC_ACT_UNSPEC);
  const auto reply = replyTo(pkt);
  const auto result =
      testRun(bpf_program__fd(host->progs.tcx_dns_reply), reply);
  EXPECT_EQ(result.retval, TC_ACT_UNSPEC);
  EXPECT_EQ(result.data_out, reply);
  EXPECT_EQ(redirectStat(host->maps.dns_redirect_stats, kUnmatched), 1);
  EXPECT_EQ(runReply(reply).data_out, fromServer(reply));
}

// --- Redirects over a veth pair ---

namespace {

// The target answers, and a server on port 53 refuses (rcode 5).
constexpr uint16_t kTargetAnswer = kDnsFlagQR;
constexpr uint16_t kServerAnswer = kDnsFlagQR | 5;

// Runs fn in a thread in network namespace ns, as setns changes only the
// calling thread.
template <typename Fn>
void inNetns(const std::string& ns, Fn fn) {
  std::thread([&] {
    const int fd = open(("/run/netns/" + ns).c_str(), O_RDONLY | O_CLOEXEC);
    ASSERT_GE(fd, 0) << ns << ": " << strerror(errno);
    const int rc = setns(fd, CLONE_NEWNET);
    close(fd);
    ASSERT_EQ(rc, 0) << "setns: " << strerror(errno);
    fn();
  }).join();
}

int udpSocketIn(const std::string& ns, int family) {
  int fd = -1;
  inNetns(ns, [&] { fd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0); });
  EXPECT_GE(fd, 0) << strerror(errno);
  return fd;
}

sockaddr_storage sockAddr(const std::string& address, uint16_t port) {
  sockaddr_storage storage{};
  auto* in = reinterpret_cast<sockaddr_in*>(&storage);
  auto* in6 = reinterpret_cast<sockaddr_in6*>(&storage);
  if (inet_pton(AF_INET, address.c_str(), &in->sin_addr) == 1) {
    in->sin_family = AF_INET;
    in->sin_port = htons(port);
  } else {
    EXPECT_EQ(inet_pton(AF_INET6, address.c_str(), &in6->sin6_addr), 1);
    in6->sin6_family = AF_INET6;
    in6->sin6_port = htons(port);
  }
  return storage;
}

} // namespace

// tcx_dns and tcx_dns_reply on veth0 in the client namespace, whose peer veth1
// has the servers 10.0.0.2 and fd00::2 and the targets 10.0.0.3 and fd00::3
class DnsVethTest : public DnsRedirectTest {
 protected:
  void SetUp() override {
    DnsRedirectTest::SetUp();
    if (IsSkipped() || HasFatalFailure()) {
      return;
    }
    static int count = 0;
    const auto id = std::to_string(getpid()) + "-" + std::to_string(++count);
    client_ = "bpfdns-client-" + id;
    peer_ = "bpfdns-peer-" + id;
    const auto c = "-n " + client_ + " ";
    const auto p = "-n " + peer_ + " ";
    for (const auto& args : {
             "netns add " + client_,
             "netns add " + peer_,
             c + "link add veth0 type veth peer name veth1 netns " + peer_,
             c + "addr add 10.0.0.1/24 dev veth0",
             c + "addr add fd00::1/64 dev veth0 nodad",
             c + "link set veth0 up",
             p + "addr add 10.0.0.2/24 dev veth1",
             p + "addr add 10.0.0.3/24 dev veth1",
             p + "addr add fd00::2/64 dev veth1 nodad",
             p + "addr add fd00::3/64 dev veth1 nodad",
             p + "link set veth1 up",
         }) {
      ip(args);
      if (HasFatalFailure()) {
        return;
      }
    }
    // A namespace drops neighbor solicitations until its link has the ff00::/8
    // route, which the kernel adds only once its link watcher, rate limited to
    // once a second, marks the link up.
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    for (const auto& [ns, dev] :
         {std::pair{client_, "veth0"}, std::pair{peer_, "veth1"}}) {
      while (!ipPrints(
          "-n " + ns + " -6 route show table local ff00::/8 dev " + dev)) {
        ASSERT_LT(std::chrono::steady_clock::now(), deadline)
            << "No IPv6 multicast route on " << dev << " in " << ns
            << " after 5s";
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
      }
    }
    inNetns(client_, [&] {
      const int ifindex = if_nametoindex("veth0");
      ASSERT_GT(ifindex, 0) << strerror(errno);
      for (auto* prog :
           {tcSkel_->progs.tcx_dns, tcSkel_->progs.tcx_dns_reply}) {
        bpf_link* link = bpf_program__attach_tcx(prog, ifindex, nullptr);
        ASSERT_NE(link, nullptr)
            << bpf_program__name(prog) << ": " << strerror(errno);
        links_.emplace_back(link, bpf_link__destroy);
      }
    });
    for (const auto& [address, port] :
         {std::pair{"10.0.0.3", kTargetPort},
          std::pair{"fd00::3", kTargetPort},
          std::pair{"10.0.0.2", kDnsPort},
          std::pair{"fd00::2", kDnsPort}}) {
      const auto addr = sockAddr(address, port);
      const int fd = udpSocketIn(peer_, addr.ss_family);
      responders_.push_back(fd);
      ASSERT_EQ(
          bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)), 0)
          << address << ": " << strerror(errno);
    }
    responder_ = std::thread([this] { respond(); });
    setRedirect(vethConfig());
  }

  void TearDown() override {
    stop_ = true;
    if (responder_.joinable()) {
      responder_.join();
    }
    for (const int fd : responders_) {
      close(fd);
    }
    links_.clear();
    for (const auto& ns : {client_, peer_}) {
      if (!ns.empty() && access(("/run/netns/" + ns).c_str(), F_OK) == 0) {
        ip("netns del " + ns);
      }
    }
    DnsRedirectTest::TearDown();
  }

  static dns_redirect_config vethConfig() {
    auto config = redirectConfig();
    inet_pton(AF_INET6, "::ffff:10.0.0.3", config.targets[0].addr);
    inet_pton(AF_INET6, "fd00::3", config.targets[1].addr);
    return config;
  }

  static void ip(const std::string& args) {
    const auto command = "ip " + args;
    ASSERT_EQ(std::system(command.c_str()), 0)
        << command << " (needs iproute2)";
  }

  static bool ipPrints(const std::string& args) {
    const std::unique_ptr<FILE, decltype(&pclose)> out(
        popen(("ip " + args).c_str(), "r"), pclose);
    return out && fgetc(out.get()) != EOF;
  }

  // Echoes each query with QR set, and REFUSED from port 53.
  void respond() {
    std::vector<pollfd> fds;
    for (const int fd : responders_) {
      fds.push_back({fd, POLLIN, 0});
    }
    while (!stop_) {
      if (poll(fds.data(), fds.size(), 50) <= 0) {
        continue;
      }
      for (size_t i = 0; i < fds.size(); i++) {
        sockaddr_storage from{};
        socklen_t fromLen = sizeof(from);
        std::vector<uint8_t> msg(512);
        const auto len = recvfrom(
            fds[i].fd,
            msg.data(),
            msg.size(),
            MSG_DONTWAIT,
            reinterpret_cast<sockaddr*>(&from),
            &fromLen);
        if (len < static_cast<ssize_t>(kDnsHeaderSize)) {
          continue;
        }
        msg.resize(len);
        writeU16(
            msg, 2, readU16(msg, 2) | (i < 2 ? kTargetAnswer : kServerAnswer));
        sendto(
            fds[i].fd,
            msg.data(),
            msg.size(),
            0,
            reinterpret_cast<sockaddr*>(&from),
            fromLen);
      }
    }
  }

  // The flags of the reply to a query for name from a client socket connected
  // to address and port
  std::optional<uint16_t> ask(
      const std::string& address,
      uint16_t port,
      const std::string& name = "www.example.net",
      int timeoutMs = 2000) {
    const auto to = sockAddr(address, port);
    const int fd = udpSocketIn(client_, to.ss_family);
    const auto pkt = buildDnsQueryPacket(name, kDnsQueryTypeA);
    const std::vector<uint8_t> query(pkt.begin() + kDnsOff, pkt.end());
    std::vector<uint8_t> reply(512);
    pollfd pfd = {fd, POLLIN, 0};
    ssize_t len = -1;
    if (connect(fd, reinterpret_cast<const sockaddr*>(&to), sizeof(to)) == 0 &&
        send(fd, query.data(), query.size(), 0) ==
            static_cast<ssize_t>(query.size()) &&
        poll(&pfd, 1, timeoutMs) == 1) {
      len = recv(fd, reply.data(), reply.size(), 0);
    }
    close(fd);
    if (len < static_cast<ssize_t>(kDnsHeaderSize) ||
        memcmp(reply.data(), query.data(), 2)) {
      return std::nullopt;
    }
    return readU16(reply, 2);
  }

  // With tx checksum offload off on both ends, each receiver verifies the
  // checksums of the rewritten packets.
  void setTxChecksum(bool on) {
    for (const auto& [ns, dev] :
         {std::pair{client_, "veth0"}, std::pair{peer_, "veth1"}}) {
      ethtool_value value = {ETHTOOL_STXCSUM, on};
      ifreq ifr{};
      snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", dev);
      ifr.ifr_data = reinterpret_cast<char*>(&value);
      const int fd = udpSocketIn(ns, AF_INET);
      EXPECT_EQ(ioctl(fd, SIOCETHTOOL, &ifr), 0)
          << dev << ": " << strerror(errno);
      close(fd);
    }
  }

  uint64_t stat(RedirectStat key) {
    return redirectStat(skel_->maps.dns_redirect_stats, key);
  }

  std::string client_;
  std::string peer_;
  std::vector<std::unique_ptr<bpf_link, decltype(&bpf_link__destroy)>> links_;
  std::vector<int> responders_;
  std::thread responder_;
  std::atomic<bool> stop_ = false;
};

// The servers are on the peer, so the queries keep their MACs. The target
// 10.0.0.3:5353 also answers queries to 10.0.0.3:53.
TEST_F(DnsVethTest, Redirect_Answered) {
  int redirected = 0;
  for (const bool offload : {true, false}) {
    SCOPED_TRACE(offload ? "offload" : "no offload");
    setTxChecksum(offload);
    for (const auto* server : {"10.0.0.2", "fd00::2", "10.0.0.3", "fd00::3"}) {
      SCOPED_TRACE(server);
      EXPECT_EQ(ask(server, kDnsPort), kTargetAnswer);
      redirected++;
    }
  }
  EXPECT_EQ(stat(kRedirected), redirected);
  EXPECT_EQ(stat(kRestored), redirected);
  EXPECT_TRUE(flowEntries().empty());
}

// No one has the servers' MAC, so only bpf_redirect_neigh delivers the queries.
TEST_F(DnsVethTest, Reroute_Answered) {
  auto config = vethConfig();
  config.reroute = 1;
  setRedirect(config);
  int redirected = 0;
  for (const auto* server : {"10.0.0.2", "fd00::2"}) {
    ip("-n " + client_ + " neigh replace " + server +
       " lladdr 02:00:00:00:00:99 dev veth0 nud permanent");
    EXPECT_EQ(ask(server, kDnsPort, "www.example.com", 500), std::nullopt);
  }
  for (const bool offload : {true, false}) {
    SCOPED_TRACE(offload ? "offload" : "no offload");
    setTxChecksum(offload);
    for (const auto* server : {"10.0.0.2", "fd00::2"}) {
      SCOPED_TRACE(server);
      EXPECT_EQ(ask(server, kDnsPort), kTargetAnswer);
      redirected++;
    }
  }
  EXPECT_EQ(stat(kRedirected), redirected);
  EXPECT_EQ(stat(kRestored), redirected);
}

TEST_F(DnsVethTest, PassThrough_DirectAndOtherQueries) {
  for (const bool offload : {true, false}) {
    SCOPED_TRACE(offload ? "offload" : "no offload");
    setTxChecksum(offload);
    for (const auto& [server, target] :
         {std::pair{"10.0.0.2", "10.0.0.3"}, std::pair{"fd00::2", "fd00::3"}}) {
      SCOPED_TRACE(server);
      EXPECT_EQ(ask(target, kTargetPort), kTargetAnswer);
      EXPECT_EQ(ask(server, kDnsPort, "www.example.com"), kServerAnswer);
    }
  }
  EXPECT_EQ(stat(kRedirected), 0);
  EXPECT_EQ(stat(kRestored), 0);
  EXPECT_TRUE(flowEntries().empty());
}
