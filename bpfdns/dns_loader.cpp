/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This software may be used and distributed according to the terms of the
 * GNU General Public License version 2.
 */

#include <gflags/gflags.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <fmt/format.h>
#include <linux/ethtool.h>
#include <linux/magic.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <net/if.h> // for if_nametoindex
#include <sched.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <nlohmann/json.hpp>

#include "bpfdns/dns.shared.h"
#include "bpfdns/dns.tc.skel.h"
#include "bpfdns/dns.xdp.skel.h"

namespace {
constexpr const char* kDnsMapPath = "/sys/fs/bpf/dns_map";
constexpr const char* kDnsMapStatsPath = "/sys/fs/bpf/dns_stats";
constexpr const char* kResolvConfPath = "/etc/resolv.conf";
constexpr auto kLoopPeriod = std::chrono::seconds(5);
constexpr auto kNodeLoopPeriod = std::chrono::seconds(1);
constexpr int kNodeLoopsPerStats = 60;
constexpr auto kNetnsLogPeriod = std::chrono::seconds(60);
constexpr auto kRedirectCheckPeriod = std::chrono::seconds(60);
// Redirected queries over kRedirectCheckPeriod without any restored reply that
// suggest the target does not answer
constexpr uint64_t kStallQueries = 10;
} // namespace

DEFINE_string(attach_point, "tc", "Type of attach point, either tc or xdp");

DEFINE_bool(pin_maps, false, "Pin the maps to the filesystem");

DEFINE_string(map_pin_path, kDnsMapPath, "pinned path for DNS records mapping");

DEFINE_string(stats_pin_path, kDnsMapStatsPath, "pinned path for stats");

DEFINE_string(
    tc_device_name,
    "eth0",
    "Device name to attach to; may be empty with --pin_dir");

DEFINE_string(
    pin_dir,
    "",
    "Run as a node agent that attaches to --netns_device in every network "
    "namespace in --netns_dir and pins the links under <pin_dir>/links, and "
    "with --redirect_suffix the reply links under <pin_dir>/reply_links, in a "
    "bpffs directory that only one loader can use at a time");

DEFINE_string(
    netns_dir,
    "/run/netns",
    "Network namespaces to attach to with --pin_dir");

DEFINE_string(
    netns_device,
    "eth0",
    "Device to attach to in each network namespace with --pin_dir");

DEFINE_bool(
    migrate_pinned_links,
    false,
    "In node mode, move pinned links to the current program once it answers");

DEFINE_bool(
    cleanup_pinned_links,
    false,
    "In node mode, unpin stale or redundant links");

DEFINE_string(json_file_path, "", "Path to json file with dns map");

DEFINE_uint32(ttl, 3600, "TTL in seconds of names without a \"ttl\" key");

DEFINE_bool(
    reload_names,
    false,
    "Reload changed JSON and remove stale DNS names");

DEFINE_string(
    heartbeat_file,
    "",
    "Answer only while this file is fresh and the JSON file is loaded; empty "
    "to always answer");

DEFINE_uint32(
    heartbeat_max_age_s,
    30,
    "Age at which --heartbeat_file turns stale, and how long answers last "
    "after the last fresh check");

DEFINE_string(
    dns_servers,
    "",
    "Answer only queries sent to these comma-separated addresses, or with "
    "\"auto\" to the nameservers in /etc/resolv.conf; empty to answer queries "
    "sent to any address");

DEFINE_string(
    redirect_suffix,
    "",
    "Send queries for names under this suffix that bpfdns does not answer to "
    "--redirect_to instead of their server; TC only");

DEFINE_string(
    redirect_to,
    "",
    "Where --redirect_suffix sends queries: <IPv4>[:port] and/or "
    "[<IPv6>][:port], comma-separated; the port defaults to 53");

DEFINE_uint32(
    redirect_lease_s,
    0,
    "With --pin_dir, stop redirecting this many seconds after the loader last "
    "renewed the lease; 0 to redirect for as long as the pins exist");

namespace {

using DnsKey = std::array<uint8_t, MAX_SUPPORTED_FQDN_LEN>;
using DnsServerKey = std::array<uint8_t, 16>;

struct DnsEntry {
  dns_record record;
  std::string hostname;
};

struct DnsBpfMaps {
  int map_fd;
  int map_stats_fd;
  int config_fd;
  int rrsets_fd;
  int redirect_fd;
  int redirect_stats_fd;
};

using RRsetKey = std::pair<DnsKey, uint16_t>;
constexpr uint16_t kTypeA = 1;
constexpr uint16_t kTypeCname = 5;
constexpr uint16_t kTypeAaaa = 28;
constexpr uint16_t kTypeSrv = 33;
constexpr size_t kDnsHeaderLen = 12;
// A pointer to the question's name, which owns the records of an rrset
constexpr uint16_t kQuestionName = 0xc000 | kDnsHeaderLen;

struct Cname {
  std::vector<uint8_t> target;
  uint32_t ttl;
  std::vector<uint8_t> owner;
};

bool node_mode() {
  return !FLAGS_pin_dir.empty();
}

std::chrono::seconds loop_period() {
  return node_mode() ? kNodeLoopPeriod : kLoopPeriod;
}

std::optional<std::vector<uint8_t>> convert_fqdn(const std::string& fqdn) {
  std::vector<uint8_t> packet;
  size_t start = 0, end;
  while ((end = fqdn.find('.', start)) != std::string::npos) {
    size_t label_len = end - start;
    if (label_len > 63) {
      return std::nullopt;
    }
    packet.push_back(static_cast<uint8_t>(label_len));
    packet.insert(packet.end(), fqdn.begin() + start, fqdn.begin() + end);
    start = end + 1;
  }
  // Last label
  size_t label_len = fqdn.length() - start;
  if (label_len > 63) {
    return std::nullopt;
  }
  packet.push_back(static_cast<uint8_t>(label_len));
  packet.insert(packet.end(), fqdn.begin() + start, fqdn.end());
  // End with zero byte
  packet.push_back(0);
  return packet;
}

void storeAddress(__u32& record, const in_addr& addr) {
  record = addr.s_addr;
}

// The BPF programs look up queries with their ASCII letters in lowercase.
std::string lowercase(std::string name) {
  for (auto& c : name) {
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c | 0x20);
    }
  }
  return name;
}

void storeAddress(__u8 (&record)[16], const in6_addr& addr) {
  std::copy_n(addr.s6_addr, sizeof(addr.s6_addr), record);
}

// Not dump() for arrays and objects: it recurses, so a deeply nested value
// would overflow the stack.
std::string describeValue(const nlohmann::json& value) {
  return value.is_structured() ? value.type_name() : value.dump();
}

template <typename Address, typename Record>
bool parseRecords(
    const nlohmann::json& records,
    const std::string& hostname,
    const char* type,
    int family,
    __u32& count,
    Record (&addresses)[MAX_RECORDS]) {
  if (!records.contains(type)) {
    return true;
  }
  if (!records[type].is_array()) {
    return false;
  }
  for (const auto& ip : records[type]) {
    Address addr{};
    if (!ip.is_string() ||
        inet_pton(family, ip.get<std::string>().c_str(), &addr) != 1) {
      std::cerr << "Invalid " << type << " record for " << hostname << ": "
                << describeValue(ip) << "\n";
      return false;
    }
    if (count < MAX_RECORDS) {
      storeAddress(addresses[count++], addr);
    }
  }
  return true;
}

std::optional<std::string> removeStaleEntries(
    int map_fd,
    const std::map<DnsKey, DnsEntry>& desired_entries) {
  std::vector<DnsKey> stale_keys;
  DnsKey key{};
  int ret = bpf_map_get_next_key(map_fd, nullptr, key.data());
  while (ret == 0) {
    if (!desired_entries.count(key)) {
      stale_keys.push_back(key);
    }
    DnsKey next{};
    ret = bpf_map_get_next_key(map_fd, key.data(), next.data());
    key = next;
  }
  if (errno != ENOENT) {
    return "Failed to iterate dns_map: " +
        std::generic_category().message(errno);
  }
  for (const auto& stale_key : stale_keys) {
    if (bpf_map_delete_elem(map_fd, stale_key.data()) != 0 && errno != ENOENT) {
      return "Failed to delete stale dns_map entry: " +
          std::generic_category().message(errno);
    }
  }
  return std::nullopt;
}

// Removes stale rrsets first, which leaves room for the new ones.
std::optional<std::string> writeRrsets(
    int rrsets_fd,
    const std::map<RRsetKey, dns_rrset>& rrsets) {
  if (rrsets_fd < 0) {
    return rrsets.empty()
        ? std::nullopt
        : std::optional<std::string>("No dns_rrsets map to write");
  }
  std::vector<dns_rrset_key> stale_keys;
  dns_rrset_key key{};
  int ret = bpf_map_get_next_key(rrsets_fd, nullptr, &key);
  for (; ret == 0; ret = bpf_map_get_next_key(rrsets_fd, &key, &key)) {
    DnsKey name{};
    std::copy(std::begin(key.name), std::end(key.name), name.begin());
    if (!rrsets.count({name, key.type})) {
      stale_keys.push_back(key);
    }
  }
  if (errno != ENOENT) {
    return "Failed to iterate dns_rrsets: " +
        std::generic_category().message(errno);
  }
  for (const auto& stale_key : stale_keys) {
    if (bpf_map_delete_elem(rrsets_fd, &stale_key) != 0 && errno != ENOENT) {
      return "Failed to delete stale dns_rrsets entry: " +
          std::generic_category().message(errno);
    }
  }
  for (const auto& [name, rrset] : rrsets) {
    dns_rrset_key map_key{};
    std::copy(name.first.begin(), name.first.end(), map_key.name);
    map_key.type = name.second;
    if (bpf_map_update_elem(rrsets_fd, &map_key, &rrset, BPF_ANY) != 0) {
      return "Failed to update dns_rrsets: " +
          std::generic_category().message(errno);
    }
  }
  return std::nullopt;
}

void appendU16(std::vector<uint8_t>& out, uint32_t value) {
  out.push_back(static_cast<uint8_t>(value >> 8));
  out.push_back(static_cast<uint8_t>(value));
}

// Appends a record of class IN to an rrset, unless it doesn't fit.
bool appendRecord(
    dns_rrset& rrset,
    uint16_t owner,
    uint16_t type,
    uint32_t ttl,
    const std::vector<uint8_t>& rdata) {
  std::vector<uint8_t> record;
  for (const uint32_t field : {owner, type, uint16_t{1}}) {
    appendU16(record, field);
  }
  appendU16(record, ttl >> 16);
  appendU16(record, ttl);
  appendU16(record, rdata.size());
  record.insert(record.end(), rdata.begin(), rdata.end());
  const uint32_t len = rrset.count ? rrset.ends[rrset.count - 1] : 0;
  if (rrset.count >= MAX_RRSET_RRS || len + record.size() > MAX_RRSET_LEN) {
    return false;
  }
  std::copy(record.begin(), record.end(), rrset.data + len);
  rrset.ends[rrset.count++] = len + record.size();
  return true;
}

// A name in wire format, with its longest suffix that also ends the question's
// name replaced by a pointer to it
std::vector<uint8_t> compressAgainst(
    const std::vector<uint8_t>& name,
    const std::vector<uint8_t>& question) {
  for (size_t q = 0; question[q] != 0; q += question[q] + 1) {
    if (question.size() - q > name.size()) {
      continue;
    }
    const size_t start = name.size() - (question.size() - q);
    size_t label = 0;
    while (label < start) {
      label += name[label] + 1;
    }
    if (label == start &&
        std::equal(
            question.begin() + q, question.end(), name.begin() + start)) {
      std::vector<uint8_t> compressed(name.begin(), name.begin() + start);
      appendU16(compressed, 0xc000 | (kDnsHeaderLen + q));
      return compressed;
    }
  }
  return name;
}

// A name without the dot it may end with, or nullopt if it has an empty label
std::optional<std::string> withoutTrailingDot(std::string name) {
  if (name.empty() || name.front() == '.' ||
      name.find("..") != std::string::npos) {
    return std::nullopt;
  }
  if (name.back() == '.') {
    name.pop_back();
  }
  return name;
}

// A name in lowercase wire format; it may end with a dot.
std::optional<std::vector<uint8_t>> lowercase_wire_name(
    const std::string& text) {
  const auto name = withoutTrailingDot(text);
  if (!name) {
    return std::nullopt;
  }
  auto wire = convert_fqdn(lowercase(*name));
  if (!wire || wire->size() >= MAX_SUPPORTED_FQDN_LEN) {
    return std::nullopt;
  }
  return wire;
}

// A record's target in lowercase wire format; it may end with a dot.
std::optional<std::vector<uint8_t>> targetName(const nlohmann::json& target) {
  if (!target.is_string()) {
    return std::nullopt;
  }
  return lowercase_wire_name(target.get<std::string>());
}

bool redirecting() {
  return !FLAGS_redirect_suffix.empty() || !FLAGS_redirect_to.empty();
}

// Whether a name in wire format is the zone or under it
bool zone_contains(
    const std::vector<uint8_t>& zone,
    const std::vector<uint8_t>& name) {
  for (size_t i = 0; !zone.empty() && i < name.size() && name[i] != 0;
       i += name[i] + 1) {
    if (name.size() - i == zone.size() &&
        std::equal(zone.begin(), zone.end(), name.begin() + i)) {
      return true;
    }
  }
  return false;
}

// A redirect without names to answer needs a device of its own.
bool names_file_required() {
  return !redirecting() || node_mode();
}

// Keeps the first SRV records that fit in the rrset, and drops the rest.
std::optional<std::string> parseSrv(
    const nlohmann::json& records,
    const std::string& hostname,
    uint32_t ttl,
    dns_rrset& rrset) {
  if (!records.is_array()) {
    return "Invalid SRV records for hostname " + hostname;
  }
  size_t dropped = 0;
  for (const auto& srv : records) {
    const auto invalid = "Invalid SRV record for hostname " + hostname + ": " +
        describeValue(srv);
    if (!srv.is_object() || srv.size() != 4 || !srv.contains("target")) {
      return invalid;
    }
    std::vector<uint8_t> rdata;
    for (const auto* field : {"priority", "weight", "port"}) {
      if (!srv.contains(field) || !srv[field].is_number_unsigned() ||
          srv[field].get<uint64_t>() > UINT16_MAX) {
        return invalid;
      }
      appendU16(rdata, srv[field].get<uint32_t>());
    }
    const auto target = targetName(srv["target"]);
    if (!target) {
      return invalid;
    }
    // Unlike a CNAME's, an SRV target must not be compressed (RFC 2782).
    rdata.insert(rdata.end(), target->begin(), target->end());
    if (dropped || !appendRecord(rrset, kQuestionName, kTypeSrv, ttl, rdata)) {
      dropped++;
    }
  }
  if (dropped) {
    std::cerr << fmt::format(
        "Dropped {} of {} SRV records for hostname {}: an rrset holds up to {} records and {} bytes\n",
        dropped,
        records.size(),
        hostname,
        MAX_RRSET_RRS,
        MAX_RRSET_LEN);
  }
  return std::nullopt;
}

// The CNAME for every query type, and for A and AAAA with the target's
// addresses too when the names file lists the target
void addCnameRrsets(
    const DnsKey& key,
    const Cname& cname,
    const std::map<DnsKey, DnsEntry>& entries,
    std::map<RRsetKey, dns_rrset>& rrsets) {
  dns_rrset any{};
  appendRecord(
      any,
      kQuestionName,
      kTypeCname,
      cname.ttl,
      compressAgainst(cname.target, cname.owner));
  rrsets[{key, DNS_RRSET_ANY_TYPE}] = any;
  DnsKey target_key{};
  std::copy(cname.target.begin(), cname.target.end(), target_key.begin());
  const auto target = entries.find(target_key);
  if (target == entries.end()) {
    return;
  }
  // After the question and the fixed fields of the CNAME record, its target
  // owns the addresses.
  const uint16_t owner = 0xc000 | (kDnsHeaderLen + cname.owner.size() + 4 + 12);
  const auto& record = target->second.record;
  dns_rrset a = any;
  for (uint32_t i = 0; i < record.a_count; i++) {
    const auto* bytes = reinterpret_cast<const uint8_t*>(&record.a_records[i]);
    appendRecord(a, owner, kTypeA, record.ttl, {bytes, bytes + 4});
  }
  dns_rrset aaaa = any;
  for (uint32_t i = 0; i < record.aaaa_count; i++) {
    const auto* bytes = record.aaaa_records[i];
    appendRecord(aaaa, owner, kTypeAaaa, record.ttl, {bytes, bytes + 16});
  }
  if (a.count > 1) {
    rrsets[{key, kTypeA}] = a;
  }
  if (aaaa.count > 1) {
    rrsets[{key, kTypeAaaa}] = aaaa;
  }
}

// The zone of dns_config, as a name in lowercase wire format or empty for none.
std::optional<std::string> set_zone(
    int config_fd,
    const std::vector<uint8_t>& zone) {
  const uint32_t key = 0;
  dns_config config{};
  if (bpf_map_lookup_elem(config_fd, &key, &config) != 0) {
    return "Failed to read dns_config: " +
        std::generic_category().message(errno);
  }
  config.zone_len = zone.size();
  std::fill(std::begin(config.zone), std::end(config.zone), 0);
  std::copy(zone.begin(), zone.end(), config.zone);
  if (bpf_map_update_elem(config_fd, &key, &config, BPF_ANY) != 0) {
    return "Failed to write dns_config: " +
        std::generic_category().message(errno);
  }
  return std::nullopt;
}

std::optional<std::string>
load_map_from_json(int map_fd, int config_fd, int rrsets_fd = -1) {
  if (FLAGS_json_file_path.empty()) {
    return names_file_required()
        ? std::optional<std::string>(
              "No JSON file path specified. Use --json_file_path flag.\n")
        : std::nullopt;
  }

  std::ifstream json_file(FLAGS_json_file_path);
  if (!json_file) {
    return "Failed to read JSON file: " + FLAGS_json_file_path + "\n";
  }
  // Parse JSON
  nlohmann::json parsed_json;
  try {
    parsed_json = nlohmann::json::parse(json_file);
  } catch (const std::exception& ex) {
    return "JSON parse error: " + std::string(ex.what()) + "\n";
  }
  if (!parsed_json.is_object()) {
    return "Top-level JSON must be an object\n";
  }
  std::map<DnsKey, DnsEntry> desired_entries;
  std::map<DnsKey, Cname> cnames;
  std::map<RRsetKey, dns_rrset> desired_rrsets;
  std::vector<uint8_t> zone;
  for (const auto& item : parsed_json.items()) {
    const std::string& hostname = item.key();
    const nlohmann::json& records_obj = item.value();
    if (!records_obj.is_object()) {
      return "Value for hostname " + hostname + " is not an object";
    }
    for (const auto& field : records_obj.items()) {
      const std::string& key = field.key();
      if (key != "A" && key != "AAAA" && key != "CNAME" && key != "SRV" &&
          key != "pass" && key != "ttl" && key != "zone") {
        return fmt::format(
            "Unknown key \"{}\" for hostname {} (expected A, AAAA, CNAME, SRV, pass, ttl or zone)\n",
            key,
            hostname);
      }
    }
    if (records_obj.contains("zone") && !records_obj["zone"].is_boolean()) {
      return "Invalid zone for hostname " + hostname + ": " +
          describeValue(records_obj["zone"]);
    }
    if (records_obj.contains("pass") && !records_obj["pass"].is_boolean()) {
      return "Invalid pass for hostname " + hostname + ": " +
          describeValue(records_obj["pass"]);
    }
    const bool is_zone = records_obj.value("zone", false);
    struct dns_record dns_records = {};
    dns_records.ttl = FLAGS_ttl;
    if (records_obj.contains("ttl")) {
      const auto& ttl = records_obj["ttl"];
      if (!ttl.is_number_unsigned() || ttl.get<uint64_t>() > INT32_MAX) {
        return "Invalid ttl for hostname " + hostname + ": " +
            describeValue(ttl);
      }
      dns_records.ttl = ttl.get<uint32_t>();
    }
    for (const auto* type : {"A", "AAAA"}) {
      if (records_obj.contains(type) && records_obj[type].is_array() &&
          records_obj[type].size() > MAX_RECORDS) {
        return fmt::format(
            "More than {} {} records for {}\n", MAX_RECORDS, type, hostname);
      }
    }
    if (!parseRecords<in_addr>(
            records_obj,
            hostname,
            "A",
            AF_INET,
            dns_records.a_count,
            dns_records.a_records) ||
        !parseRecords<in6_addr>(
            records_obj,
            hostname,
            "AAAA",
            AF_INET6,
            dns_records.aaaa_count,
            dns_records.aaaa_records)) {
      return "Invalid A/AAAA records for hostname " + hostname;
    }

    const auto name = withoutTrailingDot(hostname);
    if (!name) {
      return fmt::format("Invalid DNS name: \"{}\"\n", hostname);
    }
    const auto packet = convert_fqdn(lowercase(*name));
    if (!packet.has_value()) {
      return "Failed to convert FQDN to DNS packet: " + hostname;
    }
    DnsKey fqdnVal{};
    if (packet.value().size() >= fqdnVal.size()) {
      return "FQDN too long for key: " + hostname;
    }
    std::copy(packet->begin(), packet->end(), fqdnVal.begin());
    if (desired_entries.count(fqdnVal) || cnames.count(fqdnVal)) {
      return fmt::format("Duplicate DNS name: {}\n", hostname);
    }
    if (records_obj.contains("CNAME")) {
      // A CNAME, with its ttl, is the only record of its name.
      const auto target = targetName(records_obj["CNAME"]);
      if (!target || records_obj.size() != 1u + records_obj.contains("ttl")) {
        return "Invalid CNAME for hostname " + hostname;
      }
      cnames.emplace(fqdnVal, Cname{*target, dns_records.ttl, *packet});
      continue;
    }
    if (records_obj.value("pass", false)) {
      // Queries of any type for the name pass through: it holds no records,
      // and its ttl goes unused.
      if (records_obj.size() != 1u + records_obj.contains("ttl")) {
        return "Invalid pass for hostname " + hostname +
            ": only ttl may go with it";
      }
      dns_records.flags = DNS_RECORD_PASS;
    }
    desired_entries.emplace(fqdnVal, DnsEntry{dns_records, hostname});
    if (records_obj.contains("SRV")) {
      dns_rrset srv{};
      if (const auto error =
              parseSrv(records_obj["SRV"], hostname, dns_records.ttl, srv)) {
        return error;
      }
      desired_rrsets[{fqdnVal, kTypeSrv}] = srv;
    }
    if (is_zone) {
      if (!zone.empty()) {
        return fmt::format("More than one zone: {}\n", hostname);
      }
      zone = *packet;
    }
  }
  for (const auto& [key, cname] : cnames) {
    addCnameRrsets(key, cname, desired_entries, desired_rrsets);
  }
  if (FLAGS_reload_names) {
    bpf_map_info info{};
    uint32_t info_size = sizeof(info);
    if (bpf_obj_get_info_by_fd(map_fd, &info, &info_size) != 0) {
      return "Failed to read dns_map capacity: " +
          std::generic_category().message(errno) + "\n";
    }
    if (desired_entries.size() > info.max_entries) {
      return "Too many DNS names for dns_map; keeping the current names\n";
    }
  }
  if (rrsets_fd >= 0) {
    bpf_map_info info{};
    uint32_t info_size = sizeof(info);
    if (bpf_obj_get_info_by_fd(rrsets_fd, &info, &info_size) != 0) {
      return "Failed to read dns_rrsets capacity: " +
          std::generic_category().message(errno) + "\n";
    }
    if (desired_rrsets.size() > info.max_entries) {
      return "Too many SRV and CNAME rrsets for dns_rrsets; keeping the current names\n";
    }
  }
  for (const auto& [key, entry] : desired_entries) {
    int ret = bpf_map_update_elem(map_fd, key.data(), &entry.record, BPF_ANY);
    if (ret != 0 && errno == E2BIG) {
      if (const auto error = removeStaleEntries(map_fd, desired_entries)) {
        return error;
      }
      ret = bpf_map_update_elem(map_fd, key.data(), &entry.record, BPF_ANY);
    }
    if (ret != 0) {
      return "Failed to update dns_map for hostname " + entry.hostname + ": " +
          std::generic_category().message(errno);
    }
  }
  if (const auto error = removeStaleEntries(map_fd, desired_entries)) {
    return error;
  }
  if (const auto error = writeRrsets(rrsets_fd, desired_rrsets)) {
    return error;
  }
  const auto suffix = lowercase_wire_name(FLAGS_redirect_suffix);
  if (suffix && zone_contains(zone, *suffix)) {
    std::cerr << "Warning: the zone contains --redirect_suffix, so it answers "
                 "queries for names under it instead of redirecting them\n";
  }
  // After the names, so that none of them gets NXDOMAIN while it loads
  return set_zone(config_fd, zone);
}

std::optional<std::filesystem::file_time_type> json_file_mtime() {
  if (FLAGS_json_file_path.empty()) {
    return std::nullopt;
  }
  std::error_code ec;
  const auto mtime = std::filesystem::last_write_time(FLAGS_json_file_path, ec);
  if (ec) {
    // In node mode the file may not exist yet.
    if (!node_mode()) {
      std::cerr << "Failed to stat JSON file: " << ec.message() << "\n";
    }
    return std::nullopt;
  }
  return mtime;
}

// Some load_map_from_json errors end with a newline.
void print_load_error(const std::string& context, const std::string& error) {
  std::cerr << context << error
            << (!error.empty() && error.back() == '\n' ? "" : "\n");
}

// Until a names file loads, names in the zone that dns_map lacks pass through
// rather than get NXDOMAIN.
void clear_zone(int config_fd) {
  const uint32_t key = 0;
  dns_config config{};
  if (bpf_map_lookup_elem(config_fd, &key, &config) == 0 &&
      config.zone_len == 0) {
    return;
  }
  const auto error = set_zone(config_fd, {});
  std::cerr << error.value_or("Cleared the zone until a names file loads")
            << "\n";
}

void reload_map_if_changed(
    int map_fd,
    int config_fd,
    std::optional<std::filesystem::file_time_type>& json_mtime,
    std::optional<std::filesystem::file_time_type>& failed_json_mtime,
    int rrsets_fd = -1) {
  if (!FLAGS_reload_names) {
    return;
  }
  const auto mtime = json_file_mtime();
  // Node mode checks every second, and loading the same file fails the same
  // way, so it waits for a file that failed to change.
  if (!mtime || mtime == json_mtime ||
      (node_mode() && mtime == failed_json_mtime)) {
    return;
  }
  fmt::print("Reloading {}\n", FLAGS_json_file_path);
  if (const auto error = load_map_from_json(map_fd, config_fd, rrsets_fd)) {
    json_mtime.reset();
    failed_json_mtime = mtime;
    print_load_error(
        node_mode() ? "Failed to reload; waiting for it to change: "
                    : "Failed to reload; will retry: ",
        *error);
    clear_zone(config_fd);
    return;
  }
  json_mtime = mtime;
}

std::optional<std::filesystem::file_time_type> file_mtime(
    const std::string& path) {
  std::error_code ec;
  const auto mtime = std::filesystem::last_write_time(path, ec);
  if (ec) {
    return std::nullopt;
  }
  return mtime;
}

// Answers continue while the heartbeat file was modified within max_age of now
// (a clock stepped back leaves it in the future) and dns_map holds the JSON
// file as it is now.
bool should_extend_answers(
    std::chrono::seconds max_age,
    std::filesystem::file_time_type now,
    const std::optional<std::filesystem::file_time_type>& heartbeat_mtime,
    const std::optional<std::filesystem::file_time_type>& loaded_json_mtime,
    const std::optional<std::filesystem::file_time_type>& json_mtime) {
  return heartbeat_mtime &&
      std::chrono::abs(now - *heartbeat_mtime) <= max_age &&
      loaded_json_mtime && loaded_json_mtime == json_mtime;
}

bool write_config(int config_fd, const dns_config& config) {
  const uint32_t key = 0;
  return bpf_map_update_elem(config_fd, &key, &config, BPF_ANY) == 0;
}

std::chrono::nanoseconds monotonic_now() {
  timespec now{};
  clock_gettime(CLOCK_MONOTONIC, &now);
  return std::chrono::seconds(now.tv_sec) +
      std::chrono::nanoseconds(now.tv_nsec);
}

bool set_answers_expiry(int config_fd, uint64_t expires_ns) {
  const uint32_t key = 0;
  dns_config config{};
  if (bpf_map_lookup_elem(config_fd, &key, &config) != 0) {
    return false;
  }
  config.expires_ns = expires_ns;
  return write_config(config_fd, config);
}

void extend_answers_if_fresh(
    int config_fd,
    const std::optional<std::filesystem::file_time_type>& loaded_json_mtime,
    bool& extending) {
  if (FLAGS_heartbeat_file.empty()) {
    return;
  }
  const bool extend = should_extend_answers(
      std::chrono::seconds(FLAGS_heartbeat_max_age_s),
      std::filesystem::file_time_type::clock::now(),
      file_mtime(FLAGS_heartbeat_file),
      loaded_json_mtime,
      file_mtime(FLAGS_json_file_path));
  if (extend != extending) {
    if (extend) {
      fmt::print(
          "Answering: {} is fresh and {} is loaded\n",
          FLAGS_heartbeat_file,
          FLAGS_json_file_path);
    } else {
      fmt::print(
          "Answers stop within {}s: {} is stale or {} is not loaded\n",
          FLAGS_heartbeat_max_age_s,
          FLAGS_heartbeat_file,
          FLAGS_json_file_path);
    }
    std::fflush(stdout);
    extending = extend;
  }
  if (!extend) {
    return;
  }
  const auto expires =
      monotonic_now() + std::chrono::seconds(FLAGS_heartbeat_max_age_s);
  if (!set_answers_expiry(config_fd, expires.count())) {
    std::cerr << "Failed to extend answers: "
              << std::generic_category().message(errno) << "\n";
  }
}

DnsServerKey parse_dns_server(const std::string& address) {
  DnsServerKey key{};
  if (inet_pton(AF_INET, address.c_str(), key.data() + 12) == 1) {
    key[10] = 0xff;
    key[11] = 0xff;
  } else if (inet_pton(AF_INET6, address.c_str(), key.data()) != 1) {
    throw std::runtime_error(
        fmt::format("Invalid DNS server address: \"{}\"", address));
  }
  return key;
}

std::vector<std::string> read_nameservers(const std::string& resolv_conf_path) {
  std::ifstream resolv_conf(resolv_conf_path);
  if (!resolv_conf) {
    throw std::runtime_error("Failed to read " + resolv_conf_path);
  }
  std::vector<std::string> nameservers;
  std::string line;
  while (std::getline(resolv_conf, line)) {
    std::istringstream fields(line);
    std::string keyword;
    std::string address;
    if (fields >> keyword && keyword == "nameserver") {
      fields >> address;
      nameservers.push_back(address);
    }
  }
  if (nameservers.empty()) {
    throw std::runtime_error("No nameserver in " + resolv_conf_path);
  }
  return nameservers;
}

std::vector<std::string> split_list(const std::string& list) {
  std::vector<std::string> items;
  size_t start = 0, end;
  while ((end = list.find(',', start)) != std::string::npos) {
    items.push_back(list.substr(start, end - start));
    start = end + 1;
  }
  items.push_back(list.substr(start));
  return items;
}

// The dns_servers keys for --dns_servers; empty to answer queries sent to any
// address.
std::set<DnsServerKey> parse_dns_servers(
    const std::string& list,
    const std::string& resolv_conf_path) {
  if (list.empty()) {
    return {};
  }
  const auto addresses =
      list == "auto" ? read_nameservers(resolv_conf_path) : split_list(list);
  std::set<DnsServerKey> servers;
  for (const auto& address : addresses) {
    servers.insert(parse_dns_server(address));
  }
  if (servers.size() > MAX_DNS_SERVERS) {
    throw std::runtime_error(
        fmt::format("More than {} DNS servers", MAX_DNS_SERVERS));
  }
  return servers;
}

bool add_dns_servers(int servers_fd, const std::set<DnsServerKey>& servers) {
  const uint8_t listed = 1;
  for (const auto& server : servers) {
    if (bpf_map_update_elem(servers_fd, server.data(), &listed, BPF_ANY) != 0) {
      return false;
    }
  }
  return true;
}

// A suffix in lowercase wire format, and a target per family: IPv4, IPv6
struct Redirect {
  std::vector<uint8_t> suffix;
  std::array<dns_redirect_target, 2> targets{};
};

constexpr std::array<int, 2> kTargetFamilies{AF_INET, AF_INET6};

std::vector<uint8_t> parse_redirect_suffix(const std::string& suffix) {
  auto wire = lowercase_wire_name(suffix);
  if (!wire) {
    throw std::runtime_error(
        fmt::format("Invalid --redirect_suffix: \"{}\"", suffix));
  }
  return std::move(*wire);
}

// A --redirect_to entry's target and the index of its family in targets
std::pair<size_t, dns_redirect_target> parse_redirect_target(
    const std::string& entry) {
  const auto invalid = [&](const std::string& why) {
    return std::runtime_error(
        fmt::format("Invalid --redirect_to entry \"{}\": {}", entry, why));
  };
  const bool ipv6 = !entry.empty() && entry.front() == '[';
  if (!ipv6 && std::count(entry.begin(), entry.end(), ':') > 1) {
    throw invalid("IPv6 addresses need brackets");
  }
  const auto address_end = ipv6 ? entry.find(']') : entry.find(':');
  if (ipv6 && address_end == std::string::npos) {
    throw invalid("no closing bracket");
  }
  const auto address =
      ipv6 ? entry.substr(1, address_end - 1) : entry.substr(0, address_end);
  const auto rest = address_end == std::string::npos
      ? std::string()
      : entry.substr(address_end + ipv6);
  if (!rest.empty() && rest.front() != ':') {
    throw invalid("expected :<port> after the address");
  }
  const auto port = rest.empty() ? std::string("53") : rest.substr(1);
  if (port.empty() || port.size() > 5 ||
      port.find_first_not_of("0123456789") != std::string::npos ||
      std::stoul(port) == 0 || std::stoul(port) > UINT16_MAX) {
    throw invalid("the port must be 1-65535");
  }
  dns_redirect_target target{};
  target.port = htons(std::stoul(port));
  target.up = 1;
  if (ipv6) {
    in6_addr addr{};
    if (inet_pton(AF_INET6, address.c_str(), &addr) != 1) {
      throw invalid("not an IPv6 address");
    }
    if (IN6_IS_ADDR_UNSPECIFIED(&addr) || IN6_IS_ADDR_LOOPBACK(&addr) ||
        IN6_IS_ADDR_MULTICAST(&addr) || IN6_IS_ADDR_LINKLOCAL(&addr) ||
        IN6_IS_ADDR_V4MAPPED(&addr)) {
      throw invalid("not a unicast address of another host");
    }
    storeAddress(target.addr, addr);
    return {1, target};
  }
  in_addr addr{};
  if (inet_pton(AF_INET, address.c_str(), &addr) != 1) {
    throw invalid(
        "not an IPv4 address or a bracketed IPv6 address with an optional port");
  }
  const uint32_t host_order = ntohl(addr.s_addr);
  if (host_order == 0 || host_order >> 24 == 127 || host_order >> 28 == 0xe) {
    throw invalid("not a unicast address of another host");
  }
  target.addr[10] = target.addr[11] = 0xff;
  std::copy_n(reinterpret_cast<const uint8_t*>(&addr), 4, target.addr + 12);
  return {0, target};
}

std::array<dns_redirect_target, 2> parse_redirect_to(const std::string& list) {
  std::array<dns_redirect_target, 2> targets{};
  for (const auto& entry : split_list(list)) {
    const auto [index, target] = parse_redirect_target(entry);
    if (targets[index].port != 0) {
      throw std::runtime_error(
          fmt::format(
              "More than one {} target in --redirect_to",
              index ? "IPv6" : "IPv4"));
    }
    targets[index] = target;
  }
  return targets;
}

std::string target_address(size_t index, const dns_redirect_target& target) {
  std::array<char, INET6_ADDRSTRLEN> address{};
  inet_ntop(
      kTargetFamilies[index],
      index ? target.addr : target.addr + 12,
      address.data(),
      address.size());
  return address.data();
}

std::string describe_target(size_t index, const dns_redirect_target& target) {
  const auto address = target_address(index, target);
  return index ? fmt::format("[{}]:{}", address, ntohs(target.port))
               : fmt::format("{}:{}", address, ntohs(target.port));
}

std::string describe_targets(const Redirect& redirect) {
  std::string targets;
  for (size_t i = 0; i < redirect.targets.size(); i++) {
    if (redirect.targets[i].port != 0) {
      targets += (targets.empty() ? "" : ", ") +
          describe_target(i, redirect.targets[i]);
    }
  }
  return targets;
}

void check_redirect_flags() {
  if (FLAGS_redirect_suffix.empty() != FLAGS_redirect_to.empty()) {
    throw std::runtime_error("--redirect_suffix and --redirect_to go together");
  }
  if (!redirecting()) {
    return;
  }
  if (FLAGS_redirect_lease_s != 0 &&
      (!node_mode() ||
       std::chrono::seconds(FLAGS_redirect_lease_s) <= kNodeLoopPeriod)) {
    throw std::runtime_error(
        fmt::format(
            "--redirect_lease_s needs --pin_dir and a value above {}",
            kNodeLoopPeriod.count()));
  }
  if (FLAGS_attach_point != "tc") {
    throw std::runtime_error("--redirect_suffix needs --attach_point=tc");
  }
  // A reply program on the host device would restore pod replies before the
  // host's conntrack and policies see them.
  if (node_mode() && !FLAGS_tc_device_name.empty()) {
    throw std::runtime_error(
        "--redirect_suffix does not go with --pin_dir and --tc_device_name");
  }
  if (FLAGS_dns_servers.empty()) {
    std::cerr << "Warning: without --dns_servers, queries sent to any server "
                 "are redirected\n";
  }
}

std::optional<Redirect> parse_redirect() {
  if (!redirecting()) {
    return std::nullopt;
  }
  return Redirect{
      parse_redirect_suffix(FLAGS_redirect_suffix),
      parse_redirect_to(FLAGS_redirect_to)};
}

bool write_redirect(int redirect_fd, const Redirect& redirect, bool reroute) {
  dns_redirect_config config{};
  config.suffix_len = redirect.suffix.size();
  config.reroute = reroute;
  std::copy(redirect.suffix.begin(), redirect.suffix.end(), config.suffix);
  std::copy(redirect.targets.begin(), redirect.targets.end(), config.targets);
  const uint32_t key = 0;
  return bpf_map_update_elem(redirect_fd, &key, &config, BPF_ANY) == 0;
}

// Pinned programs stop redirecting --redirect_lease_s after the last renewal.
bool renew_redirect_lease(int redirect_fd) {
  if (FLAGS_redirect_lease_s == 0) {
    return true;
  }
  const uint32_t key = 0;
  dns_redirect_config config{};
  if (bpf_map_lookup_elem(redirect_fd, &key, &config) != 0) {
    return false;
  }
  config.expires_ns =
      (monotonic_now() + std::chrono::seconds(FLAGS_redirect_lease_s)).count();
  return bpf_map_update_elem(redirect_fd, &key, &config, BPF_ANY) == 0;
}

// On kernels before 6.16 each CPU's LRU free list may hold up to 128 flows, so
// 256 per CPU keep those lists under half of the map.
uint32_t redirect_flows_size(int possible_cpus) {
  return std::min<uint64_t>(
      262144,
      std::max<uint64_t>(MAX_REDIRECT_FLOWS, uint64_t{256} * possible_cpus));
}

int get_device_index() {
  // Attach the BPF program to the TC hook on interface device egress
  __u32 ifindex = if_nametoindex(FLAGS_tc_device_name.c_str());
  if (ifindex == 0) {
    throw std::runtime_error(
        "Failed to load device index for " + FLAGS_tc_device_name);
  }
  return ifindex;
}

// The dns_redirect_stats counters, in the order of their keys
constexpr std::array<const char*, 5> kRedirectCounters{
    "Redirected queries",
    "Restored replies",
    "Unmatched replies",
    "Truncated replies",
    "Fragmented replies"};
constexpr size_t kRedirected = 0;
constexpr size_t kRestored = 1;
using RedirectCounts = std::array<uint64_t, kRedirectCounters.size()>;

std::optional<RedirectCounts> read_redirect_stats(int stats_fd) {
  const int nr_cpus = libbpf_num_possible_cpus();
  if (nr_cpus <= 0) {
    return std::nullopt;
  }
  RedirectCounts counts{};
  std::vector<uint64_t> values(nr_cpus);
  for (uint32_t key = 0; key < counts.size(); key++) {
    if (bpf_map_lookup_elem(stats_fd, &key, values.data()) != 0) {
      return std::nullopt;
    }
    for (const auto value : values) {
      counts[key] += value;
    }
  }
  return counts;
}

bool redirect_stalled(const RedirectCounts& before, const RedirectCounts& now) {
  return now[kRedirected] - before[kRedirected] >= kStallQueries &&
      now[kRestored] == before[kRestored];
}

// With redirect_stats_fd -1 when no redirect is configured
void print_stats(int map_stats_fd, int redirect_stats_fd) {
  uint32_t key = 0;
  int nr_cpus = libbpf_num_possible_cpus();
  if (nr_cpus <= 0) {
    std::cout << "Failed to get the number of possible CPUs" << std::endl;
    return;
  }
  std::vector<uint64_t> v4_hits(nr_cpus);
  std::vector<uint64_t> v6_hits(nr_cpus);
  std::vector<uint64_t> nxdomain_replies(nr_cpus);
  std::vector<uint64_t> other_replies(nr_cpus);

  if (bpf_map_lookup_elem(map_stats_fd, &key, v4_hits.data()) != 0) {
    std::cout << "Failed to lookup stats map" << std::endl;
    return;
  }

  key = 1;
  if (bpf_map_lookup_elem(map_stats_fd, &key, v6_hits.data()) != 0) {
    std::cout << "Failed to lookup stats map" << std::endl;
    return;
  }

  key = 2;
  if (bpf_map_lookup_elem(map_stats_fd, &key, nxdomain_replies.data()) != 0) {
    std::cout << "Failed to lookup stats map" << std::endl;
    return;
  }

  key = 3;
  if (bpf_map_lookup_elem(map_stats_fd, &key, other_replies.data()) != 0) {
    std::cout << "Failed to lookup stats map" << std::endl;
    return;
  }

  uint64_t total_v4_hits = 0;
  for (int i = 0; i < nr_cpus; i++) {
    total_v4_hits += v4_hits[i];
  }
  uint64_t total_v6_hits = 0;
  for (int i = 0; i < nr_cpus; i++) {
    total_v6_hits += v6_hits[i];
  }
  uint64_t total_nxdomain_replies = 0;
  for (int i = 0; i < nr_cpus; i++) {
    total_nxdomain_replies += nxdomain_replies[i];
  }
  uint64_t total_other_replies = 0;
  for (int i = 0; i < nr_cpus; i++) {
    total_other_replies += other_replies[i];
  }

  fmt::print("\n{:=^60}\n", "");
  fmt::print("DNS Statistics\n");
  fmt::print("{:=^60}\n", "");
  fmt::print("V4 hosts resolved:     {}\n", total_v4_hits);
  fmt::print("V6 hosts resolved:     {}\n", total_v6_hits);
  fmt::print("NXDOMAIN replies:      {}\n", total_nxdomain_replies);
  fmt::print("Other replies:         {}\n", total_other_replies);
  if (redirect_stats_fd < 0) {
    return;
  }
  const auto counts = read_redirect_stats(redirect_stats_fd);
  if (!counts) {
    std::cout << "Failed to lookup redirect stats map" << std::endl;
    return;
  }
  for (size_t i = 0; i < counts->size(); i++) {
    fmt::print(
        "{:<23}{}\n", fmt::format("{}:", kRedirectCounters[i]), (*counts)[i]);
  }
}

std::optional<std::string> pinMaps(
    struct bpf_map* dns_map,
    struct bpf_map* stats_map) {
  int pin_err = bpf_map__set_pin_path(dns_map, FLAGS_map_pin_path.c_str());
  if (pin_err) {
    return "pin err for DNS records map " + std::to_string(pin_err);
  }

  pin_err = bpf_map__set_pin_path(stats_map, FLAGS_stats_pin_path.c_str());
  if (pin_err) {
    return "pin err for stats " + std::to_string(pin_err);
  }
  return std::nullopt;
}

// In node mode, the programs of every loader share the redirect maps under
// <pin_dir>, so that they all use the latest settings and restore each other's
// replies. A pin's suffix changes whenever the meaning of its map does.
struct SharedMap {
  bpf_map* map;
  const char* pin;
};

std::string shared_map_path(const SharedMap& shared) {
  return FLAGS_pin_dir + "/" + shared.pin;
}

bool same_map(int fd, const bpf_map* map) {
  bpf_map_info info{};
  uint32_t info_size = sizeof(info);
  return bpf_obj_get_info_by_fd(fd, &info, &info_size) == 0 &&
      info.type == bpf_map__type(map) &&
      info.key_size == bpf_map__key_size(map) &&
      info.value_size == bpf_map__value_size(map) &&
      info.max_entries == bpf_map__max_entries(map) &&
      info.map_flags == bpf_map__map_flags(map);
}

std::string failed(const std::string& action, const std::string& path) {
  return fmt::format(
      "Failed to {} {}: {}",
      action,
      path,
      std::generic_category().message(errno));
}

// An all-zero dns_redirect_config turns the redirect off.
std::optional<std::string> zero_redirect(const std::string& path) {
  const int fd = bpf_obj_get(path.c_str());
  if (fd < 0) {
    return errno == ENOENT ? std::nullopt : std::optional(failed("open", path));
  }
  bpf_map_info info{};
  uint32_t info_size = sizeof(info);
  const bool read = bpf_obj_get_info_by_fd(fd, &info, &info_size) == 0;
  const std::vector<uint8_t> zero(read ? info.value_size : 0);
  const uint32_t key = 0;
  const bool zeroed =
      read && bpf_map_update_elem(fd, &key, zero.data(), BPF_ANY) == 0;
  auto error = zeroed ? std::nullopt : std::optional(failed("zero", path));
  close(fd);
  if (zeroed) {
    fmt::print("Stopped redirecting in the programs that use {}\n", path);
  }
  return error;
}

// Reuses the pinned maps if all of them match; otherwise the programs that use
// them stop redirecting, and new maps replace them.
std::optional<std::string> share_redirect_maps(
    const std::array<SharedMap, 3>& maps,
    bool redirect) {
  bool reusable = true;
  for (const auto& shared : maps) {
    const int fd = bpf_obj_get(shared_map_path(shared).c_str());
    reusable = reusable && fd >= 0 && same_map(fd, shared.map);
    if (fd >= 0) {
      close(fd);
    }
  }
  if (!redirect || !reusable) {
    if (auto error = zero_redirect(shared_map_path(maps[0]))) {
      return error;
    }
  }
  if (!redirect) {
    return std::nullopt;
  }
  for (const auto& shared : maps) {
    const auto path = shared_map_path(shared);
    if (!reusable && unlink(path.c_str()) != 0 && errno != ENOENT) {
      return failed("unpin", path);
    }
    if (const int err = bpf_map__set_pin_path(shared.map, path.c_str())) {
      return fmt::format("Failed to pin {}: {}", path, strerror(-err));
    }
  }
  fmt::print(
      "{} redirect maps in {}\n",
      reusable ? "Reusing the" : "Pinning new",
      FLAGS_pin_dir);
  return std::nullopt;
}

struct AttachedProgram {
  std::shared_ptr<void> skeleton;
  // Destroyed after the egress link, so that queries in flight get replies
  std::unique_ptr<bpf_link, decltype(&bpf_link__destroy)> reply_link;
  std::unique_ptr<bpf_link, decltype(&bpf_link__destroy)> link;
  DnsBpfMaps maps;
  int prog_fd;
  // -1 when no redirect is configured
  int reply_prog_fd;
};

template <typename Skel, typename Attach>
std::optional<AttachedProgram> attachProgram(
    Skel* (*open)(),
    int (*load)(Skel*),
    void (*destroy)(Skel*),
    const std::set<DnsServerKey>& dns_servers,
    const std::optional<Redirect>& redirect,
    Attach attach) {
  const bool attach_device = !node_mode() || !FLAGS_tc_device_name.empty();
  const auto ifindex = attach_device ? get_device_index() : 0;
  std::shared_ptr<Skel> skel(open(), destroy);
  if (!skel) {
    std::cerr << "Failed to open skeleton\n";
    return std::nullopt;
  }
  // Holds flows only when a redirect is configured.
  uint32_t flows = 1;
  if (redirect) {
    const int cpus = libbpf_num_possible_cpus();
    if (cpus <= 0) {
      std::cerr << "Failed to get the number of possible CPUs\n";
      return std::nullopt;
    }
    flows = redirect_flows_size(cpus);
    fmt::print("Redirect flow map: {} entries\n", flows);
  }
  bpf_map__set_max_entries(skel->maps.dns_redirect_flows, flows);
  bpf_program* prog = nullptr;
  if constexpr (std::is_same_v<Skel, dns_tc_bpf>) {
    prog = skel->progs.tcx_dns;
    // Restores replies only when a redirect is configured.
    bpf_program__set_autoload(skel->progs.tcx_dns_reply, redirect.has_value());
    if (node_mode()) {
      const auto shareErr = share_redirect_maps(
          {{{skel->maps.dns_redirect, "redirect_v1"},
            {skel->maps.dns_redirect_flows, "redirect_flows_v1"},
            {skel->maps.dns_redirect_stats, "redirect_stats_v1"}}},
          redirect.has_value());
      if (shareErr) {
        std::cerr << *shareErr << "\n";
        return std::nullopt;
      }
    }
  } else {
    prog = skel->progs.dns_xdp;
  }
  if (FLAGS_pin_maps) {
    const auto maybeErr = pinMaps(skel->maps.dns_map, skel->maps.dns_stats);
    if (maybeErr) {
      std::cerr << "Failed to pin maps: " << *maybeErr << "\n";
      return std::nullopt;
    }
  }
  const auto err = load(skel.get());
  if (err) {
    std::cerr << "Failed to load skeleton: " << strerror(-err)
              << (redirect ? fmt::format(" ({} redirect flows)", flows) : "")
              << "\n";
    return std::nullopt;
  }
  const DnsBpfMaps maps{
      bpf_map__fd(skel->maps.dns_map),
      bpf_map__fd(skel->maps.dns_stats),
      bpf_map__fd(skel->maps.dns_config),
      bpf_map__fd(skel->maps.dns_rrsets),
      bpf_map__fd(skel->maps.dns_redirect),
      bpf_map__fd(skel->maps.dns_redirect_stats),
  };
  if (maps.map_fd < 0 || maps.map_stats_fd < 0 || maps.config_fd < 0 ||
      maps.rrsets_fd < 0) {
    std::cerr << "Failed to find DNS map fds\n";
    return std::nullopt;
  }
  if (!add_dns_servers(bpf_map__fd(skel->maps.dns_servers), dns_servers)) {
    std::cerr << "Failed to write dns_servers: "
              << std::generic_category().message(errno) << "\n";
    return std::nullopt;
  }
  dns_config config{};
  // Already expired, so nothing is answered before the first fresh heartbeat.
  config.expires_ns = FLAGS_heartbeat_file.empty() ? 0 : 1;
  config.filter_servers = !dns_servers.empty();
  if (!write_config(maps.config_fd, config)) {
    std::cerr << "Failed to write dns_config: "
              << std::generic_category().message(errno) << "\n";
    return std::nullopt;
  }
  if (redirect &&
      (!write_redirect(maps.redirect_fd, *redirect, !node_mode()) ||
       !renew_redirect_lease(maps.redirect_fd))) {
    std::cerr << "Failed to write dns_redirect: "
              << std::generic_category().message(errno) << "\n";
    return std::nullopt;
  }
  std::unique_ptr<bpf_link, decltype(&bpf_link__destroy)> reply_link{
      nullptr, bpf_link__destroy};
  int reply_prog_fd = -1;
  if constexpr (std::is_same_v<Skel, dns_tc_bpf>) {
    if (redirect) {
      reply_prog_fd = bpf_program__fd(skel->progs.tcx_dns_reply);
    }
    if (redirect && attach_device) {
      bpf_tcx_opts opts{};
      opts.sz = sizeof(opts);
      opts.flags = BPF_F_BEFORE;
      reply_link.reset(
          bpf_program__attach_tcx(skel->progs.tcx_dns_reply, ifindex, &opts));
      if (const auto replyErr = libbpf_get_error(reply_link.get())) {
        std::cerr << "Failed to attach the reply program: "
                  << strerror(static_cast<int>(-replyErr)) << "\n";
        return std::nullopt;
      }
    }
  }
  auto* link = attach_device ? attach(skel.get(), ifindex) : nullptr;
  const auto attachErr = attach_device ? libbpf_get_error(link) : 0;
  if (attachErr) {
    std::array<char, 1024> errBuf{};
    libbpf_strerror(static_cast<int>(attachErr), errBuf.data(), errBuf.size());
    std::cerr << "Failed to attach BPF program: " << errBuf.data() << "\n";
    return std::nullopt;
  }
  return AttachedProgram{
      std::move(skel),
      std::move(reply_link),
      {link, bpf_link__destroy},
      maps,
      bpf_program__fd(prog),
      reply_prog_fd,
  };
}

std::optional<AttachedProgram> attach_to_xdp(
    const std::set<DnsServerKey>& dns_servers) {
  return attachProgram(
      dns_xdp_bpf__open,
      dns_xdp_bpf__load,
      dns_xdp_bpf__destroy,
      dns_servers,
      std::nullopt,
      [](auto* skel, int ifindex) {
        return bpf_program__attach_xdp(skel->progs.dns_xdp, ifindex);
      });
}

std::optional<AttachedProgram> attach_to_tcx(
    const std::set<DnsServerKey>& dns_servers,
    const std::optional<Redirect>& redirect) {
  return attachProgram(
      dns_tc_bpf__open,
      dns_tc_bpf__load,
      dns_tc_bpf__destroy,
      dns_servers,
      redirect,
      [](auto* skel, int ifindex) {
        return bpf_program__attach_tcx(skel->progs.tcx_dns, ifindex, nullptr);
      });
}

AttachedProgram attach(
    const std::set<DnsServerKey>& dns_servers,
    const std::optional<Redirect>& redirect) {
  std::optional<AttachedProgram> result;
  if (FLAGS_attach_point == "xdp") {
    result = attach_to_xdp(dns_servers);
  } else if (FLAGS_attach_point == "tc") {
    result = attach_to_tcx(dns_servers, redirect);
  } else {
    throw std::runtime_error(
        fmt::format(
            "Unsupported attach point: {}, only tc or xdp supported",
            FLAGS_attach_point));
  }
  if (!result) {
    throw std::runtime_error(
        fmt::format("Failed to attach to {}", FLAGS_attach_point));
  }
  return std::move(*result);
}

// Held until the process exits, so that a second loader cannot change the pins.
int lock_pin_dir() {
  std::filesystem::create_directories(FLAGS_pin_dir + "/links");
  std::filesystem::create_directories(FLAGS_pin_dir + "/reply_links");
  const int fd =
      open(FLAGS_pin_dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  struct statfs fs{};
  if (fd < 0 || fstatfs(fd, &fs) != 0) {
    throw std::system_error(
        errno, std::generic_category(), "Failed to open " + FLAGS_pin_dir);
  }
  if (fs.f_type != BPF_FS_MAGIC) {
    throw std::runtime_error(FLAGS_pin_dir + " is not on a bpffs");
  }
  if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
    if (errno == EWOULDBLOCK) {
      throw std::runtime_error("Another loader is using " + FLAGS_pin_dir);
    }
    throw std::system_error(
        errno, std::generic_category(), "Failed to lock " + FLAGS_pin_dir);
  }
  return fd;
}

// The lock stays on a removed directory, and another loader can lock a new one
// at the same path, so the loader exits rather than follow the path.
void check_pin_dir(int pin_dir_fd) {
  struct stat locked{};
  struct stat current{};
  if (fstat(pin_dir_fd, &locked) != 0 ||
      // NOLINTNEXTLINE(facebook-hte-BadCall-stat)
      stat(FLAGS_pin_dir.c_str(), &current) != 0 ||
      locked.st_dev != current.st_dev || locked.st_ino != current.st_ino) {
    throw std::runtime_error(FLAGS_pin_dir + " was removed or replaced");
  }
}

// bpffs rejects names with dots.
std::string link_pin_name(std::string netns) {
  std::replace(netns.begin(), netns.end(), '.', '_');
  return netns;
}

// The names in a directory, without dotfiles.
std::set<std::string> list_dir(const std::string& dir) {
  std::set<std::string> names;
  for (const auto& entry : std::filesystem::directory_iterator(dir)) {
    auto name = entry.path().filename().string();
    if (name.front() != '.') {
      names.insert(std::move(name));
    }
  }
  return names;
}

std::string with_errno(const std::string& message) {
  return message + ": " + std::generic_category().message(errno);
}

// Links are reconciled every second, so the messages about each network
// namespace are logged only when they change, at most once per kNetnsLogPeriod.
class NetnsLog {
 public:
  bool should_log(
      const std::string& netns,
      const std::string& message,
      std::chrono::steady_clock::time_point now) {
    const auto it = logged_.find(netns);
    if (it != logged_.end() &&
        (it->second.message == message ||
         now - it->second.time < kNetnsLogPeriod)) {
      return false;
    }
    logged_[netns] = {message, now};
    return true;
  }

  void log(
      const std::string& netns,
      const std::string& message,
      std::chrono::steady_clock::time_point now) {
    if (should_log(netns, message, now)) {
      std::cerr << message << "\n";
    }
  }

  void keep_only(const std::set<std::string>& netns) {
    for (auto it = logged_.begin(); it != logged_.end();) {
      it = netns.count(it->first) ? std::next(it) : logged_.erase(it);
    }
  }

 private:
  struct Logged {
    std::string message;
    std::chrono::steady_clock::time_point time;
  };
  std::map<std::string, Logged> logged_;
};

// A program that node links are created with and moved to
struct NodeProgram {
  int fd = -1;
  // 0 without --migrate_pinned_links
  uint32_t id = 0;
};

struct NodeLinks {
  NodeProgram prog;
  // fd -1 when no redirect is configured
  NodeProgram reply;
  std::set<DnsServerKey> dns_servers;
  NetnsLog log;
  NetnsLog on_link_log;
  // Links stay on older programs, which may still answer, until this one does.
  bool answering = false;
};

uint32_t program_id(int prog_fd) {
  bpf_prog_info info{};
  uint32_t info_size = sizeof(info);
  if (bpf_obj_get_info_by_fd(prog_fd, &info, &info_size) != 0) {
    throw std::system_error(
        errno, std::generic_category(), "Failed to read the program ID");
  }
  return info.id;
}

// The driver of a device in the calling thread's network namespace, or why it
// is unknown.
std::string device_driver(const std::string& device) {
  ethtool_drvinfo info{};
  info.cmd = ETHTOOL_GDRVINFO;
  ifreq ifr{};
  device.copy(ifr.ifr_name, sizeof(ifr.ifr_name) - 1);
  ifr.ifr_data = reinterpret_cast<char*>(&info);
  const int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (sock < 0) {
    return with_errno("unknown");
  }
  const auto driver = ioctl(sock, SIOCETHTOOL, &ifr) == 0
      ? std::string(info.driver)
      : with_errno("unknown");
  close(sock);
  return driver;
}

struct Route {
  int ifindex = 0;
  // RTN_UNICAST, RTN_LOCAL, ...
  uint8_t type = RTN_UNSPEC;
  bool gateway = false;
  // Empty on success
  std::string error;
};

constexpr uint32_t kRouteSeq = 1;

void parse_route(const nlmsghdr* header, Route& route) {
  const auto* message = static_cast<const rtmsg*>(NLMSG_DATA(header));
  route.type = message->rtm_type;
  int attrs_len = RTM_PAYLOAD(header);
  for (const auto* attr = RTM_RTA(message); RTA_OK(attr, attrs_len);
       attr = RTA_NEXT(attr, attrs_len)) {
    if (attr->rta_type == RTA_OIF && RTA_PAYLOAD(attr) >= sizeof(uint32_t)) {
      route.ifindex = *static_cast<const uint32_t*>(RTA_DATA(attr));
    } else if (attr->rta_type == RTA_GATEWAY || attr->rta_type == RTA_VIA) {
      route.gateway = true;
    }
  }
}

// Reads the reply to a RTM_GETROUTE request, which may be a multipart message
// that ends with NLMSG_DONE; returns an error or an empty string.
std::string receive_route(int sock, Route& route) {
  alignas(nlmsghdr) char buffer[8192];
  bool found = false;
  const auto end = [&] {
    return found ? std::string() : std::string("no route in the reply");
  };
  while (true) {
    const auto received = recv(sock, buffer, sizeof(buffer), MSG_TRUNC);
    if (received < 0) {
      return with_errno("failed to receive the reply");
    }
    const auto len = static_cast<size_t>(received);
    if (len > sizeof(buffer)) {
      return "the reply is too long";
    }
    for (size_t offset = 0; offset + sizeof(nlmsghdr) <= len;) {
      const auto* header = reinterpret_cast<const nlmsghdr*>(buffer + offset);
      if (header->nlmsg_len < sizeof(nlmsghdr) ||
          header->nlmsg_len > len - offset) {
        return "malformed reply";
      }
      offset += NLMSG_ALIGN(header->nlmsg_len);
      if (header->nlmsg_seq != kRouteSeq) {
        continue;
      }
      if (header->nlmsg_type == NLMSG_DONE) {
        return end();
      }
      if (header->nlmsg_type == NLMSG_ERROR) {
        if (header->nlmsg_len < NLMSG_LENGTH(sizeof(nlmsgerr))) {
          return "malformed reply";
        }
        const auto* error = static_cast<const nlmsgerr*>(NLMSG_DATA(header));
        return error->error ? std::generic_category().message(-error->error)
                            : end();
      }
      if (header->nlmsg_type == RTM_NEWROUTE && !found &&
          header->nlmsg_len >= NLMSG_LENGTH(sizeof(rtmsg))) {
        parse_route(header, route);
        found = true;
      }
      if (!(header->nlmsg_flags & NLM_F_MULTI)) {
        return end();
      }
    }
  }
}

// The route to an address, looked up like "ip route get" does in the calling
// thread's network namespace.
Route route_to(int family, const std::string& address) {
  Route route;
  struct {
    nlmsghdr header;
    rtmsg message;
    rtattr dst;
    in6_addr address;
  } request{};
  const size_t address_len = family == AF_INET ? sizeof(in_addr)
      : family == AF_INET6                     ? sizeof(in6_addr)
                                               : 0;
  if (address_len == 0) {
    route.error = fmt::format("Unsupported address family {}", family);
    return route;
  }
  if (inet_pton(family, address.c_str(), &request.address) != 1) {
    route.error = fmt::format("Invalid address \"{}\"", address);
    return route;
  }
  request.header.nlmsg_len =
      NLMSG_SPACE(sizeof(rtmsg)) + RTA_LENGTH(address_len);
  request.header.nlmsg_type = RTM_GETROUTE;
  request.header.nlmsg_flags = NLM_F_REQUEST;
  request.header.nlmsg_seq = kRouteSeq;
  request.message.rtm_family = family;
  request.message.rtm_dst_len = address_len * 8;
  request.message.rtm_flags = RTM_F_LOOKUP_TABLE;
  request.dst.rta_type = RTA_DST;
  request.dst.rta_len = RTA_LENGTH(address_len);
  const int sock = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (sock < 0) {
    route.error = with_errno("Failed to open a netlink socket");
    return route;
  }
  sockaddr_nl kernel{};
  kernel.nl_family = AF_NETLINK;
  const bool sent = sendto(
                        sock,
                        &request,
                        request.header.nlmsg_len,
                        0,
                        reinterpret_cast<const sockaddr*>(&kernel),
                        sizeof(kernel)) >= 0;
  const auto error = sent ? receive_route(sock, route)
                          : with_errno("failed to send the request");
  close(sock);
  if (!error.empty()) {
    route.error =
        fmt::format("Failed to look up the route to {}: {}", address, error);
  }
  return route;
}

using RouteLookup = std::function<Route(int, const std::string&)>;

std::string device_name(int ifindex) {
  std::array<char, IF_NAMESIZE> name{};
  return if_indextoname(ifindex, name.data())
      ? std::string(name.data())
      : fmt::format("device {}", ifindex);
}

// Why bpf_redirect_neigh on the device would not send queries along a route,
// or an empty string
std::string route_problem(const Route& route, int ifindex) {
  if (!route.error.empty()) {
    return route.error;
  }
  if (route.type != RTN_UNICAST) {
    static constexpr std::array<const char*, 12> kTypes{
        "unspec",
        "unicast",
        "local",
        "broadcast",
        "anycast",
        "multicast",
        "blackhole",
        "unreachable",
        "prohibit",
        "throw",
        "nat",
        "xresolve"};
    return route.type < kTypes.size()
        ? fmt::format("its route is {}", kTypes[route.type])
        : fmt::format("its route is of type {}", route.type);
  }
  if (route.ifindex != ifindex) {
    return fmt::format(
        "its route leaves through {}, not {}",
        device_name(route.ifindex),
        device_name(ifindex));
  }
  return "";
}

std::array<std::string, 2> route_problems(
    const Redirect& redirect,
    int ifindex,
    const RouteLookup& lookup) {
  std::array<std::string, 2> problems;
  for (size_t i = 0; i < problems.size(); i++) {
    const auto& target = redirect.targets[i];
    if (target.port != 0) {
      problems[i] = route_problem(
          lookup(kTargetFamilies[i], target_address(i, target)), ifindex);
    }
  }
  return problems;
}

void check_target_routes(
    const Redirect& redirect,
    int ifindex,
    const RouteLookup& lookup = route_to) {
  const auto problems = route_problems(redirect, ifindex, lookup);
  for (size_t i = 0; i < problems.size(); i++) {
    if (!problems[i].empty()) {
      throw std::runtime_error(
          fmt::format(
              "Not redirecting to {}: {}",
              describe_target(i, redirect.targets[i]),
              problems[i]));
    }
  }
}

struct RedirectWatch {
  Redirect redirect;
  // The device in device mode, 0 in node mode
  int ifindex = 0;
  std::array<std::string, 2> route_problems;
  std::optional<RedirectCounts> counts;
};

// Warns when a target's route changes, or when the target seems not to answer.
void watch_redirect(RedirectWatch& watch, int stats_fd) {
  const auto problems = watch.ifindex
      ? route_problems(watch.redirect, watch.ifindex, route_to)
      : watch.route_problems;
  for (size_t i = 0; i < problems.size(); i++) {
    if (problems[i] == watch.route_problems[i]) {
      continue;
    }
    const auto target = describe_target(i, watch.redirect.targets[i]);
    std::cerr
        << (problems[i].empty()
                ? fmt::format(
                      "The route to {} leaves through {} again\n",
                      target,
                      device_name(watch.ifindex))
                : fmt::format(
                      "Warning: queries redirected to {} may be lost: {}\n",
                      target,
                      problems[i]));
  }
  watch.route_problems = problems;
  const auto counts = read_redirect_stats(stats_fd);
  if (counts && watch.counts && redirect_stalled(*watch.counts, *counts)) {
    std::cerr << fmt::format(
        "Warning: {} queries were redirected in the last {}s, but no reply was restored\n",
        (*counts)[kRedirected] - (*watch.counts)[kRedirected],
        kRedirectCheckPeriod.count());
  }
  watch.counts = counts;
}

struct NetnsLink {
  int fd = -1;
  // Empty if the device does not exist (yet)
  std::string error;
  // The servers on-link on the device, comma-separated
  std::string on_link;
};

// The servers that the device reaches without a gateway in the calling thread's
// network namespace. Node mode keeps the MACs of redirected queries, so those
// to such a server reach the server instead of the target.
std::string on_link_servers(
    const std::set<DnsServerKey>& servers,
    int ifindex) {
  std::string on_link;
  for (const auto& server : servers) {
    in6_addr addr{};
    std::copy(server.begin(), server.end(), addr.s6_addr);
    const int family = IN6_IS_ADDR_V4MAPPED(&addr) ? AF_INET : AF_INET6;
    std::array<char, INET6_ADDRSTRLEN> address{};
    inet_ntop(
        family,
        family == AF_INET ? server.data() + 12 : server.data(),
        address.data(),
        address.size());
    const auto route = route_to(family, address.data());
    if (route.error.empty() && route.type == RTN_UNICAST &&
        route.ifindex == ifindex && !route.gateway) {
      on_link += (on_link.empty() ? "" : ", ") + std::string(address.data());
    }
  }
  return on_link;
}

// Leaves the calling thread in the network namespace.
NetnsLink enter_netns_and_link(
    const std::string& netns_path,
    int prog_fd,
    bpf_attach_type type,
    const std::set<DnsServerKey>& servers) {
  const auto& device = FLAGS_netns_device;
  NetnsLink link;
  const int netns_fd = open(netns_path.c_str(), O_RDONLY | O_CLOEXEC);
  if (netns_fd < 0 || setns(netns_fd, CLONE_NEWNET) != 0) {
    link.error = with_errno("Failed to enter " + netns_path);
    if (netns_fd >= 0) {
      close(netns_fd);
    }
    return link;
  }
  close(netns_fd);
  const auto ifindex = if_nametoindex(device.c_str());
  if (ifindex == 0) {
    if (errno != ENODEV) {
      link.error = with_errno(
          fmt::format("Failed to find {} in {}", device, netns_path));
    }
    return link;
  }
  // Other devices, such as SR-IOV VFs, keep their links when they move back to
  // the host.
  const auto driver = device_driver(device);
  if (driver != "veth" && driver != "netkit") {
    link.error = fmt::format(
        "Not attaching to {} in {}: driver \"{}\" is not veth or netkit",
        device,
        netns_path,
        driver);
    return link;
  }
  bpf_link_create_opts opts{};
  opts.sz = sizeof(opts);
  opts.flags = BPF_F_BEFORE;
  link.fd = bpf_link_create(prog_fd, ifindex, type, &opts);
  if (link.fd < 0) {
    link.error = with_errno(
        fmt::format("Failed to attach to {} in {}", device, netns_path));
  } else {
    link.on_link = on_link_servers(servers, ifindex);
  }
  return link;
}

// setns changes only the calling thread, and a thread or fd left in the network
// namespace would keep its device alive, so a thread enters it only to create
// the link.
NetnsLink create_netns_link(
    const std::string& netns_path,
    int prog_fd,
    bpf_attach_type type,
    const std::set<DnsServerKey>& servers) {
  NetnsLink link;
  try {
    std::thread([&] {
      link = enter_netns_and_link(netns_path, prog_fd, type, servers);
    }).join();
  } catch (const std::system_error& ex) {
    link.error = fmt::format(
        "Failed to start a thread for {}: {}", netns_path, ex.what());
  }
  return link;
}

// rename(2) replaces a pin atomically. The temporary pin is outside links/,
// where it could collide with the pin of a network namespace.
std::optional<std::string> pin_link(int link_fd, const std::string& pin) {
  const auto tmp = FLAGS_pin_dir + "/new_link";
  unlink(tmp.c_str());
  if (bpf_obj_pin(link_fd, tmp.c_str()) == 0 &&
      rename(tmp.c_str(), pin.c_str()) == 0) {
    return std::nullopt;
  }
  auto error = with_errno("Failed to pin " + pin);
  unlink(tmp.c_str());
  return error;
}

// Reply links check whether the --dns_servers addresses are on-link; returns
// whether the link was created and pinned.
bool attach_netns(
    NodeLinks& node,
    const NodeProgram& prog,
    bpf_attach_type type,
    const std::string& netns,
    const std::string& pin,
    std::chrono::steady_clock::time_point now) {
  const auto path = FLAGS_netns_dir + "/" + netns;
  const bool reply = type == BPF_TCX_INGRESS;
  auto link = create_netns_link(
      path, prog.fd, type, reply ? node.dns_servers : std::set<DnsServerKey>{});
  if (link.fd >= 0) {
    link.error = pin_link(link.fd, pin).value_or("");
    close(link.fd);
  }
  if (!link.error.empty()) {
    node.log.log(netns, link.error, now);
    return false;
  }
  if (link.fd < 0) {
    return false;
  }
  fmt::print(
      "Attached {}to {} in {}\n",
      reply ? "the reply program " : "",
      FLAGS_netns_device,
      path);
  if (!link.on_link.empty()) {
    node.on_link_log.log(
        netns,
        fmt::format(
            "Warning: redirected queries to {} in {} may be lost: on-link on {}",
            link.on_link,
            path,
            FLAGS_netns_device),
        now);
  }
  return true;
}

bool unpin_link(
    NodeLinks& node,
    const std::string& key,
    const std::string& pin,
    const std::string& reason,
    std::chrono::steady_clock::time_point now) {
  if (unlink(pin.c_str()) == 0) {
    fmt::print("Unpinned {}: {}\n", pin, reason);
    return true;
  }
  node.log.log(key, with_errno("Failed to unpin " + pin), now);
  return false;
}

// With BPF_F_REPLACE the update fails with EPERM if the program of the link is
// no longer old_prog_id, so a link that changed meanwhile is retried next loop.
int move_link(int link_fd, uint32_t old_prog_id, int prog_fd) {
  const int old_prog_fd = bpf_prog_get_fd_by_id(old_prog_id);
  if (old_prog_fd < 0) {
    return errno;
  }
  bpf_link_update_opts opts{};
  opts.sz = sizeof(opts);
  opts.flags = BPF_F_REPLACE;
  opts.old_prog_fd = old_prog_fd;
  const int err = bpf_link_update(link_fd, prog_fd, &opts) == 0 ? 0 : errno;
  close(old_prog_fd);
  return err;
}

// Returns false if the caller should reattach after a successful unpin.
bool update_link(
    NodeLinks& node,
    const std::string& netns,
    const std::string& pin,
    int link_fd,
    const NodeProgram& prog,
    bool move,
    std::chrono::steady_clock::time_point now) {
  const bool migrate = move && FLAGS_migrate_pinned_links && node.answering;
  if (!migrate && !FLAGS_cleanup_pinned_links) {
    return true;
  }
  bpf_link_info info{};
  uint32_t info_size = sizeof(info);
  if (bpf_obj_get_info_by_fd(link_fd, &info, &info_size) != 0) {
    node.log.log(netns, with_errno("Failed to read " + pin), now);
    return true;
  }
  if (info.tcx.ifindex == 0) {
    return !FLAGS_cleanup_pinned_links ||
        !unpin_link(node, netns, pin, "its device is gone", now);
  }
  if (!migrate || info.prog_id == prog.id) {
    return true;
  }
  const int err = move_link(link_fd, info.prog_id, prog.fd);
  if (err == 0) {
    fmt::print("Moved {} to program {}\n", pin, prog.id);
  } else if (FLAGS_cleanup_pinned_links && err == ENOLINK) {
    unpin_link(node, netns, pin, "its device is gone", now);
  } else if (FLAGS_cleanup_pinned_links && err == EEXIST) {
    unpin_link(
        node,
        netns,
        pin,
        "its device has the program through another link",
        now);
  } else {
    node.log.log(
        netns,
        fmt::format(
            "Failed to move {}: {}", pin, std::generic_category().message(err)),
        now);
  }
  return true;
}

// The link pins without a network namespace.
std::vector<std::string> stale_link_pins(
    const std::set<std::string>& pins,
    const std::set<std::string>& netns_names) {
  std::set<std::string> live;
  for (const auto& netns : netns_names) {
    live.insert(link_pin_name(netns));
  }
  std::vector<std::string> stale;
  std::set_difference(
      pins.begin(),
      pins.end(),
      live.begin(),
      live.end(),
      std::back_inserter(stale));
  return stale;
}

// Returns whether the network namespace has a link pinned at pin. Without
// attach, the link is neither created nor moved, only unpinned if its device is
// gone.
bool reconcile_link(
    NodeLinks& node,
    const NodeProgram& prog,
    bpf_attach_type type,
    const std::string& netns,
    const std::string& pin,
    bool attach,
    std::chrono::steady_clock::time_point now) {
  const int link_fd = bpf_obj_get(pin.c_str());
  if (link_fd >= 0) {
    const bool attached =
        update_link(node, netns, pin, link_fd, prog, attach, now);
    close(link_fd);
    return attached ||
        (attach && attach_netns(node, prog, type, netns, pin, now));
  }
  if (errno == ENOENT) {
    return attach && attach_netns(node, prog, type, netns, pin, now);
  }
  node.log.log(netns, with_errno("Failed to open " + pin), now);
  return false;
}

void reconcile_links(NodeLinks& node) {
  const auto now = std::chrono::steady_clock::now();
  const auto links_dir = FLAGS_pin_dir + "/links";
  const auto reply_dir = FLAGS_pin_dir + "/reply_links";
  // Taking the snapshot first excludes pins created during this pass.
  auto pins = FLAGS_cleanup_pinned_links ? list_dir(links_dir)
                                         : std::set<std::string>{};
  const auto reply_pins = FLAGS_cleanup_pinned_links ? list_dir(reply_dir)
                                                     : std::set<std::string>{};
  std::set<std::string> netns_names;
  try {
    netns_names = list_dir(FLAGS_netns_dir);
  } catch (const std::filesystem::filesystem_error& ex) {
    node.log.log("", ex.what(), now);
    return;
  }
  const bool redirect = node.reply.fd >= 0;
  for (const auto& netns : netns_names) {
    const auto name = link_pin_name(netns);
    // Queries are redirected only where their replies are restored.
    const bool replied = !redirect ||
        reconcile_link(
            node,
            node.reply,
            BPF_TCX_INGRESS,
            netns,
            reply_dir + "/" + name,
            true,
            now);
    reconcile_link(
        node,
        node.prog,
        BPF_TCX_EGRESS,
        netns,
        links_dir + "/" + name,
        replied,
        now);
  }
  node.on_link_log.keep_only(netns_names);
  if (!FLAGS_cleanup_pinned_links) {
    node.log.keep_only(netns_names);
    return;
  }
  const auto unpin_all = [&](const std::string& dir,
                             const std::vector<std::string>& stale,
                             const std::string& reason) {
    for (const auto& pin : stale) {
      unpin_link(node, pin, fmt::format("{}/{}", dir, pin), reason, now);
    }
  };
  unpin_all(
      links_dir,
      stale_link_pins(pins, netns_names),
      "its network namespace is gone");
  unpin_all(
      reply_dir,
      stale_link_pins(
          reply_pins, redirect ? netns_names : std::set<std::string>{}),
      redirect ? "its network namespace is gone" : "no redirect is configured");
  pins.insert(reply_pins.begin(), reply_pins.end());
  pins.insert(netns_names.begin(), netns_names.end());
  node.log.keep_only(pins);
}

void increaseMemlockLimit() {
  const struct rlimit rlim = {RLIM_INFINITY, RLIM_INFINITY};
  if (setrlimit(RLIMIT_MEMLOCK, &rlim)) {
    // Kernels since 5.11 charge BPF memory to the memory cgroup instead.
    std::cerr << "Failed to increase RLIMIT_MEMLOCK: "
              << std::generic_category().message(errno) << "\n";
  }
}

[[noreturn]] void runStatsLoop(
    const DnsBpfMaps& maps,
    std::optional<std::filesystem::file_time_type> json_mtime,
    std::optional<std::filesystem::file_time_type> failed_json_mtime,
    int pin_dir_fd,
    NodeLinks& node,
    std::optional<RedirectWatch>& watch) {
  fmt::print("\nDNS BPF Handler is running...\n");
  bool extending = false;
  for (uint64_t loop = 0;; loop++) {
    extend_answers_if_fresh(maps.config_fd, json_mtime, extending);
    if (watch && !renew_redirect_lease(maps.redirect_fd)) {
      std::cerr << "Failed to renew the redirect lease: "
                << std::generic_category().message(errno) << "\n";
    }
    if (node_mode()) {
      check_pin_dir(pin_dir_fd);
      node.answering =
          FLAGS_heartbeat_file.empty() ? json_mtime.has_value() : extending;
      reconcile_links(node);
    }
    if (loop % (node_mode() ? kNodeLoopsPerStats : 1) == 0) {
      print_stats(maps.map_stats_fd, watch ? maps.redirect_stats_fd : -1);
    }
    if (watch && loop % (kRedirectCheckPeriod / loop_period()) == 0) {
      watch_redirect(*watch, maps.redirect_stats_fd);
    }
    // NOLINTNEXTLINE(facebook-hte-BadCall-sleep_for)
    std::this_thread::sleep_for(loop_period());
    reload_map_if_changed(
        maps.map_fd,
        maps.config_fd,
        json_mtime,
        failed_json_mtime,
        maps.rrsets_fd);
  }
}

} // namespace

int main(int argc, char** argv) {
  gflags::ParseCommandLineFlags(&argc, &argv, true);
  // In containers stdout is a pipe, which would hold back the log for minutes.
  std::setvbuf(stdout, nullptr, _IOLBF, 0);
  try {
    fmt::print("Starting DNS BPF loader >{}<\n", FLAGS_attach_point);
    if (!FLAGS_heartbeat_file.empty() &&
        (!FLAGS_reload_names ||
         std::chrono::seconds(FLAGS_heartbeat_max_age_s) <= loop_period())) {
      throw std::runtime_error(
          fmt::format(
              "--heartbeat_file needs --reload_names and "
              "--heartbeat_max_age_s above {}",
              loop_period().count()));
    }
    check_redirect_flags();
    int pin_dir_fd = -1;
    if (node_mode()) {
      if (FLAGS_attach_point != "tc" || FLAGS_pin_maps ||
          FLAGS_json_file_path.empty() || !FLAGS_reload_names) {
        throw std::runtime_error(
            "--pin_dir needs --attach_point=tc, --json_file_path and "
            "--reload_names, without --pin_maps");
      }
      pin_dir_fd = lock_pin_dir();
    }
    const auto dns_servers =
        parse_dns_servers(FLAGS_dns_servers, kResolvConfPath);
    for (const auto& server : dns_servers) {
      std::array<char, INET6_ADDRSTRLEN> address{};
      inet_ntop(AF_INET6, server.data(), address.data(), address.size());
      fmt::print("Answering queries sent to {}\n", address.data());
    }
    const auto redirect = parse_redirect();
    if (redirect && !node_mode()) {
      check_target_routes(*redirect, get_device_index());
    }
    if (redirect) {
      fmt::print(
          "Redirecting queries for names under {} to {}\n",
          *withoutTrailingDot(lowercase(FLAGS_redirect_suffix)),
          describe_targets(*redirect));
    }
    increaseMemlockLimit();
    auto program = attach(dns_servers, redirect);
    fmt::print("Loaded and attached to {}\n", FLAGS_attach_point);
    auto json_mtime = FLAGS_reload_names ? json_file_mtime() : std::nullopt;
    std::optional<std::filesystem::file_time_type> failed_json_mtime;
    if (const auto errStr = load_map_from_json(
            program.maps.map_fd,
            program.maps.config_fd,
            program.maps.rrsets_fd)) {
      if (!node_mode()) {
        throw std::runtime_error(
            fmt::format("Failed to update maps: {}", *errStr));
      }
      print_load_error(
          fmt::format(
              "Starting without names; waiting for {} to change: ",
              FLAGS_json_file_path),
          *errStr);
      failed_json_mtime = std::exchange(json_mtime, std::nullopt);
    }
    NodeLinks node;
    node.prog.fd = program.prog_fd;
    node.reply.fd = program.reply_prog_fd;
    node.dns_servers = dns_servers;
    if (node_mode() && FLAGS_migrate_pinned_links) {
      node.prog.id = program_id(program.prog_fd);
      node.reply.id = node.reply.fd < 0 ? 0 : program_id(node.reply.fd);
    }
    std::optional<RedirectWatch> watch;
    if (redirect) {
      watch = RedirectWatch{
          *redirect, node_mode() ? 0 : get_device_index(), {}, std::nullopt};
    }
    runStatsLoop(
        program.maps, json_mtime, failed_json_mtime, pin_dir_fd, node, watch);
  } catch (const std::exception& ex) {
    std::cerr << ex.what() << "\n";
    return 1;
  }
}
