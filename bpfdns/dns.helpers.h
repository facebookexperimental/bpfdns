/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This software may be used and distributed according to the terms of the
 * GNU General Public License version 2.
 */

#pragma once

#include <linux/in.h>
#include <linux/in6.h>

#include "bpfdns/dns.maps.h"
#include "bpfdns/dns.types.h"

#ifdef __XDP__
#define GET_DATA_PTR(ctx) ((struct xdp_md*)(ctx))
#define GET_PKT_LEN(pkt) bpf_xdp_get_buff_len((struct xdp_md*)(pkt))
#define ADJUST_PKT_LEN(pkt, diff_len, hdrs_len) \
  xdp_adjust_len((struct xdp_md*)(pkt), diff_len, hdrs_len)
#define GET_PKT_DYNPTR(pkt, ...) \
  bpf_dynptr_from_xdp((struct xdp_md*)(pkt), ##__VA_ARGS__)
#define DYNPTR_WRITE_FLAGS 0
#define RESULT_SKIP XDP_PASS
#define RESULT_DROP XDP_DROP
#define RESULT_REPLY XDP_TX
#else
#define GET_DATA_PTR(ctx) ((struct __sk_buff*)(ctx))
#define GET_PKT_LEN(pkt) (((struct __sk_buff*)(pkt))->len)
#define ADJUST_PKT_LEN(pkt, diff_len, hdrs_len) \
  bpf_skb_adjust_room(                          \
      (struct __sk_buff*)(pkt),                 \
      diff_len,                                 \
      BPF_ADJ_ROOM_NET,                         \
      BPF_F_ADJ_ROOM_FIXED_GSO)
#define GET_PKT_DYNPTR(pkt, ...) \
  bpf_dynptr_from_skb((struct __sk_buff*)(pkt), ##__VA_ARGS__)
#define DYNPTR_WRITE_FLAGS BPF_F_RECOMPUTE_CSUM | BPF_F_INVALIDATE_HASH
#define RESULT_SKIP TC_ACT_UNSPEC
#define RESULT_DROP TC_ACT_SHOT
#define RESULT_REPLY TC_ACT_REDIRECT
#endif

// Off by default: any sender could fill the shared trace buffer with malformed
// queries, and bpf_printk() needs CAP_PERFMON.
#ifdef BPFDNS_DEBUG
#define LOG_ERROR(fmt, ...) bpf_printk("[BPF-DNS][ERROR] " fmt, ##__VA_ARGS__)
#else
#define LOG_ERROR(fmt, ...)
#endif

#define DNS_RESPONSE_FLAG (1 << 15)
#define DNS_OPCODE_MASK (0xf << 11)
#define DNS_AUTHORITATIVE_FLAG (1 << 10)
#define DNS_RECURSION_DESIRED_FLAG (1 << 8)

extern int bpf_dynptr_from_skb(
    struct __sk_buff* skb,
    __u64 flags,
    struct bpf_dynptr* ptr__uninit) __ksym __weak;

extern int bpf_dynptr_from_xdp(
    struct xdp_md* xdp,
    __u64 flags,
    struct bpf_dynptr* ptr__uninit) __ksym __weak;

static __always_inline void swap_ipv6(
    struct ipv6hdr* ip6h,
    __u32 new_payload_len) {
  for (int i = 0; i < 4; i++) {
    __u32 tmp;
    tmp = ip6h->daddr.s6_addr32[i];
    ip6h->daddr.s6_addr32[i] = ip6h->saddr.s6_addr32[i];
    ip6h->saddr.s6_addr32[i] = tmp;
  }
  ip6h->payload_len = bpf_htons(new_payload_len);
}

static __always_inline void swap_ipv4(
    struct iphdr* iph,
    __u32 new_payload_len) {
  __be32 tmp = iph->daddr;
  iph->daddr = iph->saddr;
  iph->saddr = tmp;
  iph->tot_len = bpf_htons(sizeof(*iph) + new_payload_len);
  iph->check = 0;
  iph->check = csum_fold(bpf_csum_diff(NULL, 0, (__be32*)iph, sizeof(*iph), 0));
}

static __always_inline void swap_mac(struct ethhdr* eth) {
  for (int i = 0; i < 6; i++) {
    __u8 tmp;
    tmp = eth->h_source[i];
    eth->h_source[i] = eth->h_dest[i];
    eth->h_dest[i] = tmp;
  }
}

static __always_inline void swap_udp(
    struct udphdr* udp,
    __u32 new_payload_len) {
  __u16 tmp = udp->source;
  udp->source = udp->dest;
  udp->dest = tmp;
  udp->len = bpf_htons(new_payload_len);
  udp->check = 0;
}

static __always_inline bool is_dns_packet(struct udphdr* uh) {
  return uh->dest == bpf_htons(53);
}

// Lowercases the ASCII letters among 8 bytes of a name. Bit 7 of each byte of
// ge_a is set if the byte is 'A' or above, and of gt_z if it is above 'Z'; no
// sum carries into the next byte. Bytes from 0x80, such as UTF-8, and label
// lengths, which are below 'A', stay as they are.
static __always_inline __u64 fold_case(__u64 word) {
  const __u64 ones = 0x0101010101010101ULL;
  const __u64 high_bits = ones * 0x80;
  const __u64 low_bits = word & ~high_bits;
  const __u64 ge_a = low_bits + ones * (0x80 - 'A');
  const __u64 gt_z = low_bits + ones * (0x7f - 'Z');
  const __u64 upper = (ge_a ^ gt_z) & ~word & high_bits;
  return word | (upper >> 2);
}

static __always_inline bool answers_expired(void) {
  __u32 zero = 0;
  struct dns_config* config = bpf_map_lookup_elem(&dns_config, &zero);
  if (!config)
    return true;
  __u64 expires_ns = config->expires_ns;
  return expires_ns && bpf_ktime_get_ns() > expires_ns;
}

static __always_inline bool
server_filtered_out(struct iphdr* iph, struct ipv6hdr* ip6h, __u32 l3_len) {
  __u32 zero = 0;
  struct dns_config* config = bpf_map_lookup_elem(&dns_config, &zero);
  if (!config)
    return true;
  if (!config->filter_servers)
    return false;
  struct in6_addr server = {};
  if (l3_len == sizeof(struct ipv6hdr)) {
    server = ip6h->daddr;
  } else {
    server.s6_addr32[2] = bpf_htonl(0xffff);
    server.s6_addr32[3] = iph->daddr;
  }
  return !bpf_map_lookup_elem(&dns_servers, &server);
}

// A query of class IN with one question and opcode QUERY
static __always_inline bool is_standard_query(
    struct dns_query_response_head* dns_head,
    struct domain_info* domain_info) {
  return dns_head->h.qdcount == bpf_htons(1) &&
      !(dns_head->h.flags & bpf_htons(DNS_RESPONSE_FLAG | DNS_OPCODE_MASK)) &&
      domain_info->class == bpf_htons(DNS_CLASS_IN);
}

// A name of at most 255 bytes in wire format has fewer labels.
#define MAX_LABELS 128

struct dns_name {
  __u8 bytes[MAX_SUPPORTED_FQDN_LEN];
};

// Whether a lowercase query name ends with the zone of dns_config at a label
// boundary. Names whose first label starts with an underscore, such as those of
// SRV records, are left to the next server. Its loops would multiply the states
// that the verifier walks if it were inlined, so it is a global function, which
// the verifier checks once.
__attribute__((noinline)) int dns_in_zone(
    const struct dns_name* name,
    __u32 name_len) {
  __u32 zero = 0;
  struct dns_config* config = bpf_map_lookup_elem(&dns_config, &zero);
  if (!name || !config)
    return 0;
  const __u32 zone_len = config->zone_len;
  if (!zone_len || zone_len > name_len || name->bytes[1] == '_')
    return 0;
  const __u32 zone_off = name_len - zone_len;
  __u32 off = 0;
  for (int i = 0; i < MAX_LABELS && off < zone_off; i++)
    off += name->bytes[off & (MAX_SUPPORTED_FQDN_LEN - 1)] + 1;
  if (off != zone_off)
    return 0;
  for (__u32 i = 0; i < MAX_SUPPORTED_FQDN_LEN && i < zone_len; i++) {
    if (name->bytes[(zone_off + i) & (MAX_SUPPORTED_FQDN_LEN - 1)] !=
        config->zone[i])
      return 0;
  }
  return 1;
}

static __always_inline bool in_zone(const __u8* name, __u32 name_len) {
  return dns_in_zone((const struct dns_name*)name, name_len);
}

static __always_inline __u32 get_dns_name_len(void* ctx, __u32 dname_off) {
  void* data = (void*)(long)GET_DATA_PTR(ctx)->data;
  void* data_end = (void*)(long)GET_DATA_PTR(ctx)->data_end;
  __u8* nptr = (void*)data + dname_off;
  __u32 name_len = 0;
  for (__u32 i = 0; i < MAX_SUPPORTED_FQDN_LEN; i++) {
    if (nptr >= data_end) {
      return 0;
    }
    if (*nptr == 0) {
      break;
    }
    name_len += *nptr + 1;
    nptr += *nptr + 1;
  }
  return name_len + 1;
}

static __always_inline void set_dns_head_fields(
    struct dns_query_response_head* dns_head,
    __u32 answers_cnt,
    __u16 rcode,
    __u16 additional_cnt) {
  dns_head->h.flags =
      bpf_htons(DNS_RESPONSE_FLAG | DNS_AUTHORITATIVE_FLAG | rcode) |
      (dns_head->h.flags & bpf_htons(DNS_RECURSION_DESIRED_FLAG));
  dns_head->h.qdcount = bpf_htons(1);
  dns_head->h.ancount = bpf_htons(answers_cnt);
  dns_head->h.nscount = 0;
  dns_head->h.arcount = bpf_htons(additional_cnt);
}

static __always_inline void set_dns_tail_v4_fields(
    struct answer_v4* ans,
    __u32 ttl) {
  ans->pointer = bpf_htons(0xc00c);
  ans->type = bpf_htons(DNS_QUERY_TYPE_A);
  ans->class = bpf_htons(1);
  ans->ttl = bpf_htonl(ttl);
  ans->datalen = bpf_htons(4);
}

static __always_inline void set_dns_tail_v6_fields(
    struct answer_v6* ans,
    __u32 ttl) {
  ans->pointer = bpf_htons(0xc00c);
  ans->type = bpf_htons(DNS_QUERY_TYPE_AAAA);
  ans->class = bpf_htons(1);
  ans->ttl = bpf_htonl(ttl);
  ans->datalen = bpf_htons(16);
}

static __always_inline int parse_dns_query(
    void* ctx,
    struct bpf_dynptr* dptr,
    char* dns_name,
    __u32* dname_len_out,
    struct dns_query_response_head* dns_head,
    struct domain_info* query_info,
    __u32 trans_off) {
  const __u32 dname_off = trans_off + sizeof(struct dns_query_response_head);
  int err = GET_PKT_DYNPTR(ctx, 0, dptr);
  if (err) {
    LOG_ERROR("bpf_dynptr_from_skb err %d\n", err);
    return -1;
  }

  __u32 dname_len = get_dns_name_len(ctx, dname_off);
  if (dname_len >= MAX_SUPPORTED_FQDN_LEN || dname_len == 0)
    return -1;
  // A no-op that gives every name length the same bounds, so the verifier
  // checks the code below once instead of once per number of labels.
  barrier_var(dname_len);
  dname_len &= MAX_SUPPORTED_FQDN_LEN - 1;

  err = bpf_dynptr_read(dns_name, dname_len, dptr, dname_off, 0);
  if (err) {
    LOG_ERROR("bpf_dynptr_read err %d\n", err);
    return -1;
  }

  err = bpf_dynptr_read(
      dns_head, sizeof(struct dns_query_response_head), dptr, trans_off, 0);
  if (err) {
    LOG_ERROR("bpf_dynptr_read err %d\n", err);
    return -1;
  }

  err = bpf_dynptr_read(
      query_info,
      sizeof(struct domain_info),
      dptr,
      trans_off + sizeof(struct dns_query_response_head) + dname_len,
      0);
  if (err) {
    LOG_ERROR("bpf_dynptr_read err %d\n", err);
    return -1;
  }

  *dname_len_out = dname_len;
  return 0;
}

// Up to max answers, from the address that the transaction ID picks, so that a
// name with more addresses than fit gets a different subset each time. Global
// functions, which the verifier checks once, and whose loops take a remainder:
// comparing with total would fork the verifier's states on every iteration.
// The barriers keep the compiler from undoing either.
__attribute__((noinline)) __u32 build_v4_answers(
    struct dns_record* record,
    struct dns_query_response_tail* tail,
    __u32 max,
    __u16 trans_id) {
  if (!record || !tail)
    return 0;
  const __u32 total =
      record->a_count < MAX_RECORDS ? record->a_count : MAX_RECORDS;
  __u32 count = total < max ? total : max;
  barrier_var(count);
  const __u32 start = total ? bpf_ntohs(trans_id) % total : 0;
  for (__u32 i = 0; i < MAX_RECORDS && i < count; i++) {
    __u32 idx = start + i;
    barrier_var(idx);
    idx %= total;
    barrier_var(idx);
    set_dns_tail_v4_fields(&tail->ans.v4[i], record->ttl);
    tail->ans.v4[i].address = record->a_records[idx & (MAX_RECORDS - 1)];
  }
  return count;
}

__attribute__((noinline)) __u32 build_v6_answers(
    struct dns_record* record,
    struct dns_query_response_tail* tail,
    __u32 max,
    __u16 trans_id) {
  if (!record || !tail)
    return 0;
  const __u32 total =
      record->aaaa_count < MAX_RECORDS ? record->aaaa_count : MAX_RECORDS;
  __u32 count = total < max ? total : max;
  barrier_var(count);
  const __u32 start = total ? bpf_ntohs(trans_id) % total : 0;
  for (__u32 i = 0; i < MAX_RECORDS && i < count; i++) {
    __u32 idx = start + i;
    barrier_var(idx);
    idx %= total;
    barrier_var(idx);
    set_dns_tail_v6_fields(&tail->ans.v6[i], record->ttl);
    __builtin_memcpy(
        tail->ans.v6[i].address,
        record->aaaa_records[idx & (MAX_RECORDS - 1)],
        sizeof(tail->ans.v6[i].address));
  }
  return count;
}

// XDP grows a reply into the frame's headroom, of which drivers guarantee 256
// bytes (XDP_PACKET_HEADROOM), less the struct xdp_frame kept there.
#define XDP_MAX_REPLY_GROWTH 192

// How many bytes of answers a reply can hold: its DNS message, with opt_len
// bytes of OPT record, stays within msg_size, and under XDP within the
// headroom.
static __always_inline __u32 answer_room(
    void* ctx,
    __u32 trans_off,
    __u32 dname_len,
    __u32 msg_size,
    __u32 opt_len) {
  const __u32 fixed_len =
      sizeof(struct header) + dname_len + sizeof(struct domain_info) + opt_len;
  __u32 room = msg_size - fixed_len;
#ifdef __XDP__
  const __u32 query_len = GET_PKT_LEN(ctx) - trans_off - sizeof(struct udphdr);
  const __u32 growth_room = query_len + XDP_MAX_REPLY_GROWTH - fixed_len;
  if (growth_room < room)
    room = growth_room;
#endif
  return room;
}

// The rrset of a lowercase name for a query type, or for every type.
static __always_inline struct dns_rrset* lookup_rrset(
    const __u64* name,
    __u16 qtype) {
  __u32 zero = 0;
  struct dns_rrset_key* key = bpf_map_lookup_elem(&dns_rrset_key_buf, &zero);
  if (!key)
    return NULL;
  for (int i = 0; i < MAX_SUPPORTED_FQDN_LEN / 8; i++)
    ((__u64*)key->name)[i] = name[i];
  key->type = qtype;
  key->padding = 0;
  struct dns_rrset* rrset = bpf_map_lookup_elem(&dns_rrsets, key);
  if (rrset)
    return rrset;
  key->type = DNS_RRSET_ANY_TYPE;
  return bpf_map_lookup_elem(&dns_rrsets, key);
}

// Copies the records of an rrset that fit in room bytes to the answers of the
// tail, and zeroes the 3 bytes after them, which the checksum may read. Returns
// the number of records in the upper 16 bits and their length in the lower
// ones. Its loops would multiply the states that the verifier walks if it were
// inlined, so it is a global function, which the verifier checks once.
__attribute__((noinline)) __u32 dns_put_rrset(
    struct dns_query_response_tail* tail,
    const struct dns_rrset* rrset,
    __u32 room) {
  if (!tail || !rrset)
    return 0;
  __u32 count = 0;
  __u32 len = 0;
  for (__u32 i = 0; i < MAX_RRSET_RRS && i < rrset->count; i++) {
    const __u32 end = rrset->ends[i];
    if (end > room || end > MAX_RRSET_LEN)
      break;
    count = i + 1;
    len = end;
  }
  __u8* answers = (__u8*)tail + sizeof(tail->info);
  for (__u32 i = 0; i < MAX_RRSET_LEN / 4; i++)
    ((__u32*)answers)[i] = ((const __u32*)rrset->data)[i];
  barrier_var(len); // keeps the check for the verifier
  if (len > MAX_RRSET_LEN)
    return 0;
  for (__u32 i = 0; i < 3; i++)
    answers[len + i] = 0;
  return count << 16 | len;
}

// The UDP size that an EDNS query advertises, from 512 to DNS_EDNS_UDP_SIZE: 0
// without an OPT record as its only other record, and -1 for an EDNS version
// other than 0.
static __always_inline int read_edns_udp_size(
    struct bpf_dynptr* dptr,
    struct dns_query_response_head* dns_head,
    __u32 opt_off) {
  struct dns_opt opt;
  if (dns_head->h.ancount || dns_head->h.nscount ||
      dns_head->h.arcount != bpf_htons(1) ||
      bpf_dynptr_read(&opt, sizeof(opt), dptr, opt_off, 0) || opt.name ||
      opt.type != bpf_htons(DNS_TYPE_OPT))
    return 0;
  if (opt.version)
    return -1;
  const __u16 size = bpf_ntohs(opt.udp_size);
  if (size < DNS_MAX_UDP_SIZE)
    return DNS_MAX_UDP_SIZE;
  return size < DNS_EDNS_UDP_SIZE ? size : DNS_EDNS_UDP_SIZE;
}

// Puts an OPT record at off in the tail, and zeroes the 3 bytes after it, which
// the checksum may read.
static __always_inline void put_opt(
    struct dns_query_response_tail* tail,
    __u32 off) {
  if (off > sizeof(*tail) - sizeof(tail->opt_room))
    return;
  __u8* opt = (__u8*)tail + off;
  __builtin_memset(opt, 0, sizeof(tail->opt_room));
  ((struct dns_opt*)opt)->type = bpf_htons(DNS_TYPE_OPT);
  ((struct dns_opt*)opt)->udp_size = bpf_htons(DNS_EDNS_UDP_SIZE);
}

static __always_inline void compute_udp_checksum(
    struct dns_query_response_head* dns_head,
    char* dns_name,
    __u32 dname_len,
    void* tail_ptr,
    __u32 dns_tail_size,
    void* addrs,
    __u32 addrs_len) {
  __s32 csum = 0;
  // Re-assert bound for the BPF verifier: it may lose track of dname_len's
  // upper bound through pointer stores/loads across inlined functions.
  __u32 aligned_dname_len = CSUM_ALIGN4(dname_len);
  if (aligned_dname_len > MAX_SUPPORTED_FQDN_LEN)
    return;
  CSUM_DIFF_ADD(&dns_head->udp, sizeof(dns_head->udp));
  CSUM_DIFF_ADD(&dns_head->h, sizeof(dns_head->h));
  CSUM_DIFF_ADD(dns_name, aligned_dname_len);
  // The tail starts right after the name, at an odd offset when dname_len is
  // odd; rotate its sum onto the 16-bit word boundary before adding it.
  // bpf_csum_diff() sums whole 32-bit words, at most 512 bytes of them; zero
  // bytes pad the tail to whole words.
  // The verifier's bound of the rounded length can exceed the tail.
  __u32 tail_words_len = (dns_tail_size + 3) & ~3U;
  barrier_var(tail_words_len);
  if (tail_words_len > sizeof(struct dns_query_response_tail))
    tail_words_len = sizeof(struct dns_query_response_tail);
  barrier_var(tail_words_len);
  __u32 tail_csum = 0;
  for (__u32 start = 0; start < sizeof(struct dns_query_response_tail);
       start += 512) {
    if (start >= tail_words_len)
      break;
    __u32 len = tail_words_len - start;
    // The verifier doesn't carry the comparison above over to len: bound it by
    // what is left of the tail, a constant in each iteration.
    barrier_var(len);
    if (len > sizeof(struct dns_query_response_tail) - start)
      len = sizeof(struct dns_query_response_tail) - start;
    if (len > 512)
      len = 512;
    tail_csum = bpf_csum_diff(
        NULL, 0, (__be32*)((__u8*)tail_ptr + start), len, tail_csum);
  }
  if (dname_len & 1)
    tail_csum = (tail_csum >> 8) | (tail_csum << 24);
  csum = csum_add(csum, tail_csum);
  CSUM_DIFF_ADD(addrs, addrs_len);
  __u32 dns_len = (__u32)bpf_htonl((__u32)bpf_ntohs(dns_head->udp.len));
  CSUM_DIFF_ADD(&dns_len, sizeof(__u32));
  __u32 proto_udp = (__u32)bpf_htonl(IPPROTO_UDP);
  CSUM_DIFF_ADD(&proto_udp, sizeof(proto_udp));
  __u16 check = csum_fold((__wsum)csum);
  // 0 means "no checksum", which IPv6 receivers drop; RFC 768 sends 0xffff.
  dns_head->udp.check = check ? check : 0xffff;
}

#ifdef __XDP__
// XDP guarantees headroom but not tailroom, so grow at the head and move the
// Ethernet and IP headers there; the caller rewrites everything after them.
static __always_inline int
xdp_adjust_len(struct xdp_md* ctx, __s32 diff_len, __u32 hdrs_len) {
  __u8 hdrs[sizeof(struct ethhdr) + sizeof(struct ipv6hdr)];
  if (diff_len <= 0)
    return bpf_xdp_adjust_tail(ctx, diff_len);
  if (hdrs_len > sizeof(hdrs))
    return -1;
  int err = bpf_xdp_load_bytes(ctx, 0, hdrs, hdrs_len);
  if (err)
    return err;
  err = bpf_xdp_adjust_head(ctx, -diff_len);
  if (err)
    return err;
  return bpf_xdp_store_bytes(ctx, 0, hdrs, hdrs_len);
}
#endif

// The caller has already rewritten the Ethernet and IP headers, so failures
// drop the packet rather than pass it on.
static __always_inline int write_response_packet(
    void* ctx,
    struct dns_query_response_head* dns_head,
    char* dns_name,
    __u32 dname_len,
    void* tail_ptr,
    __u32 dns_tail_size,
    __u32 trans_off) {
  __u32 new_skb_len = trans_off + sizeof(struct dns_query_response_head) +
      dname_len + dns_tail_size;
  __s32 adj = new_skb_len - GET_PKT_LEN(ctx);
  int err = ADJUST_PKT_LEN(ctx, adj, trans_off);
  if (err) {
    LOG_ERROR("bpf_skb_adjust_room err %d\n", err);
    return RESULT_DROP;
  }

  struct bpf_dynptr dptr;
  err = GET_PKT_DYNPTR(ctx, 0, &dptr);
  if (err) {
    LOG_ERROR("bpf_dynptr_from_skb err %d\n", err);
    return RESULT_DROP;
  }

  err = bpf_dynptr_write(
      &dptr, trans_off, dns_head, sizeof(*dns_head), DYNPTR_WRITE_FLAGS);
  if (err) {
    LOG_ERROR("bpf_dynptr_write dns_head err %d\n", err);
    return RESULT_DROP;
  }

  err = bpf_dynptr_write(
      &dptr,
      trans_off + sizeof(*dns_head),
      dns_name,
      dname_len,
      DYNPTR_WRITE_FLAGS);
  if (err) {
    LOG_ERROR("bpf_dynptr_write dns_name err %d\n", err);
    return RESULT_DROP;
  }

  err = bpf_dynptr_write(
      &dptr,
      trans_off + sizeof(*dns_head) + dname_len,
      tail_ptr,
      dns_tail_size,
      DYNPTR_WRITE_FLAGS);
  if (err) {
    LOG_ERROR("bpf_dynptr_write dns_tail err %d\n", err);
    return RESULT_DROP;
  }

  return RESULT_REPLY;
}

// l3_len is the IPv4 or IPv6 header length, a constant at each call site.
static __always_inline int process_packet(void* ctx, __u32 l3_len) {
  const __u32 trans_off = net_off + l3_len;
  void* data = (void*)(long)GET_DATA_PTR(ctx)->data;
  void* data_end = (void*)(long)GET_DATA_PTR(ctx)->data_end;
  struct dns_query_response_head dns_head;
  __u32 dns_tail_size = sizeof(struct domain_info);
  struct bpf_dynptr dptr;
  struct ethhdr* eth = data;
  struct ipv6hdr* ip6h = (struct ipv6hdr*)(eth + 1);
  struct iphdr* iph = (struct iphdr*)(eth + 1);
  struct udphdr* uh;

  if (eth + 1 > data_end)
    return RESULT_SKIP;
  // The reply to a broadcast or multicast frame would come from that address.
  if (eth->h_dest[0] & 1)
    return RESULT_SKIP;
  if (l3_len == sizeof(struct ipv6hdr)) {
    if (ip6h + 1 > data_end)
      return RESULT_SKIP;
    if (ip6h->nexthdr != IPPROTO_UDP)
      return RESULT_SKIP;
  } else {
    // Skip packets with IP options and fragments.
    if (iph + 1 > data_end)
      return RESULT_SKIP;
    if (iph->ihl != 5 || iph->protocol != IPPROTO_UDP ||
        iph->frag_off & bpf_htons(IPV4_FRAG_MASK))
      return RESULT_SKIP;
  }
  uh = data + trans_off;
  if (uh + 1 > data_end)
    return RESULT_SKIP;

  if (!is_dns_packet(uh))
    return RESULT_SKIP;
  if (answers_expired())
    return RESULT_SKIP;
  if (server_filtered_out(iph, ip6h, l3_len))
    return RESULT_SKIP;

  __u32 zero = 0;
  __u32 one = 1;
  __u64* name_buf = bpf_map_lookup_elem(&dns_name_buf, &zero);
  __u64* key = bpf_map_lookup_elem(&dns_name_buf, &one);
  struct dns_query_response_tail* tail =
      bpf_map_lookup_elem(&dns_tail_buf, &zero);
  if (!name_buf || !key || !tail)
    return RESULT_SKIP;
  __builtin_memset(name_buf, 0, MAX_SUPPORTED_FQDN_LEN);
  char* dns_name = (char*)name_buf;

  __u32 dname_len = 0;
  struct domain_info query_info;
  if (parse_dns_query(
          ctx, &dptr, dns_name, &dname_len, &dns_head, &query_info, trans_off))
    return RESULT_SKIP;
  // Re-assert bound for the BPF verifier after pointer store/load in
  // parse_dns_query(). Without this, the verifier loses the dname_len range
  // established inside parse_dns_query() and rejects dns_name accesses in
  // bpf_csum_diff and bpf_dynptr_write on 6.13+ kernels.
  if (dname_len >= MAX_SUPPORTED_FQDN_LEN || dname_len == 0)
    return RESULT_SKIP;

  // The reply repeats the name as asked.
  for (int i = 0; i < MAX_SUPPORTED_FQDN_LEN / 8; i++)
    key[i] = fold_case(name_buf[i]);
  struct dns_record* record = bpf_map_lookup_elem(&dns_map, key);
  if (!is_standard_query(&dns_head, &query_info))
    return RESULT_SKIP;
  const int edns_udp_size = read_edns_udp_size(
      &dptr,
      &dns_head,
      trans_off + sizeof(dns_head) + dname_len + sizeof(query_info));
  if (edns_udp_size < 0)
    return RESULT_SKIP;
  const __u32 opt_len = edns_udp_size ? sizeof(struct dns_opt) : 0;
  const __u32 msg_size = edns_udp_size ? edns_udp_size : DNS_MAX_UDP_SIZE;

  __u32 records_cnt = 0;
  __u16 rcode = 0;
  __u32 stats_key = DNS_QUERY_STATS_OTHER_KEY;
  const __u16 qtype = bpf_ntohs(query_info.type);
  const __u32 room = answer_room(ctx, trans_off, dname_len, msg_size, opt_len);
  tail->info = query_info;
  struct dns_rrset* rrset = NULL;
  if (record && qtype == DNS_QUERY_TYPE_A) {
    records_cnt = build_v4_answers(
        record, tail, room / sizeof(struct answer_v4), dns_head.h.trans_id);
    dns_tail_size += records_cnt * sizeof(struct answer_v4);
    stats_key = DNS_QUERY_STATS_V4_KEY;
  } else if (record && qtype == DNS_QUERY_TYPE_AAAA) {
    records_cnt = build_v6_answers(
        record, tail, room / sizeof(struct answer_v6), dns_head.h.trans_id);
    dns_tail_size += records_cnt * sizeof(struct answer_v6);
    stats_key = DNS_QUERY_STATS_V6_KEY;
  } else if ((rrset = lookup_rrset(key, qtype))) {
    const __u32 put = dns_put_rrset(tail, rrset, room);
    records_cnt = put >> 16;
    const __u32 rrset_len = put & 0xffff;
    if (records_cnt > MAX_RRSET_RRS || rrset_len > MAX_RRSET_LEN)
      return RESULT_SKIP;
    // If none fit, an empty answer would deny that the records exist.
    if (!records_cnt && rrset->count)
      return RESULT_SKIP;
    dns_tail_size += rrset_len;
  } else if (!in_zone((const __u8*)key, dname_len)) {
    return RESULT_SKIP;
  } else if (!record) {
    rcode = DNS_RCODE_NXDOMAIN;
    stats_key = DNS_QUERY_STATS_NXDOMAIN_KEY;
  }
  // The verifier loses the bound of the tail's size through the answers; the
  // OPT record, the checksum and the packet write rely on it. The barriers
  // keep the compiler from dropping the check or using a copy made before it.
  barrier_var(dns_tail_size);
  if (dns_tail_size > sizeof(*tail) - sizeof(tail->opt_room))
    return RESULT_SKIP;
  barrier_var(dns_tail_size);
  if (opt_len) {
    put_opt(tail, dns_tail_size);
    dns_tail_size += opt_len;
  }
  set_dns_head_fields(&dns_head, records_cnt, rcode, opt_len ? 1 : 0);

  __u32 new_payload_len = sizeof(dns_head) + dname_len + dns_tail_size;
  // bpf_skb_adjust_room() refuses to shrink a packet by more than 0xfff bytes.
  // Skip such queries in both modes, before any header is rewritten in place.
  if (GET_PKT_LEN(ctx) > trans_off + new_payload_len + 0xfff)
    return RESULT_SKIP;
  swap_mac(eth);
  if (l3_len == sizeof(struct ipv6hdr))
    swap_ipv6(ip6h, new_payload_len);
  else
    swap_ipv4(iph, new_payload_len);
  swap_udp(&dns_head.udp, new_payload_len);

  if (l3_len == sizeof(struct ipv6hdr))
    compute_udp_checksum(
        &dns_head,
        dns_name,
        dname_len,
        tail,
        dns_tail_size,
        &ip6h->saddr,
        2 * sizeof(ip6h->saddr));
  else
    compute_udp_checksum(
        &dns_head,
        dns_name,
        dname_len,
        tail,
        dns_tail_size,
        &iph->saddr,
        2 * sizeof(iph->saddr));

  int result = write_response_packet(
      ctx, &dns_head, dns_name, dname_len, tail, dns_tail_size, trans_off);

  if (result == RESULT_REPLY)
    update_stats(stats_key);

  return result;
}
