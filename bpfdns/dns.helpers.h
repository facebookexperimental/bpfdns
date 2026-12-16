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
// Send the packet along the route to its new destination.
#define RESULT_FORWARD (TC_ACT_VALUE_MAX + 1)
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
#define DNS_TRUNCATED_FLAG (1 << 9)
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

// Whether a lowercase name ends with a lowercase suffix at a label boundary.
// Its loops would multiply the states that the verifier walks if it were
// inlined, so it is a global function, which the verifier checks once.
__attribute__((noinline)) int dns_name_under(
    const struct dns_name* name,
    __u32 name_len,
    const struct dns_name* suffix,
    __u32 suffix_len) {
  if (!name || !suffix || !suffix_len || suffix_len > name_len)
    return 0;
  const __u32 suffix_off = name_len - suffix_len;
  __u32 off = 0;
  for (int i = 0; i < MAX_LABELS && off < suffix_off; i++)
    off += name->bytes[off & (MAX_SUPPORTED_FQDN_LEN - 1)] + 1;
  if (off != suffix_off)
    return 0;
  for (__u32 i = 0; i < MAX_SUPPORTED_FQDN_LEN && i < suffix_len; i++) {
    if (name->bytes[(suffix_off + i) & (MAX_SUPPORTED_FQDN_LEN - 1)] !=
        suffix->bytes[i])
      return 0;
  }
  return 1;
}

// Whether a lowercase query name is under the zone of dns_config
static __always_inline bool in_zone(const __u8* name, __u32 name_len) {
  __u32 zero = 0;
  struct dns_config* config = bpf_map_lookup_elem(&dns_config, &zero);
  return config &&
      dns_name_under(
             (const struct dns_name*)name,
             name_len,
             (const struct dns_name*)config->zone,
             config->zone_len);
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

#ifdef __XDP__
static __always_inline bool redirect_configured(void) {
  return false;
}

static __always_inline int
dns_redirect_query(void* ctx, const void* n, __u32 nl, __u32 l3, __u16 id) {
  return RESULT_SKIP;
}
#else
static __always_inline bool redirect_configured(void) {
  __u32 zero = 0;
  struct dns_redirect_config* config =
      bpf_map_lookup_elem(&dns_redirect, &zero);
  return config && config->suffix_len;
}

// The source and destination addresses, IPv4 ones as IPv4-mapped IPv6
static __always_inline int
load_addrs(struct __sk_buff* ctx, bool v6, struct in6_addr addrs[2]) {
  if (v6) {
    const __u32 off = net_off + offsetof(struct ipv6hdr, saddr);
    return bpf_skb_load_bytes(ctx, off, addrs, 2 * sizeof(*addrs));
  }
  const __u32 off = net_off + offsetof(struct iphdr, saddr);
  addrs[0].s6_addr32[2] = addrs[1].s6_addr32[2] = bpf_htonl(0xffff);
  return bpf_skb_load_bytes(ctx, off, &addrs[0].s6_addr32[3], 4) ||
      bpf_skb_load_bytes(ctx, off + 4, &addrs[1].s6_addr32[3], 4);
}

static __always_inline bool same_addr(
    const struct in6_addr* a,
    const struct in6_addr* b) {
  return a->s6_addr32[0] == b->s6_addr32[0] &&
      a->s6_addr32[1] == b->s6_addr32[1] &&
      a->s6_addr32[2] == b->s6_addr32[2] && a->s6_addr32[3] == b->s6_addr32[3];
}

// The rewrites keep the checksums and skb->csum right for every ip_summed.
// MARK_MANGLED_0 keeps a UDP checksum of 0, which means none, at 0.
static __always_inline int rewrite_addr(
    struct __sk_buff* ctx,
    __u32 check_off,
    __u32 off,
    struct in6_addr* from,
    struct in6_addr* to,
    bool v6) {
  const __u64 flags = BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0;
  if (!v6) {
    const __u32 ip_check_off = net_off + offsetof(struct iphdr, check);
    const __be32 from4 = from->s6_addr32[3];
    const __be32 to4 = to->s6_addr32[3];
    return bpf_l3_csum_replace(ctx, ip_check_off, from4, to4, 4) ||
        bpf_l4_csum_replace(ctx, check_off, from4, to4, flags | 4) ||
        bpf_skb_store_bytes(ctx, off, &to4, 4, 0);
  }
  // Without BPF_F_IPV6, which older kernels reject, the update also takes the
  // address change out of skb->csum, and the store puts it back.
  const __s64 diff = bpf_csum_diff(from->s6_addr32, 16, to->s6_addr32, 16, 0);
  return diff < 0 || bpf_l4_csum_replace(ctx, check_off, 0, diff, flags) ||
      bpf_skb_store_bytes(ctx, off, to, 16, BPF_F_RECOMPUTE_CSUM);
}

static __always_inline int rewrite_port(
    struct __sk_buff* ctx,
    __u32 check_off,
    __u32 off,
    __be16 from,
    __be16 to,
    bool no_check) {
  const __u64 flags = BPF_F_INVALIDATE_HASH;
  if (no_check)
    return bpf_skb_store_bytes(ctx, off, &to, 2, flags | BPF_F_RECOMPUTE_CSUM);
  return bpf_l4_csum_replace(
             ctx, check_off, from, to, BPF_F_MARK_MANGLED_0 | 2) ||
      bpf_skb_store_bytes(ctx, off, &to, 2, flags);
}

// Sends a query for a lowercase name under the suffix of dns_redirect to the
// target of its address family, and records its server for the reply. A global
// function, so that the verifier checks it once.
__attribute__((noinline)) int dns_redirect_query(
    struct __sk_buff* ctx,
    const struct dns_name* name,
    __u32 name_len,
    __u32 l3_len,
    __u16 trans_id) {
  __u32 zero = 0;
  struct dns_redirect_config* config =
      bpf_map_lookup_elem(&dns_redirect, &zero);
  if (!config)
    return RESULT_SKIP;
  const bool v6 = l3_len == sizeof(struct ipv6hdr);
  const struct dns_redirect_target* target = &config->targets[v6];
  const __be16 port = target->port;
  const __u64 now = bpf_ktime_get_ns();
  if (!port || target->up != 1 ||
      (config->expires_ns && now > config->expires_ns))
    return RESULT_SKIP;
  const struct dns_name* suffix = (const struct dns_name*)config->suffix;
  if (!dns_name_under(name, name_len, suffix, config->suffix_len))
    return RESULT_SKIP;
  struct in6_addr to;
  __builtin_memcpy(&to, target->addr, sizeof(to));
  const bool reroute = config->reroute;

  const __u32 udp_off = net_off + l3_len;
  const __u32 check_off = udp_off + offsetof(struct udphdr, check);
  struct in6_addr addrs[2] = {}; // client, server
  struct udphdr udp;
  if (load_addrs(ctx, v6, addrs) ||
      bpf_skb_load_bytes(ctx, udp_off, &udp, sizeof(udp)))
    return RESULT_SKIP;
  // The target's own queries, and queries already sent to it
  if (same_addr(&addrs[0], &to) ||
      (port == bpf_htons(53) && same_addr(&addrs[1], &to)))
    return RESULT_SKIP;
  // So that no write below fails on a shared head
  if (bpf_skb_pull_data(ctx, udp_off + sizeof(udp)))
    return RESULT_SKIP;

  struct dns_redirect_key key = {
      .client_port = udp.source, .trans_id = trans_id};
  __builtin_memcpy(key.client, &addrs[0], sizeof(key.client));
  struct dns_redirect_flow* flow =
      bpf_map_lookup_elem(&dns_redirect_flows, &key);
  // Signed, as another CPU can refresh created_ns after now was read
  if (flow && (__s64)(now - flow->created_ns) < REDIRECT_FLOW_MAX_AGE_NS) {
    __builtin_memcpy(flow->server, &addrs[1], sizeof(flow->server));
    flow->created_ns = now;
    __sync_fetch_and_add(&flow->outstanding, 1);
  } else {
    struct dns_redirect_flow new_flow = {.created_ns = now, .outstanding = 1};
    __builtin_memcpy(new_flow.server, &addrs[1], sizeof(new_flow.server));
    if (bpf_map_update_elem(&dns_redirect_flows, &key, &new_flow, BPF_ANY))
      return RESULT_SKIP;
  }

  // Both IP headers end with the destination address.
  const __u32 daddr_off = udp_off - (v6 ? 16 : 4);
  const __u32 dport_off = udp_off + offsetof(struct udphdr, dest);
  if (rewrite_addr(ctx, check_off, daddr_off, &addrs[1], &to, v6) ||
      rewrite_port(ctx, check_off, dport_off, udp.dest, port, !udp.check))
    return RESULT_DROP;
  update_redirect_stats(DNS_REDIRECT_STATS_REDIRECTED_KEY);
  return reroute ? RESULT_FORWARD : TC_ACT_UNSPEC;
}

static __always_inline bool ipv6_ext_hdr(__u8 nexthdr) {
  return nexthdr == IPPROTO_HOPOPTS || nexthdr == IPPROTO_ROUTING ||
      nexthdr == IPPROTO_FRAGMENT || nexthdr == IPPROTO_DSTOPTS;
}

// Gives a reply from the target to a redirected query the address and port of
// the query's server back. Neither the lease nor up applies: the queries were
// redirected while they did.
static __always_inline int process_reply(struct __sk_buff* ctx, __u32 l3_len) {
  void* data = (void*)(long)ctx->data;
  void* data_end = (void*)(long)ctx->data_end;
  const bool v6 = l3_len == sizeof(struct ipv6hdr);
  struct iphdr* iph = data + net_off;
  struct ipv6hdr* ip6h = data + net_off;
  if (data + net_off + l3_len > data_end)
    return TC_ACT_UNSPEC;
  __u32 zero = 0;
  struct dns_redirect_config* config =
      bpf_map_lookup_elem(&dns_redirect, &zero);
  if (!config)
    return TC_ACT_UNSPEC;
  const struct dns_redirect_target* target = &config->targets[v6];
  const __be16 port = target->port;
  struct in6_addr addrs[2] = {}; // target, client
  if (v6) {
    addrs[0] = ip6h->saddr;
    addrs[1] = ip6h->daddr;
  } else {
    addrs[0].s6_addr32[2] = addrs[1].s6_addr32[2] = bpf_htonl(0xffff);
    addrs[0].s6_addr32[3] = iph->saddr;
    addrs[1].s6_addr32[3] = iph->daddr;
  }
  struct in6_addr from;
  __builtin_memcpy(&from, target->addr, sizeof(from));
  if (!port || !same_addr(&addrs[0], &from))
    return TC_ACT_UNSPEC;
  if (v6) {
    if (ip6h->nexthdr != IPPROTO_UDP) {
      if (ipv6_ext_hdr(ip6h->nexthdr))
        update_redirect_stats(DNS_REDIRECT_STATS_FRAGMENTED_KEY);
      return TC_ACT_UNSPEC;
    }
  } else if (iph->protocol != IPPROTO_UDP) {
    return TC_ACT_UNSPEC;
  } else if (iph->ihl != 5 || iph->frag_off & bpf_htons(IPV4_FRAG_MASK)) {
    update_redirect_stats(DNS_REDIRECT_STATS_FRAGMENTED_KEY);
    return TC_ACT_UNSPEC;
  }

  // Header-split NICs leave the DNS header out of the linear data.
  const __u32 udp_off = net_off + l3_len;
  struct {
    struct udphdr udp;
    __be16 trans_id;
    __be16 flags;
  } head;
  if (bpf_skb_load_bytes(ctx, udp_off, &head, sizeof(head)) ||
      head.udp.source != port || !(head.flags & bpf_htons(DNS_RESPONSE_FLAG)))
    return TC_ACT_UNSPEC;
  if (bpf_skb_pull_data(ctx, udp_off + sizeof(head.udp)))
    return TC_ACT_UNSPEC;

  struct dns_redirect_key key = {
      .client_port = head.udp.dest, .trans_id = head.trans_id};
  __builtin_memcpy(key.client, &addrs[1], sizeof(key.client));
  struct dns_redirect_flow* flow =
      bpf_map_lookup_elem(&dns_redirect_flows, &key);
  if (!flow ||
      (__s64)(bpf_ktime_get_ns() - flow->created_ns) >=
          REDIRECT_FLOW_MAX_AGE_NS) {
    if (flow)
      bpf_map_delete_elem(&dns_redirect_flows, &key);
    update_redirect_stats(DNS_REDIRECT_STATS_UNMATCHED_KEY);
    return TC_ACT_UNSPEC;
  }
  struct in6_addr server;
  __builtin_memcpy(&server, flow->server, sizeof(server));
  if (__sync_fetch_and_sub(&flow->outstanding, 1) <= 1)
    bpf_map_delete_elem(&dns_redirect_flows, &key);

  const __u32 check_off = udp_off + offsetof(struct udphdr, check);
  // Both IP headers end with the source and destination addresses.
  const __u32 saddr_off = udp_off - (v6 ? 32 : 8);
  const __u32 sport_off = udp_off + offsetof(struct udphdr, source);
  if (rewrite_addr(ctx, check_off, saddr_off, &addrs[0], &server, v6) ||
      rewrite_port(
          ctx, check_off, sport_off, port, bpf_htons(53), !head.udp.check))
    return TC_ACT_SHOT;
  update_redirect_stats(DNS_REDIRECT_STATS_RESTORED_KEY);
  if (head.flags & bpf_htons(DNS_TRUNCATED_FLAG))
    update_redirect_stats(DNS_REDIRECT_STATS_TRUNCATED_KEY);
  return TC_ACT_UNSPEC;
}
#endif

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
  // Queries are redirected even while the names are stale.
  const bool answering = !answers_expired();
  if (!answering && !redirect_configured())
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
  const struct dns_name* name = (const struct dns_name*)key;
  const __u16 trans_id = dns_head.h.trans_id;
  if (!answering || (record && record->flags & DNS_RECORD_PASS))
    return dns_redirect_query(ctx, name, dname_len, l3_len, trans_id);
  const int edns_udp_size = read_edns_udp_size(
      &dptr,
      &dns_head,
      trans_off + sizeof(dns_head) + dname_len + sizeof(query_info));
  if (edns_udp_size < 0)
    return dns_redirect_query(ctx, name, dname_len, l3_len, trans_id);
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
      return dns_redirect_query(ctx, name, dname_len, l3_len, trans_id);
    dns_tail_size += rrset_len;
  } else if (!in_zone((const __u8*)key, dname_len)) {
    return dns_redirect_query(ctx, name, dname_len, l3_len, trans_id);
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
