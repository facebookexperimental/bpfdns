/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This software may be used and distributed according to the terms of the
 * GNU General Public License version 2.
 */

#pragma once

#include <linux/udp.h>

#include "bpfdns/dns.shared.h"

#define DNS_QUERY_TYPE_A 1
#define DNS_QUERY_TYPE_AAAA 28
#define DNS_CLASS_IN 1
#define DNS_RCODE_NXDOMAIN 3

// IPv4 More Fragments flag and fragment offset
#define IPV4_FRAG_MASK 0x3fff

#define DNS_QUERY_STATS_V4_KEY 0
#define DNS_QUERY_STATS_V6_KEY 1
#define DNS_QUERY_STATS_NXDOMAIN_KEY 2
#define DNS_QUERY_STATS_OTHER_KEY 3

#define DNS_REDIRECT_STATS_REDIRECTED_KEY 0
#define DNS_REDIRECT_STATS_RESTORED_KEY 1
#define DNS_REDIRECT_STATS_UNMATCHED_KEY 2
#define DNS_REDIRECT_STATS_TRUNCATED_KEY 3
#define DNS_REDIRECT_STATS_FRAGMENTED_KEY 4

// Replies restore the server of a redirected query for this long after it.
#define REDIRECT_FLOW_MAX_AGE_NS (10 * 1000000000LL)

struct header {
  __u16 trans_id;
  __u16 flags;
  __u16 qdcount;
  __u16 ancount;
  __u16 nscount;
  __u16 arcount;
} __attribute__((packed));

struct domain_info {
  __u16 type;
  __u16 class;
} __attribute__((packed));

struct answer_v4 {
  __u16 pointer;
  __u16 type;
  __u16 class;
  __u32 ttl;
  __u16 datalen;
  __u32 address;
} __attribute__((packed));

struct answer_v6 {
  __u16 pointer;
  __u16 type;
  __u16 class;
  __u32 ttl;
  __u16 datalen;
  __u32 address[4];
} __attribute__((packed));

struct dns_query_response_head {
  struct udphdr udp;
  struct header h;
} __attribute__((packed));

// The question and answers of a reply
struct dns_query_response_tail {
  struct domain_info info;
  union {
    struct answer_v4 v4[MAX_RECORDS];
    struct answer_v6 v6[MAX_RECORDS];
    __u8 rrset[MAX_RRSET_LEN];
  } ans;
  // Room for an OPT record after the last answer, and up to 3 zero bytes that
  // pad the checksummed tail to whole 32-bit words
  __u8 opt_room[14];
} __attribute__((packed));

// The most that a DNS message over UDP may hold without EDNS
#define DNS_MAX_UDP_SIZE 512

// An EDNS OPT record (RFC 6891) without options
#define DNS_TYPE_OPT 41
struct dns_opt {
  __u8 name; // the root
  __u16 type;
  __u16 udp_size;
  __u8 extended_rcode;
  __u8 version;
  __u16 flags;
  __u16 rdlen;
} __attribute__((packed));

// The most that replies hold with EDNS, which avoids IP fragmentation
#define DNS_EDNS_UDP_SIZE 1232

static const __u32 net_off = sizeof(struct ethhdr);
