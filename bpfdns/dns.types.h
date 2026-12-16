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

struct dns_query_response_tail_v6 {
  struct domain_info info;
  struct answer_v6 ans[MAX_RECORDS];
  __u32 padding; // we can use it to align csum to 4 bytes
} __attribute__((packed));

struct dns_query_response_tail_v4 {
  struct domain_info info;
  struct answer_v4 ans[MAX_RECORDS];
  __u32 padding; // we can use it to align csum to 4 bytes
} __attribute__((packed));

static const __u32 net_off = sizeof(struct ethhdr);
