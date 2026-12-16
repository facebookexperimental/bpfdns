/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This software may be used and distributed according to the terms of the
 * GNU General Public License version 2.
 */

#pragma once

#include <linux/in6.h>

#include "bpfdns/dns.types.h"

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 10000);
  __type(key, char[MAX_SUPPORTED_FQDN_LEN]);
  __type(value, struct dns_record);
} dns_map SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, __u64);
  __uint(max_entries, 4);
} dns_stats SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __type(key, __u32);
  __type(value, struct dns_config);
  __uint(max_entries, 1);
} dns_config SEC(".maps");

// Destinations of the queries to answer while dns_config.filter_servers is set,
// IPv4 addresses as IPv4-mapped IPv6 (::ffff:a.b.c.d)
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_DNS_SERVERS);
  __type(key, struct in6_addr);
  __type(value, __u8);
} dns_servers SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_RRSETS);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, struct dns_rrset_key);
  __type(value, struct dns_rrset);
} dns_rrsets SEC(".maps");

// The key of an rrset lookup
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, struct dns_rrset_key);
  __uint(max_entries, 1);
} dns_rrset_key_buf SEC(".maps");

// The query name as asked (0) and in lowercase (1), which don't fit on the BPF
// stack
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, __u64[MAX_SUPPORTED_FQDN_LEN / 8]);
  __uint(max_entries, 2);
} dns_name_buf SEC(".maps");

// The tail of the reply, which doesn't fit on the BPF stack either
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, struct dns_query_response_tail);
  __uint(max_entries, 1);
} dns_tail_buf SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __type(key, __u32);
  __type(value, struct dns_redirect_config);
  __uint(max_entries, 1);
} dns_redirect SEC(".maps");

// Queries and their replies run on different CPUs, so all share one LRU list.
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, MAX_REDIRECT_FLOWS);
  __type(key, struct dns_redirect_key);
  __type(value, struct dns_redirect_flow);
} dns_redirect_flows SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, __u64);
  __uint(max_entries, 5);
} dns_redirect_stats SEC(".maps");

static __always_inline void update_stats(__u32 stats_key) {
  __u64* stats_value = bpf_map_lookup_elem(&dns_stats, &stats_key);
  if (stats_value) {
    __sync_fetch_and_add(stats_value, 1);
  }
}

static __always_inline void update_redirect_stats(__u32 stats_key) {
  __u64* stats_value = bpf_map_lookup_elem(&dns_redirect_stats, &stats_key);
  if (stats_value) {
    __sync_fetch_and_add(stats_value, 1);
  }
}
