/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This software may be used and distributed according to the terms of the
 * GNU General Public License version 2.
 */

#pragma once

#include <linux/types.h>

// Name map key size: a DNS name is at most 255 bytes in wire format, and the
// checksum reads the name in 4-byte words.
#define MAX_SUPPORTED_FQDN_LEN 256

#define MAX_RECORDS 32
// Queries of any type for the name pass unanswered, even in the zone.
#define DNS_RECORD_PASS 1
struct dns_record {
  __u32 a_count;
  __u32 aaaa_count;
  __u32 a_records[MAX_RECORDS]; // IPv4 addresses as uint32_t
  __u8 aaaa_records[MAX_RECORDS][16]; // IPv6 addresses as 16-byte arrays
  __u32 ttl; // TTL of the answers in seconds
  __u32 flags; // DNS_RECORD_PASS or 0
};

#define MAX_DNS_SERVERS 16

// Answers other than addresses, which the loader encodes: an rrset of a name
// holds its records of one type, or of every type without an rrset of its own
// (a CNAME), as a DNS message's answer section in which the owner names point
// to the question's name at offset 12.
#define MAX_RRSETS 4096
#define MAX_RRSET_RRS 32
#define MAX_RRSET_LEN 1024
#define DNS_RRSET_ANY_TYPE 0

struct dns_rrset_key {
  __u8 name[MAX_SUPPORTED_FQDN_LEN]; // in lowercase wire format, zero-padded
  __u16 type; // in host byte order
  __u16 padding;
};

struct dns_rrset {
  __u32 count; // records
  __u16 ends[MAX_RRSET_RRS]; // offsets in data after each record
  __u8 data[MAX_RRSET_LEN];
};

struct dns_config {
  // CLOCK_MONOTONIC time after which queries pass unanswered; 0 never expires
  __u64 expires_ns;
  // Non-zero to answer only queries sent to an address in dns_servers
  __u32 filter_servers;
  // Length of zone, 0 for none
  __u32 zone_len;
  // A name, in lowercase wire format, under which every name is in dns_map:
  // queries for other names under it get NXDOMAIN
  __u8 zone[MAX_SUPPORTED_FQDN_LEN];
};

// Queries for names under suffix that bpfdns doesn't answer go to the target of
// their address family instead of their server.
#define MAX_REDIRECT_FLOWS 65536

struct dns_redirect_target {
  __u8 addr[16]; // IPv4 as IPv4-mapped IPv6 (::ffff:a.b.c.d)
  __be16 port; // 0 for no target
  __u8 up; // 0 while the target is down
  __u8 padding[5];
};

struct dns_redirect_config {
  // CLOCK_MONOTONIC time after which queries are no longer redirected; 0 never
  // expires
  __u64 expires_ns;
  // Length of suffix, 0 for no redirect
  __u32 suffix_len;
  // Non-zero to send redirected queries along the route to the target
  __u32 reroute;
  __u8 suffix[MAX_SUPPORTED_FQDN_LEN]; // in lowercase wire format, zero-padded
  struct dns_redirect_target targets[2]; // IPv4, IPv6
};

// A redirected query, IPv4 addresses as IPv4-mapped IPv6
struct dns_redirect_key {
  __u8 client[16];
  __be16 client_port;
  __be16 trans_id;
};

struct dns_redirect_flow {
  __u8 server[16]; // the query's destination, on port 53
  __u64 created_ns; // CLOCK_MONOTONIC time of the last query
  __u32 outstanding; // queries without a reply
  __u32 padding;
};
