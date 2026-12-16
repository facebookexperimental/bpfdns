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
struct dns_record {
  __u32 a_count;
  __u32 aaaa_count;
  __u32 a_records[MAX_RECORDS]; // IPv4 addresses as uint32_t
  __u8 aaaa_records[MAX_RECORDS][16]; // IPv6 addresses as 16-byte arrays
  __u32 ttl; // TTL of the answers in seconds
};

#define MAX_DNS_SERVERS 16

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
