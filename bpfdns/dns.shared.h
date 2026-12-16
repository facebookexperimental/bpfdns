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
