/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This software may be used and distributed according to the terms of the
 * GNU General Public License version 2.
 */

#include <stdbool.h>
#include <stddef.h>

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/types.h>
#include <linux/udp.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define __XDP__

#include "bpfdns/dns.csum.h"
#include "bpfdns/dns.helpers.h"

SEC("xdp")
int dns_xdp(struct xdp_md* ctx) {
  void* data_end = (void*)(long)ctx->data_end;
  void* data = (void*)(long)ctx->data;
  struct ethhdr* eth = data;
  __u32 eth_proto;
  if (eth + 1 > data_end)
    return XDP_DROP;
  eth_proto = eth->h_proto;
  if (eth_proto == bpf_htons(ETH_P_IPV6))
    return process_packet(ctx, sizeof(struct ipv6hdr));
  if (eth_proto == bpf_htons(ETH_P_IP))
    return process_packet(ctx, sizeof(struct iphdr));
  return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
