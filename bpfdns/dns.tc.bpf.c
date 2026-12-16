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
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define __TC__

#include "bpfdns/dns.csum.h"
#include "bpfdns/dns.helpers.h"

SEC("tcx/egress")
int tcx_dns(struct __sk_buff* ctx) {
  void* data_end = (void*)(long)ctx->data_end;
  void* data = (void*)(long)ctx->data;
  struct ethhdr* eth = data;
  __u32 eth_proto;
  if (eth + 1 > data_end)
    return RESULT_DROP;
  eth_proto = eth->h_proto;
  int res;
  if (eth_proto == bpf_htons(ETH_P_IPV6))
    res = process_packet(ctx, sizeof(struct ipv6hdr));
  else if (eth_proto == bpf_htons(ETH_P_IP))
    res = process_packet(ctx, sizeof(struct iphdr));
  else
    return RESULT_SKIP;
  if (res == TC_ACT_REDIRECT)
    return bpf_redirect(ctx->ifindex, BPF_F_INGRESS);
  if (res == RESULT_FORWARD)
    return bpf_redirect_neigh(ctx->ifindex, NULL, 0, 0);
  return res;
}

SEC("tcx/ingress")
int tcx_dns_reply(struct __sk_buff* ctx) {
  void* data_end = (void*)(long)ctx->data_end;
  struct ethhdr* eth = (void*)(long)ctx->data;
  if (eth + 1 > data_end)
    return TC_ACT_UNSPEC;
  if (eth->h_proto == bpf_htons(ETH_P_IPV6))
    return process_reply(ctx, sizeof(struct ipv6hdr));
  if (eth->h_proto == bpf_htons(ETH_P_IP))
    return process_reply(ctx, sizeof(struct iphdr));
  return TC_ACT_UNSPEC;
}

char _license[] SEC("license") = "GPL";
