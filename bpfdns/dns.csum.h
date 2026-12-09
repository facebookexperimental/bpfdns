/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This software may be used and distributed according to the terms of the
 * GNU General Public License version 2.
 */

#pragma once

#include "bpfdns/dns.types.h"

#define CSUM_ALIGN4(x) (((x) + 3) & ~3)

#define CSUM_DIFF_ADD(val, val_len) \
  csum = bpf_csum_diff(NULL, 0, (__be32*)val, val_len, csum);

static inline __u16 csum_fold(__u32 csum) {
  csum = (csum & 0xffff) + (csum >> 16);
  csum = (csum & 0xffff) + (csum >> 16);
  return (__u16)~csum;
}

static inline __u32 csum_add(__u32 csum, __u32 add) {
  __u32 carry;
  csum += add;
  carry = (csum < add);
  csum += carry;
  return csum;
}
