/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include "../../adapters/oe/product-bridge-v5.h"
#include "../../adapters/oe/product-bridge-v9.h"
namespace kad14 {
// Driver defaults take effect only after the driver admits this invocation.
// The producer records a partition veto when the default is disabled.
constexpr bool performance_default_lto_auto = true;
constexpr bool performance_default_partition_one = true;

// Wire values are discrete; OTHER is an old, valid but ineligible sentinel.
inline bool valid_partition(uint32_t partition) noexcept {
  switch (partition) {
    case KAD_PARTITION_DEFAULT_V5: case KAD_PARTITION_ONE_V5:
    case KAD_PARTITION_BALANCED_V5: case KAD_PARTITION_NONE_V5:
    case KAD_PARTITION_OTHER_V5: case KAD_PARTITION_1TO1_V5:
    case KAD_PARTITION_MAX_V5: return true;
    default: return false;
  }
}
inline bool add_partition_one(bool selected_lto, uint32_t partition) noexcept {
  return selected_lto && performance_default_partition_one && partition == KAD_PARTITION_DEFAULT_V5;
}
inline bool keep_native_partition(uint32_t partition) noexcept {
  // Unknown spellings must never grant a later ONE.
  return !performance_default_partition_one
    || (partition != KAD_PARTITION_DEFAULT_V5 && partition != KAD_PARTITION_ONE_V5);
}

struct InvocationFacts {
  KadOeDriverRequestV5 original{};
  bool automatic_lto = false;
  uint32_t version=5, phase=KAD_COMPILE_V8;
  bool native_bolt_link=false;
  KadOeDriverRequestV8 native{};
  char march[128]{}, mcpu[128]{};
};
// Constraints and provenance, never caller-supplied platform authorization.
int read_invocation(int fd, InvocationFacts&) noexcept;
}
