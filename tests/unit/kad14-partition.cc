/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "../../src/kad14/context.h"
#include <cassert>
#include <cstddef>
#include <cstdio>
#include <initializer_list>
static_assert(KAD_PARTITION_DEFAULT_V5 == 0 && KAD_PARTITION_ONE_V5 == 1
  && KAD_PARTITION_BALANCED_V5 == 2 && KAD_PARTITION_NONE_V5 == 3
  && KAD_PARTITION_OTHER_V5 == 4, "preserve old wire values");
static_assert(KAD_PARTITION_1TO1_V5 == 5 && KAD_PARTITION_MAX_V5 == 6,
  "append legal partitions");
static_assert(sizeof(KadOeDriverRequestV5) == 88
  && offsetof(KadOeDriverRequestV5, partition) == 72,
  "preserve sealed invocation request layout");
int main() {
  for (uint32_t p : {0u,1u,2u,3u,4u,5u,6u})
    assert(kad14::valid_partition(p));
  for (uint32_t p : {7u,255u,0xffffffffu})
    assert(!kad14::valid_partition(p));
  assert(!kad14::keep_native_partition(KAD_PARTITION_DEFAULT_V5));
  assert(!kad14::keep_native_partition(KAD_PARTITION_ONE_V5));
  for (uint32_t p : {2u,3u,4u,5u,6u,7u,0xffffffffu})
    assert(kad14::keep_native_partition(p));
  std::puts("PASS: old ABI layout/values, legal partitions and conservative ONE veto");
}
