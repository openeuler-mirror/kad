/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include "../../adapters/oe/product-bridge-v11.h"
#include <cstdint>

namespace kad14 {
struct NativePerformanceSetting {
  uint32_t action;
  int32_t value;
  bool enabled;
};

// Native facts and returned values use the stable V11 option index.
// Each entry gives the action ID, option value and enabled state.
constexpr NativePerformanceSetting performance_settings[] = {
  {KAD_ALIGN_FUNCTIONS_ACTION_V10, 32, true},
  {KAD_FUNCTION_SECTIONS_ACTION_V10, 1, true},
  {KAD_DATA_SECTIONS_ACTION_V10, 1, true},
  {KAD_EARLY_INLINING_ACTION_V10, 96, true},
  {KAD_MAX_INLINE_AUTO_ACTION_V10, 96, true},
  {KAD_INLINE_UNIT_GROWTH_ACTION_V10, 128, true},
  {KAD_PRESERVE_VECT_IDIOMS_ACTION_V10, 1, true},
  {KAD_LIM_AFTER_JAM_ACTION_V10, 1, true},
  {KAD_LOOP_INVARIANT_SPLIT_ACTION_V10, 1, true},
  {KAD_IPA_ARRAY_LOAD_INLINE_ACTION_V10, 1, true},
  {KAD_COMPONENT_TYPE_FLOW_ACTION_V11, 1, true},
  {KAD_UNSAFE_DYNAMIC_CAST_CACHE_ACTION_V11, 1, true},
  {KAD_INLINE_MEMCMP_ACTION_V11, 1, true},
  {KAD_CONSTANT_BYTE_RANGE_ACTION_V11, 1, true},
  {KAD_IMMUTABLE_LOOP_SPECIALIZATION_ACTION_V11, 1, true},
  {KAD_IPA_VALUE_SPECIALIZATION_ACTION_V11, 1, true},
  {KAD_STATIC_BYTE_CFG_ACTION_V11, 1, true},
  {KAD_BITSET_STORE_COALESCING_ACTION_V11, 1, true},
  {KAD_PHIPROP_DISJOINT_STORES_ACTION_V11, 1, true},
  {KAD_BIT_SCAN_LOOP_IDIOM_ACTION_V11, 1, true},
  {KAD_MUL_WIDEN128_ACTION_V11, 1, true},
  {KAD_DEBRUIJN_CLZ_ACTION_V11, 1, true},
  {KAD_REPLACEMENT_INDEX_PREFETCH_ACTION_V11, 1, true},
};
constexpr unsigned performance_option_count = sizeof(performance_settings) / sizeof(performance_settings[0]);
constexpr unsigned performance_v10_option_count = KAD_OPTIONS_V10;
static_assert(performance_option_count == KAD_OPTIONS_V11);

constexpr uint32_t available_performance_actions(unsigned count) noexcept {
  uint32_t actions = 0;
  for (unsigned i = 0; i < count && i < performance_option_count; ++i)
    actions |= performance_settings[i].action;
  return actions;
}
constexpr uint32_t list2_v10_actions = available_performance_actions(KAD_OPTIONS_V10);
constexpr uint32_t list2_actions = available_performance_actions(KAD_OPTIONS_V11);
static_assert(list2_v10_actions == KAD_LIST2_ACTIONS_V10 && list2_actions == KAD_LIST2_ACTIONS_V11);

constexpr uint32_t release_performance_actions = [] {
  uint32_t actions = 0;
  for (const auto& setting : performance_settings)
    if (setting.enabled) actions |= setting.action;
  return actions;
}();
}
