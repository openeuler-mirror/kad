/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef KAD_OE_PRODUCT_BRIDGE_V11_H
#define KAD_OE_PRODUCT_BRIDGE_V11_H
#include "product-bridge-v10.h"
#ifdef __cplusplus
extern "C" {
#endif
/* The new indices follow the ten V10 options. All existing option indices
 * and action IDs retain their values. */
enum KadOeOptionV11 {
 KAD_ALIGN_FUNCTIONS_V11 = KAD_ALIGN_FUNCTIONS_V10,
 KAD_FUNCTION_SECTIONS_V11 = KAD_FUNCTION_SECTIONS_V10,
 KAD_DATA_SECTIONS_V11 = KAD_DATA_SECTIONS_V10,
 KAD_EARLY_INLINING_V11 = KAD_EARLY_INLINING_V10,
 KAD_MAX_INLINE_AUTO_V11 = KAD_MAX_INLINE_AUTO_V10,
 KAD_INLINE_UNIT_GROWTH_V11 = KAD_INLINE_UNIT_GROWTH_V10,
 KAD_PRESERVE_VECT_IDIOMS_V11 = KAD_PRESERVE_VECT_IDIOMS_V10,
 KAD_LIM_AFTER_JAM_V11 = KAD_LIM_AFTER_JAM_V10,
 KAD_LOOP_INVARIANT_SPLIT_V11 = KAD_LOOP_INVARIANT_SPLIT_V10,
 KAD_IPA_ARRAY_LOAD_INLINE_V11 = KAD_IPA_ARRAY_LOAD_INLINE_V10,
 KAD_COMPONENT_TYPE_FLOW_V11 = 10,
 KAD_UNSAFE_DYNAMIC_CAST_CACHE_V11,
 KAD_INLINE_MEMCMP_V11,
 KAD_CONSTANT_BYTE_RANGE_V11,
 KAD_IMMUTABLE_LOOP_SPECIALIZATION_V11,
 KAD_IPA_VALUE_SPECIALIZATION_V11,
 KAD_STATIC_BYTE_CFG_V11,
 KAD_BITSET_STORE_COALESCING_V11,
 KAD_PHIPROP_DISJOINT_STORES_V11,
 KAD_BIT_SCAN_LOOP_IDIOM_V11,
 KAD_MUL_WIDEN128_V11,
 KAD_DEBRUIJN_CLZ_V11,
 KAD_REPLACEMENT_INDEX_PREFETCH_V11,
 KAD_OPTIONS_V11
};
enum KadOeActionV11 {
 KAD_COMPONENT_TYPE_FLOW_ACTION_V11 = 1u << 14,
 KAD_UNSAFE_DYNAMIC_CAST_CACHE_ACTION_V11 = 1u << 15,
 /* Bits 16 (automatic LTO), 17 (legacy automatic BOLT) and 8 (GNU G1)
  * are intentionally reserved and must not acquire new algorithm meanings. */
 KAD_INLINE_MEMCMP_ACTION_V11 = 1u << 18,
 KAD_CONSTANT_BYTE_RANGE_ACTION_V11 = 1u << 19,
 KAD_IMMUTABLE_LOOP_SPECIALIZATION_ACTION_V11 = 1u << 20,
 KAD_IPA_VALUE_SPECIALIZATION_ACTION_V11 = 1u << 21,
 KAD_STATIC_BYTE_CFG_ACTION_V11 = 1u << 22,
 KAD_BITSET_STORE_COALESCING_ACTION_V11 = 1u << 23,
 KAD_PHIPROP_DISJOINT_STORES_ACTION_V11 = 1u << 24,
 KAD_BIT_SCAN_LOOP_IDIOM_ACTION_V11 = 1u << 25,
 KAD_MUL_WIDEN128_ACTION_V11 = 1u << 26,
 KAD_DEBRUIJN_CLZ_ACTION_V11 = 1u << 27,
 KAD_REPLACEMENT_INDEX_PREFETCH_ACTION_V11 = 1u << 28,
 KAD_LIST2_ACTIONS_V11 = 0x1ffcfef8u
};
typedef struct KadOeFrontendRequestV11 {
 uint32_t size, abi_version;
 KadOeFrontendRequestV8 original;
 KadOeNativeOptionV8 options[KAD_OPTIONS_V11];
} KadOeFrontendRequestV11;
typedef KadOeFrontendResponseV6 KadOeFrontendResponseV11;
typedef int32_t (*KadOeFrontendV11)(const KadOeFrontendRequestV11*, KadOeFrontendResponseV11*);
int32_t kad_oe_frontend_v11(const KadOeFrontendRequestV11*, KadOeFrontendResponseV11*);
typedef struct KadOeFunctionRequestV11 {
 uint32_t size, abi_version, optimization, size_mode;
 KadOeNativeOptionV8 options[KAD_OPTIONS_V11];
} KadOeFunctionRequestV11;
typedef KadOeFunctionResponseV6 KadOeFunctionResponseV11;
typedef int32_t (*KadOeFunctionV11)(const KadOeFunctionRequestV11*, KadOeFunctionResponseV11*);
int32_t kad_oe_function_v11(const KadOeFunctionRequestV11*, KadOeFunctionResponseV11*);
typedef KadOeLtoRequestV4 KadOeLtoRequestV11;
typedef KadOeLtoResponseV4 KadOeLtoResponseV11;
typedef int32_t (*KadOeLtoV11)(const KadOeLtoRequestV11*, KadOeLtoResponseV11*);
int32_t kad_oe_lto_v11(const KadOeLtoRequestV11*, KadOeLtoResponseV11*);
#ifdef __cplusplus
}
#endif
#endif
