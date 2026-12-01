/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef KAD_OE_PRODUCT_BRIDGE_V10_H
#define KAD_OE_PRODUCT_BRIDGE_V10_H
#include "product-bridge-v9.h"
#ifdef __cplusplus
extern "C" {
#endif
/* Native option facts only. The Core owns values and platform/scene selection.
 * Older interfaces cannot grant these actions because they cannot report the
 * decoded option origins or function constraints. */
enum KadOeOptionV10 {
 KAD_ALIGN_FUNCTIONS_V10, KAD_FUNCTION_SECTIONS_V10, KAD_DATA_SECTIONS_V10,
 KAD_EARLY_INLINING_V10, KAD_MAX_INLINE_AUTO_V10, KAD_INLINE_UNIT_GROWTH_V10,
 KAD_PRESERVE_VECT_IDIOMS_V10, KAD_LIM_AFTER_JAM_V10,
 KAD_LOOP_INVARIANT_SPLIT_V10, KAD_IPA_ARRAY_LOAD_INLINE_V10, KAD_OPTIONS_V10
};
enum KadOeActionV10 {
 KAD_ALIGN_FUNCTIONS_ACTION_V10 = 1u << 3,
 KAD_FUNCTION_SECTIONS_ACTION_V10 = 1u << 4,
 KAD_DATA_SECTIONS_ACTION_V10 = 1u << 5,
 KAD_EARLY_INLINING_ACTION_V10 = 1u << 6,
 KAD_MAX_INLINE_AUTO_ACTION_V10 = 1u << 7,
 KAD_INLINE_UNIT_GROWTH_ACTION_V10 = 1u << 9,
 KAD_PRESERVE_VECT_IDIOMS_ACTION_V10 = 1u << 10,
 KAD_LIM_AFTER_JAM_ACTION_V10 = 1u << 11,
 KAD_LOOP_INVARIANT_SPLIT_ACTION_V10 = 1u << 12,
 KAD_IPA_ARRAY_LOAD_INLINE_ACTION_V10 = 1u << 13,
 KAD_LIST2_ACTIONS_V10 = 0x3ef8u
};
typedef struct KadOeFrontendRequestV10 {
 uint32_t size, abi_version;
 KadOeFrontendRequestV8 original;
 KadOeNativeOptionV8 options[KAD_OPTIONS_V10];
} KadOeFrontendRequestV10;
typedef KadOeFrontendResponseV6 KadOeFrontendResponseV10;
typedef int32_t (*KadOeFrontendV10)(const KadOeFrontendRequestV10*, KadOeFrontendResponseV10*);
int32_t kad_oe_frontend_v10(const KadOeFrontendRequestV10*, KadOeFrontendResponseV10*);

typedef struct KadOeFunctionRequestV10 {
 uint32_t size, abi_version, optimization, size_mode;
 KadOeNativeOptionV8 options[KAD_OPTIONS_V10];
} KadOeFunctionRequestV10;
typedef KadOeFunctionResponseV6 KadOeFunctionResponseV10;
typedef int32_t (*KadOeFunctionV10)(const KadOeFunctionRequestV10*, KadOeFunctionResponseV10*);
int32_t kad_oe_function_v10(const KadOeFunctionRequestV10*, KadOeFunctionResponseV10*);

/* Read V4 and V6 records using the actions recorded by the producer.
 * The V10 entry also accepts the additional V10 action IDs. */
typedef KadOeLtoRequestV4 KadOeLtoRequestV10;
typedef KadOeLtoResponseV4 KadOeLtoResponseV10;
typedef int32_t (*KadOeLtoV10)(const KadOeLtoRequestV10*, KadOeLtoResponseV10*);
int32_t kad_oe_lto_v10(const KadOeLtoRequestV10*, KadOeLtoResponseV10*);
#ifdef __cplusplus
}
#endif
#endif
