/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef KAD_OE_PRODUCT_BRIDGE_V4_H
#define KAD_OE_PRODUCT_BRIDGE_V4_H
#include "product-bridge-v3.h"
#ifdef __cplusplus
extern "C" {
#endif
/* LTO source records. Validate the input before applying its actions.
 * Input strings are borrowed for one call. Returned strings and guard
 * remain valid while the component is loaded. */
enum KadOeLtoRestrictionV4 {
 KAD_OE_LTO_NO_COMPARISONS_V4 = 1u,
 /* A non-ONE producer request, or an entry without its original driver
  * context, vetoes KAD's later default ONE. This does not restore an enum
  * from an object or override an explicit final-link partition option. */
 KAD_OE_LTO_KEEP_NATIVE_PARTITION_V4 = 2u,
 KAD_OE_LTO_NO_GIMPLE_IFCVT_V4 = 4u
};
typedef struct KadOeLtoOriginV4 {
 const char *tcid, *combination, *recipe;
 uint32_t scenarios, prepare, generate, use, actions, restrictions, main_obligation;
} KadOeLtoOriginV4;
enum KadOeLtoOperationV4 { KAD_OE_LTO_PRODUCE_V4, KAD_OE_LTO_CONSUME_V4 };
typedef struct KadOeLtoRequestV4 {
 uint32_t size, abi_version, operation, reserved;
 KadOeFrontendRequestV3 frontend;
 KadOeLtoOriginV4 origin; /* Required when consuming a controlled input. */
} KadOeLtoRequestV4;
typedef struct KadOeLtoResponseV4 {
 uint32_t size, abi_version, selected, main_obligation;
 const KadGuardTextV1 *guard;
 KadOeLtoOriginV4 origin;
} KadOeLtoResponseV4;
typedef int32_t (*KadOeLtoV4)(const KadOeLtoRequestV4*, KadOeLtoResponseV4*);
int32_t kad_oe_lto_v4(const KadOeLtoRequestV4*, KadOeLtoResponseV4*);
#ifdef __cplusplus
}
#endif
#endif
