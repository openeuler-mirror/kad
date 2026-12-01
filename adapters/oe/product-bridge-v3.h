/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef KAD_OE_PRODUCT_BRIDGE_V3_H
#define KAD_OE_PRODUCT_BRIDGE_V3_H
#include <stdint.h>
#include "kad/guard.h"
#ifdef __cplusplus
extern "C" {
#endif
/* Non-LTO C interface. Check size and abi_version. Request pointers are
 * borrowed for one call. The returned guard lives as long as the loaded
 * component. Keep GCC trees, C++ objects and exceptions inside the caller. */
enum KadOeFeatureV3 {
 KAD_OE_PGO_V3=1u, KAD_OE_CFGO_V3=2u, KAD_OE_CS_V3=4u,
 KAD_OE_AFDO_V3=8u, KAD_OE_BOLT_V3=16u, KAD_OE_BRANCH_USE_V3=32u
};
enum KadOeOriginV3 { KAD_OE_DEFAULT_V3, KAD_OE_EXPLICIT_V3,
 KAD_OE_BUNDLE_V3, KAD_OE_AUTO_V3 };
typedef struct KadOeFrontendRequestV3 {
 uint32_t size,abi_version,language,optimization; /* C=0, C++=1, other=2, Fortran=3 */
 uint32_t size_mode,automatic_off,output_allows_auto,native_lp64_le;
 uint32_t generate,use,prepare,standalone_arcs_or_values;
 uint32_t coverage,unknown_profiling,lto,reserved;
 int32_t comparisons_value,renaming_value;
 uint32_t comparisons_origin,renaming_origin;
} KadOeFrontendRequestV3;
typedef struct KadOeFrontendResponseV3 {
 uint32_t size,abi_version,selected,main_obligation; /* R01=1, R02=2 */
 const KadGuardTextV1 *guard;
} KadOeFrontendResponseV3;
/* Return zero for success, including an empty plan on an unsupported host.
 * A nonzero result indicates invalid input or an incompatible component.
 * Core checks the running executable and hardware. Explicit off skips loading. */
typedef int32_t (*KadOeFrontendDecideV3)(const KadOeFrontendRequestV3*,
                                      KadOeFrontendResponseV3*);
int32_t kad_oe_frontend_decide_v3(const KadOeFrontendRequestV3*,
                               KadOeFrontendResponseV3*);
#ifdef __cplusplus
}
#endif
#endif
