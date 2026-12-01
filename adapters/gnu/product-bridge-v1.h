/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef KAD_GNU_PRODUCT_BRIDGE_V1_H
#define KAD_GNU_PRODUCT_BRIDGE_V1_H
#include "../oe/product-bridge-v3.h"
#ifdef __cplusplus
extern "C" {
#endif
/* GNU V1 supports non-LTO compilation. Zero the four OE comparison and
 * renaming fields. Set ifcvt_value to -1 for automatic selection, 0 to
 * disable or 1 to enable. Only automatic selection can set main_obligation. */
typedef struct KadGnuFrontendRequestV1 {
 uint32_t size, abi_version;
 KadOeFrontendRequestV3 frontend;
 int32_t ifcvt_value;
} KadGnuFrontendRequestV1;
typedef struct KadGnuFrontendResponseV1 {
 uint32_t size, abi_version, selected, main_obligation; /* GNU G1 = 1 */
 const KadGuardTextV1 *guard;
} KadGnuFrontendResponseV1;
typedef int32_t (*KadGnuFrontendDecideV1)(const KadGnuFrontendRequestV1*,
                                        KadGnuFrontendResponseV1*);
int32_t kad_gnu_frontend_decide_v1(const KadGnuFrontendRequestV1*,
                                KadGnuFrontendResponseV1*);
#ifdef __cplusplus
}
#endif
#endif
