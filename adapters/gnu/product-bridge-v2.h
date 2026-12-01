/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef KAD_GNU_PRODUCT_BRIDGE_V2_H
#define KAD_GNU_PRODUCT_BRIDGE_V2_H
#include "product-bridge-v1.h"
#include "../oe/product-bridge-v4.h"
#ifdef __cplusplus
extern "C" {
#endif
/* GNU LTO uses the shared record layout with GNU family identities and
 * action 1 for G1. Validate each streamed record before applying its action.
 * An ordinary function without a record receives no action. */
enum KadGnuLtoOperationV2 { KAD_GNU_LTO_PRODUCE_V2, KAD_GNU_LTO_CONSUME_V2 };
typedef struct KadGnuLtoRequestV2 {
 uint32_t size, abi_version, operation, reserved;
 KadGnuFrontendRequestV1 frontend;
 KadOeLtoOriginV4 origin;
} KadGnuLtoRequestV2;
typedef struct KadGnuLtoResponseV2 {
 uint32_t size, abi_version, selected, main_obligation;
 const KadGuardTextV1 *guard;
 KadOeLtoOriginV4 origin;
} KadGnuLtoResponseV2;
typedef int32_t (*KadGnuLtoV2)(const KadGnuLtoRequestV2*, KadGnuLtoResponseV2*);
int32_t kad_gnu_lto_v2(const KadGnuLtoRequestV2*, KadGnuLtoResponseV2*);
#ifdef __cplusplus
}
#endif
#endif
