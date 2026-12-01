/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef KAD_OE_PRODUCT_BRIDGE_V6_H
#define KAD_OE_PRODUCT_BRIDGE_V6_H
#include "product-bridge-v5.h"
#ifdef __cplusplus
extern "C" {
#endif
/* Additive frontend capability. V3/V4/V5 layouts and entry points remain
 * unchanged and cannot select an option whose origin they cannot report.
 * context_fd is -1 for a direct frontend, or the inherited V5 invocation FD.
 * Native LTO options carry the resulting per-function optimization state;
 * this interface never reconstructs old object options. */
typedef struct KadOeFrontendRequestV6 {
 uint32_t size, abi_version;
 int32_t context_fd;
 uint32_t frontend_phase, reserved;
 KadOeFrontendRequestV3 frontend;
 int32_t gimple_ifcvt_value;
 uint32_t gimple_ifcvt_origin;
} KadOeFrontendRequestV6;
typedef struct KadOeFrontendResponseV6 {
 uint32_t size, abi_version, selected, main_obligation;
 const KadGuardTextV1 *guard;
 KadOeLtoOriginV4 origin;
} KadOeFrontendResponseV6;
typedef int32_t (*KadOeFrontendV6)(const KadOeFrontendRequestV6*, KadOeFrontendResponseV6*);
int32_t kad_oe_frontend_v6(const KadOeFrontendRequestV6*, KadOeFrontendResponseV6*);
/* Process-local filter after a successful frontend selection. It retains
 * only an already approved action; it grants no new TU action or main state.
 * Native explicit/bundle values are never overwritten by the caller. */
typedef struct KadOeFunctionRequestV6 {
 uint32_t size, abi_version, optimization, size_mode;
 int32_t gimple_ifcvt_value;
 uint32_t gimple_ifcvt_origin;
} KadOeFunctionRequestV6;
typedef struct KadOeFunctionResponseV6 {
 uint32_t size, abi_version, retained_actions;
} KadOeFunctionResponseV6;
typedef int32_t (*KadOeFunctionV6)(const KadOeFunctionRequestV6*, KadOeFunctionResponseV6*);
int32_t kad_oe_function_v6(const KadOeFunctionRequestV6*, KadOeFunctionResponseV6*);
/* Consumer-only V6. The origin envelope has no layout change; its expanded
 * action/restriction vocabulary is accepted only through this new entry.
 * Producers use the frontend above, which reports the new option's origin. */
typedef KadOeLtoRequestV4 KadOeLtoRequestV6;
typedef KadOeLtoResponseV4 KadOeLtoResponseV6;
typedef int32_t (*KadOeLtoV6)(const KadOeLtoRequestV6*, KadOeLtoResponseV6*);
int32_t kad_oe_lto_v6(const KadOeLtoRequestV6*, KadOeLtoResponseV6*);
#ifdef __cplusplus
}
#endif
#endif
