/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef KAD_OE_PRODUCT_BRIDGE_V7_H
#define KAD_OE_PRODUCT_BRIDGE_V7_H
#include "product-bridge-v6.h"
#ifdef __cplusplus
extern "C" {
#endif
enum KadOeActionV7 { KAD_OE_AUTOMATIC_BOLT_V7 = 1u << 17 };
/* Zero-initialize each request. Use KadOeOriginV3 for option origins.
 * Set function_allows_change only when the frontend supports function-option
 * restrictions and native metadata emission. The final-emission callback
 * filters actions selected for this translation unit. function_v6 supports
 * only the C++ if-conversion action. */
typedef struct KadOeNativeOptionV7 {
 int32_t value;
 uint32_t origin, function_allows_change;
} KadOeNativeOptionV7;
typedef struct KadOeFrontendRequestV7 {
 uint32_t size, abi_version;
 int32_t context_fd;
 uint32_t frontend_phase, reserved;
 KadOeFrontendRequestV3 frontend;
 int32_t gimple_ifcvt_value;
 uint32_t gimple_ifcvt_origin;
 uint32_t native_lto; /* Original native intent; either LTO fact blocks BOLT. */
 KadOeNativeOptionV7 auto_bolt, function_sections;
 KadOeNativeOptionV7 align_jumps, align_labels, align_loops, ipa_ra;
} KadOeFrontendRequestV7;
/* Same response representation, independently checked version 7. automatic_bolt
 * is compile-only and must never enter the unchanged LTO origin vocabulary. */
typedef KadOeFrontendResponseV6 KadOeFrontendResponseV7;
typedef int32_t (*KadOeFrontendV7)(const KadOeFrontendRequestV7*, KadOeFrontendResponseV7*);
int32_t kad_oe_frontend_v7(const KadOeFrontendRequestV7*, KadOeFrontendResponseV7*);
/* At final emission, retain an existing translation-unit action only when
 * native profile data was consumed and its other conditions still hold.
 * The callback leaves options and main_obligation unchanged. */
typedef struct KadOeBoltFunctionRequestV7 {
 uint32_t size, abi_version, optimization, size_mode;
 uint32_t native_lto, metadata_available;
 KadOeNativeOptionV7 function_sections, align_jumps, align_labels, align_loops, ipa_ra;
} KadOeBoltFunctionRequestV7;
typedef struct KadOeBoltFunctionResponseV7 {
 uint32_t size, abi_version, retained_actions;
} KadOeBoltFunctionResponseV7;
typedef int32_t (*KadOeBoltFunctionV7)(const KadOeBoltFunctionRequestV7*, KadOeBoltFunctionResponseV7*);
int32_t kad_oe_bolt_function_v7(const KadOeBoltFunctionRequestV7*, KadOeBoltFunctionResponseV7*);
#ifdef __cplusplus
}
#endif
#endif
