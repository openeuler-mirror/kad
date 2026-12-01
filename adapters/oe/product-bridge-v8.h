/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef KAD_OE_PRODUCT_BRIDGE_V8_H
#define KAD_OE_PRODUCT_BRIDGE_V8_H
#include "product-bridge-v6.h"
#ifdef __cplusplus
extern "C" {
#endif
/* Effective native options in addition to the V5 and V7 fields. */
enum KadOePhaseV8 { KAD_COMPILE_V8, KAD_COMPILE_LINK_V8, KAD_LINK_V8 };
enum KadOeOptionV8 { KAD_BOLT_V8, KAD_SECTIONS_V8, KAD_IPA_RA_V8,
                    KAD_JUMPS_V8, KAD_LABELS_V8, KAD_LOOPS_V8, KAD_OPTIONS_V8 };
typedef struct KadOeNativeOptionV8 { int32_t value; uint32_t origin, allows; } KadOeNativeOptionV8;
typedef struct KadOeDriverRequestV8 {
 uint32_t size, abi_version, phase, native_constraints, native_bolt_custom, optimization_explicit;
 KadOeDriverRequestV5 original;
 KadOeNativeOptionV8 options[KAD_OPTIONS_V8];
} KadOeDriverRequestV8;
typedef struct KadOeDriverResponseV8 {
 uint32_t size, abi_version;
 KadOeDriverResponseV5 invocation;
 uint32_t offer_native_link, reserved;
} KadOeDriverResponseV8;
typedef int32_t (*KadOeDriverV8)(const KadOeDriverRequestV8*, KadOeDriverResponseV8*);
int32_t kad_oe_driver_v8(const KadOeDriverRequestV8*, KadOeDriverResponseV8*);
typedef struct KadOeFrontendRequestV8 {
 uint32_t size, abi_version, native_bolt_custom, reserved;
 KadOeFrontendRequestV6 frontend;
 uint32_t native_lto;
 KadOeNativeOptionV8 options[KAD_OPTIONS_V8];
} KadOeFrontendRequestV8;
typedef int32_t (*KadOeFrontendV8)(const KadOeFrontendRequestV8*, KadOeFrontendResponseV6*);
int32_t kad_oe_frontend_v8(const KadOeFrontendRequestV8*, KadOeFrontendResponseV6*);

/* The frontend records this input's visible entry in unsigned metadata.
 * Read the selected object or archive member at the linker's supplied offset. */
typedef struct KadOeBoltOriginV8 {
 uint32_t magic, size, abi_version, actions, main_obligation, visible_main; /* 0:none, 1:inserted strong, 2:inserted weak */
 uint32_t language, optimization, size_mode, native_lto, native_lp64_le;
 uint32_t prepare, generate, use, standalone, coverage, unknown, automatic_off;
 uint32_t scope_count, scope_bytes; /* trailing NUL names, then next record */
 KadOeNativeOptionV8 options[KAD_OPTIONS_V8];
 char tcid[65], combination[65], recipe[65];
} KadOeBoltOriginV8;
typedef int32_t (*KadOeBoltOriginFnV8)(uint32_t, KadOeBoltOriginV8*);
int32_t kad_oe_bolt_origin_v8(uint32_t, KadOeBoltOriginV8*);

enum KadOeLinkOperationV8 { KAD_LINK_BEGIN_V8, KAD_LINK_INPUT_V8,
                          KAD_LINK_FINISH_V8, KAD_LINK_VERIFY_V8 };
typedef struct KadOeBoltLinkRequestV8 {
 uint32_t size, abi_version, operation, linker_output, observed_lto;
 int32_t context_fd, object_fd;
 int64_t object_offset, object_size, section_offset, section_size;
 const void *plugin_entry;
 uint64_t nonzero_records;
 const char *original_output, *rewritten_output;
} KadOeBoltLinkRequestV8;
typedef struct KadOeBoltLinkResponseV8 {
 uint32_t size, abi_version, accepted, execute_provider;
 int32_t provider_fd, working_directory_fd;
 const char *approved_names; /* borrowed until next consumer call */
 uint32_t approved_bytes, reserved;
} KadOeBoltLinkResponseV8;
typedef int32_t (*KadOeBoltLinkV8)(const KadOeBoltLinkRequestV8*, KadOeBoltLinkResponseV8*);
int32_t kad_oe_bolt_link_v8(const KadOeBoltLinkRequestV8*, KadOeBoltLinkResponseV8*);
#ifdef __cplusplus
}
#endif
#endif
