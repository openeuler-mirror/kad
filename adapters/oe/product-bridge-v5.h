/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef KAD_OE_PRODUCT_BRIDGE_V5_H
#define KAD_OE_PRODUCT_BRIDGE_V5_H
#include <stdint.h>
#include "product-bridge-v4.h"
#ifdef __cplusplus
extern "C" {
#endif
enum KadOeOutputV5 {
 KAD_OUTPUT_EXEC_V5, KAD_OUTPUT_OBJECT_V5, KAD_OUTPUT_SHARED_V5,
 KAD_OUTPUT_RELOC_V5, KAD_OUTPUT_ASSEMBLY_V5, KAD_OUTPUT_PREPROCESS_V5,
 KAD_OUTPUT_SYNTAX_V5, KAD_OUTPUT_UNKNOWN_V5
};
enum KadOePartitionV5 {
 KAD_PARTITION_DEFAULT_V5, KAD_PARTITION_ONE_V5, KAD_PARTITION_BALANCED_V5,
 KAD_PARTITION_NONE_V5, KAD_PARTITION_OTHER_V5,
 /* Append only: OTHER remains 4 for existing invocation records. */
 KAD_PARTITION_1TO1_V5 = 5, KAD_PARTITION_MAX_V5 = 6
};
/* Native decoded options. For LTO and fat objects, -1 means unspecified,
 * 0 means disabled or slim, and 1 means enabled or fat. The language mask
 * uses C=1, C++=2, other=4 and Fortran=8. A link-only invocation has no
 * source files. Preserve the driver's original LTO and partition spelling. */
typedef struct KadOeDriverRequestV5 {
 uint32_t size, abi_version, language_mask, optimization; /* C=1, C++=2, other=4, Fortran=8 */
 uint32_t size_mode, output_kind, automatic_off, native_lp64_le;
 uint32_t prepare, generate, use, standalone_arcs_or_values;
 uint32_t coverage, unknown_profiling, plugin_supported, no_use_linker_plugin;
 int32_t lto_intent, fat_lto_intent;
 uint32_t partition, pic_mode, pie_mode, reserved;
} KadOeDriverRequestV5;
typedef struct KadOeDriverResponseV5 {
 uint32_t size, abi_version, add_lto_auto, add_partition_one;
 const void *context_bytes; /* Borrowed until next call; copy into sealed FD. */
 uint32_t context_size, reserved; /* bounded by 4096 */
} KadOeDriverResponseV5;
typedef int32_t (*KadOeDriverV5)(const KadOeDriverRequestV5*, KadOeDriverResponseV5*);
int32_t kad_oe_driver_v5(const KadOeDriverRequestV5*, KadOeDriverResponseV5*);
/* Validate the live inherited invocation in a nested native driver. */
typedef int32_t (*KadOeContextCheckV5)(int32_t);
int32_t kad_oe_context_check_v5(int32_t);
typedef struct KadOeFrontendRequestV5 {
 uint32_t size, abi_version;
 int32_t context_fd;
 uint32_t frontend_phase, reserved; /* 0: code, 1: preprocess, 2: syntax-only */
 KadOeFrontendRequestV3 frontend;
} KadOeFrontendRequestV5;
typedef struct KadOeFrontendResponseV5 {
 uint32_t size, abi_version, selected, main_obligation;
 const KadGuardTextV1 *guard;
 KadOeLtoOriginV4 origin;
} KadOeFrontendResponseV5;
typedef int32_t (*KadOeFrontendV5)(const KadOeFrontendRequestV5*, KadOeFrontendResponseV5*);
int32_t kad_oe_frontend_v5(const KadOeFrontendRequestV5*, KadOeFrontendResponseV5*);
#ifdef __cplusplus
}
#endif
#endif
