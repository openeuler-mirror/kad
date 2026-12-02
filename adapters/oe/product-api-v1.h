/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef KAD_OE_PRODUCT_API_V1_H
#define KAD_OE_PRODUCT_API_V1_H
#include "product-bridge-v12.h"
#ifdef __cplusplus
extern "C" {
#endif
/* The C ABI uses native option keys, types and capability records. Input
 * pointers are borrowed until return, response pointers until the next call.
 * Observe the published list limits. Use the interface's fixed-width types. */
#define KAD_OE_API_V1 1u
#define KAD_OE_SCALARS_MAX_V1 4096u
#define KAD_OE_ACTIONS_MAX_V1 64u
#define KAD_OE_KEY_BYTES_V1 128u
#define KAD_OE_GENERIC_NATIVE_V1 (1u << 29)
/* Optional Core input query. An older Core without this symbol uses both
   catalogues. The typed V12 records accompany every applicable call. */
#define KAD_OE_FRONTEND_SCALARS_V1 1u
#define KAD_OE_DRIVER_SCALARS_V1 2u
typedef uint32_t (*KadOeNativeInputsV1)(void);
uint32_t kad_oe_native_inputs_v1(void);
enum KadOeScalarTypeV1 { KAD_OE_INT32_V1 = 1u };
enum KadOeScalarCapabilityV1 {
 KAD_OE_READ_V1 = 1u, KAD_OE_WRITE_V1 = 2u,
 KAD_OE_FUNCTION_V1 = 4u, KAD_OE_NATIVE_LTO_V1 = 8u
};
typedef struct KadOeScalarV1 {
 char key[KAD_OE_KEY_BYTES_V1]; /* Canonical native option spelling. */
 uint32_t type, capabilities, origin, reserved;
 int32_t value, minimum, maximum;
} KadOeScalarV1;
typedef struct KadOeActionV1 {
 char key[KAD_OE_KEY_BYTES_V1];
 uint32_t type, reserved;
 int32_t value;
} KadOeActionV1;
typedef struct KadOeFrontendRequestApiV1 {
 uint32_t size, abi_version;
 KadOeFrontendRequestV12 original;
 const KadOeScalarV1 *scalars;
 uint32_t scalar_count, reserved;
} KadOeFrontendRequestApiV1;
typedef struct KadOeFrontendResponseApiV1 {
 uint32_t size, abi_version;
 KadOeFrontendResponseV12 original;
 const KadOeActionV1 *actions;
 uint32_t action_count, execution_flags; /* 0 or GENERIC_NATIVE. */
} KadOeFrontendResponseApiV1;
typedef int32_t (*KadOeFrontendApiV1)(const KadOeFrontendRequestApiV1 *, KadOeFrontendResponseApiV1 *);
int32_t kad_oe_frontend_api_v1(const KadOeFrontendRequestApiV1 *, KadOeFrontendResponseApiV1 *);
typedef struct KadOeFunctionRequestApiV1 {
 uint32_t size, abi_version;
 KadOeFunctionRequestV12 original;
 const KadOeScalarV1 *scalars;
 uint32_t scalar_count, reserved;
} KadOeFunctionRequestApiV1;
typedef struct KadOeFunctionResponseApiV1 {
 uint32_t size, abi_version;
 KadOeFunctionResponseV12 original;
 const KadOeActionV1 *actions; /* Exact subset of approved TU actions. */
 uint32_t action_count, reserved;
} KadOeFunctionResponseApiV1;
typedef int32_t (*KadOeFunctionApiV1)(const KadOeFunctionRequestApiV1 *, KadOeFunctionResponseApiV1 *);
int32_t kad_oe_function_api_v1(const KadOeFunctionRequestApiV1 *, KadOeFunctionResponseApiV1 *);
/* Optional capability handshake: the same V1 records, but original.retained_actions
 * may also retain previously approved comparison/renaming scalar actions.
 * Callers of V1 and V12 never receive those additional bits. */
int32_t kad_oe_function_api_v2(const KadOeFunctionRequestApiV1 *, KadOeFunctionResponseApiV1 *);
typedef struct KadOeDriverRequestApiV1 {
 uint32_t size, abi_version;
 KadOeDriverRequestV12 original;
 /* Effective explicitly decoded scalar requests only.  Frontend defaults
  * are not available at the driver stage and must not be inferred here. */
 const KadOeScalarV1 *scalars;
 uint32_t scalar_count, reserved;
} KadOeDriverRequestApiV1;
typedef int32_t (*KadOeDriverApiV1)(const KadOeDriverRequestApiV1 *, KadOeDriverResponseV12 *);
int32_t kad_oe_driver_api_v1(const KadOeDriverRequestApiV1 *, KadOeDriverResponseV12 *);
/* The fixed generic execution class uses the native option stream for its
 * values.  The component checks actual source, platform and guard semantics;
 * unknown required input never falls back to an optional legacy call. */
typedef int32_t (*KadOeLtoApiV1)(const KadOeLtoRequestV12 *, KadOeLtoResponseV12 *);
int32_t kad_oe_lto_api_v1(const KadOeLtoRequestV12 *, KadOeLtoResponseV12 *);
#ifdef __cplusplus
}
#endif
#endif
