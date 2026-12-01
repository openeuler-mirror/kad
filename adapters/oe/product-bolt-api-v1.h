/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef KAD_OE_PRODUCT_BOLT_API_V1_H
#define KAD_OE_PRODUCT_BOLT_API_V1_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Borrow option arguments from the component. The consumer verifies the
 * provider and its output. The caller supplies the executable, inputs,
 * output, profile and function-selection arguments. */
#define KAD_OE_BOLT_API_V1 1u
#define KAD_OE_BOLT_ARGUMENTS_MAX_V1 32u
#define KAD_OE_BOLT_ARGUMENT_BYTES_V1 256u
#define KAD_OE_BOLT_ARGUMENT_TOTAL_V1 4096u
typedef struct KadOeBoltArgumentsV1 {
 uint32_t size, abi_version, count, reserved;
 const char *const *arguments; /* Each token is NUL terminated; image lifetime. */
} KadOeBoltArgumentsV1;
typedef int32_t (*KadOeBoltArgumentsFnV1)(KadOeBoltArgumentsV1 *);
int32_t kad_oe_bolt_arguments_v1(KadOeBoltArgumentsV1 *);
#ifdef __cplusplus
}
#endif
#endif
