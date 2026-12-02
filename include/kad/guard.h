/* SPDX-License-Identifier: MIT */
#ifndef KAD_GUARD_H
#define KAD_GUARD_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
#define KAD_GUARD_ABI_VERSION 1u
#define KAD_GUARD_DEVELOPMENT_TEST 1u
/* Generated assembly text for finalize_toplevel_asm(STRING_CST). Match policy
 * and contract hashes to the signed generation and reject development_test
 * resources in production. Calls have side effects and must execute before the
 * instructions they guard. The compiler integration retains calls through LTO. */
typedef struct KadGuardTextV1 {
 uint32_t size,abi_version,guard_abi,development_test;
 const char *text,*entry_symbol,*startup_symbol,*contract_digest,*policy_digest;
 uint64_t text_length;
} KadGuardTextV1;
/* Optional signed catalog. base.size stays sizeof(KadGuardTextV1). Select a
 * legacy resource only after validating the corresponding controlled LTO input. */
typedef struct KadGuardTextCompatV1 {
 KadGuardTextV1 base;
 uint32_t compat_abi,compatible_count;
 const KadGuardTextV1 *compatible_resources;
} KadGuardTextCompatV1;
#define KAD_GUARD_COMPAT_ABI_VERSION 1u
#define KAD_GUARD_COMPAT_MAX_RESOURCES 4u
/* The generated text has static lifetime. The emitted AArch64 entry has
 * signature void(void) and needs no KAD target library. */
const KadGuardTextV1 *kad_guard_text_v1(void);
const KadGuardTextCompatV1 *kad_guard_text_compat_v1(void);
#ifdef __cplusplus
}
#endif
#endif
