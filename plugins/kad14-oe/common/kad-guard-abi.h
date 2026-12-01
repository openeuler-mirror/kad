/* SPDX-License-Identifier: MIT  */
#ifndef GCC_KAD_GUARD_ABI_H
#define GCC_KAD_GUARD_ABI_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C"
{
#endif
#define KAD_GUARD_ABI_VERSION 1u
#define KAD_GUARD_DEVELOPMENT_TEST 1u
  /* GCC assembly resource for finalize_toplevel_asm. Verify the policy and
     contract hashes against the signed generation and reject development_test.
     Preserve the side-effecting call before controlled execution, including
     through COMDAT retention, optimization and LTO. */
  typedef struct KadGuardTextV1
  {
    uint32_t size, abi_version, guard_abi, development_test;
    const char *text, *entry_symbol, *startup_symbol, *contract_digest,
	*policy_digest;
    uint64_t text_length;
  } KadGuardTextV1;
  /* The signed component can supply compatible resources through an optional
     getter. Each listed resource matches both policy and semantics. Keep
     base.size at 64. Without the getter, use only the primary resource. */
  typedef struct KadGuardTextCompatV1
  {
    KadGuardTextV1 base;
    uint32_t compat_abi, compatible_count;
    const KadGuardTextV1 *compatible_resources;
  } KadGuardTextCompatV1;
  /* The returned view has static lifetime. The emitted void (void) entry
     follows AAPCS64 and requires no KAD library on the target. */
  const KadGuardTextV1 *kad_guard_text_v1 (void);
#ifdef __cplusplus
}
#endif
#endif
