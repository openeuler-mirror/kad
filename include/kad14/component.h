/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <stdint.h>

/* Component inventory. All strings are bounded and NUL terminated. */
typedef struct Kad14ComponentIdentityV1 {
  uint32_t size;
  uint32_t abi_version;
  uint32_t family;                 /* OE=0, GNU=1 */
  uint32_t architecture;           /* AArch64=0, x86_64=1 */
  uint32_t development;            /* Set to 1 by the development Core. */
  uint32_t reserved;
  char component_version[64];
  char tcid[65];
  char combination[65];
  char recipe[65];
  char policy[65];
  /* gcc, g++, cc1, cc1plus, lto1, lto-wrapper. Empty means not bound by
     this exact component; an installer must not infer a missing identity. */
  char compiler_sha256[6][65];
} Kad14ComponentIdentityV1;

typedef int32_t (*Kad14ComponentIdentityFnV1)(Kad14ComponentIdentityV1 *);
/* Select a toolchain binding. The result uses the V1 layout and abi_version=1.
   If V2 rejects a TCID, callers must propagate the rejection. */
typedef int32_t (*Kad14ComponentIdentityFnV2)(const char *, Kad14ComponentIdentityV1 *);

#ifdef __cplusplus
extern "C" {
#endif
int32_t kad14_component_identity_v1(Kad14ComponentIdentityV1 *);
int32_t kad14_component_identity_v2(const char *, Kad14ComponentIdentityV1 *);
#ifdef __cplusplus
}
#endif
