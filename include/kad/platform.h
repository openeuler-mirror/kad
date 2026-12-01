/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef KAD_PLATFORM_H
#define KAD_PLATFORM_H
#include "kad/abi.h"
#ifdef __cplusplus
extern "C" {
#endif
enum { KAD_INSTALL_NATIVE=0, KAD_INSTALL_CROSS=1, KAD_COMPILE_NATIVE=2, KAD_COMPILE_CROSS=3, KAD_RUN_TARGET=4 };
enum { KAD_PLATFORM_QUALIFIED=0, KAD_PLATFORM_DENIED=1, KAD_PLATFORM_UNKNOWN=2 };
typedef struct KadPlatformResultV1 {
 uint32_t size, abi_version, status, error;
 char reason[96], policy_id[96], policy_sha256[65], evidence[192];
} KadPlatformResultV1;
typedef struct KadPlatformFactsV1 KadPlatformFactsV1;
/* Owned Linux host observation. A matching session supplies compile identity. */
KAD_API KadStatus kad_platform_collect_v1(uint32_t role,KadPlatformFactsV1**);
KAD_API KadStatus kad_platform_facts_bytes_v1(const KadPlatformFactsV1*,KadBytesV1*);
KAD_API void kad_platform_facts_release_v1(KadPlatformFactsV1*);
/* Evaluate supplied observations against the independently supplied expected_sha. */
KAD_API KadStatus kad_platform_evaluate_v1(const char*,size_t,const char*,size_t,
 const char*,uint32_t,KadPlatformResultV1*);
/* Development-only entry. Other builds return NOT_IMPLEMENTED for valid input. */
typedef struct KadGnuOpenArgsV1 {
 uint32_t size,abi_version,role,mode,language;
 uint8_t tcid[32];
 KadBytesV1 target_triple;
 uint32_t target_lp64,target_little_endian,target_valid;
 /* Byte identities captured by the matched component entry. */
 uint8_t component_set_sha256[32],guard_sha256[32];
} KadGnuOpenArgsV1;
KAD_API KadStatus kad_gnu_open_v1(const KadGnuOpenArgsV1*,KadSessionV1**);
/* Open a local-module session using the signed snapshot, generation, lease and
 * mapped entry. Qualification covers this module only. */
typedef struct KadGnuSnapshotOpenV1 {
 uint32_t size,abi_version;
 KadOpenArgsV1 snapshot;
 uint32_t language,target_lp64,target_little_endian,target_valid;
 KadBytesV1 target_triple;
 int32_t entry_self_fd;uint32_t reserved;
 const void *entry_anchor;
} KadGnuSnapshotOpenV1;
typedef struct KadGnuSignedResourcesV1 {
 uint32_t size,abi_version,phase,reserved;
 uint64_t capabilities;
 uint8_t generation[32],tcid[32];
 int32_t lease_fd,ccmp_fd,prefetch_fd;
 char ccmp_sha256[65],prefetch_sha256[65],guard_sha256[65],guard_symbol[256];
 KadBytesV1 guard_assembly,component_binding;
} KadGnuSignedResourcesV1;
KAD_API KadStatus kad_gnu_snapshot_open_v1(const KadGnuSnapshotOpenV1*,KadSessionV1**);
/* Borrowed FDs/bytes remain Core-owned through close. Never close/unlock them.
 * A consumer duplicates module FDs before dlopen; the original lease's OFD
 * remains live across all compiler children and component updates. */
KAD_API KadStatus kad_gnu_signed_resources_v1(KadSessionV1*,KadGnuSignedResourcesV1*);
/* Borrow the signed module bound to this session. */
typedef struct KadGnuSignedModuleV1 {
 uint32_t size,abi_version,capability,reserved;
 int32_t fd;char sha256[65];
} KadGnuSignedModuleV1;
KAD_API KadStatus kad_gnu_signed_module_v1(KadSessionV1*,uint32_t,KadGnuSignedModuleV1*);
KAD_API KadStatus kad_session_platform_v1(KadSessionV1*,KadPlatformResultV1*);
/* SessionInfo readiness flags apply only to the qualification scope returned here. */
typedef struct KadSessionQualificationV1 {
 uint32_t size,abi_version,identity_matched,local_frontend_only,
 toolchain_full_qualified,adapter_full_qualified;
 uint64_t available_capabilities;
 char scope[64];uint8_t record_sha256[32];
} KadSessionQualificationV1;
KAD_API KadStatus kad_session_qualification_v1(KadSessionV1*,KadSessionQualificationV1*);
/* Borrowed immutable policy bytes, valid until close. The result policy SHA
 * authenticates these exact bytes; use them to generate the target guard. */
KAD_API KadStatus kad_session_guard_policy_v1(KadSessionV1*,KadBytesV1*);
KAD_API KadStatus kad_session_component_identity_v1(KadSessionV1*,KadBytesV1*);
typedef struct KadScopedEffectV1 {
 uint32_t size,abi_version;
 KadEffectV1 effect;
 KadBytesV1 translation_unit,function;
 uint8_t policy_sha256[32];
} KadScopedEffectV1;
/* Must be an actual IR effect; scope names are provenance, not IR authority. */
KAD_API KadStatus kad_record_scoped_effect_v1(KadSessionV1*,const KadScopedEffectV1*);
KAD_API KadStatus kad_session_effect_assertion_v1(KadSessionV1*,KadEffectAssertionV1*);
#ifdef __cplusplus
}
#endif
#endif
