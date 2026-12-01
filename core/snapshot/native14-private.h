/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include "kad/abi.h"
#include <string>
typedef struct KadBytesV1 { uint32_t size, abi_version;
 const uint8_t *data; uint64_t length; } KadBytesV1;
typedef struct KadCandidateVerifyArgsV1 { uint32_t size, abi_version, role,
 reserved; KadBytesV1 root_path; uint8_t generation[32], tcid[32];
} KadCandidateVerifyArgsV1;
typedef struct KadSnapshotInfoV1 {
 uint32_t size, abi_version, role, cryptographic_integrity_verified,
 product_authorized; int32_t inherited_lease_fd; uint64_t epoch;
 uint8_t generation[32], tcid[32], signing_key[32];
} KadSnapshotInfoV1;
typedef struct KadSnapshotV1 KadSnapshotV1;

extern "C" {
// Verify and pin a candidate. The caller must release the returned snapshot.
KadStatus kad_snapshot_verify_candidate_v1(const KadCandidateVerifyArgsV1*, KadSnapshotV1**);
KadStatus kad_snapshot_info_v1(const KadSnapshotV1*, KadSnapshotInfoV1*);
void kad_snapshot_release_v1(KadSnapshotV1*);
}

// Management-only data copied from the already verified signed registry.
// No public installation ABI or caller-supplied path is an authority here.
struct KadNative14ProjectPaths {
  std::string family, cc, cxx, plugin;
  bool signed_self_layout = false;
  bool contains_gnu = false;
  bool customer_mode = false;
};
KadStatus kad_native14_project_paths(const KadSnapshotV1 *,
                                    KadNative14ProjectPaths &);
