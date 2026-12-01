/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <stdint.h>
#define KAD14_INSTALL_API __attribute__((visibility("default")))
#ifdef __cplusplus
extern "C" {
#endif
/* Version selection and lifetime protection only; never platform permission. */
enum { KAD14_INSTALL_CURRENT=0, KAD14_INSTALL_EXPLICIT=1, KAD14_INSTALL_INHERITED=2 };
enum { KAD14_INSTALL_PIN_ONLY=1u, KAD14_INSTALL_CUSTOMER_OE=2u, KAD14_INSTALL_CUSTOMER_GNU=4u };
typedef struct Kad14InstallBytesV1 {
 uint32_t size, abi_version;
 const uint8_t *data; uint64_t length;
} Kad14InstallBytesV1;
typedef struct Kad14InstallRequestV1 {
 uint32_t size, abi_version, mode, flags;
 Kad14InstallBytesV1 root_path;
 uint8_t tcid[32], generation[32];
 int32_t lease_fd; uint32_t reserved2;
 uint64_t lease_device, lease_inode;
} Kad14InstallRequestV1;
typedef struct Kad14InstallInfoV1 {
 uint32_t size, abi_version, flags, reserved2;
 uint8_t generation[32], tcid[32];
 char component_version[64], combination[65], recipe[65], policy[65];
 char core_path[4096];
 int32_t inherited_lease_fd; uint32_t reserved3;
 uint64_t lease_device, lease_inode;
} Kad14InstallInfoV1;
typedef struct Kad14InstallV1 Kad14InstallV1;
/* CURRENT: zero GID, fd=-1/dev=inode=0; no active -> KAD_E_STATE.
 * EXPLICIT: nonzero GID and no lease fields; missing GID never follows current.
 * INHERITED: nonzero GID + fd>=3/dev/inode. Duplicates the caller's OFD; never
 * closes its fd or explicitly unlocks it. Returned fd is borrowed until release.
 * Root paths and signed files must be root-owned and non-writable to others.
 * PIN_ONLY selects a generation and obtains its lease. It returns the requested
 * TCID and selected GID with empty version, combination, recipe, policy and Core
 * path. Symbol lookup returns STATE. Before using Core, resolve INHERITED with
 * flags=0 to verify the component signature, ABI and TCID. */
KAD14_INSTALL_API uint32_t kad14_install_resolve_v1(const Kad14InstallRequestV1*, Kad14InstallV1**);
KAD14_INSTALL_API uint32_t kad14_install_info_v1(const Kad14InstallV1*, Kad14InstallInfoV1*);
/* name is bounded/non-NUL; address must belong to the signed Core inode.
 * Borrowed function address stays valid only while the handle is alive. */
KAD14_INSTALL_API uint32_t kad14_install_symbol_v1(const Kad14InstallV1*, Kad14InstallBytesV1 name, void**);
/* FULL GNU only: the caller's read-only regular protected adapter fd must have
 * the signed selected adapter bytes. The caller separately binds its executing
 * plugin mapping to that fd. Does not close fd or grant platform permission. */
KAD14_INSTALL_API uint32_t kad14_install_check_adapter_v1(const Kad14InstallV1*, int32_t adapter_fd);
/* OE driver (1) and frontend including LTO (2). Returns a borrowed role entry
 * from the signed generation, or KAD_NOT_IMPLEMENTED for an older generation
 * that declares neither extension. An invalid registered extension is an error. */
KAD14_INSTALL_API uint32_t kad14_install_oe_extension_v1(Kad14InstallV1*, uint32_t role, void** entry);
KAD14_INSTALL_API void kad14_install_release_v1(Kad14InstallV1*);
#ifdef __cplusplus
}
#endif
