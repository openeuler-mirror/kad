/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef KAD_PLATFORM_H
#define KAD_PLATFORM_H
#include "kad/abi.h"
enum { KAD_INSTALL_NATIVE=0, KAD_INSTALL_CROSS=1, KAD_COMPILE_NATIVE=2, KAD_COMPILE_CROSS=3, KAD_RUN_TARGET=4 };
enum { KAD_PLATFORM_QUALIFIED=0, KAD_PLATFORM_DENIED=1, KAD_PLATFORM_UNKNOWN=2 };
typedef struct KadPlatformResultV1 {
 uint32_t size, abi_version, status, error;
 char reason[96], policy_id[96], policy_sha256[65], evidence[192];
} KadPlatformResultV1;
#endif
