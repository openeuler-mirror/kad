/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef KAD_OE_PRODUCT_BRIDGE_V9_H
#define KAD_OE_PRODUCT_BRIDGE_V9_H
#include "product-bridge-v8.h"
#ifdef __cplusplus
extern "C" {
#endif
/* Target options before the driver expands native. Supply NUL-terminated
 * strings. An empty string means the option is absent or unavailable. */
typedef struct KadOeDriverRequestV9 {
  uint32_t size, abi_version;
  KadOeDriverRequestV8 original;
  char march[128], mcpu[128];
} KadOeDriverRequestV9;
typedef KadOeDriverResponseV8 KadOeDriverResponseV9;
typedef int32_t (*KadOeDriverV9)(const KadOeDriverRequestV9*, KadOeDriverResponseV9*);
int32_t kad_oe_driver_v9(const KadOeDriverRequestV9*, KadOeDriverResponseV9*);
#ifdef __cplusplus
}
#endif
#endif
