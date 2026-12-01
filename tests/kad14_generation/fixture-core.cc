/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kad14/compatibility.h"
#include "kad14/component.h"
#include <cstring>
#include <initializer_list>

extern "C" {
int plugin_is_GPL_compatible;

const char *kad_test_tcid() { return KAD14_OE_COMPAT_KEY; }

int32_t kad14_component_identity_v2(const char *key, Kad14ComponentIdentityV1 *out) {
  if (!key || !out || out->size != sizeof *out || out->abi_version != 1
      || std::strcmp(key, KAD14_OE_COMPAT_KEY))
    return 1;
  *out = {};
  out->size = sizeof *out;
  out->abi_version = 1;
#if defined(__x86_64__)
  out->architecture = 1;
#endif
  std::strcpy(out->component_version, "1.0.0");
  std::strcpy(out->tcid, key);
  for (auto field : {out->combination, out->recipe, out->policy})
    std::memset(field, '1', 64);
  return 0;
}
}
