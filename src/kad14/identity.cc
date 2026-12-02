/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kad14/component.h"
#include "kad14/compatibility.h"
#include "kad14-build-config.h"
#include "kad14-policy-config.h"
#include <cstring>

extern "C" {
__attribute__((visibility("default"))) int plugin_is_GPL_compatible = 1;
}

namespace {
int32_t identity(uint32_t family, Kad14ComponentIdentityV1 *out) {
  if (!out || out->size != sizeof *out || out->abi_version != 1) return 1;
  if (family > 1 || (family == 0 && !KAD14_HAS_OE)
      || (family == 1 && !KAD14_HAS_GNU)) return 2;
  Kad14ComponentIdentityV1 value{};
  value.size = sizeof value;
  value.abi_version = 1;
  value.family = family;
#if defined(__aarch64__)
  value.architecture = 0;
#elif defined(__x86_64__)
  value.architecture = 1;
#else
#error Unsupported native component architecture
#endif
  value.development = 1;
  static_assert(sizeof KAD14_COMPONENT_VERSION <= sizeof value.component_version,
                "bounded component version");
  std::memcpy(value.component_version, KAD14_COMPONENT_VERSION,
              sizeof KAD14_COMPONENT_VERSION);
  const auto tcid = family == 1 ? KAD14_GNU_TCID_SHA : KAD14_TCID_SHA;
  if (std::strlen(tcid) != 64) return 2;
  std::memcpy(value.tcid, tcid, 65);
  std::memcpy(value.combination, KAD14_COMBINATION_SHA, sizeof KAD14_COMBINATION_SHA);
  std::memcpy(value.recipe, KAD14_RECIPE_SHA, sizeof KAD14_RECIPE_SHA);
  std::memcpy(value.policy, KAD14_POLICY_SHA, sizeof KAD14_POLICY_SHA);
  const char *const oe[] = {KAD14_DRIVER_GCC_SHA, KAD14_DRIVER_GXX_SHA,
    KAD14_CC1_SHA, KAD14_CC1PLUS_SHA, KAD14_LTO1_SHA, KAD14_LTO_WRAPPER_SHA};
  const char *const gnu[] = {KAD14_GNU_DRIVER_GCC_SHA, KAD14_GNU_DRIVER_GXX_SHA,
    KAD14_GNU_CC1_SHA, KAD14_GNU_CC1PLUS_SHA, KAD14_GNU_LTO1_SHA,
    KAD14_GNU_LTO_WRAPPER_SHA};
#ifdef KAD14_CUSTOMER_COMPATIBILITY
  (void)gnu;(void)oe;
  const char *empty[]={"","","","","",""};
  const auto compilers=empty;
#else
  const auto compilers = family == 1 ? gnu : oe;
#endif
  for (unsigned i = 0; i != 6; ++i) {
    const auto size = std::strlen(compilers[i]);
    if (size != 0 && size != 64) return 2;
    std::memcpy(value.compiler_sha256[i], compilers[i], size);
  }
  *out = value;
  return 0;
}
}

extern "C" __attribute__((visibility("default"))) int32_t
kad14_component_identity_v1(Kad14ComponentIdentityV1 *out) {
  // A shared Core cannot silently answer an unselected single-family query.
  return KAD14_COMPILER_FAMILY == 2 ? 2 : identity(KAD14_COMPILER_FAMILY, out);
}

extern "C" __attribute__((visibility("default"))) int32_t
kad14_component_identity_v2(const char *tcid, Kad14ComponentIdentityV1 *out) {
  if (!tcid || strnlen(tcid, 65) != 64 || !out
      || out->size != sizeof *out || out->abi_version != 1) return 1;
  if (KAD14_HAS_OE && std::strcmp(tcid, KAD14_TCID_SHA) == 0)
    return identity(0, out);
  if (KAD14_HAS_GNU && std::strcmp(tcid, KAD14_GNU_TCID_SHA) == 0)
    return identity(1, out);
  return 2;
}
