/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "native-bolt.h"
#include "../../adapters/oe/product-bolt-api-v1.h"

namespace kad14 {
bool offer_native_bolt_link(const KadOeDriverRequestV8&) noexcept {
  return false;
}
}

/* Supply the provider arguments for this component. */
extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_bolt_arguments_v1(KadOeBoltArgumentsV1* out) {
  if (!out || out->size != sizeof *out || out->abi_version != KAD_OE_BOLT_API_V1)
    return 1;
  static const char* const arguments[] = {
    "-reorder-blocks=cache+", "-reorder-functions=hfsort+", "-split-functions=3",
    "-split-all-cold", "-dyno-stats", "-icf=1", "-use-gnu-stack", "-update-debug-sections"
  };
  *out = {sizeof *out, KAD_OE_BOLT_API_V1,
    sizeof arguments / sizeof arguments[0], 0, arguments};
  return 0;
}
extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_bolt_link_v8(const KadOeBoltLinkRequestV8* r,KadOeBoltLinkResponseV8* out) {
  if (!out || out->size != sizeof *out || out->abi_version != 8) return 1;
  *out = {sizeof *out, 8, 0, 0, -1, -1, nullptr, 0, 0};
  if (!r || r->size != sizeof *r || r->abi_version != 8
      || r->operation > KAD_LINK_VERIFY_V8 || r->observed_lto > 1 || !r->plugin_entry)
    return 1;
  return 2;
}
