/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include "../../adapters/oe/product-api-v1.h"
#include "kad14/decision.h"
namespace kad14 {
/* Optional selections from advertised native capabilities. The bridge validates
 * values and applies explicit option precedence. */
struct NativePolicyPlan {
  KadOeActionV1 actions[KAD_OE_ACTIONS_MAX_V1]{};
  uint32_t count=0;
};
inline constexpr void (*select_native_policy)(const KadOeFrontendRequestApiV1&,
                                const KadOeFrontendResponseV12&,
                                const Request&,
                                NativePolicyPlan&) = nullptr;
}
