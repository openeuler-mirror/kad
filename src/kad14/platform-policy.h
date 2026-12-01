/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include "kad14/decision.h"
#include "../../core/platform/evaluator.h"
#include "kad14-policy-config.h"
#include <algorithm>
#include <set>
namespace kad14::detail {
// Private pure evaluator for already-collected facts. It does not authenticate
// observations or issue a Session. Production calls this only from the live
// collector below; tests exercise policy on all build architectures.
inline Platform evaluate_platform(const kad::platform::PlatformFactsV1& f) {
  const auto policy = nlohmann::json::parse(kad14_policy_json);
  if (f.arch != "aarch64") return Platform::denied;
  if (!f.environment_valid || !f.sets_valid || !f.stable
      || !f.hwcap_valid || !f.hwcap2_valid) return Platform::unknown;
  if (f.os != "linux") return Platform::denied;
  const auto required = policy.at("required_hwcap").get<uint64_t>();
  const auto required2 = policy.at("required_hwcap2").get<uint64_t>();
  if ((f.hwcap & required) != required || (f.hwcap2 & required2) != required2) return Platform::denied;
  const std::set<unsigned> online(f.online.begin(), f.online.end());
  const std::set<unsigned> allowed(f.allowed.begin(), f.allowed.end());
  if (online.empty() || allowed.empty() || online.size() != f.online.size()
      || allowed.size() != f.allowed.size() || f.cpus.size() != online.size()
      || !std::includes(online.begin(),online.end(),allowed.begin(),allowed.end()))
    return Platform::unknown;
  std::set<unsigned> seen;
  unsigned part = 0;
  for (const auto& c : f.cpus) {
    if (!c.valid || !online.count(c.id) || !seen.insert(c.id).second || c.midr > UINT32_MAX)
      return Platform::unknown;
    const auto current = unsigned((c.midr >> 4) & 0xfffu);
    bool accepted = false;
    for (const auto& e : policy.at("entries")) {
      const unsigned variant = unsigned((c.midr >> 20) & 15u), rev = unsigned(c.midr & 15u);
      if (e.at("implementer") == ((c.midr >> 24) & 255u) && e.at("part") == current
          && e.at("state") == "SUPPORTED" && variant >= e.at("variant_min").get<unsigned>()
          && variant <= e.at("variant_max").get<unsigned>() && rev >= e.at("revision_min").get<unsigned>()
          && rev <= e.at("revision_max").get<unsigned>()) accepted = true;
    }
    if (!accepted) return Platform::denied;
    if (part && part != current) return Platform::unknown;
    part = current;
  }
  if (part == 0xd02u) return Platform::qualified_920b;
  if (part == 0xd06u) return Platform::qualified_950;
  return Platform::unknown;
}
}
