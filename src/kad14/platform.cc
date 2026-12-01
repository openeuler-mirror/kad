/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kad14/decision.h"
#if defined(__linux__) && defined(__aarch64__)
#include "platform-policy.h"
#endif
namespace kad14 {
Platform observe_platform() noexcept {
#if defined(__linux__) && defined(__aarch64__)
  try {
    // Reuse the actual Linux collector, including all online MIDRs and its
    // before/after CPU+affinity stability checks. No old policy/TCID is reused.
    const auto f = kad::platform::facts_from_json(kad::platform::collect_linux("native"));
    return detail::evaluate_platform(f);
  } catch (...) { return Platform::unknown; }
#elif defined(__x86_64__) || defined(_M_X64)
  // Compatibility path does not read ARM-specific registers or sysfs MIDRs.
  return Platform::denied;
#else
  return Platform::unknown;
#endif
}
}
