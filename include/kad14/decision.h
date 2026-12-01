/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <cstdint>
#include "performance-profile.h"

// Internal Core interface, not a replacement for the versioned C bridge.
// The bridge must validate actual compiler/component identity before applying
// a plan. No caller-supplied platform qualification or admission input exists.
namespace kad14 {
enum class Family : uint32_t { oe, gnu };
// Preserve the existing wire values; an unknown/LTO language is not Fortran.
enum class Language : uint32_t { c = 0, cxx = 1, other = 2, fortran = 3 };
enum class Stage : uint32_t { compile, driver, link, post_link };
enum class Origin : uint32_t { native_default, explicit_user, public_bundle, kad_auto };
enum class Platform : uint32_t { qualified_920b, qualified_950, denied, unknown };
constexpr bool qualified_host(Platform platform) noexcept {
  return platform == Platform::qualified_920b || platform == Platform::qualified_950;
}
enum Feedback : uint32_t {
  pgo = 1u << 0, cfgo = 1u << 1, cs = 1u << 2,
  autofdo = 1u << 3, bolt = 1u << 4, branch_use = 1u << 5
};
enum Action : uint32_t { r01 = 1u << 0, r02 = 1u << 1, pcxx_ifcvt = 1u << 2,
                         g1 = 1u << 8, automatic_lto = 1u << 16,
                         automatic_bolt = 1u << 17 };
constexpr uint32_t oe_lto_actions_for_version(unsigned version) noexcept {
 if (version!=4 && version!=6 && version!=10 && version!=11 && version!=12) return 0;
 return r01|r02|automatic_lto|(version>=6 ? uint32_t(pcxx_ifcvt) : 0u)
   |(version==10 ? list2_v10_actions : version>=11 ? list2_actions : 0u);
}
struct Field {
  int32_t value = 0;
  Origin origin = Origin::native_default;
  bool function_allows_change = true;
};
constexpr bool performance_option_value_valid(unsigned index, int32_t value) noexcept {
  if (index >= performance_option_count) return false;
  // Composite/unrecognized native alignment strings are represented by
  // INT32_MIN; only the exact value 32 counts as already native.
  if (index == 0) return true;
  if (index == 3 || index == 4 || index == 5) return value >= 0;
  return value == 0 || value == 1;
}
struct Request {
  Family family = Family::oe;
  Language language = Language::c;
  Stage stage = Stage::compile;
  uint32_t optimization = 0;
  bool optimize_size = false, automatic_off = false;
  bool output_allows_auto = true;
  bool native_lp64_little_endian = true;
  // Final decoded effective features, not raw argv presence. Per-feature phase
  // sets retain e.g. PGO use together with CS generation.
  uint32_t generate = 0, use = 0, prepare = 0;
  bool standalone_arcs_or_values = false;
  bool coverage = false, unknown_profiling = false;
  // Effective driver requests before native expansion. Empty means unavailable
  // or not requested, never an inferred platform qualification.
  char march[128]{}, mcpu[128]{};
  Field complicated_comparisons{}, register_renaming{};
  // Older frontend bridges cannot report this option's origin. They must
  // never grant it merely because its absent numeric field would be zero.
  Field gimple_ifcvt{0, Origin::native_default, false};
  Field gnu_ifcvt{-1, Origin::native_default, true};
  // Original native facts, not defaults synthesized by an automatic action.
  bool native_lto = false;
  bool optimization_explicit = false, native_bolt_custom = false;
  // No old bridge can grant this capability. Function/pragma and metadata
  // execution support must be integrated before a bridge reports it as true.
  Field auto_bolt{0, Origin::native_default, false};
  Field function_sections{0, Origin::native_default, false};
  Field align_jumps{0, Origin::native_default, false};
  Field align_labels{0, Origin::native_default, false};
  Field align_loops{0, Origin::native_default, false};
  Field ipa_ra{0, Origin::native_default, false};
  // Each adapter reports only the native facts its version can represent.
  // An older adapter cannot acquire an action through an absent zero field.
  bool performance_capable = false;
  unsigned performance_capability_count = 0;
  Field performance_options[performance_option_count]{};
};
struct Scene {
  bool business = false, performance = false;
  bool automatic_blocked = false, valid = true;
  uint32_t generate = 0, use = 0, prepare = 0;
};
struct Plan {
  Scene scene{};
  Platform platform = Platform::unknown;
  uint32_t candidates = 0, blocked_by_origin = 0, already_native = 0;
  uint32_t blocked_by_function = 0, not_admitted = 0, selected = 0;
  bool requires_performance_capability = false;
  // Obligation added by this plan. Keep existing producer or consumer obligations.
  bool main_obligation = false;
};
Scene classify(const Request&) noexcept;
Platform observe_platform() noexcept;
Plan decide(const Request&) noexcept;
uint32_t retain_performance_actions(const Request&, const Plan&,
                                    const Request&) noexcept;
uint32_t retain_legacy_function_actions(const Request&, const Plan&,
                                        uint32_t, bool) noexcept;
}
