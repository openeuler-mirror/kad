/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kad14/decision.h"
#include "list-model.h"
#include <initializer_list>
#include <cstring>
namespace kad14 {
namespace {
constexpr uint32_t all_feedback = pgo | cfgo | cs | autofdo | bolt | branch_use;
bool valid(const Request& r) noexcept {
  bool performance_valid = true;
  if (r.performance_capable) {
    performance_valid = r.performance_capability_count <= performance_option_count;
    for (unsigned i=0;i<r.performance_capability_count && i<performance_option_count;++i)
      performance_valid &= static_cast<uint32_t>(r.performance_options[i].origin) <= 3
        && performance_option_value_valid(i,r.performance_options[i].value);
  }
  return performance_valid && (r.family == Family::oe || r.family == Family::gnu)
    && (r.language == Language::c || r.language == Language::cxx
        || r.language == Language::other || r.language == Language::fortran)
    && static_cast<uint32_t>(r.stage) <= static_cast<uint32_t>(Stage::post_link)
    && r.optimization <= 255
    && std::memchr(r.march, 0, sizeof r.march)
    && std::memchr(r.mcpu, 0, sizeof r.mcpu)
    && (r.complicated_comparisons.value == 0 || r.complicated_comparisons.value == 1)
    && r.register_renaming.value >= 0 && r.register_renaming.value <= 2
    && static_cast<uint32_t>(r.complicated_comparisons.origin) <= 3
    && static_cast<uint32_t>(r.register_renaming.origin) <= 3
    && static_cast<uint32_t>(r.gimple_ifcvt.origin) <= 3
    && static_cast<uint32_t>(r.gnu_ifcvt.origin) <= 3;
}
// Action IDs handled by the OE frontend adapter.
struct ActionSpec {
  uint32_t id;
  Field Request::*field;
  int32_t value;
  bool protect_main;
  uint32_t scenes;
};
constexpr uint32_t business_scene = 1u, performance_scene = 2u;
constexpr uint32_t oe_action_scenes(uint32_t action) noexcept {
#ifdef KAD14_RELEASE_LIST2_R01
  if (action == r01)
    return business_scene | (KAD14_RELEASE_LIST2_R01 ? performance_scene : 0u);
  return performance_scene;
#else
  (void)action;
  return business_scene | performance_scene;
#endif
}
constexpr ActionSpec actions[] = {
  {r01, &Request::complicated_comparisons, 1, true, oe_action_scenes(r01)},
#ifdef KAD14_DEVELOPMENT_R02
  {r02, &Request::register_renaming, 2, true, oe_action_scenes(r02)},
#endif
};
// Check action prerequisites after classifying the invocation.
bool admitted(const Request& r, uint32_t action) noexcept {
#ifdef KAD14_RELEASE_LIST2_ACTIONS
  if (action & list2_actions)
    return r.family == Family::oe && r.performance_capable
      && r.optimization == 3 && !r.prepare
      && (!(r.generate | r.use)
          || (r.generate == pgo && !r.use) || (!r.generate && r.use == pgo))
      && (action & KAD14_RELEASE_LIST2_ACTIONS) != 0;
#endif
#ifdef KAD14_DEVELOPMENT_G1
  if (r.family == Family::gnu) {
    if (action != g1 || r.optimization != 3 || r.prepare) return false;
    return !(r.generate | r.use)
      || (!r.use && r.generate == pgo) || (!r.generate && r.use == pgo);
  }
#endif
#if defined(KAD14_DEVELOPMENT_R01) || defined(KAD14_DEVELOPMENT_R02)
  bool enabled = false;
#ifdef KAD14_DEVELOPMENT_R01
  enabled |= action == r01;
#endif
#ifdef KAD14_DEVELOPMENT_R02
  enabled |= action == r02;
#endif
  if (!enabled || r.prepare) return false;
  if (!(r.generate | r.use)) return r.optimization == 3;
  // CFGO-use=DIR also sets native PGO-use. Bare CFGO-use does not.
  if (r.optimization != 2 && r.optimization != 3) return false;
  return (!r.use && (r.generate == cfgo || r.generate == (pgo | cfgo)))
    || (!r.generate && (r.use == cfgo || r.use == (pgo | cfgo)));
#else
  (void)r; (void)action;
  return false;
#endif
}
// Each bit describes the same native action throughout. The response retains
// the established diagnostic precedence when several reasons apply to one action.
struct ActionDelta {
  uint32_t offered = 0, at_target = 0, retained_origin = 0;
  uint32_t immutable = 0, admitted_actions = 0, protected_actions = 0;

  void observe(uint32_t action, const Field& host, int32_t target,
               bool can_admit, bool protect_main) noexcept {
    offered |= action;
    if (host.value == target) at_target |= action;
    if (host.origin != Origin::native_default) retained_origin |= action;
    if (!host.function_allows_change) immutable |= action;
    if (can_admit) admitted_actions |= action;
    if (protect_main) protected_actions |= action;
  }

  void apply(Plan& plan) const noexcept {
    plan.candidates = offered;
    plan.blocked_by_origin = offered & retained_origin;
    const uint32_t owned_by_host = offered & ~retained_origin;
    plan.already_native = owned_by_host & at_target;
    const uint32_t delta = owned_by_host & ~at_target;
    plan.blocked_by_function = delta & immutable;
    const uint32_t mutable_delta = delta & ~immutable;
    plan.not_admitted = mutable_delta & ~admitted_actions;
    plan.selected = mutable_delta & admitted_actions;
    plan.main_obligation = (plan.selected & protected_actions) != 0;
  }
};
Plan decide_observed(const Request& r, Platform platform) noexcept {
  Plan p; p.scene = classify(r); p.platform = platform;
  if (!p.scene.valid || r.automatic_off || r.optimize_size || !r.output_allows_auto
      || !r.native_lp64_little_endian
      || !qualified_host(platform)
      || p.scene.automatic_blocked || r.stage != Stage::compile
      || (r.optimization != 2 && r.optimization != 3)
      || (r.language != Language::c && r.language != Language::cxx
          && r.language != Language::fortran)
      || !invocation_applicable(platform, r)) return p;
  ActionDelta delta;
  if (r.family == Family::gnu) {
    delta.observe(g1, r.gnu_ifcvt, 1, admitted(r, g1), true);
    delta.apply(p);
    return p;
  }
  const uint32_t scene_mask = (p.scene.business ? business_scene : 0u)
    | (p.scene.performance ? performance_scene : 0u);
#ifdef KAD14_RELEASE_LIST2_ACTIONS
  if (KAD14_RELEASE_LIST2_ACTIONS && (scene_mask & performance_scene)
      && (!r.performance_capable
          || (uint32_t(KAD14_RELEASE_LIST2_ACTIONS)
              & ~available_performance_actions(r.performance_capability_count)))) {
    p.requires_performance_capability = true;
    return p;
  }
#endif
  if ((scene_mask & performance_scene) && r.performance_capable) {
    for (unsigned i = 0; i < r.performance_capability_count; ++i) {
      const uint32_t action = performance_settings[i].action;
      const Field& field = r.performance_options[i];
      delta.observe(action, field, performance_settings[i].value, admitted(r, action), true);
    }
  }
  for (const auto& spec : actions) {
    if (!(spec.scenes & scene_mask)) continue;
    if (spec.id == pcxx_ifcvt
        && (r.language != Language::cxx || r.optimization != 3)) continue;
    delta.observe(spec.id, r.*(spec.field), spec.value, admitted(r, spec.id), spec.protect_main);
  }
  delta.apply(p);
  return p;
}
}
Scene classify(const Request& r) noexcept {
  Scene s;
  s.generate = r.generate; s.use = r.use; s.prepare = r.prepare;
  const auto feedback = r.generate | r.use | r.prepare;
  s.valid = valid(r);
  const bool target_match = s.valid && matching_target_option(r);
  const bool performance_options = r.optimization == 3 && !r.optimize_size
    && (r.family == Family::gnu || target_match);
  const bool oe_cfgo = r.family == Family::oe && ((r.generate | r.use) & cfgo);
  const bool c_or_cxx = r.language == Language::c || r.language == Language::cxx;
  // Overlapping OE business and performance requests retain native options.
  s.business = oe_cfgo && !performance_options && c_or_cxx && !(feedback & (cs | bolt));
  s.performance = performance_options && !oe_cfgo && (c_or_cxx || r.language == Language::fortran);
  const bool unknown_bits = ((r.generate | r.use | r.prepare) & ~all_feedback) != 0;
  // Independent collection is preparation only. Complete decoded workflows
  // take precedence over their derived arcs/values flags.
  s.automatic_blocked = !s.valid || unknown_bits || r.coverage || r.unknown_profiling
    || (r.standalone_arcs_or_values && !(feedback & all_feedback));
  return s;
}
Plan decide(const Request& r) noexcept { return decide_observed(r, observe_platform()); }
uint32_t retain_legacy_function_actions(const Request& base, const Plan& approved,
                                        uint32_t optimization, bool size) noexcept {
  if (!(approved.selected & (r01 | r02))) return 0;
  auto q=base;
  q.optimization=optimization; q.optimize_size=size;
  // Reevaluate only the previously approved actions on the same observed
  // platform. Native function overrides are enforced by the caller; no
  // function can acquire an action that its translation unit did not select.
  return decide_observed(q,approved.platform).selected
    & approved.selected & (r01 | r02);
}
uint32_t retain_performance_actions(const Request& base, const Plan& approved,
                                    const Request& current) noexcept {
  if (!(approved.selected & list2_actions) || !base.performance_capable
      || !current.performance_capable || !valid(current)) return 0;
  auto q = base;
  q.optimization = current.optimization;
  q.optimize_size = current.optimize_size;
  q.performance_capability_count = current.performance_capability_count;
  for (unsigned i = 0; i < current.performance_capability_count && i<performance_option_count; ++i) {
    q.performance_options[i] = current.performance_options[i];
    // Native option nodes may hold our already applied value. Recover the
    // original default only when no explicit/function override is present.
    if (q.performance_options[i].origin == Origin::native_default)
      q.performance_options[i].value = base.performance_options[i].value;
  }
  return decide_observed(q, approved.platform).selected
    & approved.selected & list2_actions;
}
#ifdef KAD14_CORE_TEST
// Only linked into the test executable. This is not a product authorization API.
Plan test_decide_observed(const Request& r, Platform p) noexcept { return decide_observed(r,p); }
#endif
}
