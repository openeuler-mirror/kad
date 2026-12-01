/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "../../adapters/oe/product-bridge-v3.h"
#include "../../adapters/oe/product-bridge-v4.h"
#include "../../adapters/oe/product-bridge-v6.h"
#include "../../adapters/oe/product-bridge-v7.h"
#include "../../adapters/oe/product-bridge-v11.h"
#include "../../adapters/oe/product-bridge-v12.h"
#include "../../adapters/gnu/product-bridge-v1.h"
#include "../../adapters/gnu/product-bridge-v2.h"
#include "../../gcc-entry/sha256.h"
#include "kad14/decision.h"
#include "kad14-build-config.h"
#include "kad14-policy-config.h"
#include "context.h"
#include "compiler-compat.h"
#include "api-validation.h"
#include "policy-extension.h"
#include <cstring>
#include <unistd.h>
namespace {
#ifdef KAD14_CUSTOMER_COMPATIBILITY
constexpr const char *OE_LTO_COMPAT=KAD14_OE_LTO_COMPAT,*GNU_LTO_COMPAT=KAD14_GNU_LTO_COMPAT,*LTO_SEMANTICS=KAD14_LTO_SEMANTICS;
#else
constexpr const char *OE_LTO_COMPAT=KAD14_COMBINATION_SHA,*GNU_LTO_COMPAT=KAD14_COMBINATION_SHA,*LTO_SEMANTICS=KAD14_RECIPE_SHA;
#endif
// One frontend translation unit per compiler process. Retain the verified
// selection, not a new platform override or a driver context for attributes.
kad14::Request function_base;
kad14::Plan function_approved;
KadOeActionV1 api_function_actions[KAD_OE_ACTIONS_MAX_V1];
uint32_t api_function_count, api_function_optimization, api_function_size_mode;
void revoke_function_approval() noexcept {
  // GCC 12 bootstrap compilers can ICE while gimplifying aggregate-prvalue
  // assignment for Request's option array. A named default-initialized object
  // preserves every default member initializer without that temporary form.
  kad14::Request initial;
  function_base=initial;
  function_approved={};
  api_function_count=0;
}
bool valid(const KadOeFrontendRequestV3& r) {
  return r.size == sizeof r && r.abi_version == 3 && r.language <= 3
    && r.optimization <= 255 && r.size_mode <= 1 && r.automatic_off <= 1
    && r.output_allows_auto <= 1 && r.native_lp64_le <= 1
    && r.standalone_arcs_or_values <= 1 && r.coverage <= 1
    && r.unknown_profiling <= 1 && r.lto <= 1 && r.reserved == 0
    && r.comparisons_origin <= 3 && r.renaming_origin <= 3
    && (r.comparisons_value == 0 || r.comparisons_value == 1)
    && r.renaming_value >= 0 && r.renaming_value <= 2;
}
bool compiler_matches(bool gnu = false) {
#ifdef KAD14_CUSTOMER_COMPATIBILITY
  return gnu ? kad14::compiler_attached(1,1) : kad14::attach_live_oe(1);
#else
  const auto digest = kad_reference_sha256_file("/proc/self/exe");
  return !digest.empty() && (gnu
    ? (digest == KAD14_GNU_CC1_SHA || digest == KAD14_GNU_CC1PLUS_SHA)
    : (digest == KAD14_CC1_SHA || digest == KAD14_CC1PLUS_SHA));
#endif
}
kad14::Request request(const KadOeFrontendRequestV3& r) {
  kad14::Request q;
  q.language = static_cast<kad14::Language>(r.language);
  q.optimization = r.optimization; q.optimize_size = r.size_mode;
  q.automatic_off = r.automatic_off; q.output_allows_auto = r.output_allows_auto;
  q.native_lp64_little_endian = r.native_lp64_le;
  q.generate = r.generate; q.use = r.use; q.prepare = r.prepare;
  q.standalone_arcs_or_values = r.standalone_arcs_or_values;
  q.coverage = r.coverage; q.unknown_profiling = r.unknown_profiling;
  q.complicated_comparisons = {r.comparisons_value,
    static_cast<kad14::Origin>(r.comparisons_origin),true};
  q.register_renaming = {r.renaming_value,
    static_cast<kad14::Origin>(r.renaming_origin),true};
  return q;
}
const KadGuardTextV1* checked_guard() {
  const auto* guard = kad_guard_text_v1();
  if (!guard || guard->size != sizeof *guard || guard->abi_version != 1
      || guard->guard_abi != 1 || guard->development_test || !guard->text
      || !guard->entry_symbol || !guard->policy_digest || !guard->contract_digest
      || guard->text_length == 0 || guard->text_length >= 4*1024*1024
      || std::strlen(guard->text) != guard->text_length
      || std::strcmp(guard->policy_digest,KAD14_POLICY_SHA)) return nullptr;
  return guard;
}
#if defined(KAD14_DEVELOPMENT_LTO) || defined(KAD14_DEVELOPMENT_GNU_LTO)
bool lto_compiler_matches(bool producer, bool gnu = false) {
#ifdef KAD14_CUSTOMER_COMPATIBILITY
  const unsigned phase=producer?1u:2u;
  return gnu ? kad14::compiler_attached(1,phase) : kad14::attach_live_oe(phase);
#else
  char path[4096];
  const auto n = readlink("/proc/self/exe", path, sizeof(path)-1);
  if (n <= 0 || size_t(n) >= sizeof(path)-1) return false;
  path[n] = 0;
  const auto self = kad_reference_sha256_file(path);
  const char *cc1 = gnu ? KAD14_GNU_CC1_SHA : KAD14_CC1_SHA;
  const char *cc1plus = gnu ? KAD14_GNU_CC1PLUS_SHA : KAD14_CC1PLUS_SHA;
  const char *lto1 = gnu ? KAD14_GNU_LTO1_SHA : KAD14_LTO1_SHA;
  if (producer ? (self != cc1 && self != cc1plus) : self != lto1) return false;
  char* slash = std::strrchr(path, '/');
  if (!slash) return false;
  *slash = 0;
  const auto wrapper = std::string(path)+"/lto-wrapper";
  return kad_reference_sha256_file(wrapper.c_str())
    == (gnu ? KAD14_GNU_LTO_WRAPPER_SHA : KAD14_LTO_WRAPPER_SHA);
#endif
}
#endif
}
extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_frontend_decide_v3(const KadOeFrontendRequestV3* r,
                         KadOeFrontendResponseV3* out) {
  if (!r || !out || out->size != sizeof *out || out->abi_version != 3) return 1;
  out->selected = out->main_obligation = 0; out->guard = nullptr;
  if (!valid(*r)) return 1;
  if (!KAD14_HAS_OE) return 2;
  try {
    // This interface handles non-LTO output.
    if (r->automatic_off || r->lto || !r->output_allows_auto) return 0;
    if (!compiler_matches()) return 2;
    const auto plan = kad14::decide(request(*r));
    if (!plan.selected) return 0;
    const auto* guard = checked_guard();
    if (!guard) return 3;
    out->selected = plan.selected;
    out->main_obligation = plan.main_obligation;
    out->guard = guard;
    return 0;
  } catch (...) { return 4; }
}

static int32_t
lto_decision(const KadOeLtoRequestV4* r, KadOeLtoResponseV4* out, uint32_t version) {
  if (!r || !out || out->size != sizeof *out || out->abi_version != version) return 1;
  out->selected = out->main_obligation = 0; out->guard = nullptr; out->origin = {};
  if (r->size != sizeof *r || r->abi_version != version || r->operation > 1
      || ((version == 6 || version == 10 || version == 11 || version == 12)
          && r->operation != KAD_OE_LTO_CONSUME_V4)
      || r->reserved || !valid(r->frontend) || !r->frontend.lto) return 1;
  if (!KAD14_HAS_OE) return 2;
#ifndef KAD14_DEVELOPMENT_LTO
  // Preserve the obligation carried by existing LTO input.
  return r->operation == KAD_OE_LTO_CONSUME_V4 ? 5 : 0;
#else
  try {
    if (r->operation == KAD_OE_LTO_PRODUCE_V4) {
      if (r->frontend.automatic_off || !r->frontend.output_allows_auto) return 0;
      if (!lto_compiler_matches(true)) return 2;
      const auto plan = kad14::decide(request(r->frontend));
      if (!plan.selected) return 0;
      if (plan.selected & ~(kad14::r01 | kad14::r02)) return 5;
      out->selected = plan.selected;
      out->main_obligation = plan.main_obligation;
      out->origin = {KAD14_TCID_SHA, OE_LTO_COMPAT, LTO_SEMANTICS,
        uint32_t(plan.scene.business) | (uint32_t(plan.scene.performance) << 1),
        plan.scene.prepare, plan.scene.generate, plan.scene.use,
        plan.selected, KAD_OE_LTO_KEEP_NATIVE_PARTITION_V4,
        uint32_t(plan.main_obligation)};
    } else {
      // Use the producer selection for existing LTO input, including in off mode.
      if (!r->frontend.output_allows_auto || !r->frontend.native_lp64_le) return 6;
      if (!lto_compiler_matches(false)) return 2;
      const auto& p = r->origin;
      if (!p.tcid || !p.combination || !p.recipe
          || std::strcmp(p.tcid, KAD14_TCID_SHA)
          || std::strcmp(p.combination, OE_LTO_COMPAT)
          || std::strcmp(p.recipe, LTO_SEMANTICS)
          || !p.scenarios || (p.scenarios & ~3u)
          || ((p.prepare | p.generate | p.use) & ~63u)
          || !p.actions || (p.actions & ~kad14::oe_lto_actions_for_version(version))
          || (p.restrictions & ~(KAD_OE_LTO_NO_COMPARISONS_V4
                                | KAD_OE_LTO_KEEP_NATIVE_PARTITION_V4
                                | (version >= 6 ? uint32_t(KAD_OE_LTO_NO_GIMPLE_IFCVT_V4) : 0u)))
          || p.main_obligation != 1) return 7;
      const auto platform = kad14::observe_platform();
      if (platform != kad14::Platform::qualified_920b
          && platform != kad14::Platform::qualified_950) return 8;
      out->origin = p;
      out->main_obligation = 1;
    }
    out->guard = checked_guard();
    return out->guard ? 0 : 3;
  } catch (...) { return 4; }
#endif
}

extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_lto_v4(const KadOeLtoRequestV4* r, KadOeLtoResponseV4* out) {
  return lto_decision(r,out,4);
}

extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_lto_v6(const KadOeLtoRequestV6* r, KadOeLtoResponseV6* out) {
  return lto_decision(r,out,6);
}
extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_lto_v10(const KadOeLtoRequestV10* r, KadOeLtoResponseV10* out) {
  return lto_decision(r,out,10);
}
extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_lto_v11(const KadOeLtoRequestV11* r, KadOeLtoResponseV11* out) {
  return lto_decision(r,out,11);
}
extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_lto_v12(const KadOeLtoRequestV12* r, KadOeLtoResponseV12* out) {
  if (!out || out->size != sizeof *out || out->abi_version != 12) return 1;
  *out={sizeof *out,12,0,0,nullptr,{},0,0};
  KadOeLtoResponseV4 result{sizeof result,12,0,0,nullptr,{}};
  const int status=lto_decision(r,&result,12);
  if (status) return status;
  out->selected=result.selected; out->main_obligation=result.main_obligation;
  out->guard=result.guard; out->origin=result.origin;
  if ((result.origin.actions & kad14::automatic_lto)
      && !(result.origin.restrictions & KAD_OE_LTO_KEEP_NATIVE_PARTITION_V4))
    out->partition=KAD_PARTITION_ONE_V5;
  return 0;
}

extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_frontend_v5(const KadOeFrontendRequestV5* r, KadOeFrontendResponseV5* out) {
  if (!r || !out || out->size != sizeof *out || out->abi_version != 5) return 1;
  out->selected=out->main_obligation=0; out->guard=nullptr; out->origin={};
  if (r->size != sizeof *r || r->abi_version != 5 || r->reserved || r->frontend_phase > 2
      || !valid(r->frontend) || r->context_fd < 3) return 1;
  if (!KAD14_HAS_OE) return 2;
  try {
    if (!compiler_matches()) return 2;
    kad14::InvocationFacts context;
    const int status=kad14::read_invocation(r->context_fd,context);
    if (status) return status;
    // -save-temps and -no-integrated-cpp run preprocessing before the IR producer.
    if (r->frontend_phase) return 0;
    const auto& f=r->frontend;
    if (context.automatic_lto && (!f.lto || f.automatic_off || !f.output_allows_auto
        || !f.native_lp64_le || f.optimization != 3 || f.size_mode)) return 17;
    if (f.automatic_off || !f.output_allows_auto
        || context.original.output_kind > KAD_OUTPUT_OBJECT_V5) return 0;
    auto q=request(f);
    std::memcpy(q.march,context.march,sizeof q.march);
    std::memcpy(q.mcpu,context.mcpu,sizeof q.mcpu);
    const auto plan=kad14::decide(q);
    if (plan.requires_performance_capability) return 18;
    uint32_t actions=plan.selected;
    if (context.automatic_lto) actions |= kad14::automatic_lto;
    if (!actions) return 0;
    if (actions & ~(kad14::r01 | kad14::r02 | kad14::automatic_lto)) return 5;
    if (f.lto) {
#ifdef KAD14_DEVELOPMENT_LTO
      if (!lto_compiler_matches(true)) return 2;
#else
      return 5;
#endif
    }
    out->guard=checked_guard();
    if (!out->guard) return 3;
    out->selected=actions; out->main_obligation=1;
    if (f.lto) {
      uint32_t restrictions =
        f.comparisons_origin == KAD_OE_EXPLICIT_V3 && !f.comparisons_value
        ? uint32_t(KAD_OE_LTO_NO_COMPARISONS_V4) : 0u;
      if (kad14::keep_native_partition(context.original.partition))
        restrictions |= KAD_OE_LTO_KEEP_NATIVE_PARTITION_V4;
      out->origin={KAD14_TCID_SHA,OE_LTO_COMPAT,LTO_SEMANTICS,
        uint32_t(plan.scene.business)|(uint32_t(plan.scene.performance)<<1),
        plan.scene.prepare,plan.scene.generate,plan.scene.use,actions,
        restrictions,1};
    }
    return 0;
  } catch (...) { return 4; }
}

extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_frontend_v6(const KadOeFrontendRequestV6* r, KadOeFrontendResponseV6* out) {
  function_approved={};
  if (!r || !out || out->size != sizeof *out || out->abi_version != 6) return 1;
  out->selected=out->main_obligation=0; out->guard=nullptr; out->origin={};
  if (r->size != sizeof *r || r->abi_version != 6 || r->reserved
      || r->frontend_phase > 2 || !valid(r->frontend)
      || (r->context_fd != -1 && r->context_fd < 3)
      || r->gimple_ifcvt_value < 0 || r->gimple_ifcvt_value > 1
      || r->gimple_ifcvt_origin > KAD_OE_AUTO_V3) return 1;
  if (!KAD14_HAS_OE) return 2;
  try {
    if (!compiler_matches()) return 2;
    const bool have_context=r->context_fd >= 3;
    kad14::InvocationFacts context;
    if (have_context) {
      const int status=kad14::read_invocation(r->context_fd,context);
      if (status) return status;
    }
    if (r->frontend_phase) return 0;
    const auto& f=r->frontend;
    if (context.automatic_lto && (!f.lto || f.automatic_off || !f.output_allows_auto
        || !f.native_lp64_le || f.optimization != 3 || f.size_mode)) return 17;
    if (f.automatic_off || !f.output_allows_auto
        || (have_context && context.original.output_kind > KAD_OUTPUT_OBJECT_V5)) return 0;
    auto q=request(f);
    std::memcpy(q.march,context.march,sizeof q.march);
    std::memcpy(q.mcpu,context.mcpu,sizeof q.mcpu);
    q.gimple_ifcvt={r->gimple_ifcvt_value,
      static_cast<kad14::Origin>(r->gimple_ifcvt_origin),true};
    const auto plan=kad14::decide(q);
    if (plan.requires_performance_capability) return 18;
    uint32_t actions=plan.selected;
    if (context.automatic_lto) actions |= kad14::automatic_lto;
    if (!actions) return 0;
    if (actions & ~(kad14::r01 | kad14::r02 | kad14::pcxx_ifcvt | kad14::automatic_lto)) return 5;
    if (f.lto) {
#ifdef KAD14_DEVELOPMENT_LTO
      if (!lto_compiler_matches(true)) return 2;
#else
      return 5;
#endif
    }
    out->guard=checked_guard();
    if (!out->guard) return 3;
    out->selected=actions; out->main_obligation=1;
    if (f.lto) {
      uint32_t restrictions =
        f.comparisons_origin == KAD_OE_EXPLICIT_V3 && !f.comparisons_value
        ? uint32_t(KAD_OE_LTO_NO_COMPARISONS_V4) : 0u;
      if (r->gimple_ifcvt_origin == KAD_OE_EXPLICIT_V3 && !r->gimple_ifcvt_value)
        restrictions |= KAD_OE_LTO_NO_GIMPLE_IFCVT_V4;
      if (!have_context || kad14::keep_native_partition(context.original.partition))
        restrictions |= KAD_OE_LTO_KEEP_NATIVE_PARTITION_V4;
      out->origin={KAD14_TCID_SHA,OE_LTO_COMPAT,LTO_SEMANTICS,
        uint32_t(plan.scene.business)|(uint32_t(plan.scene.performance)<<1),
        plan.scene.prepare,plan.scene.generate,plan.scene.use,actions,
        restrictions,1};
    }
    function_base=q; function_approved=plan;
    return 0;
  } catch (...) { return 4; }
}

extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_frontend_v7(const KadOeFrontendRequestV7* r, KadOeFrontendResponseV7* out) {
  // Even malformed V7 calls revoke the process-local prior PCXX selection.
  // Do not reuse it after a caller retries or switches interface versions.
  revoke_function_approval();
  if (!out || out->size != sizeof *out || out->abi_version != 7) return 1;
  out->selected=out->main_obligation=0; out->guard=nullptr; out->origin={};
  if (!r || r->size != sizeof *r || r->abi_version != 7 || r->reserved
      || r->frontend_phase > 2 || !valid(r->frontend)
      || (r->context_fd != -1 && r->context_fd < 3)
      || r->gimple_ifcvt_value < 0 || r->gimple_ifcvt_value > 1
      || r->gimple_ifcvt_origin > KAD_OE_AUTO_V3 || r->native_lto > 1) return 1;
  const KadOeNativeOptionV7* fields[] = {&r->auto_bolt, &r->function_sections,
    &r->align_jumps, &r->align_labels, &r->align_loops, &r->ipa_ra};
  for (const auto* field : fields)
    if (field->function_allows_change > 1) return 1;
  if (!KAD14_HAS_OE) return 2;
  try {
    if (!compiler_matches()) return 2;
    const bool have_context=r->context_fd >= 3;
    kad14::InvocationFacts context;
    if (have_context) {
      const int status=kad14::read_invocation(r->context_fd,context);
      if (status) return status;
    }
    if (r->frontend_phase) return 0;
    const auto& f=r->frontend;
    if (context.automatic_lto && (!f.lto || f.automatic_off || !f.output_allows_auto
        || !f.native_lp64_le || f.optimization != 3 || f.size_mode)) return 17;
    if (f.automatic_off || !f.output_allows_auto
        || (have_context && context.original.output_kind > KAD_OUTPUT_OBJECT_V5)) return 0;
    auto q=request(f);
    std::memcpy(q.march,context.march,sizeof q.march);
    std::memcpy(q.mcpu,context.mcpu,sizeof q.mcpu);
    q.gimple_ifcvt={r->gimple_ifcvt_value,
      static_cast<kad14::Origin>(r->gimple_ifcvt_origin),true};
    q.native_lto = r->native_lto || f.lto || context.automatic_lto
      || (have_context && context.original.lto_intent == 1);
    const auto field = [](const KadOeNativeOptionV7& value) {
      return kad14::Field{value.value,static_cast<kad14::Origin>(value.origin),
                          value.function_allows_change != 0};
    };
    q.auto_bolt=field(r->auto_bolt); q.function_sections=field(r->function_sections);
    q.align_jumps=field(r->align_jumps); q.align_labels=field(r->align_labels);
    q.align_loops=field(r->align_loops); q.ipa_ra=field(r->ipa_ra);
    const auto plan=kad14::decide(q);
    if (plan.requires_performance_capability) return 18;
    uint32_t actions=plan.selected;
    if (context.automatic_lto) actions |= kad14::automatic_lto;
    if (!actions) return 0;
    if (actions & ~(kad14::r01 | kad14::r02 | kad14::pcxx_ifcvt | kad14::automatic_lto
                    | kad14::automatic_bolt)) return 5;
    // No BOLT producer or consumer origin is added to any LTO interface.
    if (f.lto) {
      if (actions & kad14::automatic_bolt) return 5;
#ifdef KAD14_DEVELOPMENT_LTO
      if (!lto_compiler_matches(true)) return 2;
#else
      return 5;
#endif
    }
    const auto* guard=checked_guard();
    if (!guard) return 3;
    out->guard=guard; out->selected=actions; out->main_obligation=1;
    if (f.lto) {
      uint32_t restrictions =
        f.comparisons_origin == KAD_OE_EXPLICIT_V3 && !f.comparisons_value
        ? uint32_t(KAD_OE_LTO_NO_COMPARISONS_V4) : 0u;
      if (r->gimple_ifcvt_origin == KAD_OE_EXPLICIT_V3 && !r->gimple_ifcvt_value)
        restrictions |= KAD_OE_LTO_NO_GIMPLE_IFCVT_V4;
      if (!have_context || kad14::keep_native_partition(context.original.partition))
        restrictions |= KAD_OE_LTO_KEEP_NATIVE_PARTITION_V4;
      out->origin={KAD14_TCID_SHA,OE_LTO_COMPAT,LTO_SEMANTICS,
        uint32_t(plan.scene.business)|(uint32_t(plan.scene.performance)<<1),
        plan.scene.prepare,plan.scene.generate,plan.scene.use,actions,restrictions,1};
    }
    function_base=q; function_approved=plan;
    return 0;
  } catch (...) { return 4; }
}

extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_frontend_v8(const KadOeFrontendRequestV8* r, KadOeFrontendResponseV6* out) {
  revoke_function_approval();
  if (!out || out->size != sizeof *out || out->abi_version != 8) return 1;
  *out={sizeof *out,8,0,0,nullptr,{}};
  if (!r || r->size != sizeof *r || r->abi_version != 8 || r->native_bolt_custom > 1
      || r->reserved || r->frontend.size != sizeof r->frontend || r->frontend.abi_version != 6) return 1;
  KadOeFrontendRequestV7 q{}; q.size=sizeof q; q.abi_version=7;
  q.context_fd=r->frontend.context_fd; q.frontend_phase=r->frontend.frontend_phase;
  q.reserved=r->frontend.reserved; q.frontend=r->frontend.frontend;
  q.gimple_ifcvt_value=r->frontend.gimple_ifcvt_value; q.gimple_ifcvt_origin=r->frontend.gimple_ifcvt_origin;
  q.native_lto=r->native_lto;
  const auto field=[](const KadOeNativeOptionV8& f) {
    return KadOeNativeOptionV7{f.value,f.origin,f.allows};
  };
  q.auto_bolt=field(r->options[KAD_BOLT_V8]);
  q.function_sections=field(r->options[KAD_SECTIONS_V8]);q.ipa_ra=field(r->options[KAD_IPA_RA_V8]);
  q.align_jumps=field(r->options[KAD_JUMPS_V8]);q.align_labels=field(r->options[KAD_LABELS_V8]);
  q.align_loops=field(r->options[KAD_LOOPS_V8]);
  // Explicit native custom BOLT recipes stay native. They cannot silently
  // replace the fixed automatic selection/debug/protection recipe.
  if (r->native_bolt_custom) q.auto_bolt.function_allows_change=0;
  KadOeFrontendResponseV7 result{};result.size=sizeof result;result.abi_version=7;
  const int status=kad_oe_frontend_v7(&q,&result);
  *out=result;out->abi_version=8;return status;
}
namespace {
bool valid_performance_option(unsigned index, const KadOeNativeOptionV8& f) {
  return f.origin <= KAD_OE_AUTO_V3 && f.allows <= 1
    && kad14::performance_option_value_valid(index,f.value);
}
kad14::Field performance_field(const KadOeNativeOptionV8& f) {
  return {f.value, static_cast<kad14::Origin>(f.origin), f.allows != 0};
}
int32_t frontend_options(const KadOeFrontendRequestV8& original,
                        const KadOeNativeOptionV8* options, unsigned count,
                        KadOeFrontendResponseV6* out, uint32_t version) {
  if (original.size != sizeof original || original.abi_version != 8
      || original.native_lto > 1 || original.native_bolt_custom > 1
      || original.reserved
      || original.frontend.size != sizeof original.frontend
      || original.frontend.abi_version != 6
      || original.frontend.reserved || original.frontend.frontend_phase > 2
      || !valid(original.frontend.frontend)
      || (original.frontend.context_fd != -1 && original.frontend.context_fd < 3)
      || original.frontend.gimple_ifcvt_value < 0
      || original.frontend.gimple_ifcvt_value > 1
      || original.frontend.gimple_ifcvt_origin > KAD_OE_AUTO_V3) return 1;
  for (const auto& option : original.options)
    if ((option.value != 0 && option.value != 1)
        || option.origin > KAD_OE_AUTO_V3 || option.allows > 1) return 1;
  for (unsigned i=0;i<count;++i)
    if (!valid_performance_option(i,options[i])) return 1;
  if (!KAD14_HAS_OE) return 2;
  try {
    if (!compiler_matches()) return 2;
    const auto& front=original.frontend;
    const auto& f=front.frontend;
    const bool have_context=front.context_fd>=3;
    kad14::InvocationFacts context;
    if (have_context) {
      const int read_status=kad14::read_invocation(front.context_fd,context);
      if (read_status) return read_status;
    }
    // Validate preprocessing context before the IR-producing compile.
    if (front.frontend_phase) return 0;
    if (context.automatic_lto && (!f.lto || f.automatic_off || !f.output_allows_auto
        || !f.native_lp64_le || f.optimization != 3 || f.size_mode)) return 17;
    if (f.automatic_off || !f.output_allows_auto
        || (have_context && context.original.output_kind>KAD_OUTPUT_OBJECT_V5)) return 0;
    auto q=request(f);
    std::memcpy(q.march,context.march,sizeof q.march);
    std::memcpy(q.mcpu,context.mcpu,sizeof q.mcpu);
    q.gimple_ifcvt={front.gimple_ifcvt_value,
      static_cast<kad14::Origin>(front.gimple_ifcvt_origin),true};
    q.auto_bolt=performance_field(original.options[KAD_BOLT_V8]);
    q.function_sections=performance_field(original.options[KAD_SECTIONS_V8]);
    q.ipa_ra=performance_field(original.options[KAD_IPA_RA_V8]);
    q.align_jumps=performance_field(original.options[KAD_JUMPS_V8]);
    q.align_labels=performance_field(original.options[KAD_LABELS_V8]);
    q.align_loops=performance_field(original.options[KAD_LOOPS_V8]);
    if (original.native_bolt_custom) q.auto_bolt.function_allows_change=false;
    q.native_lto=original.native_lto || f.lto || context.automatic_lto
      || (have_context && context.original.lto_intent==1);
    q.performance_capable=true;
    q.performance_capability_count=count;
    for (unsigned i=0;i<count;++i)
      q.performance_options[i]=performance_field(options[i]);
    const auto plan=kad14::decide(q);
    if (plan.requires_performance_capability) return 18;
    uint32_t actions=plan.selected;
    if (context.automatic_lto) actions|=kad14::automatic_lto;
    if (!actions) return 0;
    const uint32_t supported=kad14::oe_lto_actions_for_version(version);
    if (actions & ~supported) return 5;
    if (f.lto) {
#ifdef KAD14_DEVELOPMENT_LTO
      if (!lto_compiler_matches(true)) return 2;
#else
      return 5;
#endif
    }
    const auto* guard=checked_guard();
    if (!guard) return 3;
    out->selected=actions; out->main_obligation=1; out->guard=guard;
    if (f.lto) {
      uint32_t restrictions=
        f.comparisons_origin==KAD_OE_EXPLICIT_V3 && !f.comparisons_value
          ? uint32_t(KAD_OE_LTO_NO_COMPARISONS_V4) : 0u;
      if (front.gimple_ifcvt_origin==KAD_OE_EXPLICIT_V3 && !front.gimple_ifcvt_value)
        restrictions|=KAD_OE_LTO_NO_GIMPLE_IFCVT_V4;
      if (!have_context || kad14::keep_native_partition(context.original.partition))
        restrictions|=KAD_OE_LTO_KEEP_NATIVE_PARTITION_V4;
      out->origin={KAD14_TCID_SHA,OE_LTO_COMPAT,LTO_SEMANTICS,
        uint32_t(plan.scene.business)|(uint32_t(plan.scene.performance)<<1),
        plan.scene.prepare,plan.scene.generate,plan.scene.use,actions,restrictions,1};
    }
    function_base=q; function_approved=plan;
    return 0;
  } catch (...) { return 4; }
}
int32_t function_options(uint32_t optimization, uint32_t size_mode,
                        const KadOeNativeOptionV8* options, unsigned count,
                        KadOeFunctionResponseV6* out) {
  if (optimization>255 || size_mode>1) return 1;
  for (unsigned i=0;i<count;++i)
    if (!valid_performance_option(i,options[i])) return 1;
  if (!KAD14_HAS_OE || !(function_approved.selected & kad14::list2_actions)) return 0;
  if (function_approved.selected & kad14::list2_actions
      & ~kad14::available_performance_actions(count)) return 18;
  auto q=function_base;
  q.optimization=optimization; q.optimize_size=size_mode;
  q.performance_capable=true;
  q.performance_capability_count=count;
  for (unsigned i=0;i<count;++i)
    q.performance_options[i]=performance_field(options[i]);
  out->retained_actions=kad14::retain_performance_actions(function_base,function_approved,q);
  return 0;
}
}
extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_frontend_v10(const KadOeFrontendRequestV10* r, KadOeFrontendResponseV10* out) {
  revoke_function_approval();
  if (!out || out->size != sizeof *out || out->abi_version != 10) return 1;
  *out={sizeof *out,10,0,0,nullptr,{}};
  if (!r || r->size != sizeof *r || r->abi_version != 10) return 1;
  return frontend_options(r->original,r->options,KAD_OPTIONS_V10,out,10);
}
extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_frontend_v11(const KadOeFrontendRequestV11* r, KadOeFrontendResponseV11* out) {
  revoke_function_approval();
  if (!out || out->size != sizeof *out || out->abi_version != 11) return 1;
  *out={sizeof *out,11,0,0,nullptr,{}};
  if (!r || r->size != sizeof *r || r->abi_version != 11) return 1;
  return frontend_options(r->original,r->options,KAD_OPTIONS_V11,out,11);
}
extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_frontend_v12(const KadOeFrontendRequestV12* r, KadOeFrontendResponseV12* out) {
  revoke_function_approval();
  if (!out || out->size != sizeof *out || out->abi_version != 12) return 1;
  *out={sizeof *out,12,0,0,nullptr,{},0,0,0,{}, {}};
  if (!r || r->size != sizeof *r || r->abi_version != 12) return 1;
  KadOeFrontendResponseV6 result{sizeof result,12,0,0,nullptr,{}};
  const int status=frontend_options(r->original,r->options,KAD_OPTIONS_V12,&result,12);
  if (status) { revoke_function_approval(); return status; }
  out->selected=result.selected; out->main_obligation=result.main_obligation;
  out->guard=result.guard; out->origin=result.origin;
  out->comparisons_value=(result.selected & kad14::r01) ? 1 : 0;
  out->renaming_value=(result.selected & kad14::r02) ? 2 : 0;
  out->gimple_ifcvt_value=(result.selected & kad14::pcxx_ifcvt) ? 1 : 0;
  for (unsigned i=0;i<KAD_OPTIONS_V12;++i)
    if (result.selected & kad14::performance_settings[i].action)
      out->options[i]=kad14::performance_settings[i].value;
  return 0;
}
extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_function_v10(const KadOeFunctionRequestV10* r, KadOeFunctionResponseV10* out) {
  if (!out || out->size != sizeof *out || out->abi_version != 10) return 1;
  out->retained_actions=0;
  if (!r || r->size != sizeof *r || r->abi_version != 10) return 1;
  return function_options(r->optimization,r->size_mode,r->options,KAD_OPTIONS_V10,out);
}
extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_function_v11(const KadOeFunctionRequestV11* r, KadOeFunctionResponseV11* out) {
  if (!out || out->size != sizeof *out || out->abi_version != 11) return 1;
  out->retained_actions=0;
  if (!r || r->size != sizeof *r || r->abi_version != 11) return 1;
  return function_options(r->optimization,r->size_mode,r->options,KAD_OPTIONS_V11,out);
}
extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_function_v12(const KadOeFunctionRequestV12* r, KadOeFunctionResponseV12* out) {
  if (!out || out->size != sizeof *out || out->abi_version != 12) return 1;
  out->retained_actions=0;
  if (!r || r->size != sizeof *r || r->abi_version != 12) return 1;
  return function_options(r->optimization,r->size_mode,r->options,KAD_OPTIONS_V12,out);
}
namespace {
using NativePolicy = void (*)(const KadOeFrontendRequestApiV1&, const KadOeFrontendResponseV12&,
                              const kad14::Request&, kad14::NativePolicyPlan&);
// A source policy may supply the original function or an optional selector.
NativePolicy native_policy() noexcept { return kad14::select_native_policy; }
}
extern "C" __attribute__((visibility("default"))) uint32_t
kad_oe_native_inputs_v1(void) {
  return KAD14_HAS_OE && native_policy() ? KAD_OE_FRONTEND_SCALARS_V1 : 0u;
}
extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_frontend_api_v1(const KadOeFrontendRequestApiV1* r,
                     KadOeFrontendResponseApiV1* out) {
  revoke_function_approval();
  if (!out || out->size!=sizeof *out || out->abi_version!=KAD_OE_API_V1) return 1;
  *out={};out->size=sizeof *out;out->abi_version=KAD_OE_API_V1;
  out->original.size=sizeof out->original;out->original.abi_version=12;
  try {
  if (!r || r->size!=sizeof *r || r->abi_version!=KAD_OE_API_V1 || r->reserved
      || !kad14::native_scalars_valid(r->scalars,r->scalar_count)) return 1;
  const int status=kad_oe_frontend_v12(&r->original,&out->original);
  if (status) return status;
  const NativePolicy policy=native_policy();
  if (!policy) return 0;
  const auto& front=r->original.original.frontend;
  const auto& f=front.frontend;
  if (front.frontend_phase || f.automatic_off || !f.output_allows_auto
      || !f.native_lp64_le || f.size_mode
      || (f.language!=0 && f.language!=1 && f.language!=3)) return 0;
  // Validate compiler and host inputs before selecting an action.
  if (!compiler_matches()) { revoke_function_approval(); return 2; }
  const auto platform=kad14::observe_platform();
  if (!kad14::qualified_host(platform))
    return 0;
  kad14::InvocationFacts context;
  if (front.context_fd>=3) {
    const int rc=kad14::read_invocation(front.context_fd,context);
    if (rc) { revoke_function_approval(); return rc; }
    if (context.original.output_kind>KAD_OUTPUT_OBJECT_V5) return 0;
  }
  auto facts=request(f);
  std::memcpy(facts.march,context.march,sizeof facts.march);
  std::memcpy(facts.mcpu,context.mcpu,sizeof facts.mcpu);
  const auto scene=kad14::classify(facts);
  if (!scene.valid || scene.automatic_blocked || f.coverage || f.unknown_profiling) return 0;
  kad14::NativePolicyPlan plan;
  policy(*r,out->original,facts,plan);
  if (plan.count>KAD_OE_ACTIONS_MAX_V1) { revoke_function_approval(); return 21; }
  if (!plan.count) return 0;
  if (f.lto) {
#ifdef KAD14_DEVELOPMENT_LTO
    if (!lto_compiler_matches(true)) { revoke_function_approval(); return 2; }
#else
    revoke_function_approval();return 5;
#endif
  }
  for (uint32_t i=0;i<plan.count;++i) {
    const auto& a=plan.actions[i];
    if (!kad14::native_key_valid(a.key) || a.type!=KAD_OE_INT32_V1 || a.reserved)
      { revoke_function_approval(); return 21; }
    for (uint32_t j=0;j<i;++j) if (!std::strcmp(a.key,plan.actions[j].key))
      { revoke_function_approval(); return 21; }
    const auto *value=kad14::native_scalar_find(r->scalars,r->scalar_count,a.key);
    if (!value || !(value->capabilities&KAD_OE_WRITE_V1)
        || a.value<value->minimum || a.value>value->maximum)
      { revoke_function_approval(); return 21; }
    // Explicit native settings and values that are already effective do not
    // become new automatic actions or acquire additional obligations.
    if (value->origin!=KAD_OE_DEFAULT_V3 || value->value==a.value) continue;
    api_function_actions[api_function_count++]=a;
  }
  if (!api_function_count) return 0;
  const auto *guard=checked_guard();
  if (!guard) { revoke_function_approval(); return 3; }
  api_function_optimization=f.optimization;api_function_size_mode=f.size_mode;
  out->actions=api_function_actions;out->action_count=api_function_count;
  out->execution_flags=KAD_OE_GENERIC_NATIVE_V1;
  out->original.main_obligation=1;out->original.guard=guard;
  if (f.lto) {
    if (!out->original.origin.actions) {
      uint32_t restrictions=KAD_OE_LTO_KEEP_NATIVE_PARTITION_V4;
      if (front.context_fd>=3 && !kad14::keep_native_partition(context.original.partition))
        restrictions=0;
      if (f.comparisons_origin==KAD_OE_EXPLICIT_V3 && !f.comparisons_value)
        restrictions|=KAD_OE_LTO_NO_COMPARISONS_V4;
      if (front.gimple_ifcvt_origin==KAD_OE_EXPLICIT_V3 && !front.gimple_ifcvt_value)
        restrictions|=KAD_OE_LTO_NO_GIMPLE_IFCVT_V4;
      out->original.origin={KAD14_TCID_SHA,OE_LTO_COMPAT,LTO_SEMANTICS,
        0,f.prepare,f.generate,f.use,0,restrictions,1};
    }
    out->original.origin.actions|=KAD_OE_GENERIC_NATIVE_V1;
  }
  return 0;
  } catch (...) {
    revoke_function_approval();
    *out={};out->size=sizeof *out;out->abi_version=KAD_OE_API_V1;
    out->original.size=sizeof out->original;out->original.abi_version=12;
    return 4;
  }
}
extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_function_api_v1(const KadOeFunctionRequestApiV1* r,
                     KadOeFunctionResponseApiV1* out) {
  if (!out || out->size!=sizeof *out || out->abi_version!=KAD_OE_API_V1) return 1;
  *out={};out->size=sizeof *out;out->abi_version=KAD_OE_API_V1;
  out->original={sizeof out->original,12,0};
  try {
  if (!r || r->size!=sizeof *r || r->abi_version!=KAD_OE_API_V1 || r->reserved
      || !kad14::native_scalars_valid(r->scalars,r->scalar_count)) return 1;
  const int status=kad_oe_function_v12(&r->original,&out->original);
  if (status) return status;
  if (r->original.optimization!=api_function_optimization
      || r->original.size_mode!=api_function_size_mode) return 0;
  static KadOeActionV1 retained[KAD_OE_ACTIONS_MAX_V1];
  for (uint32_t i=0;i<api_function_count;++i) {
    const auto& a=api_function_actions[i];
    const auto *value=kad14::native_scalar_find(r->scalars,r->scalar_count,a.key);
    if (!value || !(value->capabilities&KAD_OE_WRITE_V1)) return 21;
    if (value->origin==KAD_OE_DEFAULT_V3) retained[out->action_count++]=a;
  }
  out->actions=out->action_count ? retained : nullptr;
  return 0;
  } catch (...) {
    revoke_function_approval();
    *out={};out->size=sizeof *out;out->abi_version=KAD_OE_API_V1;
    out->original={sizeof out->original,12,0};
    return 4;
  }
}
/* This symbol explicitly negotiates the additional legacy scalar bits.
 * V10/V11/V12 and function_api_v1 retain their original response vocabulary;
 * old compilers reject bits outside their native-options mask.  The request
 * and response layout stays V1; symbol selection is the capability handshake. */
extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_function_api_v2(const KadOeFunctionRequestApiV1* r,
                      KadOeFunctionResponseApiV1* out) {
  const int status=kad_oe_function_api_v1(r,out);
  if (!status && KAD14_HAS_OE)
    out->original.retained_actions|=kad14::retain_legacy_function_actions(
      function_base,function_approved,r->original.optimization,r->original.size_mode);
  return status;
}

extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_lto_api_v1(const KadOeLtoRequestV12* r, KadOeLtoResponseV12* out) {
  if (!out || out->size!=sizeof *out || out->abi_version!=12) return 1;
  try {
  if (!r || !(r->origin.actions&KAD_OE_GENERIC_NATIVE_V1))
    return kad_oe_lto_v12(r,out);
  *out={sizeof *out,12,0,0,nullptr,{},0,0};
  if (r->size!=sizeof *r || r->abi_version!=12 || r->reserved
      || r->operation!=KAD_OE_LTO_CONSUME_V4 || !valid(r->frontend)
      || !r->frontend.lto) return 1;
#ifndef KAD14_DEVELOPMENT_LTO
  return 5;
#else
  if (!KAD14_HAS_OE || !lto_compiler_matches(false)) return 2;
  if (!r->frontend.output_allows_auto || !r->frontend.native_lp64_le) return 6;
  const auto& p=r->origin;
  if (!p.tcid || !p.combination || !p.recipe || std::strcmp(p.tcid,KAD14_TCID_SHA)
      || std::strcmp(p.combination,OE_LTO_COMPAT) || std::strcmp(p.recipe,LTO_SEMANTICS)
      || (p.scenarios&~3u) || ((p.prepare|p.generate|p.use)&~63u)
      || (p.actions&~(kad14::oe_lto_actions_for_version(12)|KAD_OE_GENERIC_NATIVE_V1))
      || (p.restrictions&~7u) || p.main_obligation!=1) return 7;
  const auto platform=kad14::observe_platform();
  if (!kad14::qualified_host(platform))
    return 8;
  const auto *guard=checked_guard();
  if (!guard) return 3;
  out->origin=p;out->main_obligation=1;out->guard=guard;
  // Keep the native partition transport exactly as the stable legacy
  // execution class; no input policy is re-inferred at the consumer.
  if ((p.actions&kad14::automatic_lto)
      && !(p.restrictions&KAD_OE_LTO_KEEP_NATIVE_PARTITION_V4))
    out->partition=KAD_PARTITION_ONE_V5;
  return 0;
#endif
  } catch (...) {
    revoke_function_approval();
    *out={sizeof *out,12,0,0,nullptr,{},0,0};
    return 4;
  }
}
extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_bolt_origin_v8(uint32_t visible_main, KadOeBoltOriginV8* out) {
  if (!out || out->size != sizeof *out || out->abi_version != 8 || visible_main > 2) return 1;
  *out={};
  return 2;
}

extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_bolt_function_v7(const KadOeBoltFunctionRequestV7* r, KadOeBoltFunctionResponseV7* out) {
  if (!out || out->size != sizeof *out || out->abi_version != 7) return 1;
  out->retained_actions=0;
  if (!r || r->size != sizeof *r || r->abi_version != 7 || r->optimization > 255
      || r->size_mode > 1 || r->native_lto > 1 || r->metadata_available > 1) return 1;
  return 2;
}

extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_function_v6(const KadOeFunctionRequestV6* r, KadOeFunctionResponseV6* out) {
  if (!r || !out || out->size != sizeof *out || out->abi_version != 6) return 1;
  out->retained_actions=0;
  if (r->size != sizeof *r || r->abi_version != 6 || r->optimization > 255
      || r->size_mode > 1 || r->gimple_ifcvt_value < 0 || r->gimple_ifcvt_value > 1
      || r->gimple_ifcvt_origin > KAD_OE_AUTO_V3) return 1;
  return 2;
}

extern "C" __attribute__((visibility("default"))) int32_t
kad_gnu_frontend_decide_v1(const KadGnuFrontendRequestV1* r,
                          KadGnuFrontendResponseV1* out) {
  if (!r || !out || out->size != sizeof *out || out->abi_version != 1) return 1;
  out->selected = out->main_obligation = 0; out->guard = nullptr;
  const auto& f = r->frontend;
  if (r->size != sizeof *r || r->abi_version != 1 || !valid(f)
      || r->ifcvt_value < -1 || r->ifcvt_value > 1
      || f.comparisons_value || f.renaming_value
      || f.comparisons_origin || f.renaming_origin
      || ((f.prepare | f.generate | f.use)
          & ~(kad14::pgo | kad14::autofdo | kad14::branch_use))) return 1;
  if (!KAD14_HAS_GNU) return 2;
  try {
    // Explicit G1 is the plugin's normal compiler algorithm. This API only
    // grants automatic increments, never adds a lock to explicit requests.
    if (f.automatic_off || r->ifcvt_value != -1 || f.lto || !f.output_allows_auto) return 0;
    if (!compiler_matches(true)) return 2;
    auto q = request(f); q.family = kad14::Family::gnu;
    const auto plan = kad14::decide(q);
    if (!plan.selected) return 0;
    if (plan.selected != kad14::g1 || !plan.main_obligation) return 3;
    out->guard = checked_guard();
    if (!out->guard) return 3;
    out->selected = out->main_obligation = 1;
    return 0;
  } catch (...) { return 4; }
}

extern "C" __attribute__((visibility("default"))) int32_t
kad_gnu_lto_v2(const KadGnuLtoRequestV2* r, KadGnuLtoResponseV2* out) {
  if (!r || !out || out->size != sizeof *out || out->abi_version != 2) return 1;
  out->selected=out->main_obligation=0; out->guard=nullptr; out->origin={};
  const auto& q=r->frontend;
  const auto& f=q.frontend;
  if (r->size != sizeof *r || r->abi_version != 2 || r->operation > 1 || r->reserved
      || q.size != sizeof q || q.abi_version != 1 || !valid(f) || !f.lto
      || q.ifcvt_value < -1 || q.ifcvt_value > 1
      || f.comparisons_value || f.renaming_value || f.comparisons_origin || f.renaming_origin
      || ((f.prepare | f.generate | f.use) & ~(kad14::pgo|kad14::autofdo|kad14::branch_use))) return 1;
  if (!KAD14_HAS_GNU) return 2;
#ifndef KAD14_DEVELOPMENT_GNU_LTO
  return r->operation == KAD_GNU_LTO_CONSUME_V2 ? 5 : 0;
#else
  try {
    if (r->operation == KAD_GNU_LTO_PRODUCE_V2) {
      if (f.automatic_off || q.ifcvt_value != -1 || !f.output_allows_auto) return 0;
      if (!lto_compiler_matches(true, true)) return 2;
      auto facts=request(f); facts.family=kad14::Family::gnu;
      const auto plan=kad14::decide(facts);
      if (!plan.selected) return 0;
      if (plan.selected != kad14::g1 || !plan.main_obligation) return 3;
      out->selected=out->main_obligation=1;
      out->origin={KAD14_GNU_TCID_SHA,GNU_LTO_COMPAT,LTO_SEMANTICS,
        uint32_t(plan.scene.business)|(uint32_t(plan.scene.performance)<<1),
        plan.scene.prepare,plan.scene.generate,plan.scene.use,1,0,1};
    } else {
      // Use the function origin recorded by the producer.
      if (!f.output_allows_auto || !f.native_lp64_le) return 6;
      if (!lto_compiler_matches(false, true)) return 2;
      const auto& p=r->origin;
      if (!p.tcid || !p.combination || !p.recipe
          || std::strcmp(p.tcid,KAD14_GNU_TCID_SHA) || std::strcmp(p.combination,GNU_LTO_COMPAT)
          || std::strcmp(p.recipe,LTO_SEMANTICS) || !p.scenarios || (p.scenarios & ~3u)
          || ((p.prepare|p.generate|p.use) & ~(kad14::pgo|kad14::autofdo|kad14::branch_use))
          || p.actions != 1 || p.restrictions || p.main_obligation != 1) return 7;
      const auto platform=kad14::observe_platform();
      if (!kad14::qualified_host(platform)) return 8;
      out->origin=p; out->main_obligation=1;
    }
    out->guard=checked_guard();
    return out->guard ? 0 : 3;
  } catch (...) { return 4; }
#endif
}

extern "C" __attribute__((visibility("default")))
const KadGuardTextCompatV1* kad14_guard_compat_v1(const KadGuardTextV1* guard) {
  if (!guard || guard != checked_guard()) return nullptr;
  {
    const auto* catalog = kad_guard_text_compat_v1();
    if (!catalog || &catalog->base != guard) return nullptr;
    if (catalog->compat_abi != KAD_GUARD_COMPAT_ABI_VERSION
        || catalog->compatible_count > KAD_GUARD_COMPAT_MAX_RESOURCES
        || (catalog->compatible_count && !catalog->compatible_resources)) return nullptr;
    for (unsigned i=0; i<catalog->compatible_count; ++i) {
      const auto& r=catalog->compatible_resources[i];
      if (r.size != sizeof r || r.abi_version != 1 || r.guard_abi != guard->guard_abi
          || r.development_test || !r.text || !r.entry_symbol || !r.startup_symbol
          || !r.contract_digest || !r.policy_digest || !r.text_length
          || r.text_length >= 4*1024*1024 || std::strlen(r.text) != r.text_length
          || std::strcmp(r.policy_digest,guard->policy_digest)) return nullptr;
    }
    return catalog;
  }
}
