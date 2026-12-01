/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kad14/decision.h"
#include "../../adapters/oe/product-bridge-v11.h"
#include <cassert>
#include <cstring>
#include <cstdio>
#include <initializer_list>
#include <cstddef>
#include <climits>
namespace kad14 {
Plan test_decide_observed(const Request&, Platform) noexcept;
Platform observe_platform() noexcept { return Platform::unknown; }
}
int main() {
 using namespace kad14;
 constexpr uint32_t recipe_actions=KAD14_RELEASE_LIST2_ACTIONS;
 static_assert(release_performance_actions==0x1ffcfef8u);
 static_assert(unsigned(KAD_OPTIONS_V10)==performance_v10_option_count);
 static_assert(unsigned(KAD_OPTIONS_V11)==performance_option_count);
 static_assert(unsigned(KAD_LIST2_ACTIONS_V10)==list2_v10_actions);
 static_assert(unsigned(KAD_LIST2_ACTIONS_V11)==list2_actions);
 static_assert(offsetof(KadOeFrontendRequestV10,options)==offsetof(KadOeFrontendRequestV11,options));
 static_assert(offsetof(KadOeFunctionRequestV10,options)==offsetof(KadOeFunctionRequestV11,options));
 static_assert(sizeof(KadOeNativeOptionV8)==3*sizeof(uint32_t));
 static_assert(sizeof(KadOeFunctionRequestV11)==(4+3*23)*sizeof(uint32_t));
 static_assert(sizeof(KadOeLtoRequestV11)==sizeof(KadOeLtoRequestV10));
 static_assert((list2_actions&(g1|automatic_lto|automatic_bolt|r01|r02|pcxx_ifcvt))==0);
 const int expected[]={32,1,1,96,96,128,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1};
 const uint32_t expected_bits[]={3,4,5,6,7,9,10,11,12,13,14,15,18,19,20,21,22,23,24,25,26,27,28};
 for (unsigned i=0;i<performance_option_count;++i) assert(performance_settings[i].value==expected[i]);
 for (unsigned i=0;i<performance_option_count;++i) assert(performance_settings[i].action==(1u<<expected_bits[i]));
 assert(available_performance_actions(10)==list2_v10_actions);
 assert(available_performance_actions(23)==list2_actions);
 assert(oe_lto_actions_for_version(4)==(r01|r02|automatic_lto));
 assert(oe_lto_actions_for_version(6)==(r01|r02|pcxx_ifcvt|automatic_lto));
 assert(oe_lto_actions_for_version(10)==(r01|r02|pcxx_ifcvt|automatic_lto|list2_v10_actions));
 assert(oe_lto_actions_for_version(11)==(r01|r02|pcxx_ifcvt|automatic_lto|list2_actions));
 assert(oe_lto_actions_for_version(12)==oe_lto_actions_for_version(11));
 for (auto version:{0u,3u,5u,7u,9u,13u,UINT_MAX}) assert(!oe_lto_actions_for_version(version));
 for (const auto& setting:performance_settings) {
  const auto action=setting.action;
  assert(!(action&~oe_lto_actions_for_version(11)));
  assert(bool(action&~oe_lto_actions_for_version(10))==bool(action&~list2_v10_actions));
 }
 for (auto action:{g1,automatic_bolt,Action(1u<<29),Action(1u<<30),Action(1u<<31)})
  assert(action&~oe_lto_actions_for_version(11));
 assert(performance_option_value_valid(0,INT_MIN));
 assert(!performance_option_value_valid(23,0));
 for (auto cpu:{Platform::qualified_920b,Platform::qualified_950}) {
  Request base; base.optimization=3; std::strcpy(base.mcpu,"hip12");base.performance_capable=true;
  base.performance_capability_count=performance_option_count;
  auto run=[&](const Request& q){return test_decide_observed(q,cpu);};
  auto p=run(base);assert(p.selected==recipe_actions && p.main_obligation && !(p.selected&r01));
  auto q=base;q.performance_capable=false;
  assert(!run(q).selected && run(q).requires_performance_capability);
  q=base;q.performance_capability_count=performance_v10_option_count;
  if (recipe_actions==list2_v10_actions) assert(run(q).selected==recipe_actions);
  else assert(!run(q).selected && run(q).requires_performance_capability && !run(q).main_obligation);
  q=base;q.performance_capability_count=0;
  assert(!run(q).selected && run(q).requires_performance_capability);
  q=base;q.performance_capability_count=performance_option_count+1;
  assert(!run(q).selected && !run(q).scene.valid);
  q=base;q.mcpu[0]=0;assert(!run(q).selected);std::strcpy(q.march,"native");assert(run(q).selected==recipe_actions);
  for (unsigned i=0;i<performance_option_count;++i) {
   for (auto origin:{Origin::explicit_user,Origin::public_bundle,Origin::kad_auto}) {
    q=base;q.performance_options[i].origin=origin;
    assert(run(q).selected==(recipe_actions&~performance_settings[i].action));
    assert(run(q).blocked_by_origin&performance_settings[i].action);
   }
   q=base;q.performance_options[i].value=performance_settings[i].value;
   assert(run(q).selected==(recipe_actions&~performance_settings[i].action));
   assert(run(q).already_native&performance_settings[i].action);
   q=base;q.performance_options[i].function_allows_change=false;
   assert(run(q).selected==(recipe_actions&~performance_settings[i].action));
   assert(run(q).blocked_by_function&performance_settings[i].action);
   q=base;q.performance_options[i].origin=Origin(4);
   assert(!run(q).selected && !run(q).scene.valid);
   q=base;q.performance_options[i].value=-1;
   assert(performance_option_value_valid(i,-1)==(i==0));
   if (i) assert(!run(q).selected && !run(q).scene.valid);
   if (i!=0 && i!=3 && i!=4 && i!=5) {
    q=base;q.performance_options[i].value=2;
    assert(!run(q).selected && !run(q).scene.valid);
   }
  }
  auto current=base;
  for (unsigned i=0;i<performance_option_count;++i) current.performance_options[i].value=performance_settings[i].value;
  assert(retain_performance_actions(base,p,current)==recipe_actions);
  for (unsigned i=0;i<performance_option_count;++i) {
   current.performance_options[i].origin=Origin::explicit_user;
   assert(retain_performance_actions(base,p,current)==(recipe_actions&~performance_settings[i].action));
   current.performance_options[i].origin=Origin::native_default;
   current.performance_options[i].function_allows_change=false;
   assert(retain_performance_actions(base,p,current)==(recipe_actions&~performance_settings[i].action));
   current.performance_options[i].function_allows_change=true;
  }
  current.optimization=2;assert(!retain_performance_actions(base,p,current));
  current=base;current.optimize_size=true;assert(!retain_performance_actions(base,p,current));
  for (auto lang:{Language::c,Language::cxx,Language::fortran}) {
   q=base;q.language=lang;assert(run(q).selected==recipe_actions);
   q.generate=cfgo;assert(!run(q).selected && !run(q).main_obligation);
   q.generate=0;q.use=cfgo|pgo;assert(!run(q).selected);
  }
  q=base;q.automatic_off=true;assert(!run(q).selected);
  q=base;q.optimization=2;assert(!run(q).selected);
  q=base;q.optimize_size=true;assert(!run(q).selected);
  q=base;q.prepare=pgo;assert(!run(q).selected);
  q=base;q.generate=pgo;assert(run(q).selected==recipe_actions);
  q=base;q.use=pgo;assert(run(q).selected==recipe_actions);
  q=base;q.use=autofdo;assert(!run(q).selected);
  q=base;q.native_lto=false;assert(run(q).selected==recipe_actions);
  q=base;for(unsigned i=0;i<performance_option_count;++i)q.performance_options[i].value=performance_settings[i].value;
  assert(!run(q).selected && !run(q).main_obligation);
  q=base;q.mcpu[0]=0;q.optimization=2;q.generate=cfgo;
  assert(run(q).selected==r01 && run(q).main_obligation);
  // Function filtering is derived from the actual approved CFGO plan, not
  // from an injected selected mask or a second hardware authorization path.
  for (auto language:{Language::c,Language::cxx})
   for (unsigned level:{2u,3u}) for (bool use:{false,true}) {
    Request business;business.language=language;business.optimization=level;
    if(use)business.use=cfgo|pgo;else business.generate=cfgo;
    const auto approved=run(business);
    assert(approved.selected==r01 && approved.main_obligation);
    assert(retain_legacy_function_actions(business,approved,2,false)==r01);
    assert(retain_legacy_function_actions(business,approved,3,false)==r01);
    for(unsigned low:{0u,1u})
     assert(!retain_legacy_function_actions(business,approved,low,false));
    assert(!retain_legacy_function_actions(business,approved,2,true));
    assert(!retain_legacy_function_actions(business,approved,3,true));
    // Filtering a size/low-level function must not mutate the TU approval.
    assert(retain_legacy_function_actions(business,approved,2,false)==r01);
    Plan empty{};
    assert(!retain_legacy_function_actions(business,empty,2,false));
    assert(!retain_legacy_function_actions(business,empty,3,false));
    auto explicit_business=business;
    explicit_business.complicated_comparisons.origin=Origin::explicit_user;
    const auto explicit_plan=run(explicit_business);
    assert(!explicit_plan.selected);
    assert(!retain_legacy_function_actions(explicit_business,explicit_plan,2,false));
    auto denied=business;denied.automatic_off=true;
    const auto denied_plan=run(denied);
    assert(!denied_plan.selected);
    assert(!retain_legacy_function_actions(denied,denied_plan,3,false));
   }
  assert(!retain_legacy_function_actions(base,p,3,false));
  q=base;q.family=Family::gnu;q.mcpu[0]=0;
  assert(run(q).selected==g1);
 }
 Request q;q.optimization=3;std::strcpy(q.mcpu,"native");q.performance_capable=true;
 q.performance_capability_count=performance_option_count;
 for(auto cpu:{Platform::unknown,Platform::denied})assert(!test_decide_observed(q,cpu).selected);
 std::puts("Performance profile checks passed");
}
