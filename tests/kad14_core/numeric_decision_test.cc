/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kad14/decision.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
namespace kad14 { Plan test_decide_observed(const Request&, Platform) noexcept; }
using namespace kad14;
static unsigned checks;
static void check(bool ok, const char* what) {
  ++checks;
  if (!ok) { std::fprintf(stderr,"FAIL: %s\n",what); std::exit(1); }
}
int main() {
  for (auto platform : {Platform::qualified_920b,Platform::qualified_950})
    for (auto language : {Language::c,Language::cxx}) {
      Request base; base.language=language; base.optimization=3;
      std::strcpy(base.mcpu,"native");
      for (unsigned scene : {1u,2u,3u}) {
        auto r=base;
        if (scene&1u) r.use=cfgo|pgo;
        if (!(scene&2u)) { r.optimization=2; r.mcpu[0]=0; }
        auto p=test_decide_observed(r,platform);
        if (scene==3) {
          check(!p.scene.business && !p.scene.performance && !p.candidates && !p.selected
                && !p.main_obligation,"combined input excludes both flag and numeric actions");
          continue;
        }
        check(p.selected==(r01|r02) && p.main_obligation,"single scene selects development flag and numeric action");
        r.complicated_comparisons.origin=Origin::explicit_user;
        for (auto origin : {Origin::native_default,Origin::explicit_user,Origin::public_bundle,Origin::kad_auto})
          for (int value : {0,1,2}) {
            r.register_renaming={value,origin,true};p=test_decide_observed(r,platform);
            const bool selected=origin==Origin::native_default && value!=2;
            check(p.selected==(selected?uint32_t(r02):0u),"numeric explicit/public/previous-auto values preserved");
            check(p.main_obligation==selected,"only selected numeric increment adds main");
            check((p.already_native&r02)==(origin==Origin::native_default&&value==2?uint32_t(r02):0u),"same native numeric value adds nothing");
          }
        r.register_renaming={0,Origin::native_default,false};
        p=test_decide_observed(r,platform);
        check(!p.selected && (p.blocked_by_function&r02),"function constraint preserves numeric value");
        r.register_renaming={0,Origin::native_default,true};
        r.automatic_off=true;check(!test_decide_observed(r,platform).selected,"off suppresses numeric increment");
        r.automatic_off=false;
        for (int invalid : {-1,3,0x7fffffff}) {
          r.register_renaming.value=invalid;
          p=test_decide_observed(r,platform);
          check(!p.scene.valid && !p.selected,"numeric field rejects outside native 0..2 range");
        }
      }
      for (auto phase : {uint32_t(cfgo),uint32_t(cfgo|pgo)}) {
        auto r=base;r.optimization=2;r.mcpu[0]=0;r.generate=phase;
        check(test_decide_observed(r,platform).selected==(r01|r02),"single CFGO generation supports bounded test list");
        r.use=phase;check(!test_decide_observed(r,platform).selected,"mixed phases not admitted");
      }
      for (auto flow : {pgo,cs,autofdo,bolt,branch_use}) {
        auto r=base;r.use=flow;
        check(!test_decide_observed(r,platform).selected,"unvalidated feedback cannot inherit plain P numeric admission");
      }
      auto r=base;r.mcpu[0]=0;
      check(!test_decide_observed(r,platform).selected,"O3 alone has no OE list");
      r=base;r.family=Family::gnu;
      check(!(test_decide_observed(r,platform).selected&r02),"OE parameter never reaches GNU");
      for (auto denied : {Platform::denied,Platform::unknown})
        check(!test_decide_observed(base,denied).selected,"parameter cannot grant platform qualification");
    }
  std::printf("numeric decision checks=%u PASS\n",checks);
}
