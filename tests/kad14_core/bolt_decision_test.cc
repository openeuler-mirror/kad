/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kad14/decision.h"
#include <cstdio>
#include <cstdlib>
#include <initializer_list>

namespace kad14 { Plan test_decide_observed(const Request&, Platform) noexcept; }
using namespace kad14;
static unsigned checks = 0;
static void check(bool value, const char* name) {
  ++checks;
  if (!value) { std::fprintf(stderr, "FAIL: %s\n", name); std::exit(1); }
}
static Request base() {
  Request r;
  r.optimization = 2;
  r.use = pgo;
  // Check the main obligation independently of R01.
  r.complicated_comparisons = {0, Origin::explicit_user, true};
  r.auto_bolt = {0, Origin::native_default, true};
  r.function_sections = {0, Origin::native_default, true};
  r.ipa_ra = {0, Origin::native_default, true};
  r.align_jumps = r.align_labels = r.align_loops = {1, Origin::native_default, true};
  return r;
}
static Plan plan(const Request& r, Platform p = Platform::qualified_950) {
  return test_decide_observed(r, p);
}

static void absent(const Request& r, Platform platform = Platform::qualified_950) {
  const auto p=plan(r,platform);
  check(!(p.candidates & automatic_bolt) && !(p.selected & automatic_bolt),
        "automatic BOLT absent even with legacy development macro");
  check(!p.main_obligation,"removed action adds no main");
}
int main() {
  static_assert(automatic_bolt == (1u << 17), "automatic_bolt action bit");
  for(auto platform : {Platform::qualified_920b,Platform::qualified_950,Platform::denied,Platform::unknown})
    for(auto family : {Family::oe,Family::gnu}) for(auto language : {Language::c,Language::cxx})
      for(unsigned opt : {2u,3u}) for(uint32_t use : {0u,uint32_t(pgo),uint32_t(cfgo),uint32_t(pgo|cfgo)}) {
        auto r=base();r.family=family;r.language=language;r.optimization=opt;r.use=use;
        r.gnu_ifcvt.origin=Origin::explicit_user;
        std::snprintf(r.mcpu,sizeof r.mcpu,"native");
        absent(r,platform);
      }
  auto link=base();link.stage=Stage::link;link.language=Language::other;
  check(!(plan(link).selected & automatic_bolt),"link selects no automatic BOLT action");
  auto r=base();r.use=cfgo;r.complicated_comparisons={0,Origin::native_default,true};
  const auto p=plan(r);
#ifdef KAD14_DEVELOPMENT_R01
  check(p.selected==r01 && p.main_obligation,"CFGO R01 independent of removed BOLT");
#else
  check(!p.selected && !p.main_obligation,"release admission remains closed");
#endif
  check(!(p.candidates&automatic_bolt),"CFGO does not restore BOLT candidate");
  check(r.function_sections.value==0 && r.ipa_ra.value==0 && r.align_jumps.value==1,
        "Core plan does not mutate native options");
  std::printf("PASS %u BOLT retirement and native constraint checks\n",checks);
}
