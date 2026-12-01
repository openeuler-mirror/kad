/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kad14/decision.h"
#include "../../src/kad14/list-model.h"
#include <cassert>
#include <cstring>
#include <cstdio>
#include <initializer_list>
namespace kad14 {
Plan test_decide_observed(const Request&, Platform) noexcept;
Platform observe_platform() noexcept { return Platform::unknown; }
}
int main() {
  using namespace kad14;
#ifdef KAD14_DEVELOPMENT_R02
  constexpr auto performance_action=r02;
#else
  constexpr auto performance_action=r01;
#endif
  // Each row combines the results of three separate compiler invocations.
  Request members[3];
  members[0].optimization = 2;
  members[0].generate = cfgo;
  members[1].optimization = 3;
  std::strcpy(members[1].mcpu, "hip09");
  members[2].family = Family::gnu;
  members[2].optimization = 3;
  for (auto cpu : {Platform::unknown, Platform::qualified_920b, Platform::qualified_950})
    for (unsigned mask = 0; mask < 8; ++mask) {
      bool projected = invocation_applicable(cpu, Request{});
      for (unsigned i = 0; i < 3; ++i)
        if (mask & (1u << i)) projected |= invocation_applicable(cpu, members[i]);
      assert(projected == (cpu != Platform::unknown && mask != 0));
    }

  // Cross-check every raw feature class against the existing scene contract,
  // including unknown and denied CPU, size mode, and both C-family frontends.
  unsigned checked = 0;
  for (auto cpu : {Platform::unknown, Platform::denied, Platform::qualified_920b, Platform::qualified_950})
    for (auto family : {Family::oe, Family::gnu})
      for (auto lang : {Language::other, Language::c, Language::cxx, Language::fortran})
        for (unsigned opt : {0u, 2u, 3u})
          for (unsigned flags = 0; flags < 16; ++flags) {
            Request q;
            q.family = family;
            q.language = lang;
            q.optimization = opt;
            if (flags & 1) std::strcpy(q.march, "native");
            if (flags & 2) q.generate = cfgo;
            if (flags & 4) q.prepare = cs;
            q.optimize_size = flags & 8;
            const Scene scene = classify(q);
            const bool qualified = cpu == Platform::qualified_920b || cpu == Platform::qualified_950;
            const bool expected = qualified && !q.optimize_size && (opt == 2 || opt == 3)
                                  && (scene.business || scene.performance);
            assert(invocation_applicable(cpu, q) == expected);
            ++checked;
          }
  for (auto cpu : {Platform::qualified_920b,Platform::qualified_950}) {
    Request q; q.optimization=3;
    auto run=[&] { return test_decide_observed(q,cpu); };
    assert(!run().selected);
    std::strcpy(q.mcpu,"hip09"); assert(run().selected==performance_action && run().main_obligation);
    auto& field=performance_action==r01 ? q.complicated_comparisons : q.register_renaming;
    field.origin=Origin::explicit_user; assert(!run().selected);
    field.origin=Origin::native_default;
    for (auto language : {Language::c,Language::cxx,Language::fortran}) {
      q.language=language;q.use=cfgo|pgo;
      auto combined=run();
      assert(!combined.scene.business && !combined.scene.performance && !combined.candidates
             && !combined.selected && !combined.main_obligation);
    }
    q.use=0;q.language=Language::c;
    q.automatic_off=true;assert(!run().selected);q.automatic_off=false;
    q.optimization=2; q.mcpu[0]=0;q.generate=cfgo;assert(run().selected==r01);
    q.generate=0;q.use=cfgo|pgo;assert(run().selected==r01);
    q.use=pgo;assert(!run().selected);
    q.use=0;q.family=Family::gnu;q.optimization=3;assert(run().selected==g1);
    q.gnu_ifcvt.origin=Origin::explicit_user;assert(!run().selected);
  }
  std::printf("PASS: 24 projected labels, %u raw applicability cases and both CPU decision gates\n", checked);
}
