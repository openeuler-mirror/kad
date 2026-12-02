/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kad14/decision.h"
#include "../../src/kad14/platform-policy.h"
#include <cstdio>
#include <cstdlib>
#include <initializer_list>
#include <cstring>
namespace kad14 { Plan test_decide_observed(const Request&, Platform) noexcept; }
using namespace kad14;
static unsigned checks = 0;
static void check(bool b, const char* name) {
  ++checks;
  if (!b) { std::fprintf(stderr,"FAIL: %s\n",name); std::exit(1); }
}
int main() {
  kad::platform::PlatformFactsV1 facts;
  facts.arch = "aarch64"; facts.os = "linux"; facts.os_version = "24.03-SP3";
  facts.environment_valid = facts.sets_valid = facts.stable = true;
  facts.hwcap_valid = facts.hwcap2_valid = true; facts.hwcap = 0x803;
  facts.online = {0, 3}; facts.allowed = {3};
  facts.cpus = {{0,0x480fd020,true,"fixture"},{3,0x480fd020,true,"fixture"}};
  const auto base_facts = facts;
  const auto eval = [&] { return detail::evaluate_platform(facts); };
  check(eval() == Platform::qualified_920b,"Linux sparse online/allowed subset");
  for (auto& c : facts.cpus) c.midr = 0x480fd060;
  check(eval() == Platform::qualified_950,"d06 accepted independently");
  facts = base_facts; facts.os_version = "22.03-SP3";
  check(eval() == Platform::qualified_920b,"distribution version is not an authorization lock");
  facts = base_facts; facts.os_version = "24.03-SP1";
  check(eval() == Platform::qualified_920b,"SP is not an authorization lock");
  facts = base_facts; facts.arch = "x86_64";
  check(eval() == Platform::denied,"x86 is native compatibility only");
  facts = base_facts; facts.hwcap = 0x801;
  check(eval() == Platform::denied,"required hwcap bit absent");
  facts = base_facts; facts.hwcap2_valid = false;
  check(eval() == Platform::unknown,"zero hwcap2 must still be read successfully");
  facts = base_facts; facts.stable = false;
  check(eval() == Platform::unknown,"unstable observation");
  facts = base_facts; facts.allowed = {1};
  check(eval() == Platform::unknown,"allowed must be online subset");
  facts = base_facts; facts.online = {0,0};
  check(eval() == Platform::unknown,"duplicate online CPU");
  facts = base_facts; facts.cpus[1].valid = false;
  check(eval() == Platform::unknown,"online CPU outside affinity must have MIDR");
  facts = base_facts; facts.cpus[1].midr = 0x480fd060;
  check(eval() == Platform::unknown,"mixed supported model observation");
  facts = base_facts; facts.cpus[1].midr = 0x480fd040;
  check(eval() == Platform::denied,"discrete parts, no continuous range");
  facts = base_facts; facts.cpus[1].midr |= 1;
  check(eval() == Platform::qualified_920b,"revision is not locked to zero");
  facts = base_facts; facts.cpus[1].midr |= 1u << 20;
  check(eval() == Platform::qualified_920b,"variant is not locked to zero");
  facts = base_facts; facts.cpus[1].midr = 0x701f6633;
  check(eval() == Platform::denied,"other implementer denied");

#ifdef KAD14_DEVELOPMENT_R01
  constexpr uint32_t admitted_r01 = r01;
#else
  constexpr uint32_t admitted_r01 = 0;
#endif
#ifdef KAD14_DEVELOPMENT_G1
  constexpr uint32_t admitted_g1 = g1;
#else
  constexpr uint32_t admitted_g1 = 0;
#endif
  auto target = [](Request& r, const char* arch, const char* cpu) {
    std::snprintf(r.march,sizeof r.march,"%s",arch);
    std::snprintf(r.mcpu,sizeof r.mcpu,"%s",cpu);
  };
  for (auto platform : {Platform::qualified_920b,Platform::qualified_950}) {
    // Fortran is a performance language, never an alias for other or an
    // extension of the OE CFGO business-language contract.
    Request f;f.language=Language::fortran;f.optimization=3;
    check(!classify(f).performance,"Fortran OE O3 alone stays native");
    for(const char* cpu : {"native","hip09","hip12"}) {
      target(f,"",cpu);auto p=test_decide_observed(f,platform);
      check(classify(f).performance && !classify(f).business
            && p.selected==admitted_r01 && p.main_obligation==bool(admitted_r01),
            "Fortran target performance selects the existing R01");
    }
    target(f,"native","hip12");
    check(classify(f).performance,"Fortran combined target request");
    for(auto lang : {Language::other,static_cast<Language>(4),static_cast<Language>(99)}) {
      auto q=f;q.language=lang;
      check(!classify(q).performance && !test_decide_observed(q,platform).selected,
            "other and unknown languages do not inherit Fortran");
    }
    for(auto bad : {Platform::denied,Platform::unknown})
      check(!test_decide_observed(f,bad).selected,"Fortran target does not authorize CPU");
    f.automatic_off=true;check(!test_decide_observed(f,platform).selected,"Fortran off");
    f.automatic_off=false;f.complicated_comparisons.origin=Origin::explicit_user;
    check(!test_decide_observed(f,platform).selected,"Fortran explicit origin wins");
    for(unsigned opt : {2u,3u}) for(bool gen : {false,true})
      for(uint32_t flow : {uint32_t(cfgo),uint32_t(cfgo|pgo)}) {
      Request q;q.language=Language::fortran;q.optimization=opt;
      if(gen)q.generate=flow;else q.use=flow;
      check(!classify(q).business && !test_decide_observed(q,platform).selected,
            "Fortran CFGO alone does not expand business language");
      target(q,"native","hip12");
      const auto p=test_decide_observed(q,platform);
      check(!p.scene.performance && !p.scene.business && !p.candidates && !p.main_obligation,
            "Fortran CFGO with target never selects an automatic list");
    }
    f=Request{};f.family=Family::gnu;f.language=Language::fortran;f.optimization=3;
    auto fp=test_decide_observed(f,platform);
    check(classify(f).performance && fp.selected==admitted_g1
          && fp.main_obligation==bool(admitted_g1),"GNU Fortran keeps single G1 and main");
    for (auto language : {Language::c,Language::cxx}) {
      Request r; r.optimization=3; r.language=language;
      check(!classify(r).performance && !test_decide_observed(r,platform).candidates,"OE O3 alone is not P");
      for (const char* cpu : {"native","hip09","hip12"}) {
        target(r,"",cpu);
        auto p=test_decide_observed(r,platform);
        check(classify(r).performance && !classify(r).business,"OE target P");
        check(p.candidates==r01 && p.selected==admitted_r01 && p.main_obligation==bool(admitted_r01),"minimal R01 P list and main");
      }
      target(r,"native","hip12");
      check(classify(r).performance,"march and mcpu coexist");
      for (const char* cpu : {"","generic","hip08","HIP09","hip09+crc"}) {
        target(r,"armv8-a",cpu);
        check(!classify(r).performance,"unsupported target does not grant P");
      }
      target(r,"native","generic");
      check(classify(r).performance,"either matching target is sufficient");
      for (unsigned opt : {0u,1u,2u,4u,255u}) {
        r.optimization=opt; check(!classify(r).performance,"only effective O3 P");
      }
      for (unsigned opt : {2u,3u}) for (bool generating : {false,true})
        for (uint32_t flow : {uint32_t(cfgo),uint32_t(cfgo|pgo)}) {
          r=Request{};r.language=language;r.optimization=opt;
          if(generating) r.generate=flow; else r.use=flow;
          auto p=test_decide_observed(r,platform);
          check(classify(r).business && !classify(r).performance,"CFGO B independent of target");
          check(p.candidates==r01 && p.selected==admitted_r01 && p.main_obligation==bool(admitted_r01),"single CFGO phase R01");
          for (const char* arch : {"","native"}) for (const char* cpu : {"","native","hip09","hip12"}) {
            target(r,arch,cpu);p=test_decide_observed(r,platform);
            const bool business=opt==2 || (!*arch && !*cpu);
            check(p.scene.business==business && !p.scene.performance,"exclusive OE CFGO scenes");
            check(p.candidates==(business?uint32_t(r01):0u) && p.selected==(business?admitted_r01:0u)
                  && p.main_obligation==bool(p.selected),"combined input has no automatic action or new main");
          }
          for (auto excluded : {cs,bolt}) {
            auto q=r;q.use|=excluded;
            check(!classify(q).business && !test_decide_observed(q,platform).selected,"CS or BOLT workflow excludes B and R01 admission");
            q=r;q.generate|=excluded;
            check(!classify(q).business && !test_decide_observed(q,platform).selected,"generation CS or BOLT excludes B");
            q=r;q.prepare|=excluded;
            check(!classify(q).business && !test_decide_observed(q,platform).selected,"preparation CS or BOLT excludes B");
          }
        }
      for(auto flow : {pgo,autofdo,cs,bolt,branch_use}) for(bool generating : {false,true}) {
        r=Request{};r.language=language;r.optimization=3;target(r,"native","");
        if(generating)r.generate=flow;else r.use=flow;
        check(!classify(r).business && classify(r).performance && !test_decide_observed(r,platform).selected,"other P feedback not admitted R01");
        r.standalone_arcs_or_values=true;
        check(!classify(r).automatic_blocked,"complete native feedback outranks derived arcs");
      }
      r=Request{};r.optimization=3;target(r,"native","");r.generate=cfgo;r.use=cfgo;
      check(!test_decide_observed(r,platform).selected,"mixed CFGO phases not admitted");
      r.generate=r.use=0;
      for(auto origin : {Origin::explicit_user,Origin::public_bundle,Origin::kad_auto}) for(int value : {0,1}) {
        r.complicated_comparisons={value,origin,true};const auto p=test_decide_observed(r,platform);
        check(p.blocked_by_origin==r01 && !p.selected && !p.main_obligation,"explicit/bundle values preserve native and add no main");
      }
      r.complicated_comparisons={1,Origin::native_default,true};
      check(test_decide_observed(r,platform).already_native==r01 && !test_decide_observed(r,platform).main_obligation,"same value adds no main");
      r.complicated_comparisons={0,Origin::native_default,false};
      check(test_decide_observed(r,platform).blocked_by_function==r01 && !test_decide_observed(r,platform).selected,"function restriction");
      r.complicated_comparisons={0,Origin::native_default,true};
      for(auto field : {&Request::coverage,&Request::unknown_profiling,&Request::standalone_arcs_or_values,&Request::automatic_off,&Request::optimize_size}) {
        auto q=r;q.*field=true;check(!test_decide_observed(q,platform).selected,"automatic blocker");
      }
      for(auto field : {&Request::output_allows_auto,&Request::native_lp64_little_endian}) {
        auto q=r;q.*field=false;check(!test_decide_observed(q,platform).selected,"output ABI blocker");
      }
      for(auto stage : {Stage::driver,Stage::link,Stage::post_link}) {
        auto q=r;q.stage=stage;check(!test_decide_observed(q,platform).candidates,"compile only");
      }
      for(auto bad : {Platform::denied,Platform::unknown})
        check(!test_decide_observed(r,bad).candidates,"target cannot authorize platform");
      r.use=1u<<30;check(classify(r).automatic_blocked && !test_decide_observed(r,platform).selected,"unknown feedback");
      r=Request{};r.optimization=3;target(r,"native","");
      r.gimple_ifcvt={0,Origin::native_default,true};
      check(!(test_decide_observed(r,platform).candidates&(pcxx_ifcvt|r02|automatic_bolt)),"old development macros cannot restore removed list entries");
      auto approved=test_decide_observed(r,platform);
      check(approved.main_obligation==bool(admitted_r01),"active actions determine the main obligation");
    }
    Request g;g.family=Family::gnu;g.optimization=3;
    for(bool generating : {false,true}) for(bool feedback : {false,true}) {
      g.generate=generating&&feedback?uint32_t(pgo):0u;
      g.use=!generating&&feedback?uint32_t(pgo):0u;
      auto p=test_decide_observed(g,platform);
      check(classify(g).performance && !classify(g).business && p.candidates==g1 && p.selected==admitted_g1 && p.main_obligation==bool(admitted_g1),"GNU O3 plain/single PGO without target G1");
    }
    g.generate=0;g.use=autofdo;check(!test_decide_observed(g,platform).selected,"GNU other feedback not admitted");
    g.use=0;g.gnu_ifcvt={1,Origin::native_default,true};
    check(test_decide_observed(g,platform).already_native==g1 && !test_decide_observed(g,platform).main_obligation,"GNU same value adds no main");
    g.gnu_ifcvt={-1,Origin::native_default,false};
    check(test_decide_observed(g,platform).blocked_by_function==g1 && !test_decide_observed(g,platform).selected,"GNU function restriction");
    g.gnu_ifcvt={-1,Origin::native_default,true};g.coverage=true;
    check(!test_decide_observed(g,platform).candidates,"GNU coverage blocked");g.coverage=false;
    g.use=0;g.optimization=2;check(!test_decide_observed(g,platform).candidates,"GNU O2 native");
    g.optimization=3;
    for(auto origin : {Origin::explicit_user,Origin::public_bundle,Origin::kad_auto}) {
      g.gnu_ifcvt.origin=origin;check(!test_decide_observed(g,platform).selected,"GNU origin preserved");
    }
  }
  Request r;r.optimization=3;
  for(auto field : {&Request::march,&Request::mcpu}) {
    r=Request{};r.optimization=3;std::memset(r.*field,'x',128);
    check(!classify(r).valid && !test_decide_observed(r,Platform::qualified_950).selected,"unterminated target rejected");
  }
  r=Request{};r.family=static_cast<Family>(99);check(!classify(r).valid,"invalid family");
  r=Request{};r.optimization=256;check(!classify(r).valid,"invalid optimization");
#if defined(__x86_64__) || defined(_M_X64)
  r=Request{};r.optimization=3;target(r,"native","hip12");
  check(observe_platform()==Platform::denied && !decide(r).selected,"real x86 native fallback despite target");
#endif
  std::printf("kad14_core: %u checks passed\n",checks);
}
