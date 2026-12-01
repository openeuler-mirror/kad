/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Exercise the bridge and decision code with fixed attachment and context inputs. */
#include "../../adapters/oe/product-bridge-v11.h"
#include "../../adapters/oe/product-bridge-v12.h"
#include "kad14/decision.h"
#include "context.h"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <initializer_list>

static kad14::Platform cpu=kad14::Platform::qualified_950;
static kad14::InvocationFacts context;
static bool attached=true;
namespace kad14 {
Platform observe_platform() noexcept { return cpu; }
bool compiler_attached(unsigned,unsigned) noexcept { return attached; }
bool attach_live_oe(unsigned) noexcept { return attached; }
int read_invocation(int fd,InvocationFacts& out) noexcept {
  if (fd!=3) return 11;
  out=context;return 0;
}
}
extern "C" const KadGuardTextV1* kad_guard_text_v1() {
  static const KadGuardTextV1 guard={sizeof guard,1,1,0,"text","entry","startup","contract","policy",4};
  return &guard;
}
extern "C" const KadGuardTextCompatV1* kad_guard_text_compat_v1() { return nullptr; }
static KadOeFrontendRequestV12 make_request() {
  KadOeFrontendRequestV12 r{};r.size=sizeof r;r.abi_version=12;
  r.original.size=sizeof r.original;r.original.abi_version=8;
  auto& f=r.original.frontend;f.size=sizeof f;f.abi_version=6;f.context_fd=3;
  f.frontend.size=sizeof f.frontend;f.frontend.abi_version=3;
  f.frontend.optimization=3;f.frontend.output_allows_auto=1;f.frontend.native_lp64_le=1;
  for(auto& v:r.original.options)v.allows=1;
  for(auto& v:r.options)v.allows=1;
  return r;
}
static KadOeFrontendResponseV12 run(const KadOeFrontendRequestV12& r) {
  KadOeFrontendResponseV12 out{};out.size=sizeof out;out.abi_version=12;
  assert(kad_oe_frontend_v12(&r,&out)==0);
  assert(kad_oe_frontend_values_valid_v12(&out));
  return out;
}
int main() {
  static_assert(KAD_OPTIONS_V12==23,"native capacity");
  static_assert(sizeof(KadOeFrontendRequestV12)==sizeof(KadOeFrontendRequestV11),"facts layout");
  for(unsigned i=0;i<KAD_OPTIONS_V12;++i)
    assert(kad_oe_option_action_v12(i)==kad14::performance_settings[i].action);
  assert(!kad_oe_option_action_v12(KAD_OPTIONS_V12));
  assert(kad_oe_source_capabilities_v12()==kad14::oe_lto_actions_for_version(11));
  std::strcpy(context.mcpu,"hip12");
  auto r=make_request();
  auto base=run(r);
  assert(base.selected==kad14::list2_actions && base.main_obligation);
  for(unsigned i=0;i<KAD_OPTIONS_V12;++i) assert(base.options[i]==kad14::performance_settings[i].value);
  // V12 preserves the V11 selection contract across the real classifier/model.
  unsigned comparisons=0;
  for(auto p:{kad14::Platform::qualified_920b,kad14::Platform::qualified_950,kad14::Platform::denied})
    for(unsigned lang:{0u,1u,3u}) for(unsigned level:{2u,3u})
      for(unsigned feedback:{0u,1u,2u}) for(bool target:{false,true}) {
        cpu=p;context.mcpu[0]=0;if(target)std::strcpy(context.mcpu,"hip12");
        auto q=make_request();auto& f=q.original.frontend.frontend;
        f.language=lang;f.optimization=level;
        if(feedback==1)f.generate=kad14::cfgo;
        if(feedback==2)f.use=kad14::cfgo;
        KadOeFrontendRequestV11 old{};old.size=sizeof old;old.abi_version=11;
        old.original=q.original;std::memcpy(old.options,q.options,sizeof old.options);
        KadOeFrontendResponseV11 oldout{sizeof oldout,11,0,0,nullptr,{}};
        assert(kad_oe_frontend_v11(&old,&oldout)==0);
        auto out=run(q);assert(out.selected==oldout.selected);
        assert(out.main_obligation==oldout.main_obligation);++comparisons;
      }
  cpu=kad14::Platform::qualified_950;std::strcpy(context.mcpu,"hip12");
  for(unsigned i=0;i<KAD_OPTIONS_V12;++i) {
    for(unsigned origin:{1u,2u,3u}) {
      auto q=r;q.options[i].origin=origin;auto out=run(q);
      assert(out.selected==(base.selected&~kad14::performance_settings[i].action));
      assert(!out.options[i]);
    }
    auto q=r;q.options[i].value=kad14::performance_settings[i].value;
    assert(run(q).selected==(base.selected&~kad14::performance_settings[i].action));
    auto malformed=base;malformed.options[i]=-1;
    assert(!kad_oe_frontend_values_valid_v12(&malformed));
    malformed=base;malformed.selected&=~kad14::performance_settings[i].action;
    assert(!kad_oe_frontend_values_valid_v12(&malformed));
  }
  auto malformed=base;malformed.selected|=1u<<31;
  assert(!kad_oe_frontend_values_valid_v12(&malformed));
  run(r);
  KadOeFunctionRequestV12 fn{};fn.size=sizeof fn;fn.abi_version=12;fn.optimization=3;
  for(unsigned i=0;i<KAD_OPTIONS_V12;++i)fn.options[i]={base.options[i],0,1};
  auto filter=[&]() { KadOeFunctionResponseV12 out{sizeof out,12,0};
    assert(kad_oe_function_v12(&fn,&out)==0);return out.retained_actions; };
  assert(filter()==base.selected);
  for(unsigned i=0;i<KAD_OPTIONS_V12;++i) {
    fn.options[i].origin=1;assert(filter()==(base.selected&~kad14::performance_settings[i].action));
    fn.options[i].origin=0;
  }
  fn.optimization=2;assert(!filter());
  auto invalid=r;invalid.size=0;
  KadOeFrontendResponseV12 cleared{sizeof cleared,12,0,0,nullptr,{},0,0,0,{}, {}};
  assert(kad_oe_frontend_v12(&invalid,&cleared)==1);
  fn.optimization=3;assert(!filter()); // failed invocation revoked old approval
  auto lto=r;lto.original.frontend.frontend.lto=1;context.automatic_lto=true;
  auto produced=run(lto);
  KadOeLtoRequestV12 consume{};consume.size=sizeof consume;consume.abi_version=12;
  consume.operation=KAD_OE_LTO_CONSUME_V4;consume.frontend=lto.original.frontend.frontend;
  consume.origin=produced.origin;
  auto consume_now=[&](int expected) { KadOeLtoResponseV12 out{sizeof out,12,0,0,nullptr,{},0,0};
    assert(kad_oe_lto_v12(&consume,&out)==expected);return out; };
  auto out=consume_now(0);assert(out.main_obligation && out.partition==KAD_PARTITION_ONE_V5);
  consume.frontend.automatic_off=1;assert(consume_now(0).main_obligation);
  consume.origin.restrictions|=KAD_OE_LTO_KEEP_NATIVE_PARTITION_V4;
  assert(!consume_now(0).partition);
  consume.origin.actions=1u<<31;consume_now(7);
  consume.origin=produced.origin;cpu=kad14::Platform::denied;consume_now(8);
  cpu=kad14::Platform::qualified_950;attached=false;consume_now(2);
  std::printf("PASS: V12 actual Core values, %u V11-equivalence cases, explicit/no-op, function subsets, failed approval revoke, LTO/off/partition/source rejection\n",comparisons);
}
