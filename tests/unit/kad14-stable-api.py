#!/usr/bin/env python3
"""Real bridge A/B policies; isolated hardware/attachment/context fixtures."""
from pathlib import Path
import os
import argparse, shutil, subprocess, tempfile, sys

root=Path(__file__).resolve().parents[2]
parser=argparse.ArgumentParser()
parser.add_argument('--oe', type=Path, help='optional GCC source tree for mirror checks')
oe_root = parser.parse_args().oe
oe = oe_root.resolve() / 'gcc' if oe_root is not None else None
if oe is not None and not oe.is_dir():
    parser.error('--oe must contain a gcc source directory')
fixture=(root/'tests/unit/kad14-bridge-v12.cc').read_text().split('int main() {',1)[0]
policy='''/* Private test policy, not the released selection. */
#pragma once
#include "../../adapters/oe/product-api-v1.h"
#include "kad14/decision.h"
#include <cstring>
#include <new>
namespace kad14 {
struct NativePolicyPlan { KadOeActionV1 actions[KAD_OE_ACTIONS_MAX_V1]{}; uint32_t count=0; };
inline void select_native_policy(const KadOeFrontendRequestApiV1& r,
 const KadOeFrontendResponseV12&,const Request& facts,NativePolicyPlan& p) {
 if(!classify(facts).performance) return;
 for(uint32_t i=0;i<r.scalar_count;++i)
  if(!std::strcmp(r.scalars[i].key,"-funroll-loops") && r.scalars[i].value==2)
   throw std::bad_alloc();
 for(uint32_t i=0;i<r.scalar_count;++i)
  if(!std::strcmp(r.scalars[i].key,"-funroll-loops") && r.scalars[i].origin==1 && r.scalars[i].value==1) {
   std::strcpy(p.actions[0].key,"--param=max-inline-insns-single=");
   p.actions[0].type=KAD_OE_INT32_V1;p.actions[0].value=123;
   std::strcpy(p.actions[1].key,"-ftree-slp-late");
   p.actions[1].type=KAD_OE_INT32_V1;p.actions[1].value=1;p.count=2;
  }
}
}
'''
body=r'''
#include "../../adapters/oe/product-api-v1.h"
#include <climits>
int main() {
 const uint32_t requested=kad_oe_native_inputs_v1();
 assert(requested==(EXPECTED_ACTIONS ? KAD_OE_FRONTEND_SCALARS_V1 : 0u));
 assert(!(requested & KAD_OE_DRIVER_SCALARS_V1));
 std::strcpy(context.mcpu,"hip12");
 auto native=make_request();auto original=run(native);
 KadOeScalarV1 scalars[3]{};
 std::strcpy(scalars[0].key,"--param=max-inline-insns-single=");
 scalars[0].capabilities=15;scalars[0].value=70;scalars[0].maximum=INT_MAX;
 std::strcpy(scalars[1].key,"-ftree-slp-late");
 scalars[1].capabilities=15;scalars[1].maximum=1;
 std::strcpy(scalars[2].key,"-funroll-loops");
 scalars[2].capabilities=1;scalars[2].maximum=1;scalars[2].value=1;scalars[2].origin=1;
 for(auto& s:scalars)s.type=KAD_OE_INT32_V1;
 KadOeFrontendRequestApiV1 r{sizeof r,1,native,scalars,3,0};
 auto call=[&](int status=0) {
  KadOeFrontendResponseApiV1 out{};out.size=sizeof out;out.abi_version=1;
  assert(kad_oe_frontend_api_v1(&r,&out)==status);return out;
 };
 // Older adapters always supply generic records.
 r.scalars=nullptr;r.scalar_count=0;
 auto minimal=call();
 assert(!minimal.action_count && minimal.original.selected==original.selected);
 assert(minimal.original.main_obligation==original.main_obligation);
 r.scalars=scalars;r.scalar_count=3;
 auto out=call();assert(out.original.selected==original.selected);
 assert(out.action_count==EXPECTED_ACTIONS && out.original.main_obligation);
 for(unsigned i=0;i<KAD_OPTIONS_V12;++i)assert(out.original.options[i]==original.options[i]);
 if(EXPECTED_ACTIONS) {
  assert(out.execution_flags==KAD_OE_GENERIC_NATIVE_V1);
  assert(out.actions[0].value==123 && out.actions[1].value==1);
  scalars[0].origin=1;scalars[0].value=77;assert(call().action_count==1);
  scalars[1].origin=1;assert(!call().action_count);
  scalars[0].origin=scalars[1].origin=0;
  scalars[0].value=123;scalars[1].value=1;assert(!call().action_count);
  scalars[0].value=70;scalars[1].value=0;
  scalars[0].capabilities=1;call(21);scalars[0].capabilities=15;
 }
 // No V12 action is left, yet the generic-only producer must still acquire
 // its real obligation and restore the selected native state per function.
 for(unsigned i=0;i<KAD_OPTIONS_V12;++i)r.original.options[i].value=kad14::performance_settings[i].value;
 r.original.original.frontend.frontend.lto=1;
 context.automatic_lto=false;context.original.lto_intent=1;
 out=call();assert(!out.original.selected);
 assert(out.action_count==EXPECTED_ACTIONS && out.original.main_obligation==(EXPECTED_ACTIONS!=0));
 if(EXPECTED_ACTIONS) {
  assert(!out.original.origin.scenarios && out.original.origin.actions==KAD_OE_GENERIC_NATIVE_V1);
  KadOeFunctionRequestApiV1 fn{};fn.size=sizeof fn;fn.abi_version=1;
  fn.original.size=sizeof fn.original;fn.original.abi_version=12;fn.original.optimization=3;
  for(auto& f:fn.original.options)f.allows=1;
  fn.scalars=scalars;fn.scalar_count=3;scalars[0].value=123;scalars[1].value=1;
  auto filter=[&]() { KadOeFunctionResponseApiV1 result{};result.size=sizeof result;result.abi_version=1;
    assert(!kad_oe_function_api_v1(&fn,&result));assert(!result.original.retained_actions);return result.action_count; };
  assert(filter()==2);fn.original.optimization=2;assert(!filter());fn.original.optimization=3;
  scalars[0].origin=1;assert(filter()==1);scalars[0].origin=0;
  KadOeLtoRequestV12 lto{};lto.size=sizeof lto;lto.abi_version=12;
  lto.operation=KAD_OE_LTO_CONSUME_V4;lto.frontend=r.original.original.frontend.frontend;lto.origin=out.original.origin;
  lto.frontend.automatic_off=1;
  KadOeLtoResponseV12 consumed{sizeof consumed,12,0,0,nullptr,{},0,0};
  assert(kad_oe_lto_v12(&lto,&consumed)==7);
  assert(!kad_oe_lto_api_v1(&lto,&consumed) && consumed.main_obligation);
  lto.origin.actions|=1u<<31;assert(kad_oe_lto_api_v1(&lto,&consumed)==7);
  lto.origin=out.original.origin;cpu=kad14::Platform::denied;
  assert(kad_oe_lto_api_v1(&lto,&consumed)==8);cpu=kad14::Platform::qualified_950;
  r.size=0;call(1);r.size=sizeof r;assert(!filter());
  scalars[0].value=70;scalars[1].value=0;call();assert(filter()==2);
  scalars[2].value=2;auto failed=call(4);
  assert(!failed.action_count && !failed.original.main_obligation && !filter());
  scalars[2].value=1;
 }
 // Effective request and explicitness determine the subscene, not order.
 r.original=native;scalars[0].value=70;scalars[1].value=0;
 scalars[2].value=0;assert(!call().action_count);scalars[2].value=1;
 r.scalar_count=KAD_OE_SCALARS_MAX_V1+1;call(1);r.scalar_count=3;
 auto save=scalars[1];scalars[1]=scalars[0];call(1);scalars[1]=save;
 scalars[0].type=99;call(1);scalars[0].type=1;
 r.original.original.frontend.frontend.automatic_off=1;assert(!call().action_count);
 r.original=native;r.original.original.frontend.frontend.generate=kad14::cfgo;
 assert(!call().action_count); // overlapping CFGO/performance remains native
 std::printf("PASS: stable API policy %c, actual Core, pure generic, function subsets, explicit/no-op, required source and malformed records\n",EXPECTED_ACTIONS?'B':'A');
}
'''
with tempfile.TemporaryDirectory() as temp:
    work=Path(temp)
    for folder in ['adapters/oe','adapters/gnu','src/kad14','include/kad14','gcc-entry']:
        target=work/folder;target.mkdir(parents=True,exist_ok=True)
        for source in (root/folder).glob('*.h'): shutil.copyfile(source,target/source.name)
    source=work/'src/kad14/bridge.cc';shutil.copyfile(root/'src/kad14/bridge.cc',source)
    (work/'kad14-build-config.h').write_text('#define KAD14_CUSTOMER_COMPATIBILITY 1\n#define KAD14_HAS_OE 1\n#define KAD14_HAS_GNU 0\n#define KAD14_TCID_SHA "protocol"\n#define KAD14_GNU_TCID_SHA "gnu"\n')
    (work/'kad14-policy-config.h').write_text('#define KAD14_POLICY_SHA "policy"\n')
    test=work/'tests/unit/test.cc';test.parent.mkdir(parents=True);test.write_text(fixture+body)
    base=[os.environ.get("CXX", "g++"),'-std=c++17','-Wall','-Wextra','-Werror','-ffunction-sections','-fdata-sections',
          '-DKAD14_CORE_TEST','-DKAD14_DEVELOPMENT_R01','-DKAD14_DEVELOPMENT_G1','-DKAD14_DEVELOPMENT_LTO',
          '-DKAD14_RELEASE_LIST2_R01=0','-DKAD14_RELEASE_LIST2_ACTIONS=0x1ffcfef8u',
          '-I'+str(work),'-I'+str(work/'include'),'-I'+str(root/'include'),'-I'+str(work/'src/kad14')]
    for actions in [0,2]:
        exe=work/('test-'+str(actions)+('.exe' if sys.platform=='win32' else ''))
        if actions:(work/'src/kad14/policy-extension.h').write_text(policy)
        subprocess.run(base+['-DEXPECTED_ACTIONS='+str(actions),str(source),str(root/'src/kad14/decision.cc'),str(test),'-Wl,--gc-sections','-o',str(exe)],check=True)
        subprocess.run([str(exe)],check=True)
    if oe is not None and not (oe/'kad-product-abi.h').is_file():
        mirrored=(oe/'kad-product-api-v1.h').read_text().replace('"kad-product-bridge-v12.h"','"product-bridge-v12.h"')
        assert mirrored==(root/'adapters/oe/product-api-v1.h').read_text()
