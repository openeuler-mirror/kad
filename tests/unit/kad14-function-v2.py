#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Test function-action negotiation across Core interface versions."""
from pathlib import Path
import os
import subprocess, tempfile, sys
root=Path(__file__).resolve().parents[2]
fixture=(root/'tests/unit/kad14-bridge-v12.cc').read_text().split('int main() {',1)[0]
body=r"""
#include "../../adapters/oe/product-api-v1.h"
int main() {
 KadOeFunctionRequestApiV1 fn{};fn.size=sizeof fn;fn.abi_version=1;
 fn.original.size=sizeof fn.original;fn.original.abi_version=12;
 for(auto& option:fn.original.options)option.allows=1;
 auto filter=[&](bool v2,int status=0) {
   KadOeFunctionResponseApiV1 out{};out.size=sizeof out;out.abi_version=1;
   assert((v2?kad_oe_function_api_v2(&fn,&out):kad_oe_function_api_v1(&fn,&out))==status);
   return out.original.retained_actions;
 };
 for(auto platform:{kad14::Platform::qualified_920b,kad14::Platform::qualified_950})
  for(unsigned level:{2u,3u}) for(bool use:{false,true}) {
   cpu=platform;context.mcpu[0]=0;
   auto r=make_request();auto& facts=r.original.frontend.frontend;
   facts.optimization=level;
   if(use)facts.use=kad14::cfgo|kad14::pgo;else facts.generate=kad14::cfgo;
   auto plan=run(r);assert(plan.selected==kad14::r01 && plan.main_obligation);
   fn.original.optimization=level;fn.original.size_mode=0;
   // Old compiler API contracts never receive a bit their local mask rejects.
   KadOeFunctionResponseV12 old{sizeof old,12,0};
   assert(!kad_oe_function_v12(&fn.original,&old) && !old.retained_actions);
   assert(!filter(false));assert(filter(true)==kad14::r01);
   fn.original.optimization=1;assert(!filter(true));
   fn.original.optimization=2;fn.original.size_mode=1;assert(!filter(true));
   fn.original.size_mode=0;assert(filter(true)==kad14::r01);
   fn.original.optimization=3;assert(filter(true)==kad14::r01);
   assert(!filter(false)); // querying V2 cannot change V1's response contract
   fn.original.size=0;filter(true,1);fn.original.size=sizeof fn.original;
   // Failed producer validation revokes all previous function approvals.
   r.size=0;KadOeFrontendResponseV12 failed{};failed.size=sizeof failed;failed.abi_version=12;
   assert(kad_oe_frontend_v12(&r,&failed)==1);
   assert(!filter(false) && !filter(true));
  }
 // Ordinary performance behavior remains identical for old and new callers.
 cpu=kad14::Platform::qualified_950;std::strcpy(context.mcpu,"hip12");
 auto performance=make_request();auto plan=run(performance);
 assert(plan.selected==kad14::list2_actions);
 fn.original.optimization=3;fn.original.size_mode=0;
 assert(filter(false)==plan.selected && filter(true)==plan.selected);
 fn.original.optimization=2;assert(!filter(false) && !filter(true));
 std::puts("PASS: function action compatibility, option restoration and filtering");
}
"""
with tempfile.TemporaryDirectory() as temporary:
 work=Path(temporary)
 (work/'kad14-build-config.h').write_text('#define KAD14_CUSTOMER_COMPATIBILITY 1\n#define KAD14_HAS_OE 1\n#define KAD14_HAS_GNU 0\n#define KAD14_TCID_SHA "protocol"\n#define KAD14_GNU_TCID_SHA "gnu"\n')
 (work/'kad14-policy-config.h').write_text('#define KAD14_POLICY_SHA "policy"\n')
 source=work/'test.cc';source.write_text(fixture+body)
 exe=work/('test.exe' if sys.platform=='win32' else 'test')
 command=[os.environ.get("CXX", "g++"),'-std=c++17','-Wall','-Wextra','-Werror','-ffunction-sections','-fdata-sections',
   '-DKAD14_CORE_TEST','-DKAD14_DEVELOPMENT_R01','-DKAD14_DEVELOPMENT_G1','-DKAD14_DEVELOPMENT_LTO',
   '-DKAD14_RELEASE_LIST2_R01=0','-DKAD14_RELEASE_LIST2_ACTIONS=0x1ffcfef8u',
   '-I'+str(work),'-I'+str(root/'tests/unit'),'-I'+str(root/'include'),'-I'+str(root/'src/kad14'),
   str(root/'src/kad14/bridge.cc'),str(root/'src/kad14/decision.cc'),str(source),'-Wl,--gc-sections','-o',str(exe)]
 subprocess.run(command,check=True)
 subprocess.run([str(exe)],check=True)
