#!/usr/bin/env python3
"""Compile the real Core bridge with isolated attachment/context test fixtures."""
from pathlib import Path
import os
import argparse,subprocess,tempfile,sys
root=Path(__file__).resolve().parents[2]
parser=argparse.ArgumentParser()
parser.add_argument('--oe', type=Path, help='optional GCC source tree for mirror checks')
oe_root = parser.parse_args().oe
oe = oe_root.resolve() / 'gcc' if oe_root is not None else None
if oe is not None and not oe.is_dir():
    parser.error('--oe must contain a gcc source directory')
with tempfile.TemporaryDirectory() as temporary:
    work=Path(temporary)
    (work/'kad14-build-config.h').write_text('''#pragma once
#define KAD14_CUSTOMER_COMPATIBILITY 1
#define KAD14_HAS_OE 1
#define KAD14_HAS_GNU 0
#define KAD14_TCID_SHA "protocol"
#define KAD14_GNU_TCID_SHA "gnu"
''')
    (work/'kad14-policy-config.h').write_text('#define KAD14_POLICY_SHA "policy"\n')
    exe=work/('test.exe' if sys.platform=='win32' else 'test')
    cmd=[os.environ.get("CXX", "g++"),'-std=c++17','-Wall','-Wextra','-Werror','-ffunction-sections','-fdata-sections',
         '-DKAD14_CORE_TEST','-DKAD14_DEVELOPMENT_R01','-DKAD14_DEVELOPMENT_G1',
         '-DKAD14_DEVELOPMENT_LTO','-DKAD14_RELEASE_LIST2_R01=0','-DKAD14_RELEASE_LIST2_ACTIONS=0x1ffcfef8u',
         '-I'+str(work),'-I'+str(root/'include'),'-I'+str(root/'src/kad14'),
         str(root/'src/kad14/bridge.cc'),str(root/'src/kad14/decision.cc'),
         str(root/'tests/unit/kad14-bridge-v12.cc'),'-Wl,--gc-sections','-o',str(exe)]
    subprocess.run(cmd,check=True)
    subprocess.run([str(exe)],check=True)
    # Exercise the actual V12 driver marshalling body; V9 remains the existing
    # sealed-context implementation and is represented by a bounded fixture.
    source=(root/'src/kad14/context.cc').read_text()
    begin=source.index('extern "C" __attribute__((visibility("default"))) int32_t\nkad_oe_driver_v12')
    (work/'driver.cc').write_text('''#include "adapters/oe/product-bridge-v9.h"
#include "adapters/oe/product-bridge-v12.h"
#include "src/kad14/api-validation.h"
#include <cassert>
#include <cstring>
static int status;
static bool automatic,partition;
static const char token[]="sealed-context-fixture";
extern "C" int32_t kad_oe_driver_v9(const KadOeDriverRequestV9 *r,KadOeDriverResponseV9 *out) {
 assert(r->size==sizeof *r && r->abi_version==9 && !std::strcmp(r->mcpu,"hip12"));
 out->invocation.context_bytes=token;out->invocation.context_size=sizeof token;
 out->invocation.add_lto_auto=automatic;out->invocation.add_partition_one=partition;
 return status;
}
'''+source[begin:]+'''
int main() {
 KadOeDriverRequestV12 r{};r.size=sizeof r;r.abi_version=12;std::strcpy(r.mcpu,"hip12");
 KadOeDriverResponseV12 out{};out.size=sizeof out;out.abi_version=12;
 assert(!kad_oe_driver_v12(&r,&out) && !out.lto_argument[0] && !out.partition);
 assert(out.context_bytes==token && out.context_size==sizeof token);
 automatic=partition=true;
 assert(!kad_oe_driver_v12(&r,&out) && !std::strcmp(out.lto_argument,"auto"));
 assert(out.partition==KAD_PARTITION_ONE_V5);
 automatic=partition=false;
 assert(!kad_oe_driver_v12(&r,&out) && !out.lto_argument[0] && !out.partition);
 status=2;assert(kad_oe_driver_v12(&r,&out)==2 && !out.context_size);
 r.abi_version=9;assert(kad_oe_driver_v12(&r,&out)==1);
}
''')
    subprocess.run([os.environ.get("CXX", "g++"),'-std=c++17','-Wall','-Wextra','-Werror','-I'+str(root),
                    '-I'+str(root/'include'),str(work/'driver.cc'),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True)
    # The compiler setter must distinguish applying a selected scalar from
    # restoring a native NULL/composite alignment string after function gating.
    if oe is not None:
        import re
        adapter=(oe/'kad-adapter.cc').read_text()
        begin=adapter.index('static void\nkad_native_set (')
        end=adapter.index('\n/* -fprofile-generate',begin)
        setter=adapter[begin:end]
        fields=sorted(set(re.findall(r'\b(?:flag|param)_[a-z0-9_]+',setter)))
        abi='kad-product-abi.h' if (oe/'kad-product-abi.h').is_file() else 'kad-product-bridge-v12.h'
        (work/'setter.cc').write_text('#include "'+abi+'"\n#include <cassert>\n#include <cstdlib>\n#define AARCH64_ABI_DEFAULT 1\n#define gcc_unreachable() std::abort()\n'+
          '\n'.join('static int '+name+';' for name in fields)+'''
static const char *str_align_functions;
static void kad_native_children(unsigned,bool) {}
'''+setter+'''
int main() {
 const char *automatic="64", *composite="16:8:8:4";
 kad_native_set(KAD_ALIGN_FUNCTIONS_V12,64,automatic);
 assert(flag_align_functions && str_align_functions==automatic);
 kad_native_set(KAD_ALIGN_FUNCTIONS_V12,INT32_MIN,nullptr);
 assert(flag_align_functions && !str_align_functions);
 kad_native_set(KAD_ALIGN_FUNCTIONS_V12,INT32_MIN,composite);
 assert(flag_align_functions && str_align_functions==composite);
 kad_native_set(KAD_ALIGN_FUNCTIONS_V12,0,nullptr);
 assert(!flag_align_functions && !str_align_functions);
 kad_native_set(KAD_EARLY_INLINING_V12,73);
 assert(param_early_inlining_insns==73);
}
''')
        subprocess.run([os.environ.get("CXX", "g++"),'-std=c++17','-Wall','-Wextra','-Werror','-I'+str(oe),
                        str(work/'setter.cc'),'-o',str(exe)],check=True)
        subprocess.run([str(exe)],check=True)
        if abi!='kad-product-abi.h':
            assert((oe/abi).read_text()==
                   (root/'adapters/oe/product-bridge-v12.h').read_text().replace('#include "product-bridge-','#include "kad-product-bridge-'))
        print('PASS: actual native setter NULL/composite restoration and variable values')
    # Both mirrors must remain a C-compatible ABI, not C++ compiler internals.
    (work/'layout.c').write_text('''#include "adapters/oe/product-bridge-v12.h"
#include <stddef.h>
_Static_assert(KAD_OPTIONS_V12==23,"capacity");
_Static_assert(sizeof(((KadOeFrontendResponseV12*)0)->options)==23*sizeof(int32_t),"values");
_Static_assert(sizeof(((KadOeDriverResponseV12*)0)->lto_argument)==16,"bounded native argument");
int main(void) { return kad_oe_option_action_v12(KAD_OPTIONS_V12)!=0; }
''')
    subprocess.run([os.environ.get("CC", "gcc"),'-std=c11','-Wall','-Wextra','-Werror','-I'+str(root),
                    '-I'+str(root/'include'),str(work/'layout.c'),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True)
print('PASS: V12 driver value transport and C ABI layout')
