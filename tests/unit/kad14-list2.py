#!/usr/bin/env python3
"""Exercise the exact 25-item recipe and actual Core decision implementation."""
import os
import subprocess,tempfile,sys
from pathlib import Path
root=Path(__file__).resolve().parents[2]
with tempfile.TemporaryDirectory() as work:
 work=Path(work);exe=work/("test.exe" if sys.platform=="win32" else "test")
 cmd=[os.environ.get("CXX", "g++"),"-std=c++17","-Wall","-Wextra","-Werror","-DKAD14_CORE_TEST","-DKAD14_DEVELOPMENT_R01","-DKAD14_DEVELOPMENT_G1","-DKAD14_RELEASE_LIST2_R01=0","-I"+str(root/"include"),str(root/"src/kad14/decision.cc"),str(root/"tests/unit/kad14-list2.cc"),"-o",str(exe)]
 for configured in ["kad14::release_performance_actions",0x3ef8]:
  subprocess.run(cmd+[f"-DKAD14_RELEASE_LIST2_ACTIONS={configured}"],check=True)
  subprocess.run([str(exe)],check=True)
 # The public request is C ABI, with a stable V10 prefix and uint32 action
 # vocabulary even for action bit28. Compile this independently of C++.
 (work/"abi.c").write_text('''#include "adapters/oe/product-bridge-v11.h"
#include <stddef.h>
_Static_assert(KAD_OPTIONS_V10==10 && KAD_OPTIONS_V11==23,"option counts");
_Static_assert(KAD_LIST2_ACTIONS_V10==0x3ef8u && KAD_LIST2_ACTIONS_V11==0x1ffcfef8u,"masks");
_Static_assert(offsetof(KadOeFrontendRequestV10,options)==offsetof(KadOeFrontendRequestV11,options),"prefix");
_Static_assert(sizeof(KadOeFunctionRequestV11)==(4+3*23)*sizeof(uint32_t),"request layout");
_Static_assert(sizeof(((KadOeLtoOriginV4*)0)->actions)==4,"origin action width");
int main(void) { KadOeFunctionRequestV11 f={0}; f.options[KAD_REPLACEMENT_INDEX_PREFETCH_V11].value=1;
return f.options[22].value!=1; }
''')
 subprocess.run([os.environ.get("CC", "gcc"),"-std=c11","-Wall","-Wextra","-Werror","-I"+str(root),"-I"+str(root/"include"),str(work/"abi.c"),"-o",str(exe)],check=True)
 subprocess.run([str(exe)],check=True)
 # Compile the actual driver selector with the real classifier and trained
 # model. Only the observed CPU is fixed in this isolated unit test; production
 # attachment and sealed-context validation remain in context.cc unchanged.
 context=(root/"src/kad14/context.cc").read_text()
 start=context.index("bool select_lto(")
 end=context.index("\n}\n}\nnamespace kad14 {",start)+2
 selector=context[start:end]
 (work/"driver.cc").write_text('''#include "context.h"
#include "list-model.h"
#include <cassert>
#include <cstring>
#include <initializer_list>
#include <cstdio>
namespace { kad14::Platform observed=kad14::Platform::qualified_950; }
namespace kad14 { Platform observe_platform() noexcept { return observed; } }
'''+selector+'''
int main() {
 assert(kad14::add_partition_one(true,KAD_PARTITION_DEFAULT_V5));
 assert(!kad14::add_partition_one(false,KAD_PARTITION_DEFAULT_V5));
 for (auto partition : {KAD_PARTITION_ONE_V5,KAD_PARTITION_NONE_V5,KAD_PARTITION_BALANCED_V5,
                        KAD_PARTITION_1TO1_V5,KAD_PARTITION_MAX_V5,KAD_PARTITION_OTHER_V5}) {
   assert(!kad14::add_partition_one(true,partition));
   assert(kad14::keep_native_partition(partition)==(partition!=KAD_PARTITION_ONE_V5));
 }
 KadOeDriverRequestV5 base{};base.size=sizeof base;base.abi_version=5;
 base.language_mask=1;base.optimization=3;base.native_lp64_le=1;
 base.plugin_supported=1;base.lto_intent=-1;base.fat_lto_intent=-1;
 for(auto cpu:{kad14::Platform::qualified_920b,kad14::Platform::qualified_950}) {
  observed=cpu;
  for(uint32_t pic:{0u,1u,2u}) for(uint32_t pie:{0u,1u,2u}) {
   auto r=base;r.pic_mode=pic;r.pie_mode=pie;
   for(uint32_t output:{uint32_t(KAD_OUTPUT_EXEC_V5),uint32_t(KAD_OUTPUT_OBJECT_V5)}) {
    r.output_kind=output;assert(select_lto(r,"","hip12"));
    assert(select_lto(r,"native",""));
    assert(!select_lto(r)); // O3 alone
    auto q=r;q.automatic_off=1;assert(!select_lto(q,"","hip12"));
    q=r;q.lto_intent=0;assert(!select_lto(q,"","hip12"));
    q=r;q.lto_intent=1;assert(!select_lto(q,"","hip12"));
    q=r;q.generate=kad14::cfgo;assert(!select_lto(q,"","hip12"));
    q=r;q.use=kad14::cfgo|kad14::pgo;assert(!select_lto(q,"","hip12"));
    q=r;q.generate=kad14::pgo;assert(select_lto(q,"","hip12"));
    q=r;q.use=kad14::pgo;assert(select_lto(q,"","hip12"));
    q=r;q.use=kad14::autofdo;assert(!select_lto(q,"","hip12"));
    q=r;q.optimization=2;assert(!select_lto(q,"","hip12"));
    q=r;q.size_mode=1;assert(!select_lto(q,"","hip12"));
    q=r;q.native_lp64_le=0;assert(!select_lto(q,"","hip12"));
    q=r;q.plugin_supported=0;assert(!select_lto(q,"","hip12"));
    q=r;q.no_use_linker_plugin=1;assert(!select_lto(q,"","hip12"));
    q=r;q.partition=KAD_PARTITION_OTHER_V5;assert(!select_lto(q,"","hip12"));
    for(uint32_t language:{1u,2u,3u,8u,9u,10u,11u}) {
     q=r;q.language_mask=language;assert(select_lto(q,"","hip12"));
    }
   }
   for(uint32_t output:{uint32_t(KAD_OUTPUT_SHARED_V5),uint32_t(KAD_OUTPUT_RELOC_V5),
       uint32_t(KAD_OUTPUT_ASSEMBLY_V5),uint32_t(KAD_OUTPUT_PREPROCESS_V5),
       uint32_t(KAD_OUTPUT_SYNTAX_V5),uint32_t(KAD_OUTPUT_UNKNOWN_V5)}) {
    r.output_kind=output;assert(!select_lto(r,"","hip12"));
   }
  }
 }
 for(auto cpu:{kad14::Platform::unknown,kad14::Platform::denied}) {
  observed=cpu;assert(!select_lto(base,"","hip12"));
 }
 std::puts("Driver LTO selection checks passed");
}
''')
 driver_exe=work/("driver.exe" if sys.platform=="win32" else "driver")
 subprocess.run([os.environ.get("CXX", "g++"),"-std=c++17","-Wall","-Wextra","-Werror","-DKAD14_DEVELOPMENT_DRIVER","-I"+str(root/"include"),"-I"+str(root/"src/kad14"),str(root/"src/kad14/decision.cc"),str(work/"driver.cc"),"-o",str(driver_exe)],check=True)
 subprocess.run([str(driver_exe)],check=True)
print("PASS: release profile, V10 subset, driver and Core decisions")
