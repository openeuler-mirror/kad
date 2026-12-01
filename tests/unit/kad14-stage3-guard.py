#!/usr/bin/env python3
"""Check the target platform evaluator with synthetic Linux observations."""
import json, subprocess, tempfile
from pathlib import Path
r=Path(__file__).resolve().parents[2]
j=json.loads((r/'src/kad14/policy.json').read_text())
with tempfile.TemporaryDirectory() as temp:
 p=Path(temp)
 text='#include <stdint.h>\n#define KAD_PLATFORM_LINUX_ABI 1\n'
 text+='typedef struct {unsigned implementer,part,state,variant_min,variant_max,revision_min,revision_max;} KadPlatformPolicyEntry;\n'
 rows=[]
 for e in j['entries']:
  rows.append('{'+','.join(str(e[k]) for k in ['implementer','part'])+',0,'+','.join(str(e[k]) for k in ['variant_min','variant_max','revision_min','revision_max'])+'}')
 text+='static const KadPlatformPolicyEntry kad_platform_entries[]={'+','.join(rows)+'};\n'
 text+='static const char kad_platform_policy_os[]="linux",kad_platform_policy_version[]="native-abi";\n'
 text+='static const uint64_t kad_platform_required_hwcap='+str(j['required_hwcap'])+',kad_platform_required_hwcap2='+str(j['required_hwcap2'])+';\n'
 (p/'policy_runtime_generated.h').write_text(text)
 (p/'target_guard.c').write_bytes((r/'guard/platform/target_guard.c').read_bytes())
 (p/'target_guard.h').write_bytes((r/'guard/platform/target_guard.h').read_bytes())
 (p/'test.c').write_text('''#include "target_guard.h"
#include <assert.h>
int main(void) { uint64_t ids[]={0}; KadTargetCpu cpu={0,0,1};
KadTargetFacts f={"aarch64","linux","any",1,1,1,1,1,2051,0,ids,ids,1,1,&cpu,1};
for(unsigned v=0;v<16;v++) for(unsigned rev=0;rev<16;rev++) {
cpu.midr=0x480fd020u|(v<<20)|rev; assert(kad_platform_target_evaluate(&f).state==0);
cpu.midr=0x480fd060u|(v<<20)|rev; assert(kad_platform_target_evaluate(&f).state==0); }
cpu.midr=0x480fd030; assert(kad_platform_target_evaluate(&f).state!=0);
cpu.midr=0x410fd020; assert(kad_platform_target_evaluate(&f).state!=0);
cpu.midr=0x480fd020; f.os="other";assert(kad_platform_target_evaluate(&f).state!=0);
f.os="linux";f.hwcap=0;assert(kad_platform_target_evaluate(&f).state!=0);
return 0; }
''')
 subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror',str(p/'target_guard.c'),str(p/'test.c'),'-o',str(p/'test')],check=True)
 subprocess.run([str(p/'test')],check=True)
print('PASS: guard 512 CPU variants/revisions and neighbor/vendor/Linux/HWCAP negatives')
