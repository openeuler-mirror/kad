# SPDX-License-Identifier: MIT
"""Render a platform policy as AArch64 target resources."""
import hashlib,json,re,shutil,subprocess
from pathlib import Path
FLAGS=["-std=c11","-O2","-Wall","-Wextra","-Werror","-march=armv8-a",
 "-mtune=generic","-mabi=lp64","-mlittle-endian","-fPIC","-fno-lto",
 "-fno-ident","-fno-stack-protector","-fno-common","-ffunction-sections",
 "-fdata-sections","-ffixed-x18","-mbranch-protection=standard","-DKAD_PLATFORM_EMBED"]
def sha(raw):return hashlib.sha256(raw).hexdigest()
def write(path,text):path.write_text(text,encoding="utf-8",newline="\n")
def render(raw,digest,contract,main_guard):
 key="v1_p"+digest+"_c"+contract;entry="__kad_guard_"+key+"_entry";startup="__kad_guard_"+key+"_startup"
 # Rename all compiler-defined functions/objects, leaving libc imports alone.
 defined=set(re.findall(r"^\s*\.type\s+([A-Za-z_][A-Za-z0-9_.$]*),\s*[%@](?:function|object)",raw,re.M))
 rename={name:"__kad_guard_"+key+"_"+name for name in defined}
 rename["__kad_platform_guard"]=entry;rename["kad_platform_initialization_barrier"]=startup
 raw=re.sub(r"\b(?:"+"|".join(re.escape(k) for k in sorted(rename,key=len,reverse=True))+r")\b",lambda m:rename[m[0]],raw)
 raw=re.sub(r"\.L([A-Za-z0-9_.$]+)",lambda m:".Lkad_"+key+"_"+m[1],raw)
 lines=[];section=0;skip=False
 for line in raw.splitlines():
  s=line.strip()
  if s.startswith((".arch",".file")):continue
  if s.startswith(".section") or s in (".text",".bss",".data"):
   skip=(".note.gnu.property" in s or ".init_array" in s)
   if skip or ".note.GNU-stack" in s:continue
   if ".text" in s:kind,flags,typ="text","axG","%progbits"
   elif ".rodata" in s:kind,flags,typ="rodata","aG","%progbits"
   elif ".bss" in s:kind,flags,typ="bss","awG","%nobits"
   elif ".data" in s:kind,flags,typ="data","awG","%progbits"
   else:raise ValueError("unrecognized generated section: "+s)
   section+=1;lines.append(f'.section .kad.guard.{kind}.{key}.{section},"{flags}",{typ},{entry},comdat');continue
  if skip:continue
  if s.split() and s.split()[0] in (".global",".globl"):
   symbol=s.split()[1];lines.extend([".global "+symbol,".hidden "+symbol] if symbol in (entry,startup) else [".local "+symbol]);continue
  lines.append(line)
 if not main_guard:lines.extend([".global "+startup,".hidden "+startup,f'.section .init_array.kad.{key}.00101,"awG",%init_array,{entry},comdat',".balign 8",".xword "+startup])
 lines.extend(['.section .note.GNU-stack,"",%progbits',".text"])
 assembly=f".ifndef __kad_emitted_{key}\n.set __kad_emitted_{key},1\n"+"\n".join(lines)+"\n.endif\n"
 return assembly,entry,startup

def project_policy(p,digest):
 if type(p.get("version")) is not int or p["version"]!=1:raise ValueError("policy version")
 if p.get("roles") not in ({"native":"aarch64","cross-aarch64":"x86_64"},{"native":"aarch64"}):raise ValueError("policy roles")
 target=p.get("target",{})
 if any(target.get(k)!=v for k,v in {"arch":"aarch64","os":"linux","abi":"lp64","endian":"little"}.items()):raise ValueError("policy target")
 if target.get("profiles")!=["aarch64-linux-lp64-base-v1"]:raise ValueError("policy profiles")
 for k in ("policy_id","os","os_version"):
  if not isinstance(p.get(k),str) or not p[k] or "\0" in p[k]:raise ValueError("policy string")
 for k in ("required_hwcap","required_hwcap2"):
  if type(p.get(k)) is not int or not 0<=p[k]<2**64:raise ValueError("policy hwcap")
 states={"SUPPORTED":0,"DENIED":1,"CANDIDATE":2};seen=set();entries=[];accepted=[]
 for e in p["entries"]:
  key=(e["implementer"],e["part"])
  if any(type(v) is not int for v in key) or not 0<=key[0]<=255 or not 0<=key[1]<=4095 or key in seen:raise ValueError("policy CPU identity")
  seen.add(key)
  for k in ("variant_min","variant_max","revision_min","revision_max"):
   if type(e[k]) is not int or not 0<=e[k]<=15:raise ValueError("policy CPU range")
  if e["variant_min"]>e["variant_max"] or e["revision_min"]>e["revision_max"]:raise ValueError("policy CPU range order")
  if e["state"] not in states:raise ValueError("policy CPU state")
  entries.append("{"+",".join(str(v) for v in [*key,states[e["state"]],e["variant_min"],e["variant_max"],e["revision_min"],e["revision_max"]])+"}")
  if e["state"]=="SUPPORTED":accepted.append(list(key))
 if not entries:raise ValueError("empty CPU policy")
 projection="/* SPDX-License-Identifier: MIT; generated policy projection */\n#pragma once\n#include <stdint.h>\n"
 for name,value in [("id",p["policy_id"]),("sha",digest),("os",p["os"]),("version",p["os_version"])]:projection+="static const char kad_platform_policy_"+name+"[]="+json.dumps(value)+";\n"
 projection+="typedef struct {unsigned implementer,part,state,variant_min,variant_max,revision_min,revision_max;} KadPlatformPolicyEntry;\n"
 projection+="static const KadPlatformPolicyEntry kad_platform_entries[]={"+",".join(entries)+"};\n"
 projection+="static const uint64_t kad_platform_required_hwcap="+str(p["required_hwcap"])+"ULL,kad_platform_required_hwcap2="+str(p["required_hwcap2"])+"ULL;\n"
 projection+="#define KAD_PLATFORM_LINUX_ABI "+str(int(p.get("environment_contract")=="linux-native-abi-v2"))+"\n"
 return projection,accepted

def generate(args,p,policy_bytes):
 main_guard=getattr(args,"protection_contract","legacy-effect-v1")=="main-decision-v1"
 if args.development_test:raise ValueError("PlatformPolicyV1 has no development-test authorization")
 digest=sha(policy_bytes)
 projection,accepted=project_policy(p,digest)
 out=args.out.resolve();out.mkdir(parents=True,exist_ok=True)
 source=Path(__file__).with_name("platform")/"target_guard.c";header=source.with_name("target_guard.h")
 write(out/"policy_runtime_generated.h",projection)
 (out/"target_guard.c").write_bytes(source.read_bytes().replace(b"\r\n",b"\n"));(out/"target_guard.h").write_bytes(header.read_bytes().replace(b"\r\n",b"\n"))
 effective_flags=FLAGS+(["-DKAD_MAIN_DECISION_GUARD"] if main_guard else [])
 command=[args.compiler,*effective_flags,"-I",".","-S","target_guard.c","-o","raw.s"]
 run=subprocess.run(command,cwd=out,capture_output=True,text=True)
 for name,value in [("compile.stdout",run.stdout),("compile.stderr",run.stderr),("compile.exit",str(run.returncode)+"\n")]:write(out/name,value)
 write(out/"compile-command.json",json.dumps(command,indent=2)+"\n");write(out/"compile-cwd.txt",str(out)+"\n")
 if run.returncode:raise RuntimeError(run.stderr)
 raw=(out/"raw.s").read_text();generator_digest=sha(Path(__file__).read_bytes()+Path(__file__).with_name("generate.py").read_bytes())
 protection={"version":1,"trigger":"final-protected-plan","scope":"visible-main","policy_sha256":digest,"implementation":"platform-target-guard-v1"}
 template,_,_=render(raw,digest,"0"*64,main_guard)
 # Resource compatibility uses the rendered assembly. Source hashes record provenance.
 contract=sha(b"kad.guard.platform-resource/2\0"+template.encode()+policy_bytes.replace(b"\r\n",b"\n")+json.dumps(effective_flags).encode()+(json.dumps(protection,sort_keys=True).encode() if main_guard else b""))
 compatible=[]
 catalog=json.loads(Path(__file__).with_name("legacy-platform-resources.json").read_text())
 if catalog.get("schema")!=1:raise ValueError("legacy guard catalog schema")
 for old in catalog["resources"]:
  if (main_guard and old["policy"]==digest and old["raw_sha256"]==sha(raw.encode())
      and old["template_sha256"]==sha(template.encode()) and old["flags"]==effective_flags
      and old["protection"]==protection):
   old_asm,old_entry,old_startup=render(raw,digest,old["contract"],True)
   if sha(old_asm.encode())!=old["assembly_sha256"]:raise ValueError("legacy resource renderer changed")
   compatible.append((old,old_asm,old_entry,old_startup))
 if len(compatible)>4 or len({x[0]["contract"] for x in compatible})!=len(compatible):raise ValueError("legacy resource catalog duplicate or overflow")
 assembly,entry,startup=render(raw,digest,contract,main_guard)
 write(out/"guard.S",assembly)
 object_command=[args.compiler,"-c","-x","assembler","-march=armv8-a","-mabi=lp64","-mlittle-endian",str(out/"guard.S"),"-o",str(out/"guard.o")]
 run=subprocess.run(object_command,capture_output=True)
 for name,value in [("object.stdout",run.stdout),("object.stderr",run.stderr),("object.exit",str(run.returncode).encode()+b"\n")]: (out/name).write_bytes(value)
 write(out/"object-command.json",json.dumps(object_command,indent=2)+"\n")
 if run.returncode:raise RuntimeError(run.stderr.decode(errors="replace"))
 write(out/"symbols.h",f'/* SPDX-License-Identifier: MIT */\n#define KAD_GUARD_ENTRY {entry}\n#define KAD_GUARD_STARTUP {startup}\n#ifdef __cplusplus\nextern "C" {{\n#endif\nvoid KAD_GUARD_ENTRY(void);\nvoid KAD_GUARD_STARTUP(void);\n#ifdef __cplusplus\n}}\n#endif\n')
 views='#include "kad/guard.h"\n'
 entries=[]
 for i,(old,old_asm,old_entry,old_startup) in enumerate(compatible):
  views+=f'static const char compatible_text_{i}[]=R"KAD_GUARD_ASM({old_asm})KAD_GUARD_ASM";\n'
  entries.append(f'{{sizeof(KadGuardTextV1),1,1,0,compatible_text_{i},"{old_entry}","{old_startup}","{old["contract"]}","{digest}",sizeof(compatible_text_{i})-1}}')
 if entries:views+='static const KadGuardTextV1 compatible_resources[]={'+','.join(entries)+'};\n'
 views+=f'static const char text[]=R"KAD_GUARD_ASM({assembly})KAD_GUARD_ASM";\n'
 if entries:
  views+=f'static const KadGuardTextCompatV1 view={{{{sizeof(KadGuardTextV1),1,1,0,text,"{entry}","{startup}","{contract}","{digest}",sizeof(text)-1}},1,{len(entries)},compatible_resources}};\n'
  views+='extern "C" const KadGuardTextV1 *kad_guard_text_v1(void){return &view.base;}\nextern "C" const KadGuardTextCompatV1 *kad_guard_text_compat_v1(void){return &view;}\n'
 else:
  views+=f'static const KadGuardTextV1 view={{sizeof(KadGuardTextV1),1,1,0,text,"{entry}","{startup}","{contract}","{digest}",sizeof(text)-1}};\n'
  views+='extern "C" const KadGuardTextV1 *kad_guard_text_v1(void){return &view;}\nextern "C" const KadGuardTextCompatV1 *kad_guard_text_compat_v1(void){return nullptr;}\n'
 write(out/"view.cc",views)
 cc=Path(shutil.which(args.compiler) or args.compiler).resolve(strict=True)
 backend=subprocess.run([args.compiler,"-print-prog-name=cc1"],capture_output=True,text=True,check=True).stdout.strip();backend=Path(shutil.which(backend) or backend).resolve(strict=True)
 manifest={"schema":"kad.guard-resource/1","guard_abi":1,"transform_schema":3,"development_test":False,"policy_schema":"PlatformPolicyV1","policy_id":p["policy_id"],"policy_sha256":digest,"contract_sha256":contract,"runtime_contract":"libc-nonlto-stable-domain-v1","accepted_entries":accepted,
  "compiler_executable":{"canonical_path":str(cc),"sha256":sha(cc.read_bytes())},"compiler_backend":{"canonical_path":str(backend),"sha256":sha(backend.read_bytes())},"compiler_version":subprocess.run([args.compiler,"-dumpfullversion"],capture_output=True,text=True,check=True).stdout.strip(),
  "runtime_source_sha256":sha(source.read_bytes()),"runtime_header_sha256":sha(header.read_bytes()),"generator_sha256":generator_digest,"assembly_sha256":sha(assembly.encode()),"object_sha256":sha((out/"guard.o").read_bytes()),"entry_symbol":entry,"startup_symbol":startup,"flags":effective_flags,"object_command":object_command,
  "cache_contract":"Results apply to the current call.","link_contract":"AArch64 Linux libc without a KAD shared library.","license":"MIT"}
 manifest["compatible_resources"]=[x[0] for x in compatible]
 if main_guard:
  manifest["runtime_contract"]="libc-nonlto-main-decision-v1";manifest["protection"]=protection
  manifest["cache_contract"]="Results apply to the current main invocation."
 write(out/"manifest.json",json.dumps(manifest,indent=2,sort_keys=True)+"\n")
 print(json.dumps({k:manifest[k] for k in ("policy_sha256","contract_sha256","runtime_contract")}))
