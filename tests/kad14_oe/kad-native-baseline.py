#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare ordinary output with a matching compiler that has no integration.

Run in a clean native test environment with no installed optional component.
The reference must have matching native optimization sources and target.
This compares six fixed O2/O3 assembly outputs with common -fno-ident; it does
not strip or normalize differences, or establish equivalence for other inputs.
"""
import argparse
import hashlib
import json
import os
import shlex
import shutil
import sys
from pathlib import Path
import subprocess

p = argparse.ArgumentParser()
for name in ["baseline-cc", "baseline-cxx", "candidate-cc", "candidate-cxx"]:
    p.add_argument("--" + name, required=True)
p.add_argument("--work", type=Path, required=True)
a = p.parse_args()
def unsupported(reason):
    print(json.dumps({"status": "ERROR_UNSUPPORTED", "reason": reason}))
    raise SystemExit(2)

if not sys.platform.startswith("linux"):
    unsupported("native Linux environment required")
if Path("/etc/kad/install.conf").exists():
    unsupported("requires clean no-component environment")
if os.environ.get("LD_LIBRARY_PATH"):
    unsupported("use normal installed compiler runtime setup")


def compiler(value):
    command = shlex.split(value)
    if not command:
        p.error("compiler command cannot be empty")
    origin = Path.cwd()
    for i, word in enumerate(command):
        if i == 0:
            command[i] = str(Path(shutil.which(word) or word).resolve())
        elif word.startswith(("-B", "-L")) and len(word) > 2:
            command[i] = word[:2] + str((origin / word[2:]).resolve()) + "/"
        elif command[i - 1] in ("-B", "-I", "-L", "-isystem"):
            command[i] = str((origin / word).resolve())
    return command
work = a.work.resolve()
work.mkdir(parents=True, exist_ok=False)
report = {"status": "RUNNING", "commands": [], "cases": {},
          "cpus": sorted(os.sched_getaffinity(0))}
result = work / "result.json"


def save():
    result.write_text(json.dumps(report, indent=2) + "\n")


def run(label, argv):
    argv = list(map(str, argv))
    r = subprocess.run(argv, cwd=work, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, timeout=120)
    (work / (label + ".stdout")).write_bytes(r.stdout)
    (work / (label + ".stderr")).write_bytes(r.stderr)
    report["commands"].append({"label": label, "argv": argv, "exit": r.returncode})
    save()
    r.check_returncode()
    return r


cases = {
    "scalar.c": """volatile unsigned seed=7;
__attribute__((noinline)) unsigned count(unsigned n) {
 unsigned sum=seed; for(unsigned i=0;i<n;i++) sum=(sum*33u)^i; return sum;
}
int main(void){return count(0)==7?0:1;}
""",
    "pointer.c": """__attribute__((noinline)) int sum(const int *p,unsigned n){
 int v=0;for(unsigned i=0;i<n;i++)v+=p[i];return v;
}
int main(void){int a[]={1,2,3,4};return sum(a,4)==10?0:1;}
""",
    "template.cc": """template<class T> __attribute__((noinline)) T mix(T x,T y){
 return (x&y)+(x^y)*T(3);
}
int main(){return mix<unsigned>(7,10)==41?0:1;}
""",
}
try:
    for family in ["cc", "cxx"]:
        first = compiler(getattr(a, "baseline_" + family))
        second = compiler(getattr(a, "candidate_" + family))
        for flag in ["-dumpmachine", "-dumpfullversion"]:
            x = run("base-" + family + flag, first + [flag]).stdout
            y = run("candidate-" + family + flag, second + [flag]).stdout
            if x != y:
                raise ValueError((family, flag, x, y))
    for name, source in cases.items():
        path = work / name
        path.write_text(source)
        family = "cxx" if name.endswith(".cc") else "cc"
        for level in ["-O2", "-O3"]:
            key = name + level
            outputs = []
            for kind in ["baseline", "candidate"]:
                command = compiler(getattr(a, kind + "_" + family))
                out = work / (key + "-" + kind + ".s")
                run(key + "-" + kind, command + [level, "-fno-ident", "-S", path, "-o", out])
                outputs.append(out.read_bytes())
            if outputs[0] != outputs[1]:
                raise ValueError("ordinary assembly mismatch: " + key)
            report["cases"][key] = {"exact_assembly_equal": True,
                "sha256": hashlib.sha256(outputs[0]).hexdigest()}
            save()
    path = work / "scalar.c"
    for flag in ["-fno-lto", "-fno-use-linker-plugin"]:
        for kind in ["baseline", "candidate"]:
            command = compiler(getattr(a, kind + "_cc"))
            key = kind + flag
            app = work / key
            run(key, command + ["-O2", flag, path, "-o", app])
            run(key + "-run", [app])
            report["cases"][key] = {"native_compile_link_run": True}
            save()
    report["status"] = "PASS"
except Exception as error:
    report["status"] = "FAIL"
    report["error"] = repr(error)
    raise
finally:
    save()
