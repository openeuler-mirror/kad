#!/usr/bin/env python3
"""Minimal real CMake incremental regeneration probe using production helpers/checks."""
import subprocess, tempfile, shutil, os, time
from pathlib import Path
r=Path(__file__).resolve().parents[2]
source=(r/'src/kad14/CMakeLists.txt').read_text()
helpers=source[source.index('function(kad14_identity_sha'):source.index('set(KAD14_COMPONENT_VERSION')]
checks=source[source.index('include("${CMAKE_CURRENT_LIST_DIR}/policy.cmake")'):source.index('if(CMAKE_SYSTEM_PROCESSOR STREQUAL "aarch64")')]
with tempfile.TemporaryDirectory() as temp:
 p=Path(temp); src=p/'src';src.mkdir();build=p/'build'
 for name in ['policy.cmake','policy.json','list-model.json','list-model-weights.h']:
  shutil.copyfile(r/'src/kad14'/name,src/name)
 (src/'CMakeLists.txt').write_text('cmake_minimum_required(VERSION 3.20)\nproject(identity_probe NONE)\n'+helpers+checks)
 subprocess.run(['cmake','-S',str(src),'-B',str(build)],check=True)
 subprocess.run(['cmake','--build',str(build)],check=True)
 # Deliberately change only the header; do not explicitly invoke configure.
 time.sleep(1.1)
 with (src/'list-model-weights.h').open('a') as f:f.write('\n// incremental identity negative probe\n')
 result=subprocess.run(['cmake','--build',str(build)],capture_output=True,text=True)
 assert result.returncode!=0, result.stdout+result.stderr
 assert 'List model / CPU policy / exported weights identity mismatch' in result.stdout+result.stderr
 print('PASS: weights-only incremental build automatically reconfigures and rejects stale manifest')
