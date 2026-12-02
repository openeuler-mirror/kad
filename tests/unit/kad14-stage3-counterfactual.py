#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare release selections with a disposable copy of the single output disabled."""
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path


root = Path(__file__).resolve().parents[2]
source = root / "src/kad14"
probe = r"""
#include "kad14/decision.h"
#include <cassert>
#include <cstring>
namespace kad14 {
Platform observe_platform() noexcept { return Platform::qualified_920b; }
}
int main() {
  using namespace kad14;
  auto check = [](const Request& r, uint32_t normal) {
    const Plan p = decide(r);
    assert(p.selected == (DISABLED_MODEL ? 0u : normal));
    assert(p.main_obligation == !DISABLED_MODEL);
  };
  Request business;
  business.optimization = 2;
  business.generate = cfgo;
  check(business, r01);

  Request performance;
  performance.optimization = 3;
  std::strcpy(performance.mcpu, "native");
  performance.performance_capable = true;
  performance.performance_capability_count = performance_option_count;
  check(performance, release_performance_actions);

  Request gnu;
  gnu.family = Family::gnu;
  gnu.optimization = 3;
  check(gnu, g1);
}
"""

with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    for name in ("decision.cc", "list-model.h"):
        shutil.copyfile(source / name, work / name)
    (work / "test.cc").write_text(probe)
    weights = (source / "list-model-weights.h").read_text()
    disabled, matches = re.subn(r"inline constexpr double b2 = [^;]+;",
                                "inline constexpr double b2 = -1e6;", weights)
    assert matches == 1
    for altered, header in enumerate((weights, disabled)):
        (work / "list-model-weights.h").write_text(header)
        exe = work / ("test.exe" if os.name == "nt" else "test")
        subprocess.run([os.environ.get("CXX", "g++"), "-std=c++17", "-Wall", "-Wextra", "-Werror",
                        "-DKAD14_DEVELOPMENT_R01", "-DKAD14_DEVELOPMENT_G1",
                        "-DKAD14_RELEASE_LIST2_R01=0",
                        "-DKAD14_RELEASE_LIST2_ACTIONS=kad14::release_performance_actions",
                        f"-DDISABLED_MODEL={altered}", "-I" + str(root / "include"),
                        str(work / "decision.cc"), str(work / "test.cc"), "-o", str(exe)], check=True)
        subprocess.run([exe], check=True)

print("Classifier selection checks passed")
