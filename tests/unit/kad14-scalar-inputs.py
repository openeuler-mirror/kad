#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compile the adapter's actual optional input gates with counted collectors."""
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
ADAPTER = ROOT / "plugins/kad14-oe"


def between(source, first, after):
    start = source.index(first)
    return source[start:source.index(after, start)]


frontend = (ADAPTER / "frontend/kad-adapter.cc").read_text()
driver = (ADAPTER / "driver/kad-driver-extension.cc").read_text()
helper = (ADAPTER / "common/kad-native-scalars.h").read_text()
needs = between(helper, "static inline bool\nkad_needs_native_scalars", "static inline bool\nkad_native_parameter_range")
tu = between(frontend, "      KadOeNativeInputsV1 query =", "      if (scalar_facts.length")
function = between(frontend, "	  if (kad_function_scalar_inputs ||", "	  if (scalar_facts.length")
setup = between(driver, "  bool collect_scalars = false;", "  auto_vec<KadOeScalarV1> scalar_requests;")
one_option = between(driver, "      if (collect_scalars)", "      if (o.opt_index")

# The missing-symbol mode exercises a component without the optional query.
source = """
#include "kad-product-abi.h"
template<class F> void* kad_object_pointer(F f) { return reinterpret_cast<void*>(f); }
template<class F> F kad_function_pointer(void* p) { return reinterpret_cast<F>(p); }
#include <cassert>
#include <cstdio>
#include <cstring>
static bool present, active = true, kad_function_scalar_inputs;
static unsigned roles, inquiries, frontend_records, driver_records, origin_reads;
static int global_options, global_options_set, o, scalar_requests;
struct Records { unsigned count; unsigned length() const { return count; } };
static Records scalar_facts{}, kad_scalar_selected{};
static uint32_t query_roles() { ++inquiries; return roles; }
bool kad_install_active() { return active; }
static void* kad_symbol(const char* name, bool required) {
  assert(!std::strcmp(name, "kad_oe_native_inputs_v1") && !required);
  return present ? kad_object_pointer(&query_roles) : nullptr;
}
void* kad_install_symbol(const char* name, bool required) { return kad_symbol(name, required); }
static bool kad_inline_limit_explicit() { ++origin_reads; return false; }
static bool kad_cfgo_parameter_bundle() { ++origin_reads; return false; }
static void kad_collect_scalar_facts(int*, int*, Records&, bool, bool) { ++frontend_records; }
static void kad_collect_driver_scalar(int, int&) { ++driver_records; }
""" + needs + "\nstatic void run_tu() {\n" + tu + "}\nstatic void run_function() {\n" + function + """
}
static void run_driver() {
""" + setup + "\n  for (unsigned i=0; i<3; ++i) {\n" + one_option + """
  }
}
int main() {
  const unsigned budgets[] = {KAD_EARLY_INLINING_V12, KAD_MAX_INLINE_AUTO_V12, KAD_INLINE_UNIT_GROWTH_V12};
  for (unsigned option : budgets) {
    assert(!kad_oe_option_value_valid_v12(option, -1));
    assert(kad_oe_option_value_valid_v12(option, 0));
    assert(kad_oe_option_value_valid_v12(option, 65536));
    assert(!kad_oe_option_value_valid_v12(option, 65537));
  }
  for (unsigned mode = 0; mode < 5; ++mode) {
    present = mode != 4;
    roles = mode & 3;
    inquiries = frontend_records = driver_records = origin_reads = 0;
    kad_scalar_selected.count = 0;
    run_tu();
    run_function();
    run_driver();
    const bool frontend = !present || (roles & KAD_OE_FRONTEND_SCALARS_V1);
    const bool driver = !present || (roles & KAD_OE_DRIVER_SCALARS_V1);
    assert(frontend_records == (frontend ? 2u : 0u));
    assert(origin_reads == 2 * frontend_records);
    assert(driver_records == (driver ? 3u : 0u));
    assert(inquiries == (present ? 2u : 0u));
    kad_scalar_selected.count = 1;
    const unsigned before = frontend_records;
    run_function();
    assert(frontend_records == before + 1);
  }
  active = false;
  driver_records = 0;
  run_driver();
  assert(driver_records == 0);
  std::puts("PASS: optional scalar input collection and function actions");
}
"""
with tempfile.TemporaryDirectory() as temp:
    folder = Path(temp)
    code = folder / "input-gates.cc"
    code.write_text(source)
    exe = folder / ("test.exe" if os.name == "nt" else "test")
    subprocess.run([os.environ.get("CXX", "g++"), "-std=c++17", "-Wall", "-Wextra", "-Werror",
                    "-D__linux__=1", "-DENABLE_PLUGIN=1", "-I" + str(ADAPTER / "common"), "-I" + str(ROOT / "include"),
                    str(code), "-o", str(exe)], check=True)
    subprocess.run([exe], check=True)
