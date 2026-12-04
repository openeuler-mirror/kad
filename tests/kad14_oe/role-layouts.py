#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check dispatch and C++ symbol isolation with two GCC4OE development interfaces."""
import argparse
import ctypes
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


PROBE = '''#include "config.h"
#include "system.h"
#include "coretypes.h"
#include "tm.h"
#include "flags.h"
#include "opts.h"
#include "bversion.h"
#include "oe-compiler-extension.h"
#include "oe-extension-layout.h"
int main () {
  const oe_extension_layout roles[] = {
    OE_EXTENSION_LAYOUT (oe_driver_facts), OE_EXTENSION_LAYOUT (oe_frontend_hooks)
  };
  return fwrite (roles, sizeof roles, 1, stdout) != 1;
}
'''

FIXTURE = '''#include <cstdio>
union tree_node;
using tree = tree_node *;
#include "oe-compiler-extension.h"
#include "oe-extension-layout.h"
extern "C" { int plugin_is_GPL_compatible; }
inline __attribute__ ((noinline)) int layout_value () {
  return OE_EXTENSION_CRC & 0x7fffffff;
}
'''

DRIVER = '''extern "C" bool kad14_oe_driver_extension_v1
  (const oe_extension_layout *, const oe_driver_facts *, oe_driver_plan *plan) {
  plan->partition = layout_value ();
  return true;
}
'''

FRONTEND = '''static int enter (const opt_pass *) { return layout_value (); }
extern "C" const oe_frontend_hooks *kad14_oe_frontend_extension_v1
  (const oe_extension_layout *, const oe_option_executor *) {
  static const oe_frontend_hooks hooks = { nullptr, nullptr, enter };
  return &hooks;
}
'''

WORD = ctypes.c_uint
Layout = WORD * 9
ENTER = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)


class Plan(ctypes.Structure):
    _fields_ = [('lto', ctypes.c_char * 32), ('partition', ctypes.c_int), ('context', ctypes.c_int)]


class Hooks(ctypes.Structure):
    _fields_ = [('initialize', ctypes.c_void_p), ('function_options', ctypes.c_void_p), ('enter', ENTER)]


def check(role, out, layouts):
    library = ctypes.CDLL(str(out / ('oe-' + role + '.so')))
    call = getattr(library, 'kad14_oe_' + role + '_extension_v1')
    if role == 'driver':
        call.argtypes = [ctypes.POINTER(Layout), ctypes.c_void_p, ctypes.POINTER(Plan)]
        call.restype = ctypes.c_bool
        plan = Plan()

        def value(layout):
            plan.partition = -1
            ok = call(layout, None, ctypes.byref(plan))
            if not ok:
                assert plan.partition == -1
            return plan.partition if ok else None
    else:
        call.argtypes = [ctypes.POINTER(Layout), ctypes.c_void_p]
        call.restype = ctypes.POINTER(Hooks)

        def value(layout):
            hooks = call(layout, None)
            return hooks.contents.enter(None) if hooks else None

    assert value(None) is None
    for words in layouts:
        assert value(Layout(*words)) == words[7] & 0x7fffffff
        for index in range(len(words)):
            changed = list(words)
            changed[index] ^= 1
            if tuple(changed) not in layouts:
                assert value(Layout(*changed)) is None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--gxx', type=Path, required=True)
    parser.add_argument('--include', type=Path, nargs=2, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        source = work / 'plugins/kad14-oe'
        for role, body in [('driver', DRIVER), ('frontend', FRONTEND)]:
            (source / role).mkdir(parents=True)
            (source / role / 'role.cc').write_text(FIXTURE + body)
        (source / 'common').symlink_to(root / 'plugins/kad14-oe/common')
        (work / 'probe.cc').write_text(PROBE)
        layouts = []
        for include in args.include:
            subprocess.run([args.gxx, '-std=gnu++11', '-DIN_GCC', '-I', include,
                            work / 'probe.cc', '-o', work / 'probe'], check=True)
            data = subprocess.check_output([work / 'probe'])
            layouts.append(list(struct.iter_unpack('=9I', data)))
        assert layouts[0][0][7] != layouts[1][0][7], 'choose headers with distinct layout CRCs'
        command = [sys.executable, root / 'packaging/community-source/build-oe-extensions.py',
                   '--gxx', args.gxx, '--source', source, '--output', work, '--include', args.include[0]]
        subprocess.run([*command, '--variant-include', args.include[1]], check=True)
        for role, expected in zip(('driver', 'frontend'), zip(*layouts)):
            check(role, work, expected)
        duplicate = subprocess.run([*command, '--variant-include', args.include[0]], capture_output=True)
        assert duplicate.returncode and b'duplicate' in duplicate.stderr


if __name__ == '__main__':
    main()
