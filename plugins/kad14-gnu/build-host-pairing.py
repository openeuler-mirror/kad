#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Record the actual GNU compiler programs paired with the shipped plugin."""

import argparse
import os
from pathlib import Path
import re
import subprocess


def program(driver, role):
    result = subprocess.check_output([driver, "-print-prog-name=" + role], text=True)
    path = Path(result.strip())
    if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError("GNU development compiler did not resolve " + role)
    return path.resolve(strict=True)


def build_id(path):
    result = subprocess.check_output(["readelf", "-nW", path], text=True,
                                     env={**os.environ, "LC_ALL": "C"})
    ids = re.findall(r"\bBuild ID: ([0-9a-f]+)\s*$", result, re.MULTILINE)
    if len(ids) != 1 or not 32 <= len(ids[0]) <= 128 or len(ids[0]) % 2:
        raise ValueError("GNU development executable lacks a unique supported ELF build ID: " + str(path))
    return ids[0]


def write_header(gcc, gxx, gfortran, path):
    compilers = [(gcc, "cc1"), (gxx, "cc1plus")]
    if gfortran is not None:
        compilers.append((gfortran, "f951"))
    ids = {role: build_id(program(driver, role)) for driver, role in compilers}
    for role in ("lto1", "lto-wrapper"):
        expected = {build_id(program(driver, role)) for driver, _ in compilers}
        if len(expected) != 1:
            raise ValueError("GNU development drivers select different " + role + " builds")
        ids[role] = expected.pop()
    if len(set(ids.values())) != len(ids):
        raise ValueError("GNU development executables have indistinguishable build IDs")

    lines = ["/* Generated from the paired GNU compiler programs. */"]
    for role in ("cc1", "cc1plus", "f951", "lto1", "lto-wrapper"):
        macro = "KAD14_GNU_" + role.upper().replace("-", "_") + "_BUILD_ID"
        lines.append(f'#define {macro} "{ids.get(role, "")}"')
    path.write_text("\n".join(lines) + "\n", encoding="ascii")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gcc", required=True, type=Path)
    parser.add_argument("--gxx", required=True, type=Path)
    parser.add_argument("--gfortran", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    write_header(args.gcc, args.gxx, args.gfortran, args.out)
