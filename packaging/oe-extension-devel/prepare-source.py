#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage the GCC4OE extension SRPM from a pinned public Git object and a patch."""

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


BASE_COMMIT = "e358ddfaf65292e7c989a75f77dadb4c50ca1b23"
BASE_TREE = "f566bd35febdf7e0ddb83f2b2e6f2c6526fe1071"
CANDIDATE_COMMIT = "6209525a8d7d666cd6b232955bdd1f047ebbf8f3"
CANDIDATE_TREE = "768d265f964350f60db3176a15f1f77a7b3f0671"
UPSTREAM = "https://gitcode.com/openeuler/gcc"
PATCH_NAME = "gcc4oe-extension-v1.patch"
SPEC_NAME = "gcc-oe14-extension-source.spec"


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def prepare(repo, output):
    recipe = Path(__file__).resolve().parent
    patch = recipe / PATCH_NAME
    git = ["git", "--no-replace-objects", "-C", str(repo), "-c", "core.autocrlf=false"]
    baseline = subprocess.check_output([*git, "rev-parse", BASE_COMMIT + "^{tree}"]).decode().strip()
    if baseline != BASE_TREE:
        raise ValueError("GCC4OE baseline tree differs from the recorded public source")

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".gcc4oe-sources-", dir=output.parent) as temporary:
        working = Path(temporary)
        env = dict(os.environ, GIT_INDEX_FILE=str(working / "upstream.index"))
        subprocess.run([*git, "read-tree", BASE_COMMIT], check=True, env=env)
        subprocess.run([*git, "apply", "--cached", "--index", "--whitespace=nowarn", patch],
                       check=True, env=env)
        actual_tree = subprocess.check_output([*git, "write-tree"], env=env).decode().strip()
        if actual_tree != CANDIDATE_TREE:
            raise ValueError("GCC4OE patched tree differs from the recorded compiler tree")

        topdir = working / "topdir"
        sources = topdir / "SOURCES"
        specs = topdir / "SPECS"
        sources.mkdir(parents=True)
        specs.mkdir()
        archive = sources / ("gcc4oe-" + BASE_COMMIT + ".tar.gz")
        # Use LF for text paths that leave the archive line endings unspecified.
        command = [*git, "-c", "core.eol=lf", "archive", "--format=tar",
                   "--prefix=gcc4oe-source/", BASE_COMMIT]
        with (subprocess.Popen(command, stdout=subprocess.PIPE) as producer,
              archive.open("wb") as payload,
              gzip.GzipFile(filename="", fileobj=payload, mode="wb", mtime=0) as compressed):
            try:
                shutil.copyfileobj(producer.stdout, compressed)
            except BaseException:
                producer.kill()
                raise
            if producer.wait():
                raise subprocess.CalledProcessError(producer.returncode, command)
        shutil.copyfile(patch, sources / PATCH_NAME)
        shutil.copyfile(recipe / SPEC_NAME, specs / SPEC_NAME)
        checksums = {path.name: digest(path) for path in (archive, sources / PATCH_NAME)}
        (sources / "gcc4oe-inputs.sha256").write_bytes(
            "".join(f"{value}  {name}\n" for name, value in checksums.items()).encode())
        receipt = {
            "upstream": UPSTREAM,
            "baseline_commit": BASE_COMMIT,
            "baseline_tree": baseline,
            "candidate_reference_commit": CANDIDATE_COMMIT,
            "patched_tree": actual_tree,
            "inputs_sha256": checksums,
        }
        (topdir / "gcc4oe-source.json").write_bytes(
            (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode())
        if output.exists():
            raise FileExistsError(output)
        topdir.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gcc-source", type=Path, required=True,
                        help="public GCC4OE Git checkout with the pinned baseline object")
    parser.add_argument("--topdir", type=Path, required=True,
                        help="new directory to populate for rpmbuild")
    args = parser.parse_args()
    if args.topdir.exists():
        parser.error("new RPM topdir required")
    prepare(args.gcc_source.resolve(strict=True), args.topdir.resolve())


if __name__ == "__main__":
    main()
