#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Generate AArch64 target resources from a platform policy."""
import argparse
import json
from pathlib import Path

from platform_resource import generate


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate policy key")
        result[key] = value
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--compiler", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--protection-contract", choices=("main-decision-v1",),
                        default="main-decision-v1")
    parser.set_defaults(development_test=False)
    args = parser.parse_args()

    policy_bytes = args.policy.read_bytes()
    policy = json.loads(policy_bytes, object_pairs_hook=unique_object)
    if not isinstance(policy, dict) or policy.get("schema") != "PlatformPolicyV1":
        parser.error("main-decision-v1 requires PlatformPolicyV1")
    generate(args, policy, policy_bytes)


if __name__ == "__main__":
    main()
