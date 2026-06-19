#!/usr/bin/env python3
"""Report which users could decrypt a file, without decrypting it. Each user's
attributes are checked against the policy with the same prune() that
BSW07.decrypt uses, so the answer matches a real decrypt."""

import os
import sys
import json
import pickle
import argparse

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
KEYS_DIR = os.path.join(PROJECT_ROOT, "keys")
USERS_DIR = os.path.join(KEYS_DIR, "users")

from charm.toolbox.pairinggroup import PairingGroup
from charm.toolbox.secretutil import SecretUtil


def fail(message: str):
    print(json.dumps({"status": "error", "message": message}))
    sys.exit(1)


def analyze(enc_filepath: str):
    if not os.path.exists(enc_filepath):
        fail(f"Encrypted file not found: {enc_filepath}")

    with open(enc_filepath, "rb") as f:
        package = pickle.load(f)

    policy_str = package.get("policy")
    group_name = package.get("group_name")
    if not policy_str or not group_name:
        fail("File is missing policy/group metadata; not a valid nyxgate package.")

    group = PairingGroup(group_name)
    util = SecretUtil(group)
    try:
        policy = util.createPolicy(policy_str)
    except Exception as e:
        fail(f"Could not parse policy '{policy_str}': {e}")

    users = []
    if os.path.isdir(USERS_DIR):
        for name in sorted(os.listdir(USERS_DIR)):
            if not name.endswith(".key"):
                continue
            username = name[:-4]
            try:
                with open(os.path.join(USERS_DIR, name), "rb") as f:
                    user_data = pickle.load(f)
                attrs = user_data.get("attributes", [])
                # prune gives back the satisfying attributes, or False if none
                pruned = util.prune(policy, attrs)
                allowed = pruned is not False
            except Exception:
                attrs = []
                allowed = False
            users.append({"user": username, "attributes": attrs, "allowed": allowed})

    print(json.dumps({
        "status": "success",
        "policy": policy_str,
        "original_filename": package.get("original_filename", "?"),
        "users": users,
    }))


def main():
    parser = argparse.ArgumentParser(description="Show which users can decrypt a file (no decryption performed)")
    parser.add_argument("--file", required=True, help="Path to .enc file")
    args = parser.parse_args()
    analyze(args.file)


if __name__ == "__main__":
    main()
