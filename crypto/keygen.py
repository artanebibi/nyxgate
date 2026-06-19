#!/usr/bin/env python3

import os
import sys
import json
import re
import pickle
import argparse
from charm.toolbox.pairinggroup import PairingGroup
from charm.schemes.abenc.abenc_bsw07 import CPabe_BSW07
from charm.core.engine.util import objectToBytes

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
KEYS_DIR = os.path.join(PROJECT_ROOT, "keys")

# BSW07 uppercases attributes and treats '_' as a numeric-attribute separator,
# so a key only matches a policy when its attributes are uppercase alphanumeric.
ATTR_RE = re.compile(r'^[A-Z0-9]+$')


def deserialize_dict(d, group):
    return {k: group.deserialize(v) for k, v in d.items()}


def normalize_attributes(attributes):
    """Uppercase + validate attributes. Returns (normalized_list, error_or_None)."""
    normalized = []
    for attr in attributes:
        up = attr.strip().upper()
        if not ATTR_RE.match(up):
            return None, (f"Invalid attribute '{attr}'. Attributes must be "
                          f"alphanumeric with no spaces or underscores "
                          f"(e.g. 'doctor', 'hospitalA').")
        normalized.append(up)
    return normalized, None


def load_keys():
    pub_path = os.path.join(KEYS_DIR, "public.key")
    master_path = os.path.join(KEYS_DIR, "master.key")

    if not os.path.exists(pub_path) or not os.path.exists(master_path):
        print(json.dumps({"status": "error", "message": "System not initialized. Run authority.py first."}))
        sys.exit(1)

    with open(pub_path, 'rb') as f:
        pub_data = pickle.load(f)

    with open(master_path, 'rb') as f:
        master_data = pickle.load(f)

    return pub_data, master_data


def generate_key(username: str, attributes: list):
    if not username or not attributes:
        print(json.dumps({"status": "error", "message": "Username and at least one attribute are required."}))
        sys.exit(1)

    attributes, err = normalize_attributes(attributes)
    if err:
        print(json.dumps({"status": "error", "message": err}))
        sys.exit(1)

    pub_data, master_data = load_keys()

    group = PairingGroup(pub_data['group_name'])
    abe = CPabe_BSW07(group)

    pk = deserialize_dict(pub_data['pk'], group)
    mk = deserialize_dict(master_data['mk'], group)

    user_key = abe.keygen(pk, mk, attributes)

    users_dir = os.path.join(KEYS_DIR, "users")
    os.makedirs(users_dir, exist_ok=True)

    # objectToBytes serializes the nested key; decrypt.py undoes it with bytesToObject
    user_key_bytes = objectToBytes(user_key, group)

    key_path = os.path.join(users_dir, f"{username}.key")
    with open(key_path, 'wb') as f:
        pickle.dump({
            'username': username,
            'attributes': attributes,
            'group_name': pub_data['group_name'],
            'user_key': user_key_bytes
        }, f)

    result = {
        "status": "success",
        "message": f"Key generated for '{username}'.",
        "user": username,
        "attributes": attributes,
        "key_file": key_path
    }
    print(json.dumps(result))


def main():
    parser = argparse.ArgumentParser(description='Generate a user attribute key')
    parser.add_argument('--user', required=True, help='Username (e.g. alice)')
    parser.add_argument('--attrs', nargs='+', required=True, help='Attributes (e.g. doctor hospitalA)')
    args = parser.parse_args()

    generate_key(args.user, args.attrs)


if __name__ == '__main__':
    main()
