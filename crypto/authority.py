#!/usr/bin/env python3

import os
import sys
import json
import pickle
from charm.toolbox.pairinggroup import PairingGroup
from charm.schemes.abenc.abenc_bsw07 import CPabe_BSW07

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
KEYS_DIR = os.path.join(PROJECT_ROOT, "keys")

def serialize_dict(d, group):
    return {k: group.serialize(v) for k, v in d.items()}

def deserialize_dict(d, group):
    return {k: group.deserialize(v) for k, v in d.items()}

def setup():
    os.makedirs(KEYS_DIR, exist_ok=True)


    pub_key_path = os.path.join(KEYS_DIR, "public.key")
    master_key_path = os.path.join(KEYS_DIR, "master.key")


    if os.path.exists(pub_key_path) and os.path.exists(master_key_path):
        result = {
            "status": "error",
            "message": "System already initialized. Delete keys/ to reset."
        }
        print(json.dumps(result))
        sys.exit(1)

    group_name = 'BN254'
    group = PairingGroup(group_name)
    abe = CPabe_BSW07(group)

    (pk, mk) = abe.setup()

    serialized_pk = serialize_dict(pk, group)
    serialized_mk = serialize_dict(mk, group)

    with open(pub_key_path, 'wb') as f:
        pickle.dump({'group_name': group_name, 'pk': serialized_pk}, f)

    with open(master_key_path, 'wb') as f:
        pickle.dump({'group_name': group_name, 'mk': serialized_mk}, f)

    result = {
        "status": "success",
        "message": "System initialized successfully.",
        "public_key": pub_key_path,
        "master_key": master_key_path
    }
    
    print(json.dumps(result))


if __name__ == '__main__':
    setup()
