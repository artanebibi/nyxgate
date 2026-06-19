#!/usr/bin/env python3
"""Encrypt a file: AES-GCM the bytes under a random key, then wrap that key with
CP-ABE under the policy. Only matching attributes can recover it."""

import os
import sys
import json
import re
import pickle
import hashlib
import argparse
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
KEYS_DIR = os.path.join(PROJECT_ROOT, "keys")
STORAGE_DIR = os.path.join(PROJECT_ROOT, "storage")

from charm.toolbox.pairinggroup import PairingGroup, GT
from charm.schemes.abenc.abenc_bsw07 import CPabe_BSW07
from charm.core.engine.util import objectToBytes

# Reserved words in the policy grammar; everything else is an attribute token.
POLICY_KEYWORDS = {"AND", "OR", "OF"}
TOKEN_RE = re.compile(r'[A-Za-z0-9_]+')
ATTR_RE = re.compile(r'^[A-Z0-9]+$')


def load_public_key():
    pub_path = os.path.join(KEYS_DIR, "public.key")
    if not os.path.exists(pub_path):
        print(json.dumps({"status": "error", "message": "Public key not found. Run authority.py first."}))
        sys.exit(1)
    with open(pub_path, 'rb') as f:
        return pickle.load(f)


def validate_policy(policy: str):
    """Reject attribute names BSW07 cannot handle (underscores etc.) up front,
    so the user gets a clear message instead of a cryptic parser crash."""
    for token in TOKEN_RE.findall(policy):
        if token.upper() in POLICY_KEYWORDS:
            continue
        if not ATTR_RE.match(token.upper()):
            return (f"Invalid attribute '{token}' in policy. Attributes must be "
                    f"alphanumeric with no underscores (e.g. 'hospitalA', not 'hospital_A').")
    return None


def encrypt_file(filepath: str, policy: str, output_name: str = None):
    if not os.path.exists(filepath):
        print(json.dumps({"status": "error", "message": f"File not found: {filepath}"}))
        sys.exit(1)

    if not policy.strip():
        print(json.dumps({"status": "error", "message": "Policy string cannot be empty."}))
        sys.exit(1)

    err = validate_policy(policy)
    if err:
        print(json.dumps({"status": "error", "message": err}))
        sys.exit(1)

    pub_data = load_public_key()
    group = PairingGroup(pub_data['group_name'])
    abe = CPabe_BSW07(group)
    pk = {k: group.deserialize(v) for k, v in pub_data['pk'].items()}

    with open(filepath, 'rb') as f:
        plaintext = f.read()

    # random GT element, hashed down to a 256-bit AES key
    rand_element = group.random(GT)
    derived_aes_key = hashlib.sha256(group.serialize(rand_element)).digest()

    nonce = os.urandom(12)
    file_ciphertext = AESGCM(derived_aes_key).encrypt(nonce, plaintext, None)

    try:
        abe_ct = abe.encrypt(pk, rand_element, policy)
    except Exception as e:
        print(json.dumps({"status": "error", "message": f"Encryption failed. Check policy syntax. Error: {str(e)}"}))
        sys.exit(1)

    if not isinstance(abe_ct, dict):
        print(json.dumps({"status": "error", "message": "CP-ABE encryption returned an invalid ciphertext. Check policy syntax."}))
        sys.exit(1)

    os.makedirs(STORAGE_DIR, exist_ok=True)

    original_filename = os.path.basename(filepath)
    if output_name:
        out_filename = output_name if output_name.endswith('.enc') else output_name + '.enc'
    else:
        out_filename = original_filename + '.enc'
    out_path = os.path.join(STORAGE_DIR, out_filename)

    package = {
        'version': 1,
        'original_filename': original_filename,
        'policy': policy,
        'group_name': pub_data['group_name'],
        'abe_ciphertext': objectToBytes(abe_ct, group),
        'nonce': nonce,
        'file_ciphertext': file_ciphertext,
    }

    with open(out_path, 'wb') as f:
        pickle.dump(package, f)

    result = {
        "status": "success",
        "message": "File encrypted successfully.",
        "input_file": filepath,
        "output_file": out_path,
        "policy": policy,
        "original_size_bytes": len(plaintext),
        "encrypted_size_bytes": os.path.getsize(out_path)
    }
    print(json.dumps(result))


def main():
    parser = argparse.ArgumentParser(description='Encrypt a file with a CP-ABE policy')
    parser.add_argument('--file', required=True, help='Path to file to encrypt')
    parser.add_argument('--policy', required=True, help='Access policy (e.g. "doctor and hospitalA")')
    parser.add_argument('--output', help='Output filename in storage/ (optional)')
    args = parser.parse_args()

    encrypt_file(args.file, args.policy, args.output)


if __name__ == '__main__':
    main()
