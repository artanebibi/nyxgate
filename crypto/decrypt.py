#!/usr/bin/env python3
"""Decrypt a file: recover the wrapped key with the user's attribute key, then
AES-GCM decrypt. Denied if the attributes don't satisfy the policy."""

import os
import sys
import json
import pickle
import hashlib
import argparse
import contextlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
KEYS_DIR = os.path.join(PROJECT_ROOT, "keys")
STORAGE_DIR = os.path.join(PROJECT_ROOT, "storage")

from charm.toolbox.pairinggroup import PairingGroup
from charm.schemes.abenc.abenc_bsw07 import CPabe_BSW07
from charm.core.engine.util import bytesToObject


@contextlib.contextmanager
def suppress_native_stdout():
    """Mute fd 1 around the decrypt call. BSW07.decrypt writes a message at the
    C level when a key doesn't satisfy the policy, which would corrupt our JSON.
    A Python-level stdout redirect won't catch a C write, so we dup over the fd."""
    sys.stdout.flush()
    saved_fd = os.dup(1)
    devnull_fd = os.open(os.devnull, os.O_WRONLY)
    os.dup2(devnull_fd, 1)
    try:
        yield
    finally:
        sys.stdout.flush()
        os.dup2(saved_fd, 1)
        os.close(devnull_fd)
        os.close(saved_fd)


def load_user_key(username: str):
    key_path = os.path.join(KEYS_DIR, "users", f"{username}.key")
    if not os.path.exists(key_path):
        print(json.dumps({"status": "error", "message": f"No key found for user '{username}'. Run keygen.py first."}))
        sys.exit(1)
    with open(key_path, 'rb') as f:
        return pickle.load(f)


def load_public_key():
    pub_path = os.path.join(KEYS_DIR, "public.key")
    if not os.path.exists(pub_path):
        print(json.dumps({"status": "error", "message": "Public key not found. Run authority.py first."}))
        sys.exit(1)
    with open(pub_path, 'rb') as f:
        return pickle.load(f)


def decrypt_file(enc_filepath: str, username: str, output_dir: str = None):
    if not os.path.exists(enc_filepath):
        print(json.dumps({"status": "error", "message": f"Encrypted file not found: {enc_filepath}"}))
        sys.exit(1)

    with open(enc_filepath, 'rb') as f:
        package = pickle.load(f)

    user_data = load_user_key(username)
    pub_data = load_public_key()

    policy = package['policy']
    group_name = package['group_name']
    nonce = package['nonce']
    file_ciphertext = package['file_ciphertext']
    original_filename = package['original_filename']

    if user_data['group_name'] != group_name:
        print(json.dumps({"status": "error", "message": "Key was generated for a different system configuration."}))
        sys.exit(1)

    group = PairingGroup(group_name)
    abe = CPabe_BSW07(group)
    pk = {k: group.deserialize(v) for k, v in pub_data['pk'].items()}
    user_key = bytesToObject(user_data['user_key'], group)
    abe_ct = bytesToObject(package['abe_ciphertext'], group)

    try:
        with suppress_native_stdout():
            recovered_element = abe.decrypt(pk, user_key, abe_ct)
    except Exception as e:
        print(json.dumps({"status": "error", "message": f"Decryption error: {str(e)}"}))
        sys.exit(1)

    # a key that doesn't satisfy the policy comes back as False, not an element
    if recovered_element is False or isinstance(recovered_element, bool):
        print(json.dumps({
            "status": "denied",
            "message": f"Access denied. Your attributes {user_data['attributes']} do not satisfy the policy: '{policy}'",
            "user": username,
            "user_attributes": user_data['attributes'],
            "required_policy": policy
        }))
        sys.exit(1)

    derived_aes_key = hashlib.sha256(group.serialize(recovered_element)).digest()

    try:
        plaintext = AESGCM(derived_aes_key).decrypt(nonce, file_ciphertext, None)
    except InvalidTag:
        print(json.dumps({
            "status": "error",
            "message": "AES decryption failed. The file may be corrupted or tampered with."
        }))
        sys.exit(1)

    if output_dir:
        os.makedirs(output_dir, exist_ok=True)
        out_path = os.path.join(output_dir, original_filename)
    else:
        out_path = os.path.join(PROJECT_ROOT, original_filename)

    with open(out_path, 'wb') as f:
        f.write(plaintext)

    result = {
        "status": "success",
        "message": "File decrypted successfully.",
        "user": username,
        "user_attributes": user_data['attributes'],
        "policy": policy,
        "output_file": out_path,
        "size_bytes": len(plaintext)
    }
    print(json.dumps(result))


def main():
    parser = argparse.ArgumentParser(description='Decrypt a CP-ABE encrypted file')
    parser.add_argument('--file', required=True, help='Path to .enc file')
    parser.add_argument('--user', required=True, help='Username (must have a key in keys/users/)')
    parser.add_argument('--output-dir', help='Directory to write decrypted file (default: project root)')
    args = parser.parse_args()

    decrypt_file(args.file, args.user, args.output_dir)


if __name__ == '__main__':
    main()
