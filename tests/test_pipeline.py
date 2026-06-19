#!/usr/bin/env python3
"""
test_pipeline.py — End-to-end tests for the nyxgate CP-ABE pipeline.
"""

import os
import sys
import json
import shutil
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEYS = os.path.join(ROOT, "keys")
STORAGE = os.path.join(ROOT, "storage")
CLI = os.path.join(ROOT, "nyxgate")  # symlink to cli/target/debug/nyxgate
TMP = os.path.join(ROOT, ".test_tmp")

PASSED = 0
FAILED = 0


def check(name, condition, detail=""):
    global PASSED, FAILED
    if condition:
        PASSED += 1
        print(f"  PASS  {name}")
    else:
        FAILED += 1
        print(f"  FAIL  {name}  {detail}")


def run_py(script, args):
    """Run a crypto script directly; return (exit_code, parsed_json_or_None)."""
    proc = subprocess.run(
        [sys.executable, os.path.join(ROOT, "crypto", script), *args],
        capture_output=True, text=True, cwd=ROOT,
    )
    out = proc.stdout.strip()
    try:
        parsed = json.loads(out)
    except json.JSONDecodeError:
        parsed = None
    return proc.returncode, parsed, out


def run_cli(args):
    proc = subprocess.run([CLI, *args], capture_output=True, text=True, cwd=ROOT)
    return proc.returncode, proc.stdout, proc.stderr


def main():
    # ── Clean slate ──
    shutil.rmtree(KEYS, ignore_errors=True)
    shutil.rmtree(STORAGE, ignore_errors=True)
    shutil.rmtree(TMP, ignore_errors=True)
    os.makedirs(TMP, exist_ok=True)

    print("\n[1] Authority setup")
    rc, j, _ = run_py("authority.py", [])
    check("setup succeeds", rc == 0 and j and j["status"] == "success")
    check("public.key created", os.path.exists(os.path.join(KEYS, "public.key")))
    check("master.key created", os.path.exists(os.path.join(KEYS, "master.key")))
    rc2, j2, _ = run_py("authority.py", [])
    check("setup refuses re-init", rc2 != 0 and j2 and j2["status"] == "error")

    print("\n[2] Key generation")
    for user, attrs in [("alice", ["doctor", "hospitalA"]),
                        ("bob", ["nurse", "hospitalB"]),
                        ("carol", ["doctor", "hospitalB"])]:
        rc, j, _ = run_py("keygen.py", ["--user", user, "--attrs", *attrs])
        check(f"keygen {user}", rc == 0 and j and j["status"] == "success")
    # attributes are normalized to uppercase
    rc, j, _ = run_py("keygen.py", ["--user", "dave", "--attrs", "Doctor"])
    check("attrs normalized to uppercase", j and j["attributes"] == ["DOCTOR"])
    # underscores rejected
    rc, j, _ = run_py("keygen.py", ["--user", "mallory", "--attrs", "hospital_A"])
    check("keygen rejects underscore attr", rc != 0 and j and j["status"] == "error")
    # user_key is real (not None) — regression test for the original bug
    import pickle
    with open(os.path.join(KEYS, "users", "alice.key"), "rb") as f:
        alice_key = pickle.load(f)
    check("user_key is not None (bug regression)", alice_key["user_key"] is not None)

    print("\n[3] Encryption")
    secret = os.path.join(TMP, "secret.txt")
    with open(secret, "w") as f:
        f.write("Confidential: doctors at Hospital A only.")
    rc, j, _ = run_py("encrypt.py", ["--file", secret, "--policy", "doctor and hospitalA"])
    check("encrypt AND policy", rc == 0 and j and j["status"] == "success")
    rc, j, _ = run_py("encrypt.py", ["--file", secret, "--policy", "nurse or doctor", "--output", "or_test"])
    check("encrypt OR policy", rc == 0 and j and j["status"] == "success")
    rc, j, _ = run_py("encrypt.py", ["--file", secret, "--policy", "doctor and hospital_A"])
    check("encrypt rejects underscore policy", rc != 0 and j and j["status"] == "error")
    rc, j, _ = run_py("encrypt.py", ["--file", "/no/such/file", "--policy", "doctor"])
    check("encrypt rejects missing file", rc != 0 and j and j["status"] == "error")

    print("\n[4] Access-control matrix")
    and_enc = os.path.join("storage", "secret.txt.enc")
    or_enc = os.path.join("storage", "or_test.enc")
    matrix = {
        ("alice", and_enc): "success",
        ("bob", and_enc): "denied",
        ("carol", and_enc): "denied",
        ("alice", or_enc): "success",
        ("bob", or_enc): "success",
        ("carol", or_enc): "success",
    }
    for (user, enc), expected in matrix.items():
        outdir = os.path.join(TMP, f"{user}_{os.path.basename(enc)}")
        rc, j, raw = run_py("decrypt.py", ["--file", enc, "--user", user, "--output-dir", outdir])
        check(f"{user} on {os.path.basename(enc)} -> {expected}",
              j and j["status"] == expected, detail=f"got {j}")
        # denial must be clean JSON (no Charm stdout pollution)
        if expected == "denied":
            check(f"  {user} denial is clean JSON", j is not None, detail=f"raw={raw!r}")
        # success exit code 0, denied/error non-zero
        check(f"  {user} exit code matches status",
              (rc == 0) == (expected == "success"))

    print("\n[5] Round-trip integrity")
    alice_out = os.path.join(TMP, "alice_secret.txt.enc", "secret.txt")
    with open(secret, "rb") as f:
        orig = f.read()
    with open(alice_out, "rb") as f:
        recovered = f.read()
    check("recovered plaintext == original", orig == recovered)

    print("\n[6] Tamper detection")
    tampered = os.path.join(STORAGE, "tampered.enc")
    with open(os.path.join(ROOT, and_enc), "rb") as f:
        pkg = pickle.load(f)
    ba = bytearray(pkg["file_ciphertext"]); ba[0] ^= 0x01
    pkg["file_ciphertext"] = bytes(ba)
    with open(tampered, "wb") as f:
        pickle.dump(pkg, f)
    rc, j, _ = run_py("decrypt.py", ["--file", "storage/tampered.enc", "--user", "alice", "--output-dir", TMP])
    check("tampered ciphertext rejected", rc != 0 and j and j["status"] == "error")

    print("\n[7] Unknown user")
    rc, j, _ = run_py("decrypt.py", ["--file", and_enc, "--user", "ghost"])
    check("unknown user rejected", rc != 0 and j and j["status"] == "error")

    print("\n[8] Rust CLI smoke test (exit codes)")
    if os.path.exists(CLI):
        rc, _, _ = run_cli(["decrypt", "--file", and_enc, "--user", "alice", "--output-dir", os.path.join(TMP, "cli")])
        check("CLI decrypt success exits 0", rc == 0)
        rc, _, _ = run_cli(["decrypt", "--file", and_enc, "--user", "bob"])
        check("CLI decrypt denied exits non-zero", rc != 0)
    else:
        print("  SKIP  CLI binary not built")

    print("\n[9] Access matrix (no decryption)")
    # access.py must agree with the real decrypt outcomes, computed from
    # policy metadata alone (it never decrypts and never writes files).
    rc, j, _ = run_py("access.py", ["--file", and_enc])
    check("access AND succeeds", rc == 0 and j and j["status"] == "success")
    if j and j.get("users"):
        verdicts = {u["user"]: u["allowed"] for u in j["users"]}
        check("access: alice can open AND file", verdicts.get("alice") is True)
        check("access: bob denied on AND file", verdicts.get("bob") is False)
        check("access: carol denied on AND file", verdicts.get("carol") is False)
    rc, j, _ = run_py("access.py", ["--file", or_enc])
    if j and j.get("users"):
        verdicts = {u["user"]: u["allowed"] for u in j["users"]}
        check("access: everyone can open OR file",
              all(verdicts.get(u) is True for u in ("alice", "bob", "carol")),
              detail=f"got {verdicts}")
    # access.py must not create any decrypted output
    before = set(os.listdir(ROOT))
    run_py("access.py", ["--file", and_enc])
    after = set(os.listdir(ROOT))
    check("access writes no files", before == after, detail=f"new: {after - before}")

    # ── Teardown of scratch files (keep keys/storage as a working demo) ──
    shutil.rmtree(TMP, ignore_errors=True)
    if os.path.exists(tampered):
        os.remove(tampered)

    print(f"\n{'='*48}")
    print(f"  {PASSED} passed, {FAILED} failed")
    print(f"{'='*48}")
    sys.exit(1 if FAILED else 0)


if __name__ == "__main__":
    main()
