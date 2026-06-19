# nyxgate

```
███╗   ██╗██╗   ██╗██╗  ██╗ ██████╗  █████╗ ████████╗███████╗
████╗  ██║╚██╗ ██╔╝╚██╗██╔╝██╔════╝ ██╔══██╗╚══██╔══╝██╔════╝
██╔██╗ ██║ ╚████╔╝  ╚███╔╝ ██║  ███╗███████║   ██║   █████╗
██║╚██╗██║  ╚██╔╝   ██╔██╗ ██║   ██║██╔══██║   ██║   ██╔══╝
██║ ╚████║   ██║   ██╔╝ ██╗╚██████╔╝██║  ██║   ██║   ███████╗
╚═╝  ╚═══╝   ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚══════╝
            attribute-based encryption gateway
```

nyxgate encrypts files under an **access policy**, a boolean rule over
*attributes* (like `doctor and hospitalA`). A person can decrypt a file **only
if the attributes baked into their key satisfy that policy**. You never hand out
per-file passwords or per-recipient keys: you describe *who* may read a file in
terms of *what they are*, and the cryptography enforces it.

This is **Ciphertext-Policy Attribute-Based Encryption (CP-ABE)**, scheme
`CPabe_BSW07`, over the BN254 pairing curve (~128-bit security).

---

## 1. What's in the box

| Layer | What it does |
|-------|--------------|
| `crypto/authority.py` | One-time system setup: creates the public key + master secret key. |
| `crypto/keygen.py`    | Issues a user a key bound to a set of attributes. |
| `crypto/encrypt.py`   | Encrypts a file under a policy (hybrid CP-ABE + AES-256-GCM). |
| `crypto/decrypt.py`   | Decrypts a file *if* the user's attributes satisfy the policy. |
| `crypto/access.py`    | **Access Matrix**: shows which users *could* open a file, without decrypting. |
| `cli/` (Rust)         | The `nyxgate` binary: an interactive **TUI** and a scriptable **CLI**. |
| `tests/`              | End-to-end test suite (39 checks). |

Two interfaces, same engine: the Rust binary just drives the Python scripts, so
the TUI and the CLI behave identically and neither can weaken the cryptography.

---

## 2. Requirements

- **Python 3** with [Charm-Crypto](https://jhuisi.github.io/charm/) and the
  `cryptography` package installed (and their native deps: PBC + GMP).
- **Rust** toolchain (needed to build the CLI).

A fresh clone has no binary yet (`cli/target/` is git-ignored). Build it and
create the `./nyxgate` shortcut with:

```bash
./build.sh
```

That compiles `cli/target/debug/nyxgate` and symlinks it as `./nyxgate`. To
rebuild later just run it again. If you'd rather not use the symlink, run the
binary directly: `cargo run --manifest-path cli/Cargo.toml -- <command>`.

Run everything from the **project root**. The binary finds the project
automatically by locating the `crypto/` directory.

---

## 3. Quick start

```bash
cd /home/artan/nyxgate

./nyxgate setup                                            # once
./nyxgate keygen  --user alice --attrs doctor hospitalA
./nyxgate keygen  --user bob   --attrs nurse  hospitalB
echo "patient records" > report.txt
./nyxgate encrypt --file report.txt --policy "doctor and hospitalA"

./nyxgate access  --file storage/report.txt.enc           # who can open it?
./nyxgate decrypt --file storage/report.txt.enc --user alice   # ✓ works
./nyxgate decrypt --file storage/report.txt.enc --user bob     # ✗ denied
```

---

## 4. The interactive TUI

Launch with **no arguments** (or `./nyxgate tui`):

```bash
./nyxgate
```

```
┌─ 🔐 nyxgate  CP-ABE Secure File Sharing      ● system ready ─┐
┌─ Encrypted files (storage/) ─┐┌─ Details ───────────────────┐
│ ▶ report.txt.enc             ││  Encrypted: report.txt.enc  │
│   notes.txt.enc              ││  Original:  report.txt      │
│                              ││  Policy:    doctor and ...  │
│                              │├─ Activity ──────────────────┤
│                              ││ ✓ File decrypted ...        │
└──────────────────────────────┘└─────────────────────────────┘
 [s] setup [k] keygen [e] encrypt [d] decrypt [a] access [p] policy ... [q] quit
```

- **Left:** every encrypted file in `storage/`. Move the selection with **↑/↓**.
- **Top-right:** details of the selected file (original name + policy).
- **Bottom-right:** a color-coded activity log: green ✓ success, yellow ✗ denied,
  red ✗ error.
- **Footer:** the keys you can press right now.

### TUI key reference

| Key | Action |
|-----|--------|
| `s` | **Setup** the authority (run once) |
| `k` | **Keygen**: open a form: username + attributes |
| `e` | **Encrypt**: open a form: file path + policy (+ optional output name) |
| `d` | **Decrypt** the selected file: open a form: user (+ optional output dir) |
| `a` | **Access Matrix**: who can open the selected file (no decryption) |
| `p` | **Policy**: print the selected file's policy to the log |
| `↑` / `↓` | Select a file |
| `r` | Refresh the file list |
| `?` | Help screen |
| `q` / `Esc` | Quit |

**Forms:** `Tab` moves between fields, `Enter` submits, `Esc` cancels. Empty
fields show an italic hint. The decrypt form pre-fills the selected file for you.

---

## 5. The Access Matrix (`a` / `access`)

The Access Matrix tells you, for the selected file, **every user who has a key**
and whether their attributes satisfy the file's policy:

```
┌─ 🔍 Access Matrix - who can open this file? ─────────────────┐
│ File:   report.txt                                           │
│ Policy: doctor and hospitalA                                 │
│                                                              │
│ ✓ CAN OPEN  alice      [DOCTOR, HOSPITALA]                   │
│ ✗ denied    bob        [NURSE, HOSPITALB]                    │
│ ✗ denied    carol      [DOCTOR, HOSPITALB]                   │
│                                                              │
│ Computed from policy metadata only - nothing was decrypted.  │
└──────────────────────────────────────────────────────────────┘
```

Why it's trustworthy: it uses **the same policy-satisfaction routine that the
real decryption uses internally** (Charm's `prune`). It reads only the policy
string from the file's metadata, and it never touches the ciphertext, never uses
the master key, and **never writes a file**. It's a pure, side-effect-free audit
of your access control.

CLI form: `./nyxgate access --file storage/report.txt.enc`

---

## 6. CLI command reference

Every command prints a one-line human summary and exits `0` on success, non-zero
on denial or error, so it composes in scripts.

| Command | Purpose |
|---------|---------|
| `./nyxgate` *(or `tui`)* | Launch the interactive TUI |
| `./nyxgate setup` | Initialize the system (public + master key). Run once. |
| `./nyxgate keygen --user <name> --attrs <a> [b …]` | Issue a key with attributes |
| `./nyxgate encrypt --file <path> --policy <p> [--output <name>]` | Encrypt a file |
| `./nyxgate decrypt --file <p.enc> --user <name> [--output-dir <dir>]` | Decrypt a file |
| `./nyxgate access --file <p.enc>` | Show who can open it (no decryption) |
| `./nyxgate policy --file <p.enc>` | Show the policy without decrypting |
| `./nyxgate help` | Usage |

---

## 7. Attributes & policy rules

**Attributes** must be **alphanumeric**: letters and digits only.

- Valid: `doctor`, `hospitalA`, `level3`
- Invalid: `hospital_A` (no underscores), `night shift` (no spaces), `r&d` (no symbols)

Underscores and spaces are **rejected with a clear error** rather than failing
cryptically. Internally attributes are **case-folded to uppercase**, so `Doctor`,
`doctor`, and `DOCTOR` are the same attribute.

**Policies** are boolean expressions over attributes:

```
doctor and hospitalA
nurse or doctor
(doctor or nurse) and hospitalA
```

Supported operators: `and`, `or`, and parentheses for grouping.

---

## 8. Where things live

```
keys/
  public.key            # public parameters, safe to share
  master.key            # MASTER SECRET. Protect this; it can mint any key
  users/<name>.key      # per-user attribute keys (secret to that user)
storage/
  <file>.enc            # encrypted packages (policy + AES-GCM ciphertext)
```

`keys/` and `storage/` are git-ignored, so secret material is never committed.

---

## 9. How a file is protected (under the hood)

Hybrid encryption: CP-ABE wraps a symmetric key, AES protects the bytes:

1. Pick a random element `M` of the pairing target group.
2. Derive an AES-256 key = `SHA-256(serialize(M))`.
3. Encrypt the file with **AES-256-GCM** (a fresh 96-bit nonce each time).
4. **CP-ABE-encrypt `M`** under the access policy.

To read the file you must first recover `M` via CP-ABE, which only works if your
attributes satisfy the policy, and then re-derive the AES key. The GCM
authentication tag means any tampering with the ciphertext is **detected and
rejected**, not silently decrypted.

---

## 10. Security notes

- **Integrity:** AES-256-GCM is authenticated; a corrupted or tampered `.enc`
  fails to decrypt with an error rather than yielding garbage.
- **Collusion resistance:** CP-ABE keys are randomized per user, so two users
  *cannot* pool their attributes to open a file neither could open alone.
- **Protect `keys/master.key`.** It is the authority secret and can generate a
  key for *any* attribute set. Restrict it: `chmod 600 keys/master.key`.
- **`.enc` files are Python pickles.** Only ever open `.enc` files you produced
  or trust, because unpickling untrusted data can execute arbitrary code. (This
  is a packaging choice, not a property of the cryptography.)
- **No revocation:** basic CP-ABE has no built-in way to revoke an issued key.
  Treat issued user keys as long-lived credentials.

---

## 11. Troubleshooting

| Symptom | Cause / fix |
|---------|-------------|
| `Public key not found` | Run `./nyxgate setup` first. |
| `No key found for user 'X'` | Run `./nyxgate keygen --user X --attrs …`. |
| `Invalid attribute '…' … no underscores` | Rename, e.g. `hospital_A` to `hospitalA`. |
| Decrypt says **denied** | The user's attributes don't satisfy the policy; confirm with `./nyxgate access`. |
| Decrypt says **corrupted/tampered** | The GCM tag failed; the file was modified. |
| TUI looks empty / cramped | Enlarge the terminal; the banner hides automatically on narrow widths. |

---

## 12. Running the tests

```bash
python3 tests/test_pipeline.py
```

The suite wipes and rebuilds `keys/` and `storage/`, then runs the whole
pipeline end-to-end: setup, keygen (incl. attribute normalization and rejection),
encryption, the **access-control matrix**, round-trip integrity, tamper
detection, unknown-user handling, the **Access Matrix** analyzer, and the Rust
CLI exit codes, for **39 checks** in total. Exit code `0` means everything passed.
