#!/usr/bin/env bash

# Wipe all generated state (keys/ and storage/) so the system starts fresh.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${1:-}" != "-y" && "${1:-}" != "--yes" ]]; then
    echo "This will delete:"
    echo "  $ROOT/keys      (master key, public key, every user key)"
    echo "  $ROOT/storage   (every encrypted file)"
    read -r -p "Really reset? [y/N] " reply
    [[ "$reply" == "y" || "$reply" == "Y" ]] || { echo "Aborted."; exit 0; }
fi

rm -rf "$ROOT/keys" "$ROOT/storage"
echo "Reset done. Run './nyxgate setup' to start over."
