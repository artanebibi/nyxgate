#!/usr/bin/env bash
# Build the nyxgate binary and (re)create the ./nyxgate symlink to it.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

cargo build --manifest-path "$ROOT/cli/Cargo.toml"
ln -sf cli/target/debug/nyxgate "$ROOT/nyxgate"

echo "Built. Run './nyxgate setup' to start."
