#!/usr/bin/env bash
# Build once, then use the graphical launcher for subsequent starts.
set -euo pipefail
project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$project_root"
if [[ -x .tools/cargo/bin/cargo ]]; then source packaging/dev-env.sh; fi
cargo build -p session-perimissions -p offgrid-client --locked --target-dir "$project_root/target"
npm --prefix frontend run build
cargo build --manifest-path frontend/src-tauri/Cargo.toml --features custom-protocol --locked -j 1 --target-dir "$project_root/frontend/src-tauri/target"
exec bash "$project_root/packaging/launch-desktop.sh"
