#!/usr/bin/env bash
# No sudo; creates disposable state and starts only this checkout's service/app.
set -euo pipefail
project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$project_root"
if [[ -x .tools/cargo/bin/cargo ]]; then source packaging/dev-env.sh; fi
npm --prefix frontend run build
cargo build -p session-perimissions --locked --target-dir "$project_root/target"
cargo build --manifest-path frontend/src-tauri/Cargo.toml --example desktop_smoke --features custom-protocol --locked -j 1 --target-dir "$project_root/frontend/src-tauri/target"
export OFFGRID_STATE_DIR
OFFGRID_STATE_DIR="$(mktemp -d /tmp/integrity-os-smoke.XXXXXX)"
export OFFGRID_DESKTOP_SMOKE=1
export OFFGRID_DISABLE_ENFORCEMENT=1
# Keep WebKit cache and test-only data out of the user's profile.
export XDG_CACHE_HOME="$OFFGRID_STATE_DIR/cache"
export XDG_DATA_HOME="$OFFGRID_STATE_DIR/data"
export XDG_CONFIG_HOME="$OFFGRID_STATE_DIR/config"
service_pid=''
cleanup() {
  if [[ -n "$service_pid" ]]; then kill "$service_pid" 2>/dev/null || true; wait "$service_pid" 2>/dev/null || true; fi
  python3 - "$OFFGRID_STATE_DIR" <<'PY'
import shutil, sys
shutil.rmtree(sys.argv[1])
PY
}
trap cleanup EXIT
./target/debug/session-perimissions &
service_pid=$!
for attempt in {1..100}; do
  if [[ -S "$OFFGRID_STATE_DIR/service.sock" ]]; then break; fi
  if ! kill -0 "$service_pid" 2>/dev/null; then echo 'Servizio di prova non avviato' >&2; exit 1; fi
  sleep 0.05
done
./frontend/src-tauri/target/debug/examples/desktop_smoke
