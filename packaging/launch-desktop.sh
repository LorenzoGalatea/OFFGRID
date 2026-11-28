#!/usr/bin/env bash
# The renderer stays in the desktop session; the installed daemon runs as root.
set -euo pipefail
project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
app=/usr/libexec/offgrid/integrity-os
client=/usr/libexec/offgrid/offgrid-client
if [[ ! -x "$app" || ! -x "$client" ]]; then
  app="$project_root/frontend/src-tauri/target/debug/integrity-os"
  client="$project_root/target/debug/offgrid-client"
fi
if [[ ! -x "$app" || ! -x "$client" ]]; then
  message="OFFGRID is not built yet. Run bash packaging/run-desktop.sh in the project directory."
  if command -v zenity >/dev/null; then zenity --error --text="$message"; else printf '%s\n' "$message" >&2; fi
  exit 1
fi
if [[ "$EUID" == 0 ]]; then
  printf '%s\n' 'Open OFFGRID from the regular desktop account.' >&2
  exit 1
fi
# Never silently start an unprotected user daemon or create an empty policy.
# UI shows service-unavailable and the documented administrator setup if needed.
exec "$app"
