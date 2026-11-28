#!/usr/bin/env bash
set -euo pipefail
export LANG=C.UTF-8 LC_ALL=C.UTF-8 LANGUAGE=en
if [[ "$EUID" == 0 ]]; then echo 'Run as the desktop user, without sudo.' >&2; exit 1; fi
version="$(gnome-shell --version)"
if [[ "$version" =~ GNOME\ Shell\ (42|46|50|51)(\.|$) ]]; then :; else echo "No included observer adapter for $version." >&2; exit 1; fi
gnome-extensions enable offgrid-foreground@offgrid.local
gnome-extensions info offgrid-foreground@offgrid.local
printf '\nCheck that the extension is enabled/active, then open OFFGRID.\n'
