#!/usr/bin/env bash
# Installs only this desktop user's matching observer; no system privileges.
set -euo pipefail
export LC_ALL=C.UTF-8
if (( $# > 1 )) || [[ "${1-}" != '' && "$1" != '--update' ]]; then
    echo 'Usage: install-extension.sh [--update]' >&2; exit 1
fi
base="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ "$(id -u)" == 0 ]]; then echo 'Run as the desktop user, without sudo.' >&2; exit 1; fi
version="$(gnome-shell --version)"
if [[ "$version" =~ GNOME\ Shell\ ([0-9]+) ]]; then major="${BASH_REMATCH[1]}"; else echo 'Cannot detect GNOME Shell version.' >&2; exit 1; fi
case "$major" in
    42) source_dir="$base/extension" ;;
    46|50|51) source_dir="$base/extension-modern" ;;
    *) echo "No observer adapter is included for GNOME Shell $major. Supported: 42, 46, 50, 51." >&2; exit 1 ;;
esac
uuid='offgrid-foreground@offgrid.local'
extension_dir="${XDG_DATA_HOME:-$HOME/.local/share}/gnome-shell/extensions/$uuid"
changed=false
if [[ -L "$extension_dir" ]]; then
    echo 'The OFFGRID observer directory is a symbolic link.' >&2; exit 1
fi
if [[ -e "$extension_dir" ]]; then
    for file in metadata.json extension.js; do
        if [[ ! -f "$extension_dir/$file" || -L "$extension_dir/$file" ]]; then
            echo 'The previous observer has an unexpected layout.' >&2; exit 1
        fi
    done
    if ! cmp -s "$source_dir/metadata.json" "$extension_dir/metadata.json" ||
       ! cmp -s "$source_dir/extension.js" "$extension_dir/extension.js"; then
        if [[ "${1-}" != '--update' ]]; then
            echo 'A different observer already exists. Review it before running with --update.' >&2; exit 1
        fi
        previous_uuid="$(python3 -c 'import json, sys; print(json.load(sys.stdin)["uuid"])' < "$extension_dir/metadata.json")"
        if [[ "$previous_uuid" != "$uuid" ]]; then
            echo 'The existing extension does not have the OFFGRID observer UUID.' >&2; exit 1
        fi
        backup="$(mktemp -d "${extension_dir%/*}/../offgrid-foreground-backup.XXXXXX")"
        cp -p -- "$extension_dir/metadata.json" "$extension_dir/extension.js" "$backup/"
        printf 'Previous observer saved in %s.\n' "$backup"
        changed=true
    fi
else
    mkdir -p "$extension_dir"
    changed=true
fi
if [[ "$changed" == true ]]; then
    install -m 0644 "$source_dir/metadata.json" "$source_dir/extension.js" "$extension_dir/"
    printf 'Observer for GNOME Shell %s installed at %s.\n' "$major" "$extension_dir"
fi

# A running Shell can reject a UUID it has yet to discover. Save the same
# per-user settings used by the GNOME CLI so it enables the observer at login.
if ! gnome-extensions enable "$uuid" 2>/dev/null; then
    gjs -c '
        const Gio = imports.gi.Gio;
        const settings = new Gio.Settings({schema_id: "org.gnome.shell"});
        const uuid = ARGV[0];
        const enabled = settings.get_strv("enabled-extensions");
        const disabled = settings.get_strv("disabled-extensions");
        if (!enabled.includes(uuid) &&
            !settings.set_strv("enabled-extensions", [...enabled, uuid]))
            throw new Error("Could not save the OFFGRID observer in GNOME settings.");
        if (disabled.includes(uuid) &&
            !settings.set_strv("disabled-extensions", disabled.filter(item => item !== uuid)))
            throw new Error("Could not enable the OFFGRID observer in GNOME settings.");
        Gio.Settings.sync();
    ' "$uuid"
fi

info="$(gnome-extensions info "$uuid" 2>/dev/null)" || info=''
if [[ -n "$info" ]]; then
    printf '%s\n' "$info"
fi
if [[ "$(gsettings get org.gnome.shell disable-user-extensions)" == true ]]; then
    echo 'GNOME user extensions are turned off. Turn them on in the Extensions app.' >&2
    exit 1
fi
if [[ "$changed" == true ]] || ! grep -Eq '^[[:space:]]*State: (ENABLED|ACTIVE)$' <<< "$info"; then
    printf 'The observer is set to start automatically. Log out of GNOME and back in before opening OFFGRID.\n'
fi
