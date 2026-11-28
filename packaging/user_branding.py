#!/usr/bin/env python3
"""Refresh only existing OFFGRID shortcuts and icon; no service changes."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def install_icon(root, data):
    source = root / 'frontend/src-tauri/icons/256x256.png'
    digest = hashlib.sha256(source.read_bytes()).hexdigest()[:16]
    destination = data / 'icons/hicolor/256x256/apps' / f'offgrid-{digest}.png'
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.is_symlink():
        raise ValueError('Refusing a symbolic-link icon destination')
    shutil.copyfile(source, destination)
    return destination


def refresh(root, data, desktop):
    candidates = [data / 'applications/it.offgrid.desktop']
    candidates += [desktop / name for name in ['OFFGRID.desktop', 'OFFGRID.desktop', 'it.offgrid.desktop']]
    prepared = []
    for path in dict.fromkeys(candidates):
        if not path.exists():
            continue
        if path.is_symlink() or not path.is_file():
            raise ValueError(f'Unsafe shortcut: {path}')
        text = path.read_text()
        section = ''
        fields = {}
        for line in text.splitlines():
            if line.startswith('['):
                section = line
            elif section == '[Desktop Entry]' and '=' in line:
                key, value = line.split('=', 1)
                fields[key] = value
        if (fields.get('Name') not in ['OFFGRID', 'OFFGRID']
                or str(root / 'packaging/launch-desktop.sh') not in fields.get('Exec', '')):
            raise ValueError(f'Shortcut does not belong to this checkout: {path}')
        if 'Icon' not in fields:
            raise ValueError(f'Shortcut has no icon: {path}')
        prepared.append((path, text, stat.S_IMODE(path.stat().st_mode)))
    if not prepared:
        raise ValueError('No installed OFFGRID shortcuts found')
    icon = install_icon(root, data)
    for path, text, mode in prepared:
        section = ''
        lines = []
        for line in text.splitlines():
            if line.startswith('['):
                section = line
            if section == '[Desktop Entry]' and line.startswith('Icon='):
                line = 'Icon=' + str(icon)
            lines.append(line)
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as output:
                temporary = Path(output.name)
                output.write('\n'.join(lines) + '\n')
            temporary.chmod(mode)
            temporary.replace(path)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
    return {'icon': str(icon), 'shortcuts': [str(p) for p, _, _ in prepared]}


if __name__ == '__main__':
    if os.geteuid() == 0:
        raise SystemExit('Run as the desktop user, without sudo')
    home = Path.home()
    data = Path(os.environ.get('XDG_DATA_HOME', home / '.local/share'))
    desktop = Path(subprocess.check_output(['xdg-user-dir', 'DESKTOP'], text=True).strip())
    print(json.dumps(refresh(ROOT, data, desktop)))
