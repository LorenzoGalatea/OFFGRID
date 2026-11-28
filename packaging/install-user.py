#!/usr/bin/env python3
"""Install OFFGRID desktop shortcut only; never modify or restart services."""
import json
import os
from pathlib import Path
import shutil
import subprocess
from user_branding import install_icon

ROOT = Path(__file__).resolve().parents[1]

def quoted(value):
    return '"' + str(value).replace('\\', '\\\\').replace('"', '\\"').replace('`', '\\`').replace('$', '\\$') + '"'

def install():
    if os.geteuid() == 0:
        raise SystemExit('Run desktop setup as a regular user, without sudo.')
    home = Path.home()
    data = Path(os.environ.get('XDG_DATA_HOME', home / '.local/share'))
    (data / 'applications').mkdir(parents=True, exist_ok=True)
    icon = install_icon(ROOT, data)
    entry = '\n'.join(['[Desktop Entry]', 'Version=1.0', 'Type=Application', 'Name=OFFGRID',
        'Comment=Daily application limits and breaks',
        ('Exec=/usr/libexec/offgrid/integrity-os' if Path('/usr/libexec/offgrid/integrity-os').is_file()
         else 'Exec=/bin/bash ' + quoted(ROOT / 'packaging/launch-desktop.sh')),
        'Icon=' + str(icon), 'Terminal=false', 'Categories=Utility;', 'StartupNotify=true',
        'StartupWMClass=integrity-os', ''])
    launcher = data / 'applications/it.offgrid.desktop'
    if launcher.is_symlink():
        raise ValueError('Symbolic-link launcher refused')
    launcher.write_text(entry)
    launcher.chmod(0o755)
    if shutil.which('desktop-file-validate'):
        subprocess.run(['desktop-file-validate', str(launcher)], check=True)
    if shutil.which('xdg-user-dir'):
        desktop = Path(subprocess.check_output(['xdg-user-dir', 'DESKTOP'], text=True).strip())
        if desktop.is_dir() and desktop != home:
            shortcut = desktop / 'OFFGRID.desktop'
            if shortcut.is_symlink():
                raise ValueError('Symbolic-link desktop shortcut refused')
            shutil.copy2(launcher, shortcut)
            if shutil.which('gio'):
                subprocess.run(['gio', 'set', str(shortcut), 'metadata::trusted', 'true'], check=False,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(json.dumps({'launcher': str(launcher), 'icon': str(icon), 'service': 'session-perimissions.service',
        'service_installation': ('system component present; verify service status'
            if Path('/usr/libexec/offgrid/session-perimissions').is_file() else 'separate reviewed administrator step required')}))

if __name__ == '__main__':
    install()
