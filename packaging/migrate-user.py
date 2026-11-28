#!/usr/bin/env python3
"""Migrate this user's launchers and stage the GNOME UUID; never run as root."""
import argparse
import base64
import contextlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]


def backup_file(path):
    if not path.exists() and not path.is_symlink():
        return None
    meta = path.lstat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid():
        raise ValueError('Unsafe desktop file: ' + str(path))
    return {'data': base64.b64encode(path.read_bytes()).decode(), 'mode': stat.S_IMODE(meta.st_mode)}


def migrate(legacy):
    if os.geteuid() == 0 or not re.fullmatch('[a-z][a-z0-9-]{1,31}', legacy):
        raise ValueError('Run as the approved desktop account with a valid legacy namespace')
    from gi.repository import Gio
    home = Path.home()
    data = Path(os.environ.get('XDG_DATA_HOME', home / '.local/share'))
    desktop = Path(subprocess.check_output(['/usr/bin/xdg-user-dir', 'DESKTOP'], text=True).strip())
    for directory in [data, desktop]:
        if not directory.is_relative_to(home) or directory.is_symlink():
            raise ValueError('Desktop/data directory must remain inside this home')
    snapshot = subprocess.run(['/usr/libexec/offgrid/offgrid-client'], capture_output=True, text=True, timeout=4, check=True)
    service = json.loads(snapshot.stdout)
    if not service.get('ok') or not service['data'].get('administrator_required'):
        raise ValueError('Protected daemon is unavailable; leave existing launcher intact')
    settings = Gio.Settings.new('org.gnome.shell')
    enabled = list(settings.get_strv('enabled-extensions'))
    old_uuid = legacy + '-foreground@' + legacy + '.local'
    new_uuid = 'offgrid-foreground@offgrid.local'
    old_extension = data / 'gnome-shell/extensions' / old_uuid
    new_extension = data / 'gnome-shell/extensions' / new_uuid
    unit = home / '.config/systemd/user' / (legacy + '.service')
    old_launchers = [data / 'applications' / ('it.' + legacy + '.desktop')]
    if desktop != home:
        old_launchers.extend(desktop / name for name in [legacy.capitalize() + '.desktop',
            'OFFGRID focus.desktop', 'it.' + legacy + '.desktop'])
    targets = [data / 'applications/it.offgrid.desktop']
    if desktop != home:
        targets.append(desktop / 'OFFGRID.desktop')
    metadata = json.loads((ROOT / 'linux/foreground/extension/metadata.json').read_text())
    files = [*old_launchers, unit, *targets,
        new_extension / 'metadata.json', new_extension / 'extension.js']
    originals = {str(p): backup_file(p) for p in files}
    for path in old_launchers:
        content = originals[str(path)]
        if content and str(ROOT / 'packaging/launch-desktop.sh') not in base64.b64decode(content['data']).decode():
            raise ValueError('Existing shortcut does not belong to this installation')
    if unit.exists():
        running = subprocess.run(['/usr/bin/systemctl', '--user', 'is-active', '--quiet', legacy + '.service'])
        if running.returncode == 0:
            raise ValueError('Old user daemon is still active')
    destination = home / '.local/state/offgrid' / ('user-migration-' + str(time.time_ns()) + '-' + uuid.uuid4().hex)
    destination.mkdir(parents=True, mode=0o700)
    document = {'schema_version': 1, 'phase': 'prepared', 'files': originals, 'enabled_extensions': enabled,
        'legacy_observer_retained_until_next_login': old_uuid in enabled}
    journal = destination / 'journal.json'
    journal.write_text(json.dumps(document, indent=2) + '\n')
    journal.chmod(0o600)
    try:
        # Install both files without attempting unsafe Shell Eval or restarting Wayland.
        new_extension.mkdir(parents=True, exist_ok=True)
        (new_extension / 'metadata.json').write_text(json.dumps(metadata, indent=2) + '\n')
        shutil.copyfile(ROOT / 'linux/foreground/extension/extension.js', new_extension / 'extension.js')
        # The root daemon may read the existing observer until GNOME discovers the new UUID.
        if old_uuid in enabled and old_extension.is_dir():
            settings.set_strv('enabled-extensions', list(dict.fromkeys([*enabled, new_uuid])))
            Gio.Settings.sync()
        import importlib.util
        spec = importlib.util.spec_from_file_location('offgrid_user_setup', ROOT / 'packaging/install-user.py')
        setup = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(setup)
        with contextlib.redirect_stdout(io.StringIO()):
            setup.install()
        for path in old_launchers:
            path.unlink(missing_ok=True)
        unit.unlink(missing_ok=True)
        subprocess.run(['/usr/bin/systemctl', '--user', 'daemon-reload'], check=True)
        if shutil.which('update-desktop-database'):
            subprocess.run(['update-desktop-database', str(data / 'applications')], check=True)
        document['phase'] = 'committed'
        journal.write_text(json.dumps(document, indent=2) + '\n')
    except Exception:
        restore(document)
        raise
    return {'backup': str(destination), 'installed_launcher': str(targets[0]),
        'observer_new_uuid': new_uuid, 'legacy_observer_retained_until_next_login': old_uuid in enabled}


def restore(document):
    from gi.repository import Gio
    for name, saved in document['files'].items():
        path = Path(name)
        if not path.is_relative_to(Path.home()) or path.is_symlink():
            raise ValueError('Unsafe recovery path')
        if saved is None:
            path.unlink(missing_ok=True)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(base64.b64decode(saved['data'], validate=True))
            path.chmod(saved['mode'])
    Gio.Settings.new('org.gnome.shell').set_strv('enabled-extensions', document['enabled_extensions'])
    Gio.Settings.sync()
    subprocess.run(['/usr/bin/systemctl', '--user', 'daemon-reload'], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--legacy-name')
    parser.add_argument('--rollback', type=Path)
    args = parser.parse_args()
    if args.rollback:
        info = (args.rollback / 'journal.json').lstat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError('Unsafe recovery journal')
        restore(json.loads((args.rollback / 'journal.json').read_text()))
    else:
        print(json.dumps(migrate(args.legacy_name)))
