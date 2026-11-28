#!/usr/bin/env python3
"""Prepare the root-service review payload. Never installs or invokes systemctl."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[1]
FILES = {
    'target/debug/session-perimissions': 'usr/libexec/offgrid/session-perimissions',
    'target/debug/offgrid-authorize': 'usr/libexec/offgrid/offgrid-authorize',
    'target/debug/offgrid-client': 'usr/libexec/offgrid/offgrid-client',
    'frontend/src-tauri/target/debug/integrity-os': 'usr/libexec/offgrid/integrity-os',
    'packaging/systemd/session-perimissions.service': 'usr/lib/systemd/system/session-perimissions.service',
    'packaging/polkit/it.offgrid.configure.policy': 'usr/share/polkit-1/actions/it.offgrid.configure.policy',
}


def stage(destination, desktop_uid, desktop_home, root=ROOT):
    destination, root = Path(destination), Path(root)
    if os.geteuid() == 0:
        raise ValueError('Stage as the regular user; this is not an installer')
    if desktop_uid <= 0 or not Path(desktop_home).is_absolute():
        raise ValueError('A non-root desktop UID and absolute home are required')
    if not destination.is_absolute() or destination.exists() or destination.is_symlink():
        raise ValueError('Choose a new absolute staging directory')
    for source in FILES:
        path = root / source
        if path.is_symlink() or not path.is_file():
            raise ValueError('Missing regular build artifact: ' + source)
    destination.mkdir(mode=0o700)
    try:
        payload = destination / 'review-only/payload'
        manifest = []
        for source, target in FILES.items():
            output = payload / target
            output.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root / source, output)
            mode = 0o755 if target.startswith('usr/libexec/') else 0o644
            output.chmod(mode)
            manifest.append(dict(path='/' + target, mode=oct(mode), owner='root:root',
                sha256=hashlib.sha256(output.read_bytes()).hexdigest()))
        config = payload / 'etc/offgrid/session.json'
        config.parent.mkdir(parents=True)
        config.write_text(json.dumps(dict(desktop_uid=desktop_uid, desktop_home=str(desktop_home)), indent=2) + '\n')
        config.chmod(0o600)
        manifest.append(dict(path='/etc/offgrid/session.json', mode='0o600', owner='root:root',
            sha256=hashlib.sha256(config.read_bytes()).hexdigest()))
        result = dict(schema_version=1, installed=False, live_system_tested=False,
            desktop_runs_as_root=False, service='session-perimissions.service', restart_delay_ms=20,
            recovery_under_100ms_verified=False, state='/var/lib/offgrid/session/state.json',
            requires_explicit_state_migration=True, files=manifest,
            warning='Review only. Do not extract into /. Existing policy, timers, vault and web configuration require an approved migration and rollback. Other daemon units remain separate candidates.')
        (destination / 'manifest.json').write_text(json.dumps(result, indent=2) + '\n')
    except Exception:
        shutil.rmtree(destination)
        raise
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--desktop-uid', required=True, type=int)
    parser.add_argument('--desktop-home', required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(stage(args.destination, args.desktop_uid, args.desktop_home), indent=2))
