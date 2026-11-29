#!/usr/bin/env python3
"""Build a review-only package with optional post-install delayed removal.

No installation, service invocation, network, downloads or Git mutations.
Package installation does not imply consent to activate delayed removal.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
PACKAGE_VERSION = "0.1.0+protection7.4.1"
FILES = {
    'target/debug/offgrid-removal-authorize': ('usr/libexec/offgrid/offgrid-removal-authorize', 0o755),
    'packaging/polkit/it.offgrid.removal.policy': ('usr/share/polkit-1/actions/it.offgrid.removal.policy', 0o644),
    'packaging/offgrid.desktop': ('usr/share/applications/offgrid.desktop', 0o644),
    'frontend/public/offgrid-logo-v2.png': ('usr/share/icons/hicolor/256x256/apps/offgrid.png', 0o644),
    'target/debug/session-perimissions': ('usr/libexec/offgrid/session-perimissions', 0o755),
    'target/debug/offgrid-authorize': ('usr/libexec/offgrid/offgrid-authorize', 0o755),
    'target/debug/offgrid-client': ('usr/libexec/offgrid/offgrid-client', 0o755),
    'target/debug/offgrid-lifecycle': ('usr/libexec/offgrid/offgrid-lifecycle', 0o755),
    'frontend/src-tauri/target/debug/integrity-os': ('usr/libexec/offgrid/integrity-os', 0o755),
    'packaging/removal-coordinator.py': ('usr/libexec/offgrid/removal-coordinator', 0o755),
    'packaging/protection-admin.py': ('usr/libexec/offgrid/protection-admin', 0o755),
    'packaging/dpkg-upgrade-guard.py': ('usr/libexec/offgrid/dpkg-upgrade-guard', 0o755),
    'packaging/debian/90offgrid-upgrade-guard': ('etc/dpkg/dpkg.cfg.d/90offgrid-upgrade-guard', 0o644),
    'packaging/package-removal-gate.py': ('usr/libexec/offgrid/package-removal-gate', 0o755),
    'packaging/web-protection.py': ('usr/libexec/offgrid/web-cleanup-library.py', 0o644),
    'packaging/web-proxy.py': ('usr/local/libexec/offgrid-web-proxy', 0o755),
    'linux/web_filter/filter.py': ('usr/local/lib/offgrid/web_filter.py', 0o644),
    'packaging/systemd/session-perimissions.service': ('usr/lib/systemd/system/session-perimissions.service', 0o644),
    'packaging/systemd/offgrid-lifecycle.service': ('usr/lib/systemd/system/offgrid-lifecycle.service', 0o644),
    'packaging/systemd/offgrid-web-proxy.service': ('usr/lib/systemd/system/offgrid-web-proxy.service', 0o644),
    'packaging/systemd/offgrid-web-proxy.socket': ('usr/lib/systemd/system/offgrid-web-proxy.socket', 0o644),
    'packaging/systemd/offgrid-locks.target': ('usr/lib/systemd/system/offgrid-locks.target', 0o644),
    'packaging/polkit/it.offgrid.configure.policy': ('usr/share/polkit-1/actions/it.offgrid.configure.policy', 0o644),
}
UNITS = ('session-perimissions.service', 'offgrid-lifecycle.service', 'offgrid-web-proxy.service', 'offgrid-web-proxy.socket', 'offgrid-locks.target')


def build(destination, uid, root=ROOT, third_party_notices=None):
    destination, root = Path(destination), Path(root)
    if os.geteuid() == 0 or uid <= 0:
        raise ValueError('Build as an ordinary user for a non-root desktop UID')
    if not destination.is_absolute() or destination.exists() or destination.is_symlink():
        raise ValueError('Choose a new absolute review directory')
    for source in [*FILES, 'packaging/systemd/protection/50-offgrid-locks.conf', *('packaging/debian/offgrid.' + name for name in ('preinst', 'postinst', 'prerm', 'postrm'))]:
        path = root / source
        if path.is_symlink() or not path.is_file():
            raise ValueError('Missing regular build artifact: ' + source)
    destination.mkdir(mode=0o700)
    try:
        tree = destination / 'package'
        files = {}
        for source, (target, mode) in FILES.items():
            data = (root / source).read_bytes()
            if target.endswith('offgrid-web-proxy.service') and b'[Install]' not in data:
                data += b'\n[Install]\nWantedBy=multi-user.target\n'
            output = tree / target
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_bytes(data)
            output.chmod(mode)
            if data.startswith(b'\x7fELF'):
                result = subprocess.run(['/usr/bin/strip', '--strip-debug', str(output)], capture_output=True, timeout=60)
                if result.returncode:
                    raise ValueError('Cannot strip build artifact: ' + source)
            files['/' + target] = hashlib.sha256(output.read_bytes()).hexdigest()
        # The administrator web helper shares its implementation with the
        # coordinator library, but each installation path is a separate file.
        copy = tree / 'usr/local/libexec/offgrid-web-protection'
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(tree / 'usr/libexec/offgrid/web-cleanup-library.py', copy)
        copy.chmod(0o755)
        files['/usr/local/libexec/offgrid-web-protection'] = hashlib.sha256(copy.read_bytes()).hexdigest()
        for unit in UNITS:
            target = 'usr/lib/systemd/system/' + unit + '.d/50-offgrid-locks.conf'
            data = (root / 'packaging/systemd/protection/50-offgrid-locks.conf').read_bytes()
            output = tree / target
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_bytes(data)
            output.chmod(0o644)
            files['/' + target] = hashlib.sha256(data).hexdigest()
        manifest = tree / 'usr/libexec/offgrid/protection-files.json'
        manifest.write_text(json.dumps(files, sort_keys=True, indent=2) + '\n')
        manifest.chmod(0o644)
        doc = tree / 'usr/share/doc/offgrid'
        doc.mkdir(parents=True)
        for source, name in (('LICENSE', 'LICENSE'), ('LICENSE-APACHE-2.0', 'LICENSE-APACHE-2.0'), ('NOTICE', 'copyright')):
            output = doc / name
            shutil.copyfile(root / source, output)
            output.chmod(0o644)
        if third_party_notices is not None:
            output = doc / 'APP-LICENSES.tar.gz'
            shutil.copyfile(third_party_notices, output)
            output.chmod(0o644)
        control = tree / 'DEBIAN'
        control.mkdir()
        (control / 'control').write_text(f'Package: offgrid\nVersion: {PACKAGE_VERSION}\nArchitecture: amd64\nMaintainer: OFFGRID local build <offgrid@localhost>\nDepends: python3, systemd (>= 249), polkitd | policykit-1, pkexec | policykit-1, libgtk-3-0t64 | libgtk-3-0, libwebkit2gtk-4.1-0, libayatana-appindicator3-1\nPre-Depends: python3\nDescription: OFFGRID voluntary limits and protected removal\n System component with optional delayed removal configured in Settings.\n')
        for name in ('preinst', 'postinst', 'prerm', 'postrm'):
            output = control / name
            shutil.copyfile(root / ('packaging/debian/offgrid.' + name), output)
            output.chmod(0o755)
        upgrade_check = control / 'offgrid-upgrade-check'
        shutil.copyfile(root / 'packaging/protection-admin.py', upgrade_check)
        upgrade_check.chmod(0o644)
        # Never inherit a developer umask that makes installed directories
        # group-writable: the authority validates every root-owned ancestor.
        for directory in [tree, *(p for p in tree.rglob('*') if p.is_dir())]:
            directory.chmod(0o755)
        (control / 'control').chmod(0o644)
        package = destination / f'offgrid_{PACKAGE_VERSION}_amd64.deb'
        result = subprocess.run(['/usr/bin/dpkg-deb', '--root-owner-group', '--build', str(tree), str(package)], capture_output=True, text=True, timeout=120)
        if result.returncode:
            raise ValueError(result.stderr)
        plan = dict(schema_version=1, installed=False, live_system_verified=False,
                    package=str(package), package_sha256=hashlib.sha256(package.read_bytes()).hexdigest(),
                    desktop_uid=uid, delay_minutes=None, protection_default='off', activation_location='Settings', requires_user_delay_choice=True, consent_requires_review=True,
                    prerequisites=['existing root-owned session state/config', 'existing managed web proxy and web helper', 'VM acceptance tests', 'explicit approval of installation'],
                    files=files, preserved=['policy', 'usage counters', 'pending lock requests', 'encrypted vault'],
                    no_global_apt_hook=True, file_guard_enabled=False,
                    services=list(UNITS), recovery='protection-admin recover I_UNDERSTAND_ADMIN_OVERRIDE')
        (destination / 'plan.json').write_text(json.dumps(plan, indent=2) + '\n')
        return plan
    except Exception:
        shutil.rmtree(destination)
        raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--uid', required=True, type=int)
    args = parser.parse_args()
    print(json.dumps(build(args.destination, args.uid), indent=2))
