"""Exercise the installed guard with dpkg using only a temporary package database."""
import importlib.util
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

PACKAGING = Path(__file__).resolve().parents[1]


def build_archive(directory, package, version, scripts=None):
    source = directory / f'{package}-{version}'
    control = source / 'DEBIAN'
    control.mkdir(parents=True)
    control.chmod(0o755)
    (control / 'control').write_text(
        f'Package: {package}\nVersion: {version}\nArchitecture: all\n'
        'Maintainer: OFFGRID <test@example.com>\nDescription: test fixture\n'
    )
    for name, body in (scripts or {}).items():
        script = control / name
        script.write_text(f'#!/bin/sh\n{body}\n')
        script.chmod(0o755)
    archive = directory / f'{package}-{version}.deb'
    subprocess.run(['/usr/bin/dpkg-deb', '--build', source, archive], check=True, capture_output=True)
    return archive


class UpgradeGuardTest(unittest.TestCase):
    def test_installed_hook_rejects_archives_before_incoming_scripts(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            root, database = directory / 'root', directory / 'db'
            root.mkdir()
            database.mkdir()
            (database / 'status').touch()
            installed = build_archive(directory, 'offgrid', '2', {
                'prerm': '[ "$1" != upgrade ]',
            })
            replacement = build_archive(directory, 'offgrid', '3', {
                'prerm': 'touch "$DPKG_ROOT/fallback"',
                'preinst': 'touch "$DPKG_ROOT/preinst"',
            })
            renamed = replacement.with_name('renamed archive')
            replacement.rename(renamed)
            downgrade = build_archive(directory, 'offgrid', '1')
            unrelated = build_archive(directory, 'other-app', '1')
            helper = directory / 'protection-admin'
            helper.write_text('#!/bin/sh\ntest "$1" = check-upgrade && test ! -e "$TEST_PROTECTED"\n')
            helper.chmod(0o755)
            guard = directory / 'dpkg-upgrade-guard'
            guard.write_text((PACKAGING / 'dpkg-upgrade-guard.py').read_text()
                             .replace('/usr/libexec/offgrid/protection-admin', str(helper)))
            guard.chmod(0o755)

            config = (PACKAGING / 'debian/90offgrid-upgrade-guard').read_text()
            command = next(line.split('=', 1)[1] for line in config.splitlines()
                           if line.startswith('pre-invoke='))
            command = command.replace('/usr/libexec/offgrid/dpkg-upgrade-guard', shlex.quote(str(guard)))
            enabled = directory / 'protection-enabled'

            def dpkg(*arguments):
                return subprocess.run([
                    '/usr/bin/dpkg', '--force-not-root', '--force-script-chrootless',
                    f'--admindir={database}', f'--instdir={root}', f'--log={directory / "log"}',
                    '--pre-invoke', f'DPKG_ROOT=/ {command}', *arguments,
                ], env={**os.environ, 'LC_ALL': 'C', 'TEST_PROTECTED': str(enabled)}, capture_output=True)

            self.assertEqual(dpkg('--install', installed).returncode, 0)
            enabled.touch()
            batch = directory / 'batch'
            batch.mkdir()
            (batch / 'linked.deb').symlink_to(renamed)
            for arguments in (('--install', renamed), ('--install', installed),
                              ('--install', downgrade), ('--unpack', '--no-triggers', renamed),
                              ('-Ri', batch)):
                result = dpkg(*arguments)
                self.assertNotEqual(result.returncode, 0, result.stderr.decode())
                self.assertIn(b'error executing hook', result.stderr)
            self.assertFalse((root / 'fallback').exists())
            self.assertFalse((root / 'preinst').exists())
            self.assertEqual(dpkg('--install', unrelated).returncode, 0)
            self.assertIn('Version: 2', (database / 'status').read_text())

            enabled.unlink()
            result = dpkg('--install', renamed)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertTrue((root / 'fallback').exists())
            self.assertTrue((root / 'preinst').exists())
            self.assertIn('Version: 3', (database / 'status').read_text())

    def test_saved_protection_state_and_completed_removal(self):
        spec = importlib.util.spec_from_file_location('protection_admin', PACKAGING / 'protection-admin.py')
        admin = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(admin)
        database = {'lifecycle': {'phase': 'protected', 'transaction': None}}
        with patch.object(admin, 'saved_lifecycle', return_value=(None, database)), \
                patch.object(admin, 'completed_removal', return_value=None) as removed:
            coordinator = Mock()
            for phase in ('protected', 'waiting', 'eligible', 'authorized'):
                database['lifecycle']['phase'] = phase
                with self.assertRaisesRegex(ValueError, 'updates are blocked'):
                    admin.check_upgrade(None, coordinator)
            database['protection_enabled'] = False
            database['lifecycle']['phase'] = 'protected'
            admin.check_upgrade(None, coordinator)
            database['lifecycle']['transaction'] = {}
            with self.assertRaisesRegex(ValueError, 'transaction is in progress'):
                admin.check_upgrade(None, coordinator)
            database['protection_enabled'] = True
            removed.return_value = object()
            admin.check_upgrade(None, coordinator)


if __name__ == '__main__':
    unittest.main()
