"""Check Ubuntu Desktop setup without changing a host."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'ubuntu_installer', Path(__file__).resolve().parents[1] / 'vm-bootstrap.py'
)
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class UbuntuInstallerTest(unittest.TestCase):
    def test_supported_desktop_profiles(self):
        for release, profile in installer.PROFILES.items():
            with self.subTest(release=release):
                shell = f"GNOME Shell {profile['gnome_major']}.1"
                self.assertEqual(
                    installer.platform_check({'ID': 'ubuntu', 'VERSION_ID': release}, 'amd64', shell),
                    release,
                )
        for os_id, arch, shell in (
            ('debian', 'amd64', 'GNOME Shell 50.1'),
            ('ubuntu', 'arm64', 'GNOME Shell 50.1'),
            ('ubuntu', 'amd64', 'GNOME Shell 49.1'),
        ):
            with self.subTest(os_id=os_id, arch=arch, shell=shell):
                with self.assertRaises(ValueError):
                    installer.platform_check({'ID': os_id, 'VERSION_ID': '26.04'}, arch, shell)

    def test_online_profiles_use_signed_repositories_and_preserve_packages(self):
        for release, profile in installer.PROFILES.items():
            with self.subTest(release=release), tempfile.TemporaryDirectory() as directory:
                stage = Path(directory)
                selected = installer.select_profile(
                    {'format_version': 3, 'platforms': installer.PROFILES}, release
                )
                plan = subprocess.CompletedProcess([], 0, 'Inst new-dependency (1.0 Ubuntu)\n', '')
                with patch.object(installer, 'run', return_value='python3\t3.12\tinstall ok installed\n') as run, \
                        patch.object(installer.subprocess, 'run', return_value=plan) as simulate:
                    installer.install_dependencies(stage, selected, stage / 'app/offgrid.deb')
                sources = (stage / 'sources.list').read_text().splitlines()
                self.assertEqual(len(sources), 3)
                self.assertTrue(all('signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg' in line for line in sources))
                self.assertEqual(
                    [line.split()[3] for line in sources],
                    [profile['codename'] + suffix for suffix in ('', '-updates', '-security')],
                )
                self.assertIn('Pin: version 3.12', (stage / 'preserve-installed.pref').read_text())
                self.assertIn('--simulate', simulate.call_args.args[0])
                install = run.call_args.args[0]
                self.assertIn('--no-upgrade', install)
                self.assertIn('--no-remove', install)
                self.assertEqual(install[-2:], ['install', 'new-dependency'])

    def test_plan_changing_an_existing_package_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = Path(directory)
            plan = subprocess.CompletedProcess([], 0, 'Inst python3 [3.12] (3.13 Ubuntu)\n', '')
            with patch.object(installer, 'run', return_value='python3\t3.12\tinstall ok installed\n') as run, \
                    patch.object(installer.subprocess, 'run', return_value=plan):
                with self.assertRaisesRegex(ValueError, 'would change an installed package'):
                    installer.install_dependencies(stage, installer.PROFILES['26.04'], stage / 'app/offgrid.deb')
            self.assertEqual(run.call_count, 2)
            self.assertEqual(run.call_args.args[0][-1], 'update')


if __name__ == '__main__':
    unittest.main()
