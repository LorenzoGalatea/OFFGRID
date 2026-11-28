#!/usr/bin/python3 -I
"""Reviewed OFFGRID migration for an existing, DISABLED web-filter deployment.

Fixed system destinations, private recovery journal, checked artifacts, injected
fixture paths/services. Never changes routing, DNS servers, or browser settings.
"""
import argparse
import base64
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]

def load_module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module

web = load_module('offgrid_migration_web', 'packaging/web-protection.py')
proxy_install = load_module('offgrid_migration_proxy', 'packaging/install-vpn-filter.py')
staging = load_module('offgrid_migration_stage', 'packaging/stage-system.py')
NEW_SYSTEM = ('session-perimissions.service', 'offgrid-web-proxy.socket', 'offgrid-web-proxy.service')


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def snapshot_from_record(record):
    if record is None:
        return None
    return web.FileSnapshot(base64.b64decode(record['data_base64'], validate=True), record['mode'],
        record['uid'], record['gid'], record['atime_ns'], record['mtime_ns'],
        {k: base64.b64decode(v, validate=True) for k, v in record['xattrs_base64'].items()})


def read_user_state(path, owner, boundary=Path("/")):
    relative = path.relative_to(boundary)
    for ancestor in [boundary / p for p in reversed(relative.parents)]:
        info = ancestor.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, owner} or info.st_mode & 0o002:
            raise ValueError('Unsafe desktop-state ancestor')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 1_000_000:
            raise ValueError('Unsafe desktop state')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            data = stream.read(1_000_001)
        value = json.loads(data)
        if value.get('schema_version') != 1 or value['policy']['web']['enabled']:
            raise ValueError('Only the reviewed disabled-web migration is supported')
        return data, value
    finally:
        os.close(fd)


def runner_for(uid):
    account = pwd.getpwuid(uid)
    def run(scope, *args):
        command = ['/usr/bin/systemctl', *args]
        if scope == 'user':
            command = ['/usr/bin/systemctl', '--user', '--machine=' + account.pw_name + '@.host', *args]
        return subprocess.run(command, capture_output=True, text=True, timeout=20)
    return run


def socket_snapshot():
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(.5)
        connection.connect('/run/offgrid/session.sock')
        connection.sendall(b'{"action":"snapshot"}\n')
        with connection.makefile('rb') as stream:
            response = json.loads(stream.readline(524289))
        if not response.get('ok'):
            raise ValueError('System daemon did not return a valid snapshot')
        return response['data']


def wait_healthy(expected):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        try:
            snapshot = socket_snapshot()
            if not snapshot.get('administrator_required') or snapshot['policy'] != expected['policy']:
                raise ValueError('Migrated policy or administrator boundary differs')
            proxy_install.web.verify_proxy_ready()
            return
        except (OSError, ValueError):
            time.sleep(.05)
    raise ValueError('New daemon/proxy health check failed')


class Migration:
    def __init__(self, paths, stage, legacy, uid, home, runner, health=wait_healthy):
        if not re.fullmatch('[a-z][a-z0-9-]{1,31}', legacy) or legacy == 'offgrid':
            raise ValueError('Invalid legacy namespace')
        self.paths, self.stage, self.legacy = paths, Path(stage), legacy
        self.uid, self.home, self.runner, self.health = uid, Path(home), runner, health
        if uid <= 0 or not self.home.is_absolute():
            raise ValueError('A non-root desktop account is required')
        self.source_state = self.paths.path(str(self.home / '.local/state' / legacy / 'state.json'))
        self.old_system = (legacy + '-web-proxy.socket', legacy + '-web-proxy.service')
        self.old_user = legacy + '.service'

    def required(self, scope, *args):
        result = self.runner(scope, *args)
        if result.returncode:
            raise ValueError('Service operation failed: ' + scope + ' ' + ' '.join(args) + ': ' + result.stderr.strip())
        return result

    def read(self, path):
        return web._read(self.paths, self.paths.path(path), max_size=web.MAX_ADULT_BYTES)

    def preflight(self):
        manifest = json.loads((self.stage / 'manifest.json').read_text())
        expected = {'/' + name for name in staging.FILES.values()} | {'/etc/offgrid/session.json'}
        if {item['path'] for item in manifest['files']} != expected:
            raise ValueError('Unexpected staged destination')
        outputs = {}
        for item in manifest['files']:
            path = self.stage / 'review-only/payload' / item['path'].lstrip('/')
            if path.is_symlink() or not path.is_file():
                raise ValueError('Unsafe staged source')
            data = path.read_bytes()
            if hashlib.sha256(data).hexdigest() != item['sha256']:
                raise ValueError('Staged hash mismatch')
            outputs[item['path']] = (data, int(item['mode'], 8))
        config = json.loads(outputs['/etc/offgrid/session.json'][0])
        if config != {'desktop_uid': self.uid, 'desktop_home': str(self.home)}:
            raise ValueError('Staged desktop account differs')
        config['foreground_legacy_namespace'] = self.legacy
        outputs['/etc/offgrid/session.json'] = (encode(config), 0o600)
        web_sources = proxy_install.source_files()
        outputs.update(web_sources)
        old_status_path = f'/var/lib/{self.legacy}/web-status.json'
        old_status_file = self.read(old_status_path)
        if old_status_file is None:
            raise ValueError('Previous web authority is missing')
        status = json.loads(old_status_file.data)
        if status.get('manager') != self.legacy + '-web-v1' or status.get('active') is not False or status.get('managed_files') or status.get('original_policy_files') or status.get('hosts_section_sha256'):
            raise ValueError('Migration requires a disabled, unmodified web deployment')
        web.validate_policy(status['web_policy'])
        hosts = self.read('/etc/hosts')
        if hosts is None or re.search(rb'^# (?:BEGIN|END) (?:' + self.legacy.upper().encode() + rb'|OFFGRID) WEB PROTECTION', hosts.data, re.M):
            raise ValueError('Managed hosts section still present; no files changed')
        old_manifest_path = f'/var/lib/{self.legacy}/proxy-installation.json'
        previous = self.read(old_manifest_path)
        if previous is None:
            raise ValueError('Previous proxy installation manifest is missing')
        previous = json.loads(previous.data)
        if previous.get('manager') != self.legacy + '-proxy-install-v1':
            raise ValueError('Previous proxy manifest differs')
        old_paths = []
        for target, (data, _) in web_sources.items():
            old = target.replace('offgrid', self.legacy)
            before = self.read(old)
            if before is None or hashlib.sha256(before.data).hexdigest() != previous.get('files', {}).get(old):
                raise ValueError('Previous component hash mismatch: ' + old)
            if '/usr/local/share/' in target and before.data != data:
                raise ValueError('Blocklist refresh is outside this rename migration')
            old_paths.append(old)
        status['manager'] = 'offgrid-web-v1'
        outputs[web.STATUS_PATH] = (encode(status), 0o644)
        new_manifest = {'manager': 'offgrid-proxy-install-v1',
            'files': {p: hashlib.sha256(d).hexdigest() for p, (d, _) in web_sources.items()},
            'web_currently_enabled': False, 'backup': 'See root-only OFFGRID migration journal'}
        outputs[proxy_install.MANIFEST] = (encode(new_manifest), 0o644)
        old_backups = self.paths.path(f'/var/lib/{self.legacy}/backups')
        if old_backups.is_dir():
            for path in old_backups.iterdir():
                if path.suffix != '.json':
                    raise ValueError('Unexpected previous backup file')
                saved = self.read('/' + path.relative_to(self.paths.root).as_posix())
                if saved is None:
                    raise ValueError('Missing previous backup')
                outputs['/var/lib/offgrid/legacy-backups/' + path.name] = (saved.data, 0o600)
        for target in [*outputs, '/var/lib/offgrid/session/state.json']:
            if self.read(target) is not None:
                raise ValueError('New destination already exists: ' + target)
        state_bytes, state = read_user_state(self.source_state, self.uid, self.paths.root)
        if state['policy']['web'] != status['web_policy']:
            raise ValueError('Desktop and installed web policies differ; synchronize before migration')
        return outputs, old_paths + [old_status_path, old_manifest_path], hosts.data

    def restore(self, document):
        problems = []
        for unit in NEW_SYSTEM:
            self.runner('system', 'stop', unit)
            self.runner('system', 'disable', unit)
        # Preserve counters, timer transitions and vault changes made since cutover.
        current = self.read('/var/lib/offgrid/session/state.json')
        if current is not None and document.get('state_base64') is not None:
            read_user_state(self.source_state, self.uid, self.paths.root)
            value = json.loads(current.data)
            if value.get('schema_version') != 1:
                raise ValueError('Recovery state schema differs')
            parent = os.open(self.source_state.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            temporary = '.offgrid-recovery-' + uuid.uuid4().hex
            try:
                if os.fstat(parent).st_uid != self.uid:
                    raise ValueError('Recovery directory belongs to another account')
                fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=parent)
                try:
                    if os.geteuid() == 0:
                        os.fchown(fd, self.uid, pwd.getpwuid(self.uid).pw_gid)
                    with os.fdopen(fd, 'wb', closefd=False) as output:
                        output.write(current.data)
                        output.flush()
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.rename(temporary, self.source_state.name, src_dir_fd=parent, dst_dir_fd=parent)
                os.fsync(parent)
            finally:
                try:
                    os.unlink(temporary, dir_fd=parent)
                except FileNotFoundError:
                    pass
                os.close(parent)
        for path, record in reversed(list(document['files'].items())):
            try:
                snapshot = snapshot_from_record(record)
                target = self.paths.path(path)
                if snapshot is None:
                    target.unlink(missing_ok=True)
                else:
                    web._write(self.paths, target, snapshot.data, snapshot, restore_times=True)
            except Exception as error:
                problems.append(path + ': ' + str(error))
        try:
            self.required('system', 'daemon-reload')
            for scope, units in document['services'].items():
                for unit, status in units.items():
                    if status['enabled']:
                        self.required(scope, 'enable', unit)
                    if status['active']:
                        self.required(scope, 'start', unit)
        except Exception as error:
            problems.append(str(error))
        if problems:
            raise ValueError('Recovery needs inspection: ' + '; '.join(problems))

    def apply(self):
        locks = []
        try:
            for name in ['web-protection.lock', 'proxy-install.lock']:
                path = self.paths.path(f'/var/lib/{self.legacy}/' + name)
                web._secure_components(self.paths, path)
                fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
                locks.append(fd)
                meta = os.fstat(fd)
                if not stat.S_ISREG(meta.st_mode) or meta.st_uid != self.paths.owner_uid or meta.st_mode & 0o077 or meta.st_nlink != 1:
                    raise ValueError('Unsafe migration lock')
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return self._apply_locked()
        finally:
            for fd in locks:
                os.close(fd)

    def _apply_locked(self):
        outputs, obsolete, original_hosts = self.preflight()
        services = {'user': {}, 'system': {}}
        for scope, units in [('user', [self.old_user]), ('system', self.old_system)]:
            for unit in units:
                services[scope][unit] = {key: self.runner(scope, verb, '--quiet', unit).returncode == 0
                    for key, verb in [('active', 'is-active'), ('enabled', 'is-enabled')]}
        loaded = self.required('user', 'show', self.old_user, '-p', 'LoadState', '--value')
        if loaded.stdout.strip() != 'loaded':
            raise ValueError('The previous user unit is not loaded in the selected manager')
        backup = self.paths.path('/var/backups/offgrid/migration-' + str(time.time_ns()) + '-' + uuid.uuid4().hex)
        web._mkdir(self.paths, backup)
        backup.chmod(0o700)
        document = {'schema_version': 1, 'phase': 'prepared', 'legacy': self.legacy,
            'desktop_uid': self.uid, 'desktop_home': str(self.home), 'services': services,
            'files': {p: web._backup_record(self.read(p)) for p in [*outputs, *obsolete]},
            'source_state': str(self.source_state), 'state_base64': None}
        journal = backup / 'journal.json'
        web._write(self.paths, journal, encode(document), mode=0o600)
        try:
            self.required('user', 'stop', self.old_user)
            state_bytes, state = read_user_state(self.source_state, self.uid, self.paths.root)
            if state['policy']['web'] != json.loads(outputs[web.STATUS_PATH][0])['web_policy']:
                raise ValueError('Web policy changed during migration')
            if self.read('/etc/hosts').data != original_hosts:
                raise ValueError('Hosts changed concurrently')
            outputs['/var/lib/offgrid/session/state.json'] = (state_bytes, 0o600)
            document['files']['/var/lib/offgrid/session/state.json'] = None
            document['state_base64'] = base64.b64encode(state_bytes).decode()
            document['phase'] = 'installing'
            web._write(self.paths, journal, encode(document), mode=0o600)
            # Stop socket first: no new worker may spawn while the previous one exits.
            for unit in self.old_system:
                self.required('system', 'stop', unit)
            for target, (data, mode) in outputs.items():
                web._write(self.paths, self.paths.path(target), data, mode=mode)
            self.paths.path('/var/lib/offgrid/session').chmod(0o700)
            self.required('system', 'daemon-reload')
            self.required('system', 'enable', '--now', 'session-perimissions.service', 'offgrid-web-proxy.socket')
            self.health(state)
            installed = json.loads(self.read('/var/lib/offgrid/session/state.json').data)
            for key in ['policy', 'password_vault', 'pending']:
                if installed.get(key) != state.get(key):
                    raise ValueError('State preservation check failed: ' + key)
            if self.read('/etc/hosts').data != original_hosts:
                raise ValueError('Migration unexpectedly changed hosts')
            for unit in self.old_system:
                self.required('system', 'disable', unit)
            self.required('user', 'disable', self.old_user)
            for old in obsolete:
                self.paths.path(old).unlink()
            self.required('system', 'daemon-reload')
            document['phase'] = 'committed'
            web._write(self.paths, journal, encode(document), mode=0o600)
            return {'installed': True, 'backup': str(backup), 'rules_preserved': len(state['policy']['app_limits']),
                'pending_preserved': len(state.get('pending', [])), 'vault_preserved': state.get('password_vault') is not None,
                'web_enabled': False, 'hosts_unchanged': True}
        except Exception:
            self.restore(document)
            document['phase'] = 'rolled_back'
            web._write(self.paths, journal, encode(document), mode=0o600)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', type=Path)
    parser.add_argument('--legacy-name', required=True)
    parser.add_argument('--desktop-uid', required=True, type=int)
    parser.add_argument('--desktop-home', required=True, type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--apply', action='store_true')
    mode.add_argument('--rollback', type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise ValueError('Use the approved administrator dialog')
    account = pwd.getpwuid(args.desktop_uid)
    if account.pw_dir != str(args.desktop_home):
        raise ValueError('Desktop home differs from account database')
    migration = Migration(web.SystemPaths(), args.stage or ROOT, args.legacy_name, args.desktop_uid,
        args.desktop_home, runner_for(args.desktop_uid))
    if args.rollback:
        journal = web._read(web.SystemPaths(), args.rollback / 'journal.json', max_size=100_000_000)
        document = json.loads(journal.data)
        if document['legacy'] != args.legacy_name or document['desktop_uid'] != args.desktop_uid:
            raise ValueError('Recovery identity differs')
        migration.restore(document)
        result = {'rolled_back': True}
    else:
        result = migration.apply()
    print(json.dumps(result))

if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(json.dumps({'installed': False, 'error': str(error)}), file=sys.stderr)
        raise SystemExit(1)
