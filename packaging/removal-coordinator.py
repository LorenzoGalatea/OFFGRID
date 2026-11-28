#!/usr/bin/python3 -I
"""Fixed-resource OFFGRID removal coordinator. No shell or caller-selected paths.

Production CLI is root-only. Python API injection is for isolated unit tests.
The durable journal and finalizer survive dpkg removing this executable.
"""
import base64
from contextlib import contextmanager
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import sys

BASE = '/var/lib/offgrid/removal'
JOURNAL = BASE + '/journal.json'
FINALIZER = BASE + '/finalizer.py'
CONFIG = '/etc/offgrid/lifecycle.json'
UNITS = ('session-perimissions.service', 'offgrid-web-proxy.socket', 'offgrid-web-proxy.service')
ALL_UNITS = (*UNITS, 'offgrid-lifecycle.service', 'offgrid-locks.target')
DROPIN = '90-offgrid-removal.conf'
ACK = 'I_UNDERSTAND_ADMIN_OVERRIDE'


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


def valid_id(value):
    return isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value) is not None


def load_web():
    path = Path('/usr/libexec/offgrid/web-cleanup-library.py')
    if os.geteuid() != 0:
        path = Path(__file__).with_name('web-protection.py')
    spec = importlib.util.spec_from_file_location('offgrid_removal_web', path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def authority(request):
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(15)
        connection.connect('/run/offgrid/package.sock')
        peer = struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
        if peer != 0:
            raise ValueError('Lifecycle peer is not root')
        connection.sendall(encode(request) + b'\n')
        reply = bytearray()
        while len(reply) <= 65536 and not reply.endswith(b'\n'):
            chunk = connection.recv(min(4096, 65537 - len(reply)))
            if not chunk:
                break
            reply.extend(chunk)
    if len(reply) > 65536 or not reply.endswith(b'\n'):
        raise ValueError('Invalid lifecycle response')
    value = json.loads(reply)
    if value.get('ok') is not True or not isinstance(value.get('data'), dict):
        raise ValueError(value.get('error', 'Lifecycle operation refused'))
    return value['data']


def systemctl(*args):
    result = subprocess.run(['/usr/bin/systemctl', *args], capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise ValueError('systemctl failed: ' + ' '.join(args) + ': ' + result.stderr.strip())
    return result.stdout


class Coordinator:
    def __init__(self, web, paths, rpc=authority, runner=systemctl, finalizer=None):
        self.web, self.paths, self.rpc, self.runner = web, paths, rpc, runner
        self.finalizer = finalizer

    def read(self, absolute, limit=100663296):
        result = self.web._read(self.paths, self.paths.path(absolute), max_size=limit)
        if result is not None and self.paths.path(absolute).lstat().st_nlink != 1:
            raise ValueError('Hardlinked coordinator resource')
        return result

    def write(self, absolute, data, mode=0o600):
        before = self.read(absolute)
        self.web._write(self.paths, self.paths.path(absolute), data, before, mode=mode)

    @contextmanager
    def lock(self):
        directory = self.paths.path(BASE)
        self.web._mkdir(self.paths, directory)
        # The durable finalizer and recovery material require a private parent.
        directory.chmod(0o700)
        descriptors = []
        try:
            for path in (directory / 'coordinator.lock', self.paths.path('/var/lib/offgrid/web-protection.lock')):
                fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
                descriptors.append(fd)
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != self.paths.owner_uid or info.st_nlink != 1 or info.st_mode & 0o077:
                    raise ValueError('Unsafe coordinator lock')
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        finally:
            for fd in reversed(descriptors):
                os.close(fd)

    def config(self):
        snapshot = self.read(CONFIG, 4096)
        config = json.loads(snapshot.data) if snapshot else {}
        if not valid_id(config.get('installation_id')):
            raise ValueError('Missing installation identity')
        return config

    def plan_cleanup(self):
        """Pure plan: preserve unrelated hosts text and require exact owned hashes."""
        web = self.web
        status = web._load_status(self.paths)
        if status is None:
            hosts = self.read('/etc/hosts', web.MAX_HOSTS)
            if hosts and web._without_section(hosts.data.decode())[1] is not None:
                raise ValueError('Unowned OFFGRID hosts section')
            # Without an ownership status, browser files cannot be attributed
            # safely. Refuse rather than orphaning a mandatory proxy policy.
            if any(self.read(p, 300000) is not None for p in web.KNOWN_POLICY_PATHS if p != web.FIREFOX_POLICY_PATH):
                raise ValueError('Browser policy exists without an ownership status')
            firefox = self.read(web.FIREFOX_POLICY_PATH, 300000)
            if firefox and '127.0.0.1:38181' in firefox.data.decode():
                raise ValueError('Firefox proxy exists without an ownership status')
            return []
        owned = status.get('managed_files', {})
        originals = status.get('original_policy_files', {})
        if not isinstance(owned, dict) or not set(owned).issubset(web.KNOWN_POLICY_PATHS) or not isinstance(originals, dict) or not set(originals).issubset({web.FIREFOX_POLICY_PATH}):
            raise ValueError('Unexpected browser policy manifest')
        hosts = self.read('/etc/hosts', web.MAX_HOSTS)
        if hosts is None:
            raise ValueError('Missing hosts file')
        base, section = web._without_section(hosts.data.decode())
        if (web._hash(section) if section else None) != status.get('hosts_section_sha256'):
            raise ValueError('Hosts section changed; refusing cleanup')
        if section and status.get('hosts_separator_added'):
            if not base.endswith('\n'):
                raise ValueError('Invalid hosts separator')
            base = base[:-1]
        changes = []
        if section:
            changes.append(('/etc/hosts', base.encode()))
        for absolute, expected in sorted(owned.items()):
            before = self.read(absolute, 300000)
            if before is None or web._hash(before.data) != expected:
                raise ValueError('Owned browser policy changed: ' + absolute)
            after = base64.b64decode(originals[absolute], validate=True) if absolute in originals else None
            if after is not None and len(after) > 300000:
                raise ValueError('Oversized original policy')
            changes.append((absolute, after))
        disabled = dict(status, active=False, safe_search=False, local_proxy=False,
                        proxy_address=None, managed_files={}, original_policy_files={},
                        hosts_section_sha256=None, hosts_separator_added=False,
                        web_policy=dict(enabled=False, adult_content=False, safe_search=False, domains=[], unlock_delay_minutes=status['web_policy']['unlock_delay_minutes']))
        changes.append((web.STATUS_PATH, encode(disabled) + b'\n'))
        entries = []
        for absolute, after in changes:
            before = self.read(absolute, web.MAX_HOSTS)
            entries.append(dict(path=absolute, before=web._backup_record(before),
                                after=None if after is None else base64.b64encode(after).decode()))
        return entries

    def load(self):
        snapshot = self.read(JOURNAL)
        if snapshot is None:
            raise ValueError('No prepared removal journal')
        value = json.loads(snapshot.data)
        manifest = value['manifest']
        if set(value) != {'manifest', 'phase'} or set(manifest) != {'installation_id', 'transaction_id', 'entries'} or manifest['installation_id'] != self.config()['installation_id'] or not valid_id(manifest['transaction_id']):
            raise ValueError('Invalid journal identity')
        allowed = {'/etc/hosts', self.web.STATUS_PATH, *self.web.KNOWN_POLICY_PATHS}
        entries = manifest['entries']
        if not isinstance(entries, list) or len(entries) > len(allowed) or len({e['path'] for e in entries}) != len(entries) or any(e['path'] not in allowed or set(e) != {'path', 'before', 'after'} for e in entries):
            raise ValueError('Invalid journal resources')
        if value['phase'] not in {'prepared', 'cleaning', 'cleaned', 'stopping', 'stopped', 'rolled_back', 'rollback_restored', 'committed', 'authority_stopped', 'finished'}:
            raise ValueError('Invalid journal phase')
        # Decode all backups before the first possible write.
        for e in entries:
            self.snapshot(e['before'])
            if e['after'] is not None:
                base64.b64decode(e['after'], validate=True)
        return value

    def save(self, journal, phase):
        journal['phase'] = phase
        raw = encode(journal) + b'\n'
        if len(raw) > 100663296:
            raise ValueError('Removal journal exceeds size limit')
        self.write(JOURNAL, raw)

    def snapshot(self, record):
        if record is None:
            return None
        if record['uid'] != self.paths.owner_uid or record['mode'] & 0o022:
            raise ValueError('Unsafe backup metadata')
        return self.web.FileSnapshot(base64.b64decode(record['data_base64'], validate=True), record['mode'], record['uid'], record['gid'], record['atime_ns'], record['mtime_ns'], {k: base64.b64decode(v, validate=True) for k, v in record['xattrs_base64'].items()})

    def replace(self, absolute, data, previous=None, *, restore_times=False):
        if data is None:
            target = self.paths.path(absolute)
            if self.read(absolute) is not None:
                target.unlink()
                self.web._sync_directory(target.parent)
        else:
            self.web._write(self.paths, self.paths.path(absolute), data, previous, restore_times=restore_times)

    def prepare_if_unprotected(self):
        # dpkg may retry after the authority was durably stopped. Preserve the
        # existing completion/recovery route instead of demanding a live socket.
        if self.read(JOURNAL) is not None:
            journal=self.load()
            if journal['phase'] in {'committed','authority_stopped','finished'}:
                self.remove()  # verifies the identity-bound completion record
                return
            if journal['phase']=='stopped' and self.recovery(journal):
                return
        state=self.rpc({'action':'coordinator_state'})
        if state.get('protection_enabled',True) is False:
            self.prepare()

    def prepare(self):
        existing = self.read(JOURNAL)
        state = self.rpc({'action': 'coordinator_state'})
        if existing and state.get('transaction'):
            journal = self.load()
            if state['transaction']['id'] != journal['manifest']['transaction_id']:
                raise ValueError('Another transaction exists')
            if self.finalizer is not None:
                self.write(FINALIZER, self.finalizer, 0o700)
            if state['phase'] == 'preparing' and journal['phase'] == 'prepared':
                self.rpc(dict(action='prepared', transaction_id=state['transaction']['id'], manifest_digest=digest(journal['manifest'])))
            return journal
        if existing and json.loads(existing.data).get('phase') not in {'rolled_back', 'rollback_restored', 'committed', 'authority_stopped', 'finished'}:
            raise ValueError('Inspect the existing journal before another transaction')
        entries = self.plan_cleanup()  # validate all resources before consuming the grant
        if len(encode(entries)) > 100662272:
            raise ValueError('Removal backup exceeds journal limit')
        if state.get('protection_enabled', True):
            grant = self.rpc({'action': 'coordinator_grant'})
            transaction = self.rpc(dict(action='begin_preparation', authorization_token=grant['authorization_token']))
        else:
            transaction = self.rpc({'action': 'begin_unprotected_preparation'})
        manifest = dict(installation_id=self.config()['installation_id'], transaction_id=transaction['transaction_id'], entries=entries)
        journal = dict(manifest=manifest, phase='prepared')
        self.save(journal, 'prepared')
        if self.finalizer is not None:
            self.write(FINALIZER, self.finalizer, 0o700)
        self.rpc(dict(action='prepared', transaction_id=manifest['transaction_id'], manifest_digest=digest(manifest)))
        return journal

    def overrides(self, allow_stop):
        for unit in ALL_UNITS:
            absolute = '/run/systemd/system/' + unit + '.d/' + DROPIN
            if allow_stop:
                if self.read(absolute) is not None:
                    if self.read(absolute).data != b'[Unit]\nRefuseManualStop=no\n':
                        raise ValueError('Conflicting temporary unit override')
                self.write(absolute, b'[Unit]\nRefuseManualStop=no\n', 0o644)
            else:
                current = self.read(absolute)
                if current:
                    if current.data != b'[Unit]\nRefuseManualStop=no\n':
                        raise ValueError('Temporary override changed')
                    self.replace(absolute, None)
        self.runner('daemon-reload')

    def recovery(self, journal):
        snapshot = self.read(BASE + '/administrator-recovery.json', 4096)
        if snapshot is None:
            return False
        value = json.loads(snapshot.data)
        manifest = journal['manifest']
        return value == dict(installation_id=manifest['installation_id'], transaction_id=manifest['transaction_id'], manifest_digest=digest(manifest))

    def remove(self):
        journal = self.load()
        if journal['phase'] in {'finished', 'committed', 'authority_stopped'}:
            stored = self.read('/var/lib/offgrid/lifecycle/state.json', 262144)
            database = json.loads(stored.data) if stored else {}
            transaction = database.get('lifecycle', {}).get('transaction') or {}
            if self.recovery(journal) or (database.get('config', {}).get('installation_id') == journal['manifest']['installation_id']
                    and database.get('lifecycle', {}).get('phase') == 'removed'
                    and transaction.get('id') == journal['manifest']['transaction_id']
                    and transaction.get('manifest_digest') == digest(journal['manifest'])):
                return
            raise ValueError('Completion receipt differs from durable lifecycle state')
        if journal['phase'] in {'rolled_back', 'rollback_restored'}:
            raise ValueError('Transaction was rolled back')
        config = self.config()
        if not self.recovery(journal):
            state = self.rpc({'action': 'coordinator_state'})
            transaction = state.get('transaction')
            if not transaction or transaction['id'] != journal['manifest']['transaction_id'] or transaction['manifest_digest'] != digest(journal['manifest']):
                raise ValueError('Removal manifest differs from the committed authority state')
            authorized = self.rpc(dict(action='authorize_package_removal', schema_version=1,
                                       installation_id=config['installation_id'], package='offgrid'))
            if authorized.get('authorized') is not True or authorized.get('transaction_id') != journal['manifest']['transaction_id'] or authorized.get('cleanup_prepared') is not True:
                raise ValueError('Prepared transaction was not authorized')
        # Validate the complete set before writes; tolerate only our own retry states.
        for entry in journal['manifest']['entries']:
            current = self.read(entry['path'])
            before = self.snapshot(entry['before'])
            after = base64.b64decode(entry['after'], validate=True) if entry['after'] is not None else None
            if (current.data if current else None) not in ((before.data if before else None), after):
                raise ValueError('Cleanup conflict: ' + entry['path'])
        self.save(journal, 'cleaning')
        for entry in journal['manifest']['entries']:
            after = base64.b64decode(entry['after'], validate=True) if entry['after'] is not None else None
            self.replace(entry['path'], after, self.snapshot(entry['before']))
        self.save(journal, 'cleaned')  # browser proxy settings are gone before listener stops
        self.overrides(True)
        self.save(journal, 'stopping')
        self.runner('stop', 'offgrid-locks.target')
        for unit in UNITS:
            self.runner('stop', unit)
        for unit in ALL_UNITS:
            self.runner('disable', unit)
        self.save(journal, 'stopped')

    def rollback(self):
        journal = self.load()
        if journal['phase'] in {'finished', 'committed', 'authority_stopped'}:
            raise ValueError('Reinstall the package before restoring a completed removal')
        state = self.rpc({'action': 'coordinator_state'})
        if state['phase'] == 'protected' and journal['phase'] in {'rollback_restored', 'rolled_back'} and not state.get('transaction'):
            self.save(journal, 'rolled_back')
            return
        if not state.get('transaction') or state['transaction']['id'] != journal['manifest']['transaction_id'] or state['transaction']['manifest_digest'] != digest(journal['manifest']):
            raise ValueError('Lifecycle transaction differs from journal')
        # Restore service availability before putting browser proxy policies back.
        self.overrides(False)
        for unit in ALL_UNITS:
            self.runner('enable', unit)
            self.runner('start', unit)
        for entry in journal['manifest']['entries']:
            current = self.read(entry['path'])
            before = self.snapshot(entry['before'])
            after = base64.b64decode(entry['after'], validate=True) if entry['after'] is not None else None
            if (current.data if current else None) not in ((before.data if before else None), after):
                raise ValueError('Rollback conflict: ' + entry['path'])
        for entry in journal['manifest']['entries']:
            before = self.snapshot(entry['before'])
            self.replace(entry['path'], before.data if before else None, before, restore_times=True)
        self.save(journal, 'rollback_restored')
        self.rpc(dict(action='recovery_rollback', transaction_id=journal['manifest']['transaction_id'], manifest_digest=digest(journal['manifest'])))
        self.save(journal, 'rolled_back')


def finish():
    """Self-contained finalizer: no imports from the payload dpkg removed."""
    directory = Path(BASE)
    for parent in directory.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('Unsafe finalizer ancestor')
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError('Unsafe finalizer directory')
    fd = os.open(JOURNAL, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o077 or info.st_size > 100663296:
            raise ValueError('Unsafe finalizer journal')
        journal = json.load(stream)
    def clear_overrides():
        for unit in ALL_UNITS:
            path = Path('/run/systemd/system/' + unit + '.d/' + DROPIN)
            if path.exists():
                if path.read_bytes() != b'[Unit]\nRefuseManualStop=no\n':
                    raise ValueError('Finalizer override conflict')
                path.unlink()
        systemctl('daemon-reload')
    finalize(journal, authority, save_finalizer, systemctl, clear_overrides,
             admin_override=finalizer_recovery(journal))


def finalize(journal, rpc, persist, runner, clear_overrides, *, admin_override=False):
    """Crash-safe finalizer state machine, independent of removed payload code."""
    if journal['phase'] == 'finished':
        return
    if journal['phase'] not in {'stopped', 'committed', 'authority_stopped'}:
        raise ValueError('Cleanup and stop have not completed')
    if journal['phase'] == 'stopped' and not admin_override:
        rpc(dict(action='complete', transaction_id=journal['manifest']['transaction_id']))
    if journal['phase'] == 'stopped':
        journal['phase'] = 'committed'
        persist(journal)
    if journal['phase'] == 'committed':
        runner('stop', 'offgrid-lifecycle.service')
        journal['phase'] = 'authority_stopped'
        persist(journal)
    clear_overrides()
    journal['phase'] = 'finished'
    persist(journal)


def finalizer_recovery(journal):
    path = Path(BASE) / 'administrator-recovery.json'
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return False
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 4096:
            raise ValueError('Untrusted administrator recovery')
        value = json.load(stream)
    manifest = journal['manifest']
    if value != dict(installation_id=manifest['installation_id'], transaction_id=manifest['transaction_id'], manifest_digest=digest(manifest)):
        raise ValueError('Administrator recovery identity differs')
    return True


def save_finalizer(journal):
    directory = Path(BASE)
    temporary = directory / ('.finish-' + os.urandom(16).hex())
    with temporary.open('xb') as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(encode(journal) + b'\n')
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, JOURNAL)
    fd = os.open(directory, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def main():
    if os.geteuid() != 0:
        raise ValueError('System removal coordinator requires root')
    args = sys.argv[1:]
    if args == ['finish']:
        descriptor = os.open(BASE + '/coordinator.lock', os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o077:
                raise ValueError('Unsafe finalizer lock')
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finish()
        finally:
            os.close(descriptor)
        return
    if args not in (['prepare'], ['prepare-if-unprotected'], ['remove'], ['rollback']):
        raise ValueError('Usage: removal-coordinator prepare|remove|rollback|finish')
    web = load_web()
    coordinator = Coordinator(web, web.SystemPaths(), finalizer=Path(__file__).read_bytes())
    with coordinator.lock():
        if args == ['prepare-if-unprotected']:
            coordinator.prepare_if_unprotected()
        else:
            getattr(coordinator, args[0])()


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print('OFFGRID: removal refused: ' + str(error) + '. Use documented recovery; policy and vault are retained.', file=sys.stderr)
        raise SystemExit(1)
