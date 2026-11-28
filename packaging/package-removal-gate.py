#!/usr/bin/python3 -I
"""Candidate fixed-path dpkg gate. Does not install hooks or remove any files.

The authority must authorize only a prepared durable cleanup transaction,
accept this verb only from root, and make retries of that transaction idempotent.
A status/eligible timer alone is deliberately insufficient.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import sys

SOCKET = Path('/run/offgrid/package.sock')
CONFIG = Path('/etc/offgrid/lifecycle.json')
MAX_REPLY = 65536


def trusted(path, *, is_socket=False):
    for component in [*reversed(path.parents), path]:
        info = component.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('Untrusted lifecycle path')
        if component != path and not stat.S_ISDIR(info.st_mode):
            raise ValueError('Invalid lifecycle parent')
        if component == path and not (stat.S_ISSOCK(info.st_mode) if is_socket else stat.S_ISREG(info.st_mode)):
            raise ValueError('Invalid lifecycle endpoint')


def approved(reply, installation_id):
    if not isinstance(reply, dict) or reply.get('ok') is not True:
        return False
    data = reply.get('data')
    return (isinstance(data, dict) and data.get('authorized') is True
            and data.get('phase') == 'removing'
            and data.get('installation_id') == installation_id
            and data.get('cleanup_prepared') is True
            and isinstance(data.get('transaction_id'), str)
            and re.fullmatch(r'[a-f0-9]{64}', data['transaction_id']) is not None)


def install_approved(reply, installation_id):
    return (isinstance(reply, dict) and reply.get('ok') is True
            and isinstance(reply.get('data'), dict)
            and reply['data'].get('installation_id') == installation_id
            and reply['data'].get('installation_allowed') is True)


def administrator_recovery(installation_id):
    """Offline override created only by the explicit root recovery command,
    after the same durable web cleanup and service-stop transaction."""
    recovery_path = Path('/var/lib/offgrid/removal/administrator-recovery.json')
    if not recovery_path.exists():
        return False
    journal_path = recovery_path.with_name('journal.json')
    values = []
    for path, limit in ((recovery_path, 4096), (journal_path, 100663296)):
        trusted(path)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if info.st_nlink != 1 or info.st_mode & 0o077 or info.st_size > limit:
                raise ValueError('Unsafe recovery record')
            values.append(json.load(stream))
    recovery, journal = values
    manifest = journal['manifest']
    expected = hashlib.sha256(json.dumps(manifest, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()
    return (journal['phase'] in {'stopped', 'committed', 'authority_stopped', 'finished'} and recovery == dict(installation_id=installation_id,
            transaction_id=manifest['transaction_id'], manifest_digest=expected)
            and manifest['installation_id'] == installation_id and re.fullmatch('[a-f0-9]{64}', manifest['transaction_id']) is not None)


def completed_removal(installation_id):
    journal_path = Path('/var/lib/offgrid/removal/journal.json')
    if not journal_path.exists():
        return False
    state_path = Path('/var/lib/offgrid/lifecycle/state.json')
    values = []
    for path, limit in ((journal_path, 100663296), (state_path, 262144)):
        trusted(path)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if info.st_nlink != 1 or info.st_mode & 0o077 or info.st_size > limit:
                raise ValueError('Unsafe completion record')
            values.append(json.load(stream))
    return completion_matches(installation_id, *values)


def completion_matches(installation_id, journal, database):
    manifest = journal.get('manifest', {})
    lifecycle = database.get('lifecycle', {})
    transaction = lifecycle.get('transaction') or {}
    expected = hashlib.sha256(json.dumps(manifest, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()
    return (journal.get('phase') in {'committed', 'authority_stopped', 'finished'}
            and database.get('config', {}).get('installation_id') == installation_id == manifest.get('installation_id')
            and lifecycle.get('phase') == 'removed' and transaction.get('id') == manifest.get('transaction_id')
            and transaction.get('manifest_digest') == expected)


def authorize(*, install=False):
    if os.geteuid() != 0:
        raise ValueError('Only the root package coordinator may use this gate')
    trusted(CONFIG)
    descriptor = os.open(CONFIG, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, 'rb') as stream:
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise ValueError('Lifecycle configuration too large')
    config = json.loads(raw)
    installation_id = config.get('installation_id')
    if not isinstance(installation_id, str) or re.fullmatch(r'[a-f0-9]{64}', installation_id) is None:
        raise ValueError('Invalid installation identity')
    if not install and (administrator_recovery(installation_id) or completed_removal(installation_id)):
        return
    trusted(SOCKET, is_socket=True)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(2)
        connection.connect(str(SOCKET))
        _, peer_uid, _ = struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if peer_uid != 0:
            raise ValueError('Lifecycle authority is not root')
        request = {'schema_version': 1, 'action': 'authorize_package_install' if install else 'authorize_package_removal',
                   'installation_id': installation_id, 'package': 'offgrid'}
        connection.sendall(json.dumps(request).encode() + b'\n')
        raw = bytearray()
        while len(raw) <= MAX_REPLY and not raw.endswith(b'\n'):
            chunk = connection.recv(min(4096, MAX_REPLY + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        if len(raw) > MAX_REPLY or not raw.endswith(b'\n') or not (install_approved if install else approved)(json.loads(raw), installation_id):
            raise ValueError('No prepared removal transaction was authorized')


if __name__ == '__main__':
    try:
        if sys.argv[1:] not in ([], ['--install']):
            raise ValueError('Only --install is accepted')
        install = sys.argv[1:] == ['--install']
        if install:
            # APT v1 supplies .deb paths. Their contents are never interpreted or
            # sent to a privileged executor; an empty transaction needs no grant.
            batch = sys.stdin.buffer.read(1048577)
            if len(batch) > 1048576:
                raise ValueError('APT transaction too large')
            if not batch.strip():
                raise SystemExit(0)
        authorize(install=install)
    except (OSError, ValueError, TypeError) as error:
        print(f'OFFGRID: package operation refused: {error}', file=sys.stderr)
        raise SystemExit(1)
