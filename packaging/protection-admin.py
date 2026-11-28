#!/usr/bin/python3 -I
"""Root-only component configuration, bounded upgrade and explicit recovery.

No CLI paths, commands, UID or timer overrides are accepted. Fresh installations
leave delayed removal off; users may opt in later from Settings via polkit.
"""
import copy
import fcntl
import hashlib
import importlib.util
from importlib.machinery import SourceFileLoader
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

PREFIX = Path('/usr/libexec/offgrid')
ENROLLMENT = '/etc/offgrid/removal-enrollment.json'
RECEIPT = '/etc/offgrid/removal-deployment.json'
LIFECYCLE_STATE = '/var/lib/offgrid/lifecycle/state.json'
UPGRADE_PHASES = {'protected', 'waiting', 'eligible', 'authorized'}


def module():
    path = PREFIX / 'removal-coordinator'
    spec = importlib.util.spec_from_loader('offgrid_removal_admin', SourceFileLoader('offgrid_removal_admin', str(path)))
    result = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = result
    spec.loader.exec_module(result)
    return result


def run(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise ValueError(result.stderr.strip() or 'Command failed')
    return result.stdout


def private_snapshot(c, path, limit):
    snapshot = c.read(path, limit)
    if snapshot is not None and snapshot.mode & 0o077:
        raise ValueError('Unsafe private lifecycle resource: ' + path)
    return snapshot


def saved_lifecycle(c, config):
    snapshot = private_snapshot(c, LIFECYCLE_STATE, 262144)
    database = json.loads(snapshot.data) if snapshot else {}
    if database.get('version') != 1 or database.get('config') != config:
        raise ValueError('Lifecycle state/configuration differs; inspect recovery')
    if database['lifecycle']['installation_id'] != config['installation_id']:
        raise ValueError('Lifecycle installation identity differs; inspect recovery')
    return snapshot, database


def after_completed_removal(database):
    result = copy.deepcopy(database)
    lifecycle = result['lifecycle']
    lifecycle.update(phase='protected', remaining_seconds=None, grant=None,
                     transaction=None, unprotected_transaction=False)
    lifecycle['workflow']['request'] = None
    return result


def completed_removal(m, c, database):
    journal_snapshot = private_snapshot(c, m.JOURNAL, 100663296)
    if journal_snapshot is None:
        return None
    journal = c.load()
    if journal['phase'] == 'rolled_back':
        return None
    if journal['phase'] != 'finished':
        raise ValueError('Finish or roll back the removal before installing OFFGRID')
    manifest = journal['manifest']
    archive = m.BASE + '/completed-' + manifest['transaction_id']
    backup = private_snapshot(c, archive + '.state.json', 262144)
    previous = json.loads(backup.data) if backup else database
    state = previous['lifecycle']
    recovery_path = m.BASE + '/administrator-recovery.json'
    recovery = private_snapshot(c, recovery_path, 4096)
    if recovery is None:
        recovery = private_snapshot(c, archive + '.recovery.json', 4096)
    expected = dict(installation_id=manifest['installation_id'],
                    transaction_id=manifest['transaction_id'], manifest_digest=m.digest(manifest))
    if recovery is not None and json.loads(recovery.data) != expected:
        raise ValueError('Administrator recovery identity differs')
    transaction = state['transaction'] or {}
    if state['phase'] == 'removed' and (
            recovery is not None or (transaction.get('id') == expected['transaction_id']
                                     and transaction.get('manifest_digest') == expected['manifest_digest'])):
        resumed = after_completed_removal(previous)
    elif recovery is not None and state['phase'] in UPGRADE_PHASES and not transaction:
        resumed = previous
    else:
        raise ValueError('Completed removal does not match lifecycle state; inspect recovery')
    if (previous['config'] != database['config'] or
            state['installation_id'] != manifest['installation_id'] or
            database not in (previous, resumed)):
        raise ValueError('Lifecycle state differs from completed removal backup')
    return archive, journal_snapshot, recovery_path, recovery, previous, resumed


def resume_after_removal(m, c, snapshot, completed):
    archive, journal, recovery_path, recovery, previous, resumed = completed
    lock = c.paths.path('/var/lib/offgrid/lifecycle/authority.lock')
    fd = os.open(lock, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != c.paths.owner_uid or info.st_mode & 0o077 or info.st_nlink != 1:
            raise ValueError('Unsafe lifecycle authority lock')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if private_snapshot(c, LIFECYCLE_STATE, 262144).data != snapshot.data:
            raise ValueError('Lifecycle state changed during reinstall; retry')
        backups = [(archive + '.state.json', m.encode(previous) + b'\n', 262144),
                   (archive + '.journal.json', journal.data, 100663296)]
        if recovery is not None:
            backups.append((archive + '.recovery.json', recovery.data, 4096))
        for path, data, limit in backups:
            existing = private_snapshot(c, path, limit)
            if existing is None:
                c.write(path, data)
            elif existing.data != data:
                raise ValueError('Completed removal backup differs: ' + path)
        if json.loads(snapshot.data) != resumed:
            c.write(LIFECYCLE_STATE, m.encode(resumed) + b'\n')
        if recovery is not None:
            c.replace(recovery_path, None)
        c.replace(m.JOURNAL, None)
    finally:
        os.close(fd)


def check_upgrade(m, c):
    config = c.config()
    _, database = saved_lifecycle(c, config)
    if completed_removal(m, c, database) is not None:
        return
    # The authority commits this flag before acknowledging activation.
    # Old lifecycle databases without the flag are protected by default.
    if database.get('protection_enabled', True) is not False:
        raise ValueError('OFFGRID updates are blocked while Protected installation removal is active. Complete the protected removal before reinstalling.')
    state = database['lifecycle']
    if state['phase'] not in UPGRADE_PHASES or state['transaction'] is not None:
        raise ValueError('A removal transaction is in progress')


def configure(m, c):
    session_snapshot=c.read('/etc/offgrid/session.json',4096)
    session=json.loads(session_snapshot.data) if session_snapshot else {}
    if type(session.get('desktop_uid')) is not int or session['desktop_uid']<=0:
        raise ValueError('A non-root desktop account must be configured')
    # Existing state is mandatory. Never create default unlocked state over a
    # manual installation and never print the vault/policy in package logs.
    state = c.read('/var/lib/offgrid/session/state.json', 1000000)
    if state is None or json.loads(state.data).get('schema_version') != 1:
        raise ValueError('Existing protected session state required; migrate it explicitly first')
    config_snapshot = c.read(m.CONFIG, 4096)
    completed = None
    lifecycle_snapshot = None
    if config_snapshot is None:
        if c.read(LIFECYCLE_STATE, 262144) is not None or c.read(m.JOURNAL) is not None:
            raise ValueError('Lifecycle state exists without its configuration; inspect recovery')
        output = run(str(PREFIX / 'offgrid-lifecycle'), 'init-unprotected', str(session['desktop_uid']))
        config = json.loads(output)
        # This feature must not enable the unrelated global APT install gate.
        if config['block_installations']:
            raise ValueError('This lifecycle build still enables the global install restriction')
        c.write(m.CONFIG, m.encode(config) + b'\n', 0o644)
    else:
        config = json.loads(config_snapshot.data)
        if config['protected_uid'] != session['desktop_uid']:
            raise ValueError('Existing lifecycle identity must be preserved')
        lifecycle_snapshot, database = saved_lifecycle(c, config)
        completed = completed_removal(m, c, database)
        if completed is None:
            try:
                state = m.authority({'action': 'coordinator_state'})
            except (FileNotFoundError, ConnectionRefusedError):
                # postinst may be retrying before the authority has started.
                state = database['lifecycle']
            if state['phase'] not in UPGRADE_PHASES or state['transaction'] is not None:
                raise ValueError('Finish or roll back the removal before upgrading')
    payload = json.loads(c.read('/usr/libexec/offgrid/protection-files.json', 65536).data)
    files = {}
    for absolute, expected in payload.items():
        snapshot = c.read(absolute, 134217728)
        if snapshot is None or hashlib.sha256(snapshot.data).hexdigest() != expected:
            raise ValueError('Installed payload differs: ' + absolute)
        files[absolute] = expected
    if completed is not None:
        resume_after_removal(m, c, lifecycle_snapshot, completed)
    receipt = dict(schema_version=1, installation_id=config['installation_id'], protected_uid=config['protected_uid'], delay_minutes=config['delay_minutes'], files=files)
    c.write(RECEIPT, m.encode(receipt) + b'\n', 0o644)
    try:
        c.overrides(True)
        for unit in m.ALL_UNITS:
            m.systemctl('enable', unit)
            m.systemctl('restart', unit)
    finally:
        c.overrides(False)
    # postinst runs while dpkg says half-configured; the authority independently
    # verifies package status when the UI first queries it after dpkg commits.


def recover(m, c):
    """Deliberate root override. Prepare backups, clean owned web settings first,
    then stop services. Never accepted from user IPC or inferred from corruption.
    """
    if c.read(m.JOURNAL) is not None:
        journal = c.load()
        if journal['phase'] in {'rolled_back', 'committed', 'authority_stopped', 'finished'}:
            raise ValueError('Archive the completed journal explicitly before a new recovery')
        manifest = journal['manifest']
    else:
        entries = c.plan_cleanup()
        manifest = dict(installation_id=c.config()['installation_id'], transaction_id=os.urandom(32).hex(), entries=entries)
        journal = dict(manifest=manifest, phase='prepared')
        c.save(journal, 'prepared')
    c.write(m.FINALIZER, (PREFIX / 'removal-coordinator').read_bytes(), 0o700)
    recovery = dict(installation_id=manifest['installation_id'], transaction_id=manifest['transaction_id'], manifest_digest=m.digest(manifest))
    c.write(m.BASE + '/administrator-recovery.json', m.encode(recovery) + b'\n')
    c.remove()


def abort_removal(m, c):
    state = c.rpc({'action': 'coordinator_state'})
    if state.get('transaction') is None and state['phase'] in {'protected', 'waiting', 'eligible', 'authorized'}:
        # prerm can refuse before a transaction exists. dpkg's recovery hook
        # must succeed without resetting the countdown or touching any locks.
        return
    if c.read(m.JOURNAL) is None:
        raise ValueError('Interrupted preparation without a journal requires explicit recovery')
    c.rollback()


def main():
    if os.geteuid() != 0:
        raise ValueError('Administrator coordinator requires root')
    args = sys.argv[1:]
    m = module()
    web = m.load_web()
    c = m.Coordinator(web, web.SystemPaths())
    with c.lock():
        if args == ['configure']:
            configure(m, c)
        elif args == ['abort-removal']:
            abort_removal(m, c)
        elif args == ['check-upgrade']:
            check_upgrade(m, c)
        elif args == ['recover', m.ACK]:
            recover(m, c)
        else:
            raise ValueError('Usage: protection-admin configure|check-upgrade|abort-removal|recover I_UNDERSTAND_ADMIN_OVERRIDE')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        print('OFFGRID: ' + str(error), file=sys.stderr)
        raise SystemExit(1)
