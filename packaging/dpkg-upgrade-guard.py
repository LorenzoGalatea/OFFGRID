#!/usr/bin/python3 -I
"""Refuse replacement of OFFGRID before dpkg can run incoming control scripts."""
import os
from pathlib import Path
import subprocess
import sys

DPKG = '/usr/bin/dpkg'
ADMIN = '/usr/libexec/offgrid/protection-admin'
VALUE_OPTIONS = {
    '--abort-after', '--admindir', '--debug', '--force', '--ignore-depends',
    '--instdir', '--log', '--no-force', '--path-exclude', '--path-include',
    '--post-invoke', '--pre-invoke', '--refuse', '--root', '--status-fd',
    '--status-logger', '--verify-format',
}


def archive_operands(arguments):
    # dpkg consumes options up to the first operand or the explicit "--".
    remaining = iter(arguments)
    for argument in remaining:
        if argument == '--':
            return list(remaining)
        if not argument.startswith('-') or argument == '-':
            return [argument, *remaining]
        if argument.startswith('--'):
            if argument in VALUE_OPTIONS:
                next(remaining)
        else:
            # -D is dpkg's short option with a value. It can end a group,
            # consume the rest of the group, or take a separate argument.
            _, debug, value = argument.partition('D')
            if debug and not value:
                next(remaining)
    return []


def archives(operands):
    for operand in operands:
        path = Path(operand).absolute()
        if path.is_file():
            yield path
        elif path.is_dir():
            # With --recursive, dpkg searches directories for *.deb files.
            # Follow directory links as dpkg can, without looping on cycles.
            seen = set()
            for directory, subdirs, files in os.walk(path, followlinks=True):
                info = os.stat(directory)
                identity = (info.st_dev, info.st_ino)
                if identity in seen:
                    subdirs.clear()
                    continue
                seen.add(identity)
                for name in files:
                    candidate = Path(directory) / name
                    if name.endswith('.deb') and candidate.is_file():
                        yield candidate


def check():
    if os.environ.get('DPKG_HOOK_ACTION') not in {'install', 'unpack'}:
        return
    if Path(os.environ.get('DPKG_ROOT') or '/').resolve() != Path('/'):
        return
    # The config uses shell exec, so dpkg is the direct parent of this hook.
    parent = Path('/proc') / str(os.getppid())
    if not os.path.samefile(parent / 'exe', DPKG):
        raise ValueError('Cannot identify the dpkg process')
    arguments = (parent / 'cmdline').read_bytes().rstrip(b'\0').split(b'\0')
    operands = archive_operands(map(os.fsdecode, arguments[1:]))
    for path in archives(operands):
        result = subprocess.run(
            ['/usr/bin/dpkg-deb', '--field', path, 'Package'],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15,
        )
        if result.returncode == 0 and result.stdout.strip() == b'offgrid':
            os.execv(ADMIN, [ADMIN, 'check-upgrade'])


if __name__ == '__main__':
    try:
        check()
    except (OSError, ValueError, StopIteration, subprocess.SubprocessError) as error:
        print(f'OFFGRID: could not check the dpkg transaction: {error}', file=sys.stderr)
        raise SystemExit(1)
