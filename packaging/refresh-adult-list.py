#!/usr/bin/env python3
"""Refresh validated NSFW data locally. No privileged or network settings changes."""
from __future__ import annotations
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from typing import Callable
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
SOURCE_URL = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt'
LICENSE_URL = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/LICENSE'
spec = importlib.util.spec_from_file_location('offgrid_refresh_web', ROOT / 'packaging/web-protection.py')
web = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = web
spec.loader.exec_module(web)


class PublicationRecoveryError(OSError):
    """Both complete generations must be preserved for manual recovery."""


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={'User-Agent': 'OFFGRID blocklist refresh/1'})
    with urllib.request.urlopen(request, timeout=60) as response:
        if not response.geturl().startswith('https://'):
            raise ValueError('Refusing a non-HTTPS download redirect.')
        data = response.read(web.MAX_ADULT_BYTES + 1)
    if len(data) > web.MAX_ADULT_BYTES:
        raise ValueError('Downloaded file exceeds the size limit.')
    return data


def parse_domains(data: bytes, *, allow_wildcard_prefix: bool = False):
    if len(data) > web.MAX_ADULT_BYTES:
        raise ValueError('Blocklist exceeds the size limit.')
    names, headers, warnings = set(), [], []
    for number, raw in enumerate(data.decode('utf-8').splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        if line.startswith('#'):
            headers.append(line)
            continue
        if allow_wildcard_prefix and line.startswith('*.'):
            line = line[2:]
            warnings.append(f'Line {number}: wildcard reduced to an exact domain; hosts does not provide wildcard coverage.')
        names.add(web.normalize_domain(line))
    if not names or len(names) > web.MAX_ADULT_DOMAINS:
        raise ValueError('Blocklist is empty or has too many entries.')
    return names, headers, warnings


def write_file(path: Path, data: bytes):
    with path.open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(0o600)


def publish(stage: Path, destination: Path):
    """An existing generation is exchanged atomically on Linux; no partial files."""
    if destination.is_symlink():
        raise ValueError('Blocklist destination must not be a symbolic link.')
    exchanged = destination.exists()
    if exchanged:
        if not destination.is_dir() or destination.stat().st_uid != os.geteuid():
            raise ValueError('Blocklist destination must be an owned directory.')
        libc = ctypes.CDLL(None, use_errno=True)
        rename = getattr(libc, 'renameat2', None)
        if rename is None:
            raise OSError('Atomic directory exchange is unavailable; old data left intact.')
        rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        rename.restype = ctypes.c_int
        if rename(-100, os.fsencode(stage), -100, os.fsencode(destination), 2) != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
    else:
        os.replace(stage, destination)
    descriptor = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    except OSError:
        # Publication was complete but could not be confirmed durable. Restore
        # the previous complete generation before reporting the failure.
        if exchanged:
            if rename(-100, os.fsencode(stage), -100, os.fsencode(destination), 2) != 0:
                raise PublicationRecoveryError(f'Publication durability and rollback both failed; inspect {stage} and {destination}.')
        else:
            os.replace(destination, stage)
        raise
    finally:
        os.close(descriptor)


def refresh(root: Path = ROOT, *, fetch: Callable = download, writer: Callable = write_file):
    # The CLI accepts no root or URL arguments; injected values are test-only.
    override_path = root / 'packaging/adult-overrides.txt'
    overrides_raw = override_path.read_bytes()
    overrides, _, override_warnings = parse_domains(overrides_raw)
    source = fetch(SOURCE_URL)
    license_data = fetch(LICENSE_URL)
    names, headers, warnings = parse_domains(source, allow_wildcard_prefix=True)
    if b'GNU GENERAL PUBLIC LICENSE' not in license_data or b'Version 3' not in license_data:
        raise ValueError('Expected GPL version 3 license was not received.')
    combined = names | overrides
    if len(combined) > web.MAX_ADULT_DOMAINS:
        raise ValueError('Combined blocklist exceeds the domain limit.')
    normalized = ('\n'.join(sorted(combined)) + '\n').encode()
    manifest = {'source_url': SOURCE_URL, 'license': 'GPL-3.0', 'license_url': LICENSE_URL,
        'source_sha256': digest(source), 'normalized_sha256': digest(normalized),
        'license_sha256': digest(license_data), 'domains': len(combined),
        'upstream_domains': len(names), 'source_headers': headers, 'automatic_updates': False,
        'overrides': {'path':'packaging/adult-overrides.txt', 'sha256':digest(overrides_raw),
                      'domains': sorted(overrides), 'added_to_upstream': sorted(overrides - names)},
        'warnings': warnings + override_warnings,
        'scope': 'Exact domain names; www variants are generated by the installed web helper.'}
    tools = root / '.tools'
    if tools.is_symlink():
        raise ValueError('Tools directory must not be a symbolic link.')
    tools.mkdir(exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix='.adult-refresh-', dir=tools))
    preserve_stage = False
    try:
        for name, contents in {'adult-domains.txt': normalized, 'LICENSE': license_data,
                'source.json': (json.dumps(manifest, indent=2)+'\n').encode()}.items():
            writer(stage/name, contents)
        descriptor = os.open(stage, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(descriptor)
        finally: os.close(descriptor)
        publish(stage, tools / 'adult-list')
    except PublicationRecoveryError:
        preserve_stage = True
        raise
    finally:
        if stage.exists() and not preserve_stage: shutil.rmtree(stage)
    return manifest


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit('No CLI arguments are accepted; source URLs and destination are fixed.')
    try:
        result = refresh()
        print(json.dumps({'domains':result['domains'], 'upstream_domains':result['upstream_domains'],
            'normalized_sha256':result['normalized_sha256'], 'overrides':result['overrides'],
            'source_headers':result['source_headers'], 'warnings':result['warnings']}))
    except (OSError, ValueError, web.PolicyError) as error:
        raise SystemExit(f'Refresh failed; no system settings were changed: {error}')
