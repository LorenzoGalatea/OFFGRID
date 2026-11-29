#!/usr/bin/env python3
"""Export source and validated blocklist for a VM; never install or publish."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile

ROOT = Path(__file__).resolve().parents[1]
TREES = ('backend', 'frontend', 'linux', 'packaging', 'qa', 'security', 'docs', '.github')
ROOT_FILES = ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'README.md', 'AGENTS.md', '.gitignore',
              'LICENSE', 'LICENSE-APACHE-2.0', 'NOTICE', 'LICENSE.md', 'LICENSE.txt', 'COPYING')
EXCLUDED = {'target', 'node_modules', 'dist', '__pycache__', 'coverage', 'gen'}


def excluded(relative):
    parts = relative.parts
    return (any(p in EXCLUDED or (p.startswith('.') and p != '.github') or p.startswith('offgrid-firefox-') for p in parts)
        or relative.suffix in {'.log', '.tmp', '.pem', '.key', '.p12', '.pfx', '.sqlite', '.db'}
        or (parts[0] == 'docs' and relative.suffix == '.json'))


def collect(root):
    files = [root / name for name in ROOT_FILES if (root / name).exists()]
    for tree in TREES:
        start = root / tree
        if start.is_symlink():
            raise ValueError('Source tree must not be a symlink: ' + tree)
        if not start.is_dir():
            continue
        for current, directories, names in os.walk(start, followlinks=False):
            directories[:] = sorted(d for d in directories if not excluded((Path(current) / d).relative_to(root)))
            for directory in directories:
                if (Path(current) / directory).is_symlink():
                    raise ValueError('Source directory symlink refused')
            files.extend(Path(current) / name for name in names if not excluded((Path(current) / name).relative_to(root)))
    data = root / '.tools/adult-list'
    manifest = json.loads((data / 'source.json').read_text())
    for name, key in [('adult-domains.txt', 'normalized_sha256'), ('LICENSE', 'license_sha256')]:
        if hashlib.sha256((data / name).read_bytes()).hexdigest() != manifest[key]:
            raise ValueError('Blocklist hash differs: ' + name)
    if manifest['license'] != 'GPL-3.0':
        raise ValueError('Unexpected blocklist license')
    files.extend(data / name for name in ('adult-domains.txt', 'LICENSE', 'source.json'))
    for path in files:
        if path.is_symlink() or not path.is_file():
            raise ValueError('Only regular source files can be exported: ' + str(path))
    return sorted(files)


def archive(root):
    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, mode='wb', filename='', mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode='w') as tar:
            for path in collect(root):
                content = path.read_bytes()
                info = tarfile.TarInfo('offgrid/' + path.relative_to(root).as_posix())
                info.size = len(content)
                info.mode = 0o755 if path.stat().st_mode & 0o111 else 0o644
                tar.addfile(info, io.BytesIO(content))
    return output.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    target = args.destination.absolute()
    checksum = target.with_name(target.name + '.sha256')
    if target.exists() or checksum.exists():
        raise ValueError('Choose a new archive name; existing exports are never overwritten')
    content = archive(ROOT)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open('xb') as stream:
        stream.write(content)
    digest = hashlib.sha256(content).hexdigest()
    with checksum.open('x') as stream:
        stream.write(digest + '  ' + target.name + '\n')
    print(json.dumps({'archive': str(target), 'sha256': digest, 'bytes': len(content)}))


if __name__ == '__main__':
    main()
