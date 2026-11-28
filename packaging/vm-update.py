#!/usr/bin/python3
"""Create a verified updated kit from a matching extracted kit; never install anything."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys


def member(base, relative):
    path=base/relative
    if not relative or Path(relative).is_absolute() or '..' in Path(relative).parts or path.resolve()!=path.absolute() or not path.is_file():
        raise ValueError('Unsafe or missing update member: '+relative)
    return path


def digest(path):
    with path.open('rb') as stream:
        result=hashlib.sha256()
        for block in iter(lambda:stream.read(1024*1024),b''):result.update(block)
        return result.hexdigest()


def apply(update, source, destination):
    if os.geteuid()==0:raise ValueError('Run the update as your normal desktop user, without sudo')
    update,source,destination=(Path(p).absolute() for p in (update,source,destination))
    if source.resolve()!=source or not source.is_dir():raise ValueError('Choose a regular extracted original kit directory, without symlink parents')
    if destination.exists() or destination.is_symlink():raise ValueError('Output directory already exists; choose a new directory')
    if destination.parent.resolve()!=destination.parent or not destination.parent.is_dir():raise ValueError('Unsafe output parent')
    patch=json.loads(member(update,'update.json').read_text())
    if digest(member(source,'manifest.json'))!=patch['base_manifest_sha256']:raise ValueError('This update requires the exact original kit named in UPDATE.md')
    baseline=json.loads(member(source,'manifest.json').read_text())
    for name,expected in baseline['sha256'].items():
        if digest(member(source,name))!=expected:raise ValueError('Original kit file was modified: '+name)
    for name,expected in patch['payload_sha256'].items():
        if digest(member(update/'payload',name))!=expected:raise ValueError('Corrupt update file: '+name)
    manifest=json.loads(member(update/'payload','manifest.json').read_text())
    files=dict(manifest['sha256'])
    files['manifest.json']=patch['payload_sha256']['manifest.json']
    files['SHA256SUMS']=patch['payload_sha256']['SHA256SUMS']
    for name,expected in files.items():
        origin=update/'payload' if name in patch['payload_sha256'] else source
        if digest(member(origin,name))!=expected:raise ValueError('Incomplete update: '+name)
    destination.mkdir(mode=0o700)
    try:
        for name,expected in files.items():
            origin=update/'payload' if name in patch['payload_sha256'] else source
            incoming=member(origin,name);out=destination/name
            out.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(incoming,out)
            out.chmod(0o755 if incoming.stat().st_mode & 0o111 else 0o644)
            if digest(out)!=expected:raise ValueError('Copy verification failed: '+name)
    except BaseException:
        shutil.rmtree(destination)
        raise
    print('Verified updated kit created at '+str(destination))
    print('The original kit directory was preserved. No system changes were made.')
    print('Open the new directory, read README.html, then run: bash install.sh')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('previous_directory',type=Path)
    p.add_argument('--output',type=Path)
    a=p.parse_args()
    source=a.previous_directory.absolute()
    metadata=json.loads((Path(__file__).absolute().parent/'update.json').read_text())
    target_name=metadata.get('target_directory','OFFGRID-VM-Ubuntu22-24-26-amd64-v3')
    if Path(target_name).name!=target_name or target_name in ('.','..'):raise ValueError('Invalid target directory')
    destination=a.output or source.with_name(target_name)
    apply(Path(__file__).absolute().parent,source,destination)

if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError,TypeError) as e:
        print('OFFGRID update: '+str(e),file=sys.stderr);raise SystemExit(1)
