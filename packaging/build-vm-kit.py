#!/usr/bin/env python3
"""Assemble an Ubuntu Desktop installer without installing it."""
import argparse
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile

ROOT=Path(__file__).resolve().parents[1]


def load(name, path):
    spec=importlib.util.spec_from_file_location(name,path)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    return m


def source_archive(root, output):
    trees=('backend','frontend','linux','packaging')
    excluded={'target','node_modules','dist','__pycache__','gen','coverage'}
    files=[]
    for name in ('Cargo.toml','Cargo.lock','rust-toolchain.toml','README.md','LICENSE',
                 'LICENSE-APACHE-2.0','NOTICE','docs/vm-kit.md','qa/vm-kit-acceptance.md'):
        files.append(root/name)
    # These QA sources are referenced by Rust include_str! in the bundled examples.
    for name in ('qa/desktop-smoke.js','qa/removal-ui-smoke.js','qa/run-desktop-smoke.sh'):
        files.append(root/name)
    for tree in trees:
        for current,dirs,names in os.walk(root/tree,followlinks=False):
            dirs[:]=sorted(d for d in dirs if d not in excluded and not d.startswith('.'))
            for name in names:
                path=Path(current)/name
                if path.is_symlink() or name.startswith('.') or path.suffix in ('.log','.pyc','.tmp','.db','.sqlite','.pem','.key','.tsbuildinfo'):
                    continue
                files.append(path)
    with output.open('xb') as raw, gzip.GzipFile(fileobj=raw,mode='wb',mtime=0,filename='') as zipped, tarfile.open(fileobj=zipped,mode='w') as archive:
        for path in sorted(files):
            info=tarfile.TarInfo('offgrid-source/'+str(path.relative_to(root)))
            data=path.read_bytes();info.size=len(data);info.mode=0o755 if path.stat().st_mode & 0o111 else 0o644
            archive.addfile(info,io.BytesIO(data))


def license_archive(root, output):
    members=[]
    registry=root/'.tools/cargo/registry/src'
    if registry.is_dir():
        for index in registry.iterdir():
            if index.is_symlink() or not index.is_dir(): continue
            for package in index.iterdir():
                if package.is_symlink() or not package.is_dir(): continue
                for path in package.iterdir():
                    if path.is_file() and not path.is_symlink() and path.name.upper().startswith(('LICENSE','COPYING','NOTICE')) and path.stat().st_size<500000:
                        members.append(('rust/'+package.name+'/'+path.name,path))
    modules=root/'frontend/node_modules'
    for current,dirs,files in os.walk(modules,followlinks=False):
        dirs[:]=[d for d in dirs if not d.startswith('.')]
        for name in files:
            path=Path(current)/name
            if name.upper().startswith(('LICENSE','COPYING','NOTICE')) and path.is_file() and not path.is_symlink() and path.stat().st_size<500000:
                members.append(('javascript/'+str(path.relative_to(modules)),path))
    with output.open('xb') as raw,gzip.GzipFile(fileobj=raw,mode='wb',mtime=0,filename='') as zipped,tarfile.open(fileobj=zipped,mode='w') as archive:
        for name,path in sorted(members):
            data=path.read_bytes();info=tarfile.TarInfo(name);info.size=len(data);info.mode=0o644
            archive.addfile(info,io.BytesIO(data))
    return len(members)


def build(destination, profiles_root=None):
    destination=Path(destination).absolute()
    if os.geteuid()==0 or destination.exists() or destination.is_symlink():
        raise ValueError('Build as regular user in a new review directory')
    profile_definitions=json.loads((ROOT/'packaging/vm-platforms.json').read_text())
    catalogs={}
    for release in profile_definitions if profiles_root is not None else ():
        base=Path(profiles_root)/release
        records=json.loads((base/'dependencies.json').read_text())
        proof=base/'index-verification.json'
        if not proof.is_file() or json.loads(proof.read_text()).get('packages_proved')!=len(records):
            raise ValueError('Missing authenticated dependency metadata for '+release)
        for record in records:
            path=base/'archives'/record['filename']
            if path.is_symlink() or not path.is_file() or path.stat().st_size!=record['size'] or hashlib.sha256(path.read_bytes()).hexdigest()!=record['sha256']:
                raise ValueError('Dependency not verified: '+release+'/'+record['filename'])
        catalogs[release]=records
    destination.mkdir(parents=True,mode=0o700)
    package_builder=load('vm_offgrid_package',ROOT/'packaging/build-protected-deb.py')
    notices = destination / 'APP-LICENSES.tar.gz'
    license_count = license_archive(ROOT, notices)
    package_plan=package_builder.build(destination/'package-review',os.getuid(),third_party_notices=notices)
    app=destination/'app';app.mkdir()
    shutil.copyfile(package_plan['package'],app/Path(package_plan['package']).name)
    shutil.rmtree(destination/'package-review')
    copies={
        'packaging/vm-bootstrap.py':'vm-bootstrap.py',
        'packaging/vm-install.sh':'install.sh',
        'packaging/vm-platforms.json':'vm-platforms.json',
        'packaging/vm-enable-observer.sh':'enable-observer.sh',
        'target/debug/offgrid-initial-state':'tools/offgrid-initial-state',
        'linux/foreground/install-extension.sh':'foreground/install-extension.sh',
        'linux/foreground/extension/metadata.json':'foreground/extension/metadata.json',
        'linux/foreground/extension/extension.js':'foreground/extension/extension.js',
        'linux/foreground/extension-modern/extension.js':'foreground/extension-modern/extension.js',
        'linux/foreground/extension-modern/metadata.json':'foreground/extension-modern/metadata.json',
        '.tools/adult-list/adult-domains.txt':'data/adult-domains.txt',
        '.tools/adult-list/LICENSE':'data/LICENSE',
        '.tools/adult-list/source.json':'data/source.json',
        'LICENSE':'LICENSE',
        'LICENSE-APACHE-2.0':'LICENSE-APACHE-2.0',
        'NOTICE':'NOTICE',
        'docs/vm-kit.md':'README.md',
        'qa/vm-kit-acceptance.md':'ACCEPTANCE.md',
    }
    for source,target in copies.items():
        incoming=ROOT/source
        if incoming.is_symlink() or not incoming.is_file(): raise ValueError('Missing regular artifact: '+source)
        output=destination/target;output.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(incoming,output)
        output.chmod(0o755 if target.endswith('.sh') or target=='tools/offgrid-initial-state' else 0o644)
    guide = load('vm_guide', ROOT / 'packaging/render-vm-guide.py')
    (destination / 'README.html').write_text(
        guide.render((destination / 'README.md').read_text()), encoding='utf-8'
    )
    subprocess.run(['/usr/bin/strip','--strip-debug',str(destination/'tools/offgrid-initial-state')],check=True)
    # Old entry point remains usable, but all instructions and prompts are English.
    shutil.copyfile(destination/'install.sh',destination/'installa.sh')
    (destination/'installa.sh').chmod(0o755)
    platforms = dict(profile_definitions)
    for release,records in catalogs.items():
        base=Path(profiles_root)/release
        repo=destination/'repo'/release;repo.mkdir(parents=True)
        for record in records:
            shutil.copyfile(base/'archives'/record['filename'],repo/record['filename'])
        result=subprocess.run(['/usr/bin/dpkg-scanpackages','--multiversion','.','/dev/null'],cwd=repo,capture_output=True,check=True)
        paragraphs=[]
        for paragraph in result.stdout.decode().strip().split('\n\n'):
            filename=next(line.split(': ',1)[1] for line in paragraph.splitlines() if line.startswith('Filename: '))
            sha512=hashlib.sha512((repo/filename).read_bytes()).hexdigest()
            paragraphs.append(paragraph+'\nSHA512: '+sha512)
        index=('\n\n'.join(paragraphs)+'\n').encode()
        (repo/'Packages').write_bytes(index)
        with (repo/'Packages.gz').open('wb') as raw,gzip.GzipFile(fileobj=raw,mode='wb',mtime=0,filename='') as zipped:zipped.write(index)
        provenance=destination/'origin'/release;provenance.mkdir(parents=True)
        shutil.copyfile(base/'index-verification.json',provenance/'index-verification.json')
        for incoming in (base/'lists').glob('*_InRelease'):shutil.copyfile(incoming,provenance/incoming.name)
        (provenance/'dependencies.json').write_text(json.dumps(records,indent=2)+'\n')
        platforms[release]=dict(profile_definitions[release],repo='repo/'+release,dependencies=[r['package'] for r in records])
    source_archive(ROOT,destination/'APP-SOURCE.tar.gz')
    hashes={str(p.relative_to(destination)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(destination.rglob('*')) if p.is_file()}
    online = profiles_root is None
    manifest=dict(format_version=3 if online else 2,
                  target='ubuntu-desktop-amd64' if online else 'ubuntu-multi-amd64',app_name='OFFGRID',
                  app_package='app/'+Path(package_plan['package']).name,
                  platforms=platforms,installer_language='en',sha256=hashes,
                  host_installation_performed=False,vm_installation_tested=False,
                  runtime_resolved_with_empty_dpkg_status=not online,
                  timer_preconfigured=False,protection_default='off',activation_location='Settings',dependency_policy='preserve_installed',personal_state_included=False,
                  bundled_build_cache_license_notices=license_count)
    (destination/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    hashes['manifest.json']=hashlib.sha256((destination/'manifest.json').read_bytes()).hexdigest()
    (destination/'SHA256SUMS').write_text(''.join(h+'  '+p+'\n' for p,h in sorted(hashes.items())))
    archive_path=destination.with_name(destination.name+'.tar.gz')
    if archive_path.exists(): raise ValueError('Archive already exists')
    with archive_path.open('xb') as raw,gzip.GzipFile(fileobj=raw,mode='wb',mtime=0,filename='') as zipped,tarfile.open(fileobj=zipped,mode='w') as archive:
        for path in sorted(destination.rglob('*')):
            if not path.is_file(): continue
            info=tarfile.TarInfo(destination.name+'/'+str(path.relative_to(destination)))
            info.size=path.stat().st_size;info.mode=0o755 if path.stat().st_mode & 0o111 else 0o644
            with path.open('rb') as stream: archive.addfile(info,stream)
    checksum=hashlib.sha256(archive_path.read_bytes()).hexdigest()
    archive_path.with_name(archive_path.name+'.sha256').write_text(checksum+'  '+archive_path.name+'\n')
    return dict(archive=str(archive_path),sha256=checksum,bytes=archive_path.stat().st_size,packages={release:len(records) for release,records in catalogs.items()})

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('destination',type=Path)
    profile = p.add_mutually_exclusive_group(required=True)
    profile.add_argument('--profiles-root',type=Path,help='bundle verified offline Ubuntu dependencies')
    profile.add_argument('--online',action='store_true',help='fetch dependencies from Ubuntu during setup')
    a=p.parse_args()
    print(json.dumps(build(a.destination,a.profiles_root),indent=2))
