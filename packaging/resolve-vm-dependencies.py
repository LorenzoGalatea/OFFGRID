#!/usr/bin/python3
"""Resolve release-specific packages in isolated APT databases; never install."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import shlex
import subprocess
import sys
from urllib.parse import unquote,urlsplit


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('release');parser.add_argument('destination',type=Path)
    args=parser.parse_args()
    profiles=json.loads(Path(__file__).with_name('vm-platforms.json').read_text())
    profile=profiles[args.release];base=args.destination.absolute();base.mkdir(parents=True,exist_ok=True)
    for name in ('lists/partial','cache/partial','log'):(base/name).mkdir(parents=True,exist_ok=True)
    (base/'status').write_text('')
    suite=profile['codename']
    sources=['deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://archive.ubuntu.com/ubuntu '+s+' main universe restricted multiverse' for s in (suite,suite+'-updates',suite+'-security')]
    (base/'sources.list').write_text('\n'.join(sources)+'\n')
    config=base/'apt.conf'
    config.write_text('Dir::Etc::parts "-";\nDir::Etc::main "-";\nDir::Etc::sourcelist "'+str(base/'sources.list')+'";\nDir::Etc::sourceparts "-";\nDir::State::lists "'+str(base/'lists')+'";\nDir::State::status "'+str(base/'status')+'";\nDir::Cache::archives "'+str(base/'cache')+'";\nDir::Cache::pkgcache "'+str(base/'pkgcache.bin')+'";\nDir::Cache::srcpkgcache "'+str(base/'srcpkgcache.bin')+'";\nDir::Log "'+str(base/'log')+'";\nAPT::Architecture "amd64";\nAPT::Architectures { "amd64"; };\nAPT::Sandbox::User "'+pwd.getpwuid(os.getuid()).pw_name+'";\nAcquire::Languages "none";\nAcquire::GzipIndexes "false";\nAcquire::Retries "2";\nDebug::NoLocking "true";\n')
    env=dict(os.environ,APT_CONFIG=str(config),LANG='C.UTF-8',LC_ALL='C.UTF-8')
    commands=[['/usr/bin/apt-get','update'],['/usr/bin/apt-get','--no-install-recommends','--print-uris','--yes','--download-only','install',*profile['runtime']]]
    for i,command in enumerate(commands):
        result=subprocess.run(command,env=env,capture_output=True,text=True,timeout=900)
        (base/('update.log' if i==0 else 'uris.txt')).write_text(result.stdout+'\n'+result.stderr)
        if result.returncode:raise SystemExit(result.stdout[-1500:]+'\n'+result.stderr)
    # A fresh process prevents global python-apt configuration from leaking
    # across distributions. APT authenticated the downloaded index chain.
    code=r'''
import apt,hashlib,json,shlex,sys
from pathlib import Path
from urllib.parse import unquote,urlsplit
base=Path(sys.argv[1]);cache=apt.Cache()
lookup={v.record.get('Filename'):(p.name,v.version,v.record.get('SHA256'),v.record.get('SHA512'),v.record.get('Source',p.name)) for p in cache for v in p.versions if v.architecture in ('amd64','all')}
records=[]
for line in (base/'uris.txt').read_text().splitlines():
    if not line.startswith(("'http",'https://','http://')):continue
    uri,name,size=shlex.split(line)[:3]
    rel=unquote(urlsplit(uri).path.split('/ubuntu/',1)[1])
    package,version,sha,sha512,source=lookup[rel]
    assert (sha and len(sha)==64) or (sha512 and len(sha512)==128)
    record=dict(package=package,version=version,filename=name,size=int(size),source=source,url=uri,hash_algorithm='sha256' if sha else 'sha512',archive_hash_from_verified_ubuntu_index=True)
    if sha:record['sha256']=sha
    if sha512:record['sha512']=sha512
    records.append(record)
assert records
(base/'dependencies.json').write_text(json.dumps(records,indent=2)+'\n')
print(len(records),'packages;',round(sum(r['size'] for r in records)/1024**2,1),'MiB')
'''
    result=subprocess.run(['/usr/bin/python3','-c',code,str(base)],env=env,capture_output=True,text=True,timeout=120)
    if result.returncode:raise SystemExit(result.stderr)
    records=json.loads((base/'dependencies.json').read_text())
    releases=[]
    for release in (base/'lists').glob('*_InRelease'):
        subprocess.run(['/usr/bin/gpgv','--keyring','/usr/share/keyrings/ubuntu-archive-keyring.gpg',str(release)],check=True,capture_output=True)
        releases.append(dict(file=release.name,sha256=hashlib.sha256(release.read_bytes()).hexdigest()))
    (base/'index-verification.json').write_text(json.dumps(dict(release=args.release,packages_proved=len(records),apt_authenticated_indices=True,releases=releases),indent=2)+'\n')
    print(args.release+': '+result.stdout.strip(),flush=True)

if __name__=='__main__':main()
