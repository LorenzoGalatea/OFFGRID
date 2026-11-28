#!/usr/bin/python3 -I
"""Review/explicitly install OFFGRID's managed browser proxy. No VPN/DNS/firewall edits."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('offgrid_vpn_install_web',ROOT/'packaging/web-protection.py')
web=importlib.util.module_from_spec(spec);sys.modules[spec.name]=web;spec.loader.exec_module(web)
MANIFEST='/var/lib/offgrid/proxy-installation.json'
UNITS=('offgrid-web-proxy.socket','offgrid-web-proxy.service')
SOURCES={
 '/usr/local/libexec/offgrid-web-protection':('packaging/web-protection.py',0o755),
 '/usr/local/libexec/offgrid-web-proxy':('packaging/web-proxy.py',0o755),
 '/usr/local/lib/offgrid/web_filter.py':('linux/web_filter/filter.py',0o644),
 '/etc/systemd/system/offgrid-web-proxy.socket':('packaging/systemd/offgrid-web-proxy.socket',0o644),
 '/etc/systemd/system/offgrid-web-proxy.service':('packaging/systemd/offgrid-web-proxy.service',0o644),
 '/usr/local/share/offgrid/adult-domains.txt':('.tools/adult-list/adult-domains.txt',0o644),
 '/usr/local/share/offgrid/adult-domains.LICENSE':('.tools/adult-list/LICENSE',0o644),
 '/usr/local/share/offgrid/adult-domains.source.json':('.tools/adult-list/source.json',0o644),
}
EXISTING_OFFGRID=frozenset(('/usr/local/libexec/offgrid-web-protection','/usr/local/share/offgrid/adult-domains.txt','/usr/local/share/offgrid/adult-domains.LICENSE','/usr/local/share/offgrid/adult-domains.source.json'))

def source_files(root=ROOT):
    result={}
    for target,(relative,mode) in SOURCES.items():
        path=root/relative
        if path.is_symlink() or not path.is_file():raise web.PolicyError('Missing regular source file: '+relative)
        data=path.read_bytes()
        if len(data)>web.MAX_ADULT_BYTES:raise web.PolicyError('Source artifact too large')
        result[target]=(data,mode)
    source=json.loads(result['/usr/local/share/offgrid/adult-domains.source.json'][0])
    adult=result[web.ADULT_PATH][0]
    license_data=result['/usr/local/share/offgrid/adult-domains.LICENSE'][0]
    if source.get('license')!='GPL-3.0' or (source.get('license_sha256') and hashlib.sha256(license_data).hexdigest()!=source['license_sha256']):raise web.PolicyError('Adult list license differs')
    if hashlib.sha256(adult).hexdigest()!=source.get('normalized_sha256'):raise web.PolicyError('Adult list source hash differs')
    names=[web.normalize_domain(line) for line in adult.decode().splitlines() if line.strip() and not line.startswith('#')]
    if not names or len(names)>web.MAX_ADULT_DOMAINS or len(set(names))!=source.get('domains'):raise web.PolicyError('Invalid adult list generation')
    return result

def plan(policy,paths=web.SystemPaths(),root=ROOT):
    normalized=web.validate_policy(policy);sources=source_files(root)
    base=web.plan_policy(normalized,paths,local_proxy=True)
    return dict(schema_version=1,requires_admin=True,policy_unchanged=normalized,
        web_currently_enabled=normalized['enabled'],domain_count=json.loads(sources['/usr/local/share/offgrid/adult-domains.source.json'][0])['domains'],
        files=[dict(path=p,default_mode=oct(mode),sha256=hashlib.sha256(data).hexdigest()) for p,(data,mode) in sources.items()],
        manifest=MANIFEST,units=list(UNITS),listener='127.0.0.1:38181',browser_operations=base['operations'],
        browsers=base['detected_browsers'],warnings=base['warnings'],
        network_changes='No VPN routing, DNS-server, firewall or TLS-certificate changes. Existing OFFGRID hosts section remains managed. Mandatory browser proxy when web protection is enabled; existing file metadata is preserved.',
        rollback='Root-only backup of components, hosts, browser policies and web status; rollback on installation failure. Browser restart may be required.')

def systemctl(*args):
    return subprocess.run(['/usr/bin/systemctl',*args],capture_output=True,text=True)

def install(policy,paths=web.SystemPaths(),root=ROOT,*,runner=systemctl,health=web.verify_proxy_ready,resolver=web.resolve_safesearch):
    normalized=web.validate_policy(policy);sources=source_files(root)
    directory=paths.path('/var/lib/offgrid');web._mkdir(paths,directory)
    lock_path=directory/'proxy-install.lock'
    import fcntl,stat
    fd=os.open(lock_path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    web_fd=None
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=paths.owner_uid or info.st_mode&0o077 or info.st_nlink!=1:raise web.PolicyError('Unsafe proxy installation lock')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        web_fd=os.open(directory/'web-protection.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
        info=os.fstat(web_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=paths.owner_uid or info.st_mode&0o077 or info.st_nlink!=1:raise web.PolicyError('Unsafe shared web lock')
        fcntl.flock(web_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        old_manifest=web._read(paths,paths.path(MANIFEST),max_size=65536)
        hashes={}
        if old_manifest:
            data=json.loads(old_manifest.data)
            if data.get('manager')!='offgrid-proxy-install-v1' or not isinstance(data.get('files'),dict):raise web.PolicyError('Invalid proxy install manifest')
            hashes=data['files']
            if not set(hashes).issubset(SOURCES):raise web.PolicyError('Unexpected proxy manifest paths')
        component_snapshots={p:web._read(paths,paths.path(p)) for p in sources}
        for path,snapshot in component_snapshots.items():
            if snapshot is not None and path not in EXISTING_OFFGRID and (path not in hashes or hashlib.sha256(snapshot.data).hexdigest()!=hashes[path]):raise web.PolicyError('Collision with an unowned or modified component: '+path)
        previous_status=web._load_status(paths)
        policy_targets=set(web.installed_browsers(paths).values())|set(previous_status.get('managed_files',{}) if previous_status else {})|{'/etc/hosts',web.STATUS_PATH,MANIFEST}
        before={**component_snapshots,**{p:web._read(paths,paths.path(p)) for p in policy_targets}}
        for path in ['/usr/local/libexec/offgrid-web-protection','/usr/local/libexec/offgrid-web-proxy','/usr/local/lib/offgrid/web_filter.py',web.ADULT_PATH,web.STATUS_PATH]:
            snapshot=before.get(path)
            if snapshot is not None and not snapshot.mode & 0o004:
                raise web.PolicyError('The non-secret proxy component/list/status must be readable by its unprivileged worker; existing private permissions were not changed: '+path)
        active={unit:runner('is-active','--quiet',unit).returncode==0 for unit in UNITS}
        enabled={unit:runner('is-enabled','--quiet',unit).returncode==0 for unit in UNITS}
        backup=directory/f'backups/proxy-install-{time.time_ns()}-{uuid.uuid4().hex}.json'
        web._write(paths,backup,(json.dumps({'manager':'offgrid-proxy-install-v1','files':{p:web._backup_record(s) for p,s in before.items()},'active':active,'enabled':enabled},sort_keys=True)+'\n').encode(),mode=0o600)
        changes_started=False;services_changed=False
        def require(*args):
            result=runner(*args)
            if result.returncode:raise web.PolicyError('Service operation failed: '+' '.join(args))
        try:
            changes_started=True
            for path,(data,mode) in sources.items():web._write(paths,paths.path(path),data,component_snapshots[path],mode=mode)
            services_changed=True
            require('daemon-reload');require('enable','--now','offgrid-web-proxy.socket')
            if active['offgrid-web-proxy.service']:require('restart','offgrid-web-proxy.service')
            if previous_status is None:
                # Bootstrap a disabled authoritative state before probing a fresh
                # socket-activated worker. Browser proxy policies come later.
                bootstrap=dict(normalized,enabled=False)
                web._apply_locked(bootstrap,paths,local_proxy=True,resolver=resolver)
            health()
            status=web._apply_locked(normalized,paths,local_proxy=True,resolver=resolver)
            record={'manager':'offgrid-proxy-install-v1','files':{p:hashlib.sha256(data).hexdigest() for p,(data,_) in sources.items()},'backup':str(backup.relative_to(paths.root)),'web_currently_enabled':normalized['enabled']}
            web._write(paths,paths.path(MANIFEST),(json.dumps(record,sort_keys=True,indent=2)+'\n').encode(),before[MANIFEST])
            return {'installed':True,'web_enabled':normalized['enabled'],'proxy_mode_requested':True,'backup':str(backup),'coverage':status['coverage'],'warnings':status['warnings']}
        except Exception as failure:
            problems=[]
            if changes_started:
                if services_changed:
                    for unit in UNITS:
                        try:
                            runner('stop',unit)
                            if not enabled[unit] and paths.path('/etc/systemd/system/'+unit).exists():require('disable',unit)
                        except Exception as e:problems.append(str(e))
                for path,snapshot in reversed(list(before.items())):
                    try:
                        target=paths.path(path)
                        if snapshot is None:
                            target.unlink(missing_ok=True)
                            if target.parent.is_dir():web._sync_directory(target.parent)
                        else:web._write(paths,target,snapshot.data,snapshot,restore_times=True)
                    except Exception as e:problems.append(path+': '+str(e))
                try:
                    require('daemon-reload')
                    for unit in UNITS:
                        if enabled[unit]:require('enable',unit)
                        if active[unit] and services_changed:require('start',unit)
                except Exception as e:problems.append(str(e))
            raise web.PolicyError(f'Proxy setup failed: {failure}. '+('Recovery requires inspection: '+str(problems) if problems else 'Previous files restored.')+f' Backup: {backup}') from failure
    finally:
        if web_fd is not None:os.close(web_fd)
        os.close(fd)

def main():
    parser=argparse.ArgumentParser(description='Review or explicitly install the OFFGRID VPN-compatible browser filter')
    flags=parser.add_mutually_exclusive_group(required=True);flags.add_argument('--plan',action='store_true');flags.add_argument('--apply',action='store_true')
    args=parser.parse_args()
    if args.apply and os.geteuid()!=0:raise web.PolicyError('--apply requires explicit administrator authorization')
    raw=sys.stdin.buffer.read(web.MAX_STDIN+1)
    if len(raw)>web.MAX_STDIN:raise web.PolicyError('Policy input too large')
    policy=json.loads(raw)
    print(json.dumps({'ok':True,'data':plan(policy) if args.plan else install(policy)},indent=2))
if __name__=='__main__':
    try:main()
    except (OSError,ValueError,TypeError) as error:
        print(json.dumps({'ok':False,'error':str(error)}));raise SystemExit(1)
