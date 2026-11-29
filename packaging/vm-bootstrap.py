#!/usr/bin/python3 -I
"""First installation on supported Ubuntu Desktop amd64 systems.

Never invoked during build/tests. Filesystem helpers accept isolated test roots;
production CLI has no alternate system root or caller-selected system paths.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import stat
import subprocess
import sys

PROFILES = json.loads(Path(__file__).with_name('vm-platforms.json').read_text())
RUNTIME = PROFILES['22.04']['runtime']  # Compatibility for old callers; install selects per-release.
STAGE = '/var/lib/offgrid-vm-kit'


def encode(value):
    return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()


def platform_check(os_release, arch, shell_version):
    release=os_release.get('VERSION_ID')
    if os_release.get('ID')!='ubuntu' or release not in PROFILES or arch!='amd64':
        raise ValueError('This kit supports Ubuntu Desktop 22.04, 24.04, 26.04 and 26.10 on Intel/AMD 64-bit. Detected: '+str(release)+' '+str(arch))
    import re
    match=re.search(r'GNOME Shell (\d+)(?:[.\s]|$)',shell_version)
    expected=PROFILES[release]['gnome_major']
    if not match or int(match.group(1))!=expected:
        raise ValueError(f'Ubuntu {release} needs its included GNOME {expected} adapter; detected: {shell_version}')
    return release


def detect_platform():
    import shlex
    release=dict(line.split('=',1) for line in Path('/etc/os-release').read_text().splitlines() if '=' in line)
    release={k:shlex.split(v)[0] for k,v in release.items()}
    arch = run(['/usr/bin/dpkg', '--print-architecture'], capture=True).strip()
    shell_version = run(['/usr/bin/gnome-shell', '--version'], capture=True).strip()
    detected = platform_check(release, arch, shell_version)
    run(['/usr/bin/systemctl', 'show', '--property=Version', '--value'], capture=True)
    return detected


def select_profile(manifest, release):
    if manifest.get('format_version')==1:
        if release!='22.04':raise ValueError('This is the old Ubuntu 22.04-only archive. Extract the new multi-release kit in a different folder.')
        return dict(PROFILES[release],repo='repo',dependencies=manifest['dependencies'])
    profile=manifest.get('platforms',{}).get(release)
    repo = None if manifest.get('format_version') == 3 else 'repo/' + release
    if not profile or profile.get('codename')!=PROFILES[release]['codename'] or profile.get('runtime')!=PROFILES[release]['runtime'] or profile.get('repo')!=repo:
        raise ValueError('No matching, verified dependency profile for Ubuntu '+release)
    return profile


class Paths:
    def __init__(self, root=Path('/'), owner=0):
        self.root,self.owner=Path(root),owner
    def path(self, absolute):
        relative=Path(absolute)
        if not relative.is_absolute() or '..' in relative.parts:
            raise ValueError('Invalid internal installation path')
        return self.root / str(relative).lstrip('/')
    def directory(self, absolute, mode=0o755):
        path=self.path(absolute)
        relative=path.relative_to(self.root)
        current=self.root
        for part in relative.parts:
            current=current/part
            try: current.mkdir(mode=mode if current==path else 0o755)
            except FileExistsError: pass
            info=current.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid!=self.owner or info.st_mode & 0o022:
                raise ValueError('Unsafe installation directory: '+str(current))
        path.chmod(mode)
    def create(self, absolute, data, mode=0o600):
        path=self.path(absolute)
        self.directory(str(Path(absolute).parent),0o700 if absolute.startswith('/var/lib/offgrid/session/') else 0o755)
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
        with os.fdopen(fd,'wb') as stream:
            os.fchmod(stream.fileno(),mode)
            stream.write(data);stream.flush();os.fsync(stream.fileno())
        fd=os.open(path.parent,os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)


def initialize(paths, uid, home, state, adult_files):
    if type(uid) is not int or uid<=0 or not Path(home).is_absolute():
        raise ValueError('Invalid desktop identity')
    # This operation is first installation only, never a reset or migration.
    for absolute in ('/etc/offgrid','/var/lib/offgrid','/usr/libexec/offgrid'):
        if paths.path(absolute).exists() or paths.path(absolute).is_symlink():
            raise ValueError('OFFGRID already exists. Existing data and timers will not be overwritten. '+absolute)
    if state.get('schema_version')!=1 or state.get('password_vault') is not None or state.get('password_keyring_id') is not None or state.get('pending') or state.get('usage_seconds') or state['policy']['app_limits'] or any(state['policy'][key]['enabled'] for key in ('evening','web','workstation','password_handler')):
        raise ValueError('Initial state must be fresh and contain no active locks or personal data')
    paths.directory('/var/lib/offgrid',0o755)
    paths.directory('/var/lib/offgrid/session',0o700)
    paths.create('/etc/offgrid/session.json',encode(dict(desktop_uid=uid,desktop_home=home)))
    paths.create('/var/lib/offgrid/session/state.json',encode(state))
    status=dict(schema_version=1,manager='offgrid-web-v1',web_policy=state['policy']['web'],active=False,
                local_proxy=False,proxy_mode_requested=True,safe_search=False,
                managed_files={},original_policy_files={},hosts_section_sha256=None,hosts_separator_added=False)
    paths.create('/var/lib/offgrid/web-status.json',encode(status),0o644)
    mapping={'adult-domains.txt':'adult-domains.txt','LICENSE':'adult-domains.LICENSE','source.json':'adult-domains.source.json'}
    for source,target in mapping.items():
        paths.create('/usr/local/share/offgrid/'+target,adult_files[source],0o644)


def verify_bundle(bundle):
    manifest=json.loads((bundle/'manifest.json').read_text())
    if (manifest.get('format_version'),manifest.get('target')) not in (
        (1, 'ubuntu-22.04-amd64'), (2, 'ubuntu-multi-amd64'), (3, 'ubuntu-desktop-amd64')
    ):
        raise ValueError('Invalid OFFGRID installer manifest')
    package = Path(manifest['app_package'])
    if package.parent != Path('app') or package.suffix != '.deb' or manifest['app_package'] not in manifest['sha256']:
        raise ValueError('The installer manifest must list the OFFGRID package and its checksum')
    for relative,expected in manifest['sha256'].items():
        path=bundle/relative
        if Path(relative).is_absolute() or '..' in Path(relative).parts or path.resolve()!=path.absolute() or not path.is_file():
            raise ValueError('Unsafe bundle member: '+relative)
        if hashlib.sha256(path.read_bytes()).hexdigest()!=expected:
            raise ValueError('Modified or corrupted bundle: '+relative)
    return manifest


def run(args, *, capture=False, stdin=None, env=None):
    result=subprocess.run(args,capture_output=capture,text=True,timeout=1800,stdin=stdin,env=env)
    if result.returncode: raise ValueError('Operation failed: '+args[0]+(' '+result.stderr.strip() if capture else ''))
    return result.stdout if capture else ''


def apt_args(stage):
    return ['/usr/bin/apt-get','-o','Dir::Etc::sourcelist='+str(stage/'sources.list'),
            '-o','Dir::Etc::sourceparts=-','-o','Dir::State::lists='+str(stage/'lists'),
            '-o','Dir::Cache::archives='+str(stage/'cache'),'-o','APT::Sandbox::User=root',
            '-o','Acquire::Languages=none','-o','Acquire::Retries=0']


def installed_versions(raw):
    import re
    result={}
    for line in raw.splitlines():
        fields=line.split('\t')
        if len(fields)!=3 or fields[2]!='install ok installed' and not fields[2].endswith(' ok installed'):continue
        name,version,_=fields
        if not re.fullmatch(r'[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?',name) or not re.fullmatch(r'[A-Za-z0-9.+:~_-]+',version):
            raise ValueError('Invalid installed package metadata')
        result[name]=version
    return result


def missing_runtime(runtime, installed):
    names={name.split(':',1)[0] for name in installed}
    return [name for name in runtime if name not in names]


def preservation_preferences(installed):
    # Specific pins are first-match: retain each installed version and prohibit
    # alternative versions. These preferences exist only in the kit's APT scope.
    return ''.join(f'Package: {name}\nPin: version {version}\nPin-Priority: 1000\n\nPackage: {name}\nPin: version *\nPin-Priority: -1\n\n' for name,version in sorted(installed.items()))


def validate_dependency_plan(output, installed):
    changes=[]
    known={name.split(':',1)[0] for name in installed}
    for line in output.splitlines():
        if line.startswith('Remv '):raise ValueError('Dependency plan would remove installed packages; refused')
        if line.startswith('Inst '):
            name=line.split()[1]
            if name in installed or name.split(':',1)[0] in known:
                raise ValueError('Dependency plan would change an installed package: '+name)
            changes.append(name)
    return changes


def ubuntu_sources(codename):
    suites = (codename, codename + '-updates', codename + '-security')
    return ''.join(
        'deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] '
        'https://archive.ubuntu.com/ubuntu ' + suite + ' main universe restricted multiverse\n'
        for suite in suites
    )


def install_dependencies(stage, profile, package):
    raw=run(['/usr/bin/dpkg-query','-W','-f=${binary:Package}\t${Version}\t${Status}\n'],capture=True)
    installed=installed_versions(raw)
    targets=missing_runtime(profile['runtime'],installed)
    (stage/'preserve-installed.pref').write_text(preservation_preferences(installed))
    (stage/'empty-parts').mkdir(exist_ok=True)
    # The kit has its own package lists. Do not run host APT post-hooks such
    # as update-notifier and needrestart. Pre-install hooks and dpkg triggers
    # still run, and this configuration is loaded only by the bootstrap.
    config = stage/'installer-apt.conf'
    config.write_text('#clear APT::Update::Post-Invoke;\n'
                      '#clear APT::Update::Post-Invoke-Success;\n'
                      '#clear DPkg::Post-Invoke;\n')
    command=apt_args(stage)+['-c',str(config),'-o','Dir::Etc::preferences='+str(stage/'preserve-installed.pref'),'-o','Dir::Etc::preferencesparts='+str(stage/'empty-parts')]
    repo = profile.get('repo')
    local = 'deb [trusted=yes] file:' + str(stage / repo) + ' ./\n' if repo else ''
    sources = stage / 'sources.list'
    sources.write_text(local or ubuntu_sources(profile['codename']))
    run([*command,'update'])
    transaction=['--no-upgrade','--no-install-recommends','--no-remove','install',*targets,str(package)]
    def simulate():
        result=subprocess.run([*command,'--simulate',*transaction],capture_output=True,text=True,timeout=120)
        (stage/'dependency-plan.log').write_text(result.stdout+'\n'+result.stderr)
        return result
    result=simulate()
    if result.returncode and local:
        print(result.stdout+result.stderr)
        print('The local snapshot cannot supply matching missing dependencies without changing installed packages.')
        answer=input('Fetch matching packages from official Ubuntu repositories while keeping installed versions? [y/N]: ').strip().lower()
        if answer not in ('y','yes'):raise ValueError('Dependency installation cancelled; installed packages were not changed')
        sources.write_text(local + ubuntu_sources(profile['codename']))
        run([*command,'update'])
        result=simulate()
    if result.returncode:
        raise ValueError('No dependency plan preserves the installed packages. See dependency-plan.log')
    changes=[name for name in validate_dependency_plan(result.stdout,installed) if name!='offgrid']
    print('Dependency plan: '+str(len(changes))+' new packages; installed package versions are preserved.')
    if changes:
        run([*command,'--yes','-o','Dpkg::Use-Pty=0','-o','Dpkg::Options::=--force-confold',
             '--no-upgrade','--no-install-recommends','--no-remove','install',*changes],
            stdin=subprocess.DEVNULL,env={**os.environ,'DEBIAN_FRONTEND':'noninteractive'})
    print('Dependencies ready. Preparing the OFFGRID installation.')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--install',action='store_true')
    parser.add_argument('--preflight',action='store_true')
    parser.add_argument('--uid',type=int)
    parser.add_argument('--accept-install',action='store_true')
    args=parser.parse_args()
    bundle=Path(__file__).resolve().parent
    manifest=verify_bundle(bundle)
    if not args.install and not args.preflight:
        print(json.dumps(dict(target=manifest['target'],supported_releases=list(manifest.get('platforms',{'22.04':{}})),
                              requires_sudo=True,requires_vm=False,requires_internet=manifest['format_version']==3,
                              protection_default="off",timer_chosen_in_settings=True,
                              actions=['install only the detected release dependency profile','initialize new empty OFFGRID state',
                                       'install OFFGRID and five protected systemd units','add the desktop launcher']),indent=2))
        return
    release=detect_platform()
    profile=select_profile(manifest,release)
    if args.preflight and not args.install:
        print(f"Detected Ubuntu {release} ({profile['codename']}), amd64, GNOME {profile['gnome_major']}.")
        if profile.get('repo'):
            print(f"Using {len(profile['dependencies'])} local runtime packages for this release.")
        else:
            print('Missing dependencies will come from signed Ubuntu repositories for this release.')
        return
    if os.geteuid()!=0 or not args.accept_install:
        raise ValueError('Administrator access and explicit installation consent are required')
    account=pwd.getpwuid(args.uid or 0)
    if account.pw_uid==0 or (os.environ.get('SUDO_UID') and int(os.environ['SUDO_UID'])!=account.pw_uid):
        raise ValueError('Install for the desktop user who invoked sudo')
    paths=Paths()
    for absolute in ('/etc/offgrid','/var/lib/offgrid','/usr/libexec/offgrid','/usr/local/libexec/offgrid-web-proxy','/usr/local/libexec/offgrid-web-protection','/usr/local/share/offgrid','/usr/share/applications/offgrid.desktop'):
        if paths.path(absolute).exists() or paths.path(absolute).is_symlink():
            raise ValueError(
                'Existing OFFGRID data or files found at '+absolute+
                '. This is the first-install script. For an existing OFFGRID deployment, '
                'use the updated OFFGRID .deb from the app directory (version 0.1.0+protection7.1 or later). '
                'An unfinished removal still requires recovery.'
            )
    if '# BEGIN OFFGRID WEB PROTECTION' in Path('/etc/hosts').read_text():
        raise ValueError('An OFFGRID section already exists in hosts. Review recovery first.')
    import fcntl
    lock=os.open('/run/offgrid-vm-installer.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    info=os.fstat(lock)
    if info.st_uid!=0 or not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_mode & 0o077:
        raise ValueError('Unsafe installer lock')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    stage=Path(STAGE)
    if stage.exists():
        info=stage.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode & 0o077:
            raise ValueError('Unsafe existing staging directory')
        if (stage/'manifest.json').read_bytes()!=(bundle/'manifest.json').read_bytes():
            if (stage/'installation.json').exists():
                raise ValueError('Previous application installation needs recovery; existing state is preserved')
            previous=stage.with_name(stage.name+'-previous-'+os.urandom(8).hex())
            stage.rename(previous)
            print('Preserved the previous failed dependency staging at '+str(previous))
    if not stage.exists():
        stage.mkdir(mode=0o700)
        for relative in [*manifest['sha256'],'manifest.json']:
            source=bundle/relative;target=stage/relative
            target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(source,target)
            target.chmod(0o755 if relative in ('tools/offgrid-initial-state',) else 0o644)
    verify_bundle(stage)
    for name in ('lists/partial','cache/partial'):
        (stage/name).mkdir(parents=True,exist_ok=True)
    install_dependencies(stage,profile,stage/manifest['app_package'])
    zone=Path('/etc/timezone').read_text().strip() if Path('/etc/timezone').is_file() else 'Etc/UTC'
    state=json.loads(run([str(stage/'tools/offgrid-initial-state'),'--timezone',zone],capture=True))
    adult={name:(stage/'data'/name).read_bytes() for name in ('adult-domains.txt','LICENSE','source.json')}
    initialize(paths,account.pw_uid,account.pw_dir,state,adult)
    (stage/'installation.json').write_bytes(encode(dict(phase='state_initialized',uid=account.pw_uid,protection_enabled=False)))
    run(['/usr/bin/dpkg','--install',str(stage/manifest['app_package'])])
    for unit in ('session-perimissions.service','offgrid-lifecycle.service','offgrid-web-proxy.socket','offgrid-web-proxy.service','offgrid-locks.target'):
        run(['/usr/bin/systemctl','is-active','--quiet',unit])
    (stage/'installation.json').write_bytes(encode(dict(phase='installed',uid=account.pw_uid,protection_enabled=False)))
    print('Installation completed. Open OFFGRID from the applications menu.')


if __name__=='__main__':
    try: main()
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as error:
        print('OFFGRID: '+str(error)+'\nKeep installation.log. Do not delete state to retry. See the recovery guide.',file=sys.stderr)
        raise SystemExit(1)
