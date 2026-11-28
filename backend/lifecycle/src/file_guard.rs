//! Read-only mount controller, scoped by the executable to OFFGRID's install prefix.
use crate::storage::random_id;
use serde::{Deserialize, Serialize};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
pub const TARGET: &str = "/usr/libexec/offgrid";
pub const STATE_DIR: &str = "/var/lib/offgrid/file-guard";
fn error(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub id: u64,
    pub path: PathBuf,
    pub readonly: bool,
    pub flags: libc::c_ulong,
}
fn decode(value: &str) -> io::Result<String> {
    let mut out = String::new();
    let mut at = 0;
    while at < value.len() {
        let tail = &value[at..];
        if tail.starts_with('\\') {
            let replacement = match tail.get(..4) {
                Some("\\040") => ' ',
                Some("\\011") => '\t',
                Some("\\012") => '\n',
                Some("\\134") => '\\',
                _ => return Err(error("Invalid mountinfo escape")),
            };
            out.push(replacement);
            at += 4;
        } else {
            let c = tail
                .chars()
                .next()
                .ok_or_else(|| error("Invalid mount path"))?;
            out.push(c);
            at += c.len_utf8();
        }
    }
    Ok(out)
}
pub fn mounts(input: &str) -> io::Result<Vec<Mount>> {
    input
        .lines()
        .map(|line| {
            let fields: Vec<_> = line.split(' ').collect();
            if fields.len() < 10 || !fields.contains(&"-") {
                return Err(error("Invalid mountinfo record"));
            }
            let options: Vec<_> = fields[5].split(',').collect();
            let mut flags = 0;
            for (name, flag) in [
                ("nosuid", libc::MS_NOSUID),
                ("nodev", libc::MS_NODEV),
                ("noexec", libc::MS_NOEXEC),
                ("noatime", libc::MS_NOATIME),
                ("nodiratime", libc::MS_NODIRATIME),
                ("relatime", libc::MS_RELATIME),
            ] {
                if options.contains(&name) {
                    flags |= flag;
                }
            }
            Ok(Mount {
                id: fields[0].parse().map_err(error)?,
                path: PathBuf::from(decode(fields[4])?),
                readonly: options.contains(&"ro"),
                flags,
            })
        })
        .collect()
}
pub fn current_mounts() -> io::Result<Vec<Mount>> {
    mounts(&fs::read_to_string("/proc/self/mountinfo")?)
}
pub fn namespace() -> io::Result<u64> {
    Ok(fs::metadata("/proc/self/ns/mnt")?.ino())
}
pub fn system_namespace() -> io::Result<bool> {
    Ok(namespace()? == fs::metadata("/proc/1/ns/mnt")?.ino())
}
pub fn mount_namespace_owned_by_current_user_namespace() -> io::Result<bool> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let mount_ns = File::open("/proc/self/ns/mnt")?;
    let fd = unsafe { libc::ioctl(mount_ns.as_raw_fd(), 0xb701 as libc::c_ulong) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owner = unsafe { File::from_raw_fd(fd) };
    Ok(owner.metadata()?.ino() == fs::metadata("/proc/self/ns/user")?.ino())
}
pub fn boot() -> io::Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .into())
}
pub fn exact_mount(path: &Path) -> io::Result<Option<Mount>> {
    Ok(current_mounts()?
        .into_iter()
        .filter(|m| m.path == path)
        .max_by_key(|m| m.id))
}
pub fn validate_tree(path: &Path) -> io::Result<()> {
    if !path.is_absolute() {
        return Err(error("Absolute install prefix required"));
    }
    let mut current = PathBuf::from("/");
    for component in path.components() {
        match component {
            std::path::Component::RootDir => (),
            std::path::Component::Normal(part) => {
                current.push(part);
                let m = fs::symlink_metadata(&current)?;
                if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
                    return Err(error(
                        "OFFGRID path must contain only protected root-owned directories",
                    ));
                }
            }
            _ => return Err(error("Unsafe install path")),
        }
    }
    fn walk(path: &Path, count: &mut usize) -> io::Result<()> {
        *count += 1;
        if *count > 10000 {
            return Err(error("Install tree exceeds guard bound"));
        }
        for entry in fs::read_dir(path)? {
            *count += 1;
            if *count > 10000 {
                return Err(error("Install tree exceeds guard bound"));
            }
            let path = entry?.path();
            let m = fs::symlink_metadata(&path)?;
            if m.uid() != 0
                || m.mode() & 0o022 != 0
                || (!m.is_file() && !m.is_dir())
                || (m.is_file() && m.nlink() != 1)
            {
                return Err(error("Install tree contains unsafe/shared files"));
            }
            if m.is_dir() {
                walk(&path, count)?;
            }
        }
        Ok(())
    }
    walk(path, &mut 0)
}
pub fn protect(path: &Path) -> io::Result<Mount> {
    let before = current_mounts()?;
    if before
        .iter()
        .any(|m| m.path == path || m.path.starts_with(path))
    {
        return Err(error(
            "Existing or nested mount: refusing to cover/unmount it",
        ));
    }
    let flags = before
        .iter()
        .filter(|m| path.starts_with(&m.path))
        .max_by_key(|m| m.path.components().count())
        .map(|m| m.flags)
        .ok_or_else(|| error("Mount ancestor unavailable"))?;
    let target = CString::new(path.as_os_str().as_encoded_bytes()).map_err(error)?;
    if unsafe {
        libc::mount(
            target.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if unsafe {
        libc::mount(
            std::ptr::null(),
            target.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | flags,
            std::ptr::null(),
        )
    } != 0
    {
        let failed = io::Error::last_os_error();
        unsafe { libc::umount2(target.as_ptr(), 0) };
        return Err(failed);
    }
    let mount = exact_mount(path)?.ok_or_else(|| error("Mount verification failed"))?;
    if !mount.readonly {
        return Err(error("Read-only mount not established"));
    }
    Ok(mount)
}
pub fn release(path: &Path, expected_id: u64) -> io::Result<()> {
    let current = exact_mount(path)?.ok_or_else(|| error("Guard mount is absent"))?;
    if current.id != expected_id || !current.readonly {
        return Err(error("Guard mount identity changed; refusing unmount"));
    }
    let target = CString::new(path.as_os_str().as_encoded_bytes()).map_err(error)?;
    if unsafe { libc::umount2(target.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub version: u8,
    pub target: String,
    pub boot_id: String,
    pub namespace: u64,
    pub mount_id: Option<u64>,
    pub installation_id: String,
}
impl Record {
    pub fn verify(&self) -> io::Result<Mount> {
        if self.version != 1
            || self.target != TARGET
            || self.boot_id != boot()?
            || self.namespace != namespace()?
            || !offgrid_core::lifecycle::valid_id(&self.installation_id)
        {
            return Err(error("Guard record does not match this system"));
        }
        let mount =
            exact_mount(Path::new(TARGET))?.ok_or_else(|| error("Recorded mount is missing"))?;
        if Some(mount.id) != self.mount_id || !mount.readonly {
            return Err(error("Recorded mount identity/flags differ"));
        }
        Ok(mount)
    }
}
pub fn prepare_state_dir() -> io::Result<()> {
    for (path, mode) in [("/var/lib/offgrid", 0o755), (STATE_DIR, 0o700)] {
        match fs::create_dir(path) {
            Ok(()) => fs::set_permissions(path, fs::Permissions::from_mode(mode))?,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e),
        }
        let m = fs::symlink_metadata(path)?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o777 != mode {
            return Err(error("Unsafe file guard state directory"));
        }
    }
    Ok(())
}
pub fn save(record: &Record) -> io::Result<()> {
    let path = Path::new(STATE_DIR);
    let temporary = path.join(format!(".guard-{}", random_id()?));
    let result = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        serde_json::to_writer(&mut f, record).map_err(error)?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        fs::rename(&temporary, path.join("guard.json"))?;
        File::open(path)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}
pub fn load() -> io::Result<Record> {
    use std::io::Read;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(Path::new(STATE_DIR).join("guard.json"))?;
    let m = f.metadata()?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o077 != 0 || m.nlink() != 1 {
        return Err(error("Unsafe guard record"));
    }
    let mut bytes = vec![];
    f.take(4097).read_to_end(&mut bytes)?;
    if bytes.len() > 4096 {
        return Err(error("Oversized guard record"));
    }
    serde_json::from_slice(&bytes).map_err(error)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_mounts_and_readonly_flags() {
        let input="21 1 0:1 / / rw,relatime - ext4 /dev/test rw\n32 21 0:1 /usr/libexec/offgrid /usr/libexec/offgrid ro,nosuid - ext4 /dev/test rw\n";
        let result = mounts(input).unwrap();
        assert!(result[1].readonly);
        assert_eq!(result[1].path, Path::new(TARGET));
        assert_eq!(result[1].flags, libc::MS_NOSUID);
        assert!(!result[0].readonly);
    }
    #[test]
    fn parse_escaped_paths_and_refuse_malformed_records() {
        let result = mounts("1 0 0:1 / /tmp/a\\040b ro - tmpfs none rw").unwrap();
        assert_eq!(result[0].path, Path::new("/tmp/a b"));
        assert!(mounts("invalid").is_err());
        assert!(mounts("1 0 0:1 / /bad\\041 ro - tmpfs none rw").is_err());
    }
}
