//! Pinned-directory storage. Commit errors are fatal to the daemon, including
//! errors after rename: durability may be indeterminate and must not be guessed.
use crate::{Config, Database};
use fs2::FileExt;
use std::{
    ffi::CString,
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::{Component, Path},
};
const LIMIT: u64 = 262144;
fn error(message: &str) -> io::Error {
    io::Error::other(message)
}
fn name(value: &str) -> io::Result<CString> {
    CString::new(value).map_err(io::Error::other)
}
pub fn random_id() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    let mut offset = 0;
    while offset < bytes.len() {
        let count = unsafe {
            libc::getrandom(bytes[offset..].as_mut_ptr().cast(), bytes.len() - offset, 0)
        };
        if count < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if count == 0 {
            return Err(error("Random source unavailable"));
        }
        offset += count as usize;
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
pub struct Storage {
    directory: File,
    _lock: File,
}
impl Storage {
    pub fn open(path: &Path, sandbox: bool) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(error("Absolute state directory required"));
        }
        let mut directory = File::open("/")?;
        for component in path.components() {
            match component {
                Component::RootDir => (),
                Component::Normal(part) => {
                    use std::os::unix::ffi::OsStrExt;
                    let part = CString::new(part.as_bytes()).map_err(io::Error::other)?;
                    let fd = unsafe {
                        libc::openat(
                            directory.as_raw_fd(),
                            part.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if fd < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    directory = unsafe { File::from_raw_fd(fd) };
                    if !sandbox {
                        let m = directory.metadata()?;
                        if m.uid() != 0 || m.mode() & 0o022 != 0 {
                            return Err(error("Untrusted system state ancestor"));
                        }
                    }
                }
                _ => return Err(error("Unsafe state path")),
            }
        }
        let metadata = directory.metadata()?;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            return Err(error(
                "State directory must be private and owned by authority",
            ));
        }
        let lock = Self::open_file(
            &directory,
            "authority.lock",
            libc::O_RDWR | libc::O_CREAT,
            0o600,
        )?;
        Self::private_file(&lock)?;
        lock.try_lock_exclusive()
            .map_err(|_| error("Another lifecycle authority holds the lock"))?;
        Ok(Self {
            directory,
            _lock: lock,
        })
    }
    fn open_file(dir: &File, path: &str, flags: i32, mode: u32) -> io::Result<File> {
        let path = name(path)?;
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                path.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                mode,
            )
        };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(unsafe { File::from_raw_fd(fd) })
        }
    }
    fn private_file(file: &File) -> io::Result<()> {
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o077 != 0
            || meta.nlink() != 1
        {
            return Err(error("Unsafe authority file"));
        }
        Ok(())
    }
    pub fn load(&self) -> io::Result<Database> {
        let file = Self::open_file(&self.directory, "state.json", libc::O_RDONLY, 0)?;
        Self::private_file(&file)?;
        let mut bytes = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > LIMIT {
            return Err(error("Lifecycle state too large"));
        }
        let database: Database = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        database.validate().map_err(io::Error::other)?;
        Ok(database)
    }
    pub fn initialize(&self, config: Config) -> io::Result<Database> {
        self.initialize_choice(config, true)
    }
    pub fn initialize_unprotected(&self, config: Config) -> io::Result<Database> {
        self.initialize_choice(config, false)
    }
    fn initialize_choice(&self, config: Config, protected: bool) -> io::Result<Database> {
        // Do not replace corrupt or incomplete existing state. Initialization is
        // an explicit installation operation, never automatic daemon recovery.
        match Self::open_file(&self.directory, "state.json", libc::O_RDONLY, 0) {
            Ok(_) => return Err(error("State exists; initialization refused")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
        let database = if protected {
            Database::new(config)
        } else {
            Database::unprotected(config)
        }
        .map_err(io::Error::other)?;
        self.commit(&database)?;
        Ok(database)
    }
    pub fn commit(&self, database: &Database) -> io::Result<()> {
        database.validate().map_err(io::Error::other)?;
        let bytes = serde_json::to_vec(database).map_err(io::Error::other)?;
        if bytes.len() as u64 > LIMIT {
            return Err(error("Lifecycle state too large"));
        }
        let temporary = format!(".state-{}", random_id()?);
        let result = (|| {
            let mut file = Self::open_file(
                &self.directory,
                &temporary,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                0o600,
            )?;
            file.write_all(&bytes)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            let source = name(&temporary)?;
            let target = name("state.json")?;
            if unsafe {
                libc::renameat(
                    self.directory.as_raw_fd(),
                    source.as_ptr(),
                    self.directory.as_raw_fd(),
                    target.as_ptr(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            self.directory.sync_all()
        })();
        if result.is_err() {
            let temp = name(&temporary)?;
            unsafe { libc::unlinkat(self.directory.as_raw_fd(), temp.as_ptr(), 0) };
        }
        result
    }
}
