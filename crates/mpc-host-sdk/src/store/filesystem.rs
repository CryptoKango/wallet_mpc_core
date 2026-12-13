//! Anchor every lookup, including rename and fsync, to the locked directory.
use super::EndpointStorage;
use rustix::fs::{AtFlags, Mode, OFlags, openat, renameat, unlinkat};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::DirBuilderExt,
    path::Path,
};

pub(super) struct Directory {
    dir: File,
    _lock: File,
}

impl Directory {
    /// 用 dir（&Path）建立私有目录并同步新目录项。返回持锁 Directory 或路径、锁、同步错误。
    pub(super) fn open(dir: &Path) -> io::Result<Self> {
        let path = std::path::absolute(dir)?;
        let mut missing = Vec::new();
        for part in path.ancestors() {
            if part.try_exists()? {
                break;
            }
            missing.push(part);
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path)?;
        for part in missing.into_iter().rev() {
            if let Some(parent) = part.parent() {
                File::open(parent)?.sync_all()?;
            }
        }
        let dir = File::open(path)?;
        let lock = File::from(openat(
            &dir,
            "endpoint.lock",
            OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )?);
        lock.try_lock().map_err(io::Error::from)?;
        Ok(Self { dir, _lock: lock })
    }
}
impl EndpointStorage for Directory {
    /// &self 持有独占目录锁。返回最多 limit（usize 字节）条目内容，缺失返回 None。
    fn load(&self, limit: usize) -> io::Result<Option<Vec<u8>>> {
        let fd = match openat(
            &self.dir,
            "group.v1",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            other => other?,
        };
        let mut bytes = Vec::new();
        File::from(fd).take(limit as u64).read_to_end(&mut bytes)?;
        Ok(Some(bytes))
    }
    /// &self 持锁。record（&[u8]）为完整签名记录。仅当文件和重命名均稳定保存时返回 Ok。
    fn save(&self, record: &[u8]) -> io::Result<()> {
        let pending = "group.pending";
        match unlinkat(&self.dir, pending, AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => (),
            Err(e) => return Err(e.into()),
        }
        let mut f = File::from(openat(
            &self.dir,
            pending,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?);
        f.write_all(record)?;
        f.sync_all()?;
        renameat(&self.dir, pending, &self.dir, "group.v1")?;
        self.dir.sync_all()
    }
}
