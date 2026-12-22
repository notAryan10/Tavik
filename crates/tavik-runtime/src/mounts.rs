//! Applies the OCI `mounts` list.
//!
//! Each mount is built as a detached tree while the host filesystem is still visible,
//! then attached after the old root is gone. A symlink in the image therefore cannot
//! redirect a mount, or the directories created for it, onto the host.

use crate::spec::Mount;
use tavik_common::error::{Result, TavikError};

// Linux `MS_*` values, spelled out so specs can also be validated on other hosts.
// The first four and the `MOUNT_ATTR_*` flags share the same bits.
const RDONLY: u64 = 1;
const NOSUID: u64 = 1 << 1;
const NODEV: u64 = 1 << 2;
const NOEXEC: u64 = 1 << 3;
const SYNCHRONOUS: u64 = 1 << 4;
const DIRSYNC: u64 = 1 << 7;
const NOATIME: u64 = 1 << 10;
const NODIRATIME: u64 = 1 << 11;
const RELATIME: u64 = 1 << 21;
const STRICTATIME: u64 = 1 << 24;

#[derive(Debug, Default, PartialEq, Eq)]
struct MountOptions {
    flags: u64,
    /// `Some(recursive)` for a bind mount.
    bind: Option<bool>,
    /// Filesystem-specific options, such as `size=64k`.
    data: Vec<String>,
}

fn parse_options(mount: &Mount) -> Result<MountOptions> {
    let mut o = MountOptions::default();
    if mount.mount_type.as_deref() == Some("bind") {
        o.bind = Some(false);
    }
    for opt in &mount.options {
        match opt.as_str() {
            "defaults" | "private" | "rprivate" => {}
            "bind" => o.bind = Some(o.bind.unwrap_or(false)),
            "rbind" => o.bind = Some(true),
            "ro" => o.flags |= RDONLY,
            "rw" => o.flags &= !RDONLY,
            "nosuid" => o.flags |= NOSUID,
            "suid" => o.flags &= !NOSUID,
            "nodev" => o.flags |= NODEV,
            "dev" => o.flags &= !NODEV,
            "noexec" => o.flags |= NOEXEC,
            "exec" => o.flags &= !NOEXEC,
            "sync" => o.flags |= SYNCHRONOUS,
            "async" => o.flags &= !SYNCHRONOUS,
            "dirsync" => o.flags |= DIRSYNC,
            "noatime" => o.flags |= NOATIME,
            "atime" => o.flags &= !NOATIME,
            "nodiratime" => o.flags |= NODIRATIME,
            "diratime" => o.flags &= !NODIRATIME,
            "relatime" => o.flags |= RELATIME,
            "strictatime" => o.flags |= STRICTATIME,
            "shared" | "rshared" | "slave" | "rslave" | "unbindable" | "runbindable" => {
                return Err(invalid(
                    mount,
                    &format!("propagation '{opt}' is not supported"),
                ));
            }
            other => o.data.push(other.to_string()),
        }
    }
    Ok(o)
}

fn invalid(mount: &Mount, reason: &str) -> TavikError {
    TavikError::Config(format!(
        "Invalid mount at {:?}: {}",
        mount.destination, reason
    ))
}

/// The runtime always mounts `/proc` itself, so a matching entry needs no work.
fn is_builtin_proc(mount: &Mount) -> bool {
    std::path::Path::new(&mount.destination) == std::path::Path::new("/proc")
        && mount.mount_type.as_deref() == Some("proc")
}

/// Rejects entries that could not be applied as written, rather than ignoring them.
pub(crate) fn validate(mount: &Mount) -> Result<()> {
    crate::spec::validate_container_path(&mount.destination)?;
    let o = parse_options(mount)?;
    if is_builtin_proc(mount) {
        let builtin = NOSUID | NODEV | NOEXEC | RELATIME;
        if o.bind.is_some() || o.flags & !builtin != 0 || !o.data.is_empty() {
            return Err(invalid(
                mount,
                "/proc only supports nosuid, nodev and noexec",
            ));
        }
        return Ok(());
    }
    if o.bind.is_some() {
        if mount.source.as_deref().unwrap_or("").is_empty() {
            return Err(invalid(mount, "a bind mount needs a source"));
        }
        if !o.data.is_empty() || o.flags & (SYNCHRONOUS | DIRSYNC) != 0 {
            return Err(invalid(
                mount,
                &format!("unsupported bind options {:?}", mount.options),
            ));
        }
    } else if mount.mount_type.as_deref().unwrap_or("").is_empty() {
        return Err(invalid(mount, "a type or a bind option is required"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) use linux::{attach_file, clone_tree, PreparedMounts};

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use rustix::fs::{
        fstat, fstatfs, mkdirat, openat, openat2, symlinkat, FileType, Mode, OFlags, ResolveFlags,
        CWD, PROC_SUPER_MAGIC,
    };
    use rustix::io::Errno;
    use rustix::mount::{move_mount, open_tree, MoveMountFlags, OpenTreeFlags};
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::path::{Component, Path, PathBuf};

    type SetupResult<T> = std::result::Result<T, String>;

    const DEVICES: [&str; 6] = ["null", "zero", "full", "random", "urandom", "tty"];
    const DEV_LINKS: [(&str, &str); 5] = [
        ("/proc/self/fd", "fd"),
        ("/proc/self/fd/0", "stdin"),
        ("/proc/self/fd/1", "stdout"),
        ("/proc/self/fd/2", "stderr"),
        ("pts/ptmx", "ptmx"),
    ];

    /// Detached mounts, waiting to be attached inside the container.
    pub(crate) struct PreparedMounts {
        mounts: Vec<(String, OwnedFd)>,
        /// Host device nodes for a `/dev` that starts out empty.
        devices: Vec<(&'static str, OwnedFd)>,
    }

    impl PreparedMounts {
        /// Builds every mount. Must run before `pivot_root`; `staging` is a host
        /// directory path that is created and removed again.
        pub(crate) fn prepare(
            mounts: &[Mount],
            bundle: &Path,
            staging: &Path,
        ) -> SetupResult<Self> {
            let mut prepared = Self {
                mounts: Vec::new(),
                devices: Vec::new(),
            };
            std::fs::create_dir_all(staging)
                .map_err(|e| format!("Failed to create mount staging directory: {e}"))?;
            for mount in mounts.iter().filter(|m| !is_builtin_proc(m)) {
                let o = parse_options(mount).map_err(|e| e.to_string())?;
                let tree = match o.bind {
                    Some(recursive) => bind_tree(mount, &o, recursive, bundle),
                    None => filesystem_tree(mount, &o, staging),
                }
                .map_err(|e| format!("Failed to prepare mount {}: {e}", mount.destination))?;
                prepared.mounts.push((mount.destination.clone(), tree));

                if o.bind.is_none() && Path::new(&mount.destination) == Path::new("/dev") {
                    for name in DEVICES {
                        let tree = clone_tree(&Path::new("/dev").join(name), false)
                            .map_err(|e| format!("Failed to open host /dev/{name}: {e}"))?;
                        prepared.devices.push((name, tree));
                    }
                }
            }
            let _ = std::fs::remove_dir(staging);
            Ok(prepared)
        }

        /// Attaches every mount in order. Must run once the host root is unreachable.
        pub(crate) fn attach(self) -> SetupResult<()> {
            for (destination, tree) in &self.mounts {
                attach_at(tree, destination)
                    .map_err(|e| format!("Failed to mount {destination}: {e}"))?;
            }
            if self.devices.is_empty() {
                return Ok(());
            }
            for (name, tree) in &self.devices {
                attach_at(tree, &format!("/dev/{name}"))
                    .map_err(|e| format!("Failed to create /dev/{name}: {e}"))?;
            }
            let dev = open_destination("/dev", true).map_err(|e| format!("/dev: {e}"))?;
            for (target, name) in DEV_LINKS {
                match symlinkat(target, &dev, name) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(e) => return Err(format!("Failed to link /dev/{name}: {e}")),
                }
            }
            Ok(())
        }
    }

    /// Clones the mount at `path` into a detached tree.
    pub(crate) fn clone_tree(path: &Path, recursive: bool) -> std::io::Result<OwnedFd> {
        let mut flags = OpenTreeFlags::OPEN_TREE_CLONE | OpenTreeFlags::OPEN_TREE_CLOEXEC;
        if recursive {
            flags |= OpenTreeFlags::AT_RECURSIVE;
        }
        Ok(open_tree(CWD, path, flags)?)
    }

    /// Attaches a detached tree on an existing path, without following a final symlink.
    pub(crate) fn attach_file(tree: &OwnedFd, path: &str) -> std::io::Result<()> {
        Ok(move_mount(
            tree,
            "",
            CWD,
            path,
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
        )?)
    }

    fn bind_tree(
        mount: &Mount,
        o: &MountOptions,
        recursive: bool,
        bundle: &Path,
    ) -> SetupResult<OwnedFd> {
        // A relative source is relative to the bundle; `join` keeps an absolute one.
        let source = bundle.join(mount.source.as_deref().unwrap_or(""));
        let tree = clone_tree(&source, recursive).map_err(|e| format!("{source:?}: {e}"))?;
        set_attributes(&tree, o.flags).map_err(|e| format!("setting options: {e}"))?;
        Ok(tree)
    }

    /// Adds restrictions to every mount in the tree. Restrictions the source already
    /// has are kept, which a user namespace requires anyway.
    fn set_attributes(tree: &OwnedFd, flags: u64) -> std::io::Result<()> {
        #[repr(C)]
        struct MountAttr {
            attr_set: u64,
            attr_clr: u64,
            propagation: u64,
            userns_fd: u64,
        }
        const ATTR_ATIME_MASK: u64 = 0x70;
        const ATTR_NOATIME: u64 = 0x10;
        const ATTR_STRICTATIME: u64 = 0x20;
        const ATTR_NODIRATIME: u64 = 0x80;

        let mut attr = MountAttr {
            attr_set: flags & (RDONLY | NOSUID | NODEV | NOEXEC),
            attr_clr: 0,
            propagation: 0,
            userns_fd: 0,
        };
        if flags & NODIRATIME != 0 {
            attr.attr_set |= ATTR_NODIRATIME;
        }
        if flags & (NOATIME | STRICTATIME | RELATIME) != 0 {
            attr.attr_clr = ATTR_ATIME_MASK;
            if flags & NOATIME != 0 {
                attr.attr_set |= ATTR_NOATIME;
            } else if flags & STRICTATIME != 0 {
                attr.attr_set |= ATTR_STRICTATIME;
            }
        }
        if attr.attr_set == 0 && attr.attr_clr == 0 {
            return Ok(());
        }
        let res = unsafe {
            libc::syscall(
                libc::SYS_mount_setattr,
                tree.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_EMPTY_PATH | libc::AT_RECURSIVE,
                &attr as *const MountAttr,
                std::mem::size_of::<MountAttr>(),
            )
        };
        if res != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Mounts a new filesystem on `staging`, then lifts it off as a detached tree.
    fn filesystem_tree(mount: &Mount, o: &MountOptions, staging: &Path) -> SetupResult<OwnedFd> {
        let cstr = |s: &str| CString::new(s).map_err(|_| format!("NUL byte in {s:?}"));
        let fs_type = mount.mount_type.as_deref().unwrap_or("");
        let c_type = cstr(fs_type)?;
        let c_source = cstr(mount.source.as_deref().unwrap_or(fs_type))?;
        let c_staging = cstr(staging.to_str().ok_or("staging path is not UTF-8")?)?;
        let c_data = cstr(&o.data.join(","))?;
        let res = unsafe {
            libc::mount(
                c_source.as_ptr(),
                c_staging.as_ptr(),
                c_type.as_ptr(),
                o.flags as libc::c_ulong,
                c_data.as_ptr() as *const libc::c_void,
            )
        };
        if res != 0 {
            return Err(format!("{fs_type}: {}", std::io::Error::last_os_error()));
        }
        let tree = clone_tree(staging, false);
        if unsafe { libc::umount2(c_staging.as_ptr(), libc::MNT_DETACH) } != 0 {
            return Err(format!(
                "unmounting staging directory: {}",
                std::io::Error::last_os_error()
            ));
        }
        tree.map_err(|e| e.to_string())
    }

    fn attach_at(tree: &OwnedFd, destination: &str) -> SetupResult<()> {
        let stat = fstat(tree).map_err(|e| e.to_string())?;
        let is_dir = FileType::from_raw_mode(stat.st_mode) == FileType::Directory;
        let target = open_destination(destination, is_dir)?;
        if fstatfs(&target).map_err(|e| e.to_string())?.f_type == PROC_SUPER_MAGIC {
            return Err("mounting over /proc is not allowed".to_string());
        }
        move_mount(
            tree,
            "",
            &target,
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        )
        .map_err(|e| e.to_string())
    }

    /// Opens a mount point, creating missing parts. Symlinks resolve inside the
    /// container root; `/proc/self/fd`-style links, which could leave it, are refused.
    fn open_destination(destination: &str, is_dir: bool) -> SetupResult<OwnedFd> {
        let open = |path: &Path| {
            openat2(
                CWD,
                path,
                OFlags::PATH | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::NO_MAGICLINKS,
            )
        };
        let mut path = PathBuf::from("/");
        let mut current = open(&path).map_err(|e| e.to_string())?;
        let mut parts = Path::new(destination)
            .components()
            .filter_map(|c| match c {
                Component::Normal(name) => Some(name),
                _ => None,
            })
            .peekable();
        while let Some(name) = parts.next() {
            path.push(name);
            current = match open(&path) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => {
                    if is_dir || parts.peek().is_some() {
                        mkdirat(&current, name, Mode::from_raw_mode(0o755))
                    } else {
                        openat(
                            &current,
                            name,
                            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC,
                            Mode::from_raw_mode(0o644),
                        )
                        .map(drop)
                    }
                    .map_err(|e| format!("creating {path:?}: {e}"))?;
                    open(&path).map_err(|e| format!("opening {path:?}: {e}"))?
                }
                Err(e) => return Err(format!("opening {path:?}: {e}")),
            };
        }
        Ok(current)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mount(dest: &str, ty: Option<&str>, source: Option<&str>, options: &[&str]) -> Mount {
        Mount {
            destination: dest.to_string(),
            mount_type: ty.map(String::from),
            source: source.map(String::from),
            options: options.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn test_parse_options_splits_flags_from_data() {
        let m = mount(
            "/tmp",
            Some("tmpfs"),
            None,
            &["nosuid", "ro", "rw", "size=64k", "mode=1777"],
        );
        let o = parse_options(&m).unwrap();
        assert_eq!(o.flags, NOSUID);
        assert_eq!(o.bind, None);
        assert_eq!(o.data, ["size=64k", "mode=1777"]);

        let o = parse_options(&mount(
            "/a",
            Some("bind"),
            Some("/b"),
            &["rbind", "bind", "ro"],
        ))
        .unwrap();
        assert_eq!((o.bind, o.flags), (Some(true), RDONLY));
    }

    #[test]
    fn test_validate_accepts_default_spec_mounts() {
        for m in &crate::spec::Spec::default_linux().mounts {
            validate(m).unwrap();
        }
    }

    #[test]
    fn test_validate_rejects_mounts_it_cannot_apply() {
        for bad in [
            mount("tmp", Some("tmpfs"), None, &[]),
            mount("/", Some("tmpfs"), None, &[]),
            mount("/a/../b", Some("tmpfs"), None, &[]),
            mount("/a", None, Some("/b"), &[]),
            mount("/a", Some("bind"), None, &[]),
            mount("/a", Some("bind"), Some("/b"), &["size=1"]),
            mount("/a", Some("bind"), Some("/b"), &["rslave"]),
            mount("/proc", Some("proc"), None, &["ro"]),
            mount("/proc", Some("proc"), None, &["hidepid=2"]),
        ] {
            assert!(validate(&bad).is_err(), "expected {bad:?} to be rejected");
        }
    }
}
