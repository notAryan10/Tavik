//! Removal of container bundles, including content that the caller does not own.

use std::fs;
use std::io;
use std::path::Path;

/// Removes a bundle with an OverlayFS writable layer. In rootless mode, content owned by
/// subordinate IDs is removed by `tavikr` from inside the container's user namespace.
/// Safe to call again after a failure.
pub fn remove_bundle(bundle: &Path) -> io::Result<()> {
    // config.json goes last: the helper needs its ID mappings, also on a retry.
    for name in ["upper", "work", "rootfs"] {
        match remove_tree(&bundle.join(name)) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            #[cfg(target_os = "linux")]
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                return remove_with_helper(bundle).map_err(|helper_err| {
                    io::Error::new(e.kind(), format!("{}; {}", e, helper_err))
                });
            }
            Err(e) => return Err(e),
        }
    }
    fs::remove_dir_all(bundle)
}

/// `remove_dir_all` that first makes every directory writable. OverlayFS creates
/// `work/work` with mode 0, and containers and images can hold read-only directories.
pub fn remove_tree(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    relax_dir_perms(dir)?;
    fs::remove_dir_all(dir)
}

#[cfg(unix)]
fn relax_dir_perms(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let context = |e: io::Error| {
        io::Error::new(
            e.kind(),
            format!("Failed to prepare {:?} for removal: {}", path, e),
        )
    };
    // Symlinks are not followed, so this never leaves the tree.
    let meta = fs::symlink_metadata(path).map_err(context)?;
    if !meta.is_dir() {
        return Ok(());
    }
    let mode = meta.permissions().mode();
    if mode & 0o700 != 0o700 {
        fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o700)).map_err(context)?;
    }
    for entry in fs::read_dir(path).map_err(context)? {
        relax_dir_perms(&entry.map_err(context)?.path())?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn remove_with_helper(bundle: &Path) -> io::Result<()> {
    let helper = crate::executor::find_tavikr_binary()
        .ok_or_else(|| io::Error::other("'tavikr' helper not found"))?;
    let output = std::process::Command::new(helper)
        .arg("--root")
        .arg(bundle.parent().unwrap_or(bundle))
        .arg("remove-bundle")
        .arg(bundle)
        .output()?;
    if output.status.success() {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "removal inside the user namespace failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    )))
}

/// Removes `bundle` as root of a user namespace with the bundle's own ID mappings.
/// Must be called from a single-threaded process.
#[cfg(target_os = "linux")]
pub fn remove_bundle_in_userns(bundle: &Path) -> tavik_common::error::Result<()> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use tavik_common::error::TavikError;

    let spec = crate::Spec::load_from_bundle(bundle)?;
    let linux = match &spec.linux {
        Some(linux) if crate::userns::has_user_namespace(&spec) => linux,
        _ => {
            return Err(TavikError::Config(
                "Bundle does not use a user namespace".into(),
            ))
        }
    };

    let (mut parent, mut child) = UnixStream::pair()?;
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error().into());
    }
    if pid == 0 {
        drop(parent);
        let result = (|| -> io::Result<()> {
            let check = |rc: libc::c_int| match rc {
                0 => Ok(()),
                _ => Err(io::Error::last_os_error()),
            };
            check(unsafe { libc::unshare(libc::CLONE_NEWUSER) })?;
            child.write_all(b"u")?;
            // Fails with EOF if the parent could not write the mappings.
            child.read_exact(&mut [0u8])?;
            check(unsafe { libc::setgid(0) })?;
            check(unsafe { libc::setuid(0) })?;
            fs::remove_dir_all(bundle)
        })();
        if let Err(e) = &result {
            eprintln!("{}", e);
        }
        unsafe { libc::_exit(result.is_err() as libc::c_int) };
    }
    drop(child);

    let mapped = parent
        .read_exact(&mut [0u8])
        .map_err(TavikError::from)
        .and_then(|_| {
            crate::userns::apply_id_mappings(pid as u32, &linux.uid_mappings, &linux.gid_mappings)
        })
        .and_then(|_| parent.write_all(b"m").map_err(TavikError::from));
    drop(parent);

    let mut status = 0;
    while unsafe { libc::waitpid(pid, &mut status, 0) } < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EINTR) {
            return Err(e.into());
        }
    }
    mapped?;
    if status != 0 {
        return Err(TavikError::Execution(format!(
            "Failed to remove bundle {:?}",
            bundle
        )));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn remove_bundle_in_userns(_bundle: &Path) -> tavik_common::error::Result<()> {
    Err(tavik_common::error::TavikError::Unsupported(
        "User namespaces require Linux".to_string(),
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn remove_bundle_handles_restricted_directories_and_spares_symlink_targets() {
        let temp = tempfile::tempdir().unwrap();
        let outside = temp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("keep"), "x").unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o555)).unwrap();

        let bundle = temp.path().join("bundle");
        let work = bundle.join("work/work");
        let readonly = bundle.join("upper/readonly");
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&readonly).unwrap();
        fs::write(readonly.join("file"), "x").unwrap();
        symlink(&outside, bundle.join("upper/link")).unwrap();
        fs::set_permissions(&work, fs::Permissions::from_mode(0o000)).unwrap();
        fs::set_permissions(&readonly, fs::Permissions::from_mode(0o555)).unwrap();

        remove_bundle(&bundle).unwrap();
        assert!(!bundle.exists());
        assert!(outside.join("keep").exists());
        let mode = fs::metadata(&outside).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o555);
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();
    }
}
