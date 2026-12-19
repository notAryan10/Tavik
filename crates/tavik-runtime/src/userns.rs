use crate::spec::{LinuxIdMapping, LinuxNamespaceType, Spec};
use tavik_common::error::{Result, TavikError};

/// Result of writing UID/GID mappings for a child user namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdMappingResult {
    /// True when `/proc/<pid>/setgroups` was written with `"deny"` (required by the kernel
    /// before an unprivileged process may write `/proc/<pid>/gid_map` directly).
    pub setgroups_denied: bool,
}

/// Subordinate ID range parsed from `/etc/subuid` or `/etc/subgid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubIdRange {
    pub owner: String,
    pub start: u32,
    pub count: u32,
}

/// Returns true if the OCI spec requests a new (path-less) user namespace.
pub fn has_user_namespace(spec: &Spec) -> bool {
    spec.linux.as_ref().is_some_and(|linux| {
        linux
            .namespaces
            .iter()
            .any(|ns| ns.ns_type == LinuxNamespaceType::User && ns.path.is_none())
    })
}

/// Validates OCI UID/GID mappings for well-formedness, non-zero sizes, overflow, and non-overlap.
pub fn validate_id_mappings(mappings: &[LinuxIdMapping], label: &str) -> Result<()> {
    if mappings.is_empty() {
        return Err(TavikError::Config(format!(
            "User namespace requested but {} is empty",
            label
        )));
    }

    for (idx, m) in mappings.iter().enumerate() {
        if m.size == 0 {
            return Err(TavikError::Config(format!(
                "Invalid {} entry {}: size must be greater than 0",
                label, idx
            )));
        }
        let max_id = u32::MAX as u64 + 1;
        if m.container_id as u64 + m.size as u64 > max_id {
            return Err(TavikError::Config(format!(
                "Invalid {} entry {}: container_id ({}) + size ({}) overflows u32",
                label, idx, m.container_id, m.size
            )));
        }
        if m.host_id as u64 + m.size as u64 > max_id {
            return Err(TavikError::Config(format!(
                "Invalid {} entry {}: host_id ({}) + size ({}) overflows u32",
                label, idx, m.host_id, m.size
            )));
        }
    }

    for i in 0..mappings.len() {
        let a = &mappings[i];
        let a_c_end = a.container_id as u64 + a.size as u64;
        let a_h_end = a.host_id as u64 + a.size as u64;
        for b in &mappings[i + 1..] {
            let b_c_end = b.container_id as u64 + b.size as u64;
            let b_h_end = b.host_id as u64 + b.size as u64;
            let c_overlap = (a.container_id as u64) < b_c_end && (b.container_id as u64) < a_c_end;
            let h_overlap = (a.host_id as u64) < b_h_end && (b.host_id as u64) < a_h_end;
            if c_overlap {
                return Err(TavikError::Config(format!(
                    "Overlapping container ID ranges in {}: [{}, {}) and [{}, {})",
                    label, a.container_id, a_c_end, b.container_id, b_c_end
                )));
            }
            if h_overlap {
                return Err(TavikError::Config(format!(
                    "Overlapping host ID ranges in {}: [{}, {}) and [{}, {})",
                    label, a.host_id, a_h_end, b.host_id, b_h_end
                )));
            }
        }
    }

    Ok(())
}

/// Validates both UID and GID mappings when a user namespace is requested.
pub fn validate_userns_config(spec: &Spec) -> Result<()> {
    if !has_user_namespace(spec) {
        return Ok(());
    }
    let linux = spec.linux.as_ref().ok_or_else(|| {
        TavikError::Config("User namespace requested without linux section".to_string())
    })?;
    validate_id_mappings(&linux.uid_mappings, "linux.uidMappings")?;
    validate_id_mappings(&linux.gid_mappings, "linux.gidMappings")?;
    Ok(())
}

/// Formats ID mappings into the Linux procfs `uid_map` / `gid_map` format.
pub fn format_id_map(mappings: &[LinuxIdMapping]) -> String {
    let mut out = String::new();
    for m in mappings {
        out.push_str(&format!("{} {} {}\n", m.container_id, m.host_id, m.size));
    }
    out
}

/// Returns true if the mapping requires privileged `newuidmap`/`newgidmap` helpers
/// rather than a direct unprivileged single-self-ID write to `/proc/<pid>/{uid,gid}_map`.
pub fn needs_idmap_helper(mappings: &[LinuxIdMapping], self_id: u32) -> bool {
    !(mappings.len() == 1 && mappings[0].host_id == self_id && mappings[0].size == 1)
}

/// Parses `/etc/subuid` or `/etc/subgid` content and returns entries matching `username` or numeric `uid`.
pub fn parse_subid_ranges(content: &str, username: Option<&str>, uid: u32) -> Vec<SubIdRange> {
    let uid_str = uid.to_string();
    let mut ranges = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split(':');
        let (Some(owner), Some(start_s), Some(count_s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let matches_user = username.is_some_and(|u| owner == u) || owner == uid_str;
        if !matches_user {
            continue;
        }
        if let (Ok(start), Ok(count)) = (start_s.parse::<u32>(), count_s.parse::<u32>()) {
            if count > 0 && start as u64 + count as u64 <= u32::MAX as u64 + 1 {
                ranges.push(SubIdRange {
                    owner: owner.to_string(),
                    start,
                    count,
                });
            }
        }
    }
    ranges
}

/// Checks that every host ID range in `mappings` is either the caller's own ID (size 1)
/// or fully covered by at least one entry in `allowed_subids`.
pub fn validate_mappings_against_subids(
    mappings: &[LinuxIdMapping],
    self_id: u32,
    allowed_subids: &[SubIdRange],
    label: &str,
) -> Result<()> {
    for m in mappings {
        if m.host_id == self_id && m.size == 1 {
            continue;
        }
        let start = m.host_id as u64;
        let end = start + m.size as u64;
        let covered = allowed_subids.iter().any(|r| {
            let r_start = r.start as u64;
            let r_end = r_start + r.count as u64;
            start >= r_start && end <= r_end
        });
        if !covered {
            return Err(TavikError::Config(format!(
                "{} range [{}, {}) is not covered by caller ID ({}) or subordinate ID ranges",
                label, start, end, self_id
            )));
        }
    }
    Ok(())
}

/// Applies UID and GID mappings to `child_pid` from the host user namespace.
///
/// - When called as host root (`geteuid() == 0`), writes `uid_map` and `gid_map` directly without
///   denying `setgroups`.
/// - When unprivileged and mapping only the caller's own single UID/GID, writes `/proc/<pid>/setgroups`
///   with `"deny"` before writing `gid_map` directly.
/// - When unprivileged and requesting subordinate/multi-range mappings, validates against
///   `/etc/subuid` / `/etc/subgid` and delegates to `newuidmap` / `newgidmap`.
#[cfg(target_os = "linux")]
pub fn apply_id_mappings(
    child_pid: u32,
    uid_mappings: &[LinuxIdMapping],
    gid_mappings: &[LinuxIdMapping],
) -> Result<IdMappingResult> {
    use std::fs;

    validate_id_mappings(uid_mappings, "linux.uidMappings")?;
    validate_id_mappings(gid_mappings, "linux.gidMappings")?;

    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };
    let is_root = euid == 0;

    let proc_dir = format!("/proc/{}", child_pid);
    let use_uid_helper = !is_root && needs_idmap_helper(uid_mappings, euid);
    let use_gid_helper = !is_root && needs_idmap_helper(gid_mappings, egid);

    let username = if use_uid_helper || use_gid_helper {
        current_username(euid)
    } else {
        None
    };

    if use_uid_helper {
        let subuid_content = fs::read_to_string("/etc/subuid").map_err(|e| {
            TavikError::Execution(format!(
                "Failed to read /etc/subuid for multi-range uid mapping: {}",
                e
            ))
        })?;
        let ranges = parse_subid_ranges(&subuid_content, username.as_deref(), euid);
        validate_mappings_against_subids(uid_mappings, euid, &ranges, "linux.uidMappings")?;
        invoke_idmap_helper("newuidmap", child_pid, uid_mappings)?;
    } else {
        let content = format_id_map(uid_mappings);
        fs::write(format!("{}/uid_map", proc_dir), content.as_bytes()).map_err(|e| {
            TavikError::Execution(format!(
                "Failed to write {}/uid_map (check AppArmor/kernel userns policy): {}",
                proc_dir, e
            ))
        })?;
    }

    let mut setgroups_denied = false;
    if use_gid_helper {
        let subgid_content = fs::read_to_string("/etc/subgid").map_err(|e| {
            TavikError::Execution(format!(
                "Failed to read /etc/subgid for multi-range gid mapping: {}",
                e
            ))
        })?;
        let ranges = parse_subid_ranges(&subgid_content, username.as_deref(), egid);
        validate_mappings_against_subids(gid_mappings, egid, &ranges, "linux.gidMappings")?;
        invoke_idmap_helper("newgidmap", child_pid, gid_mappings)?;
    } else {
        if !is_root {
            fs::write(format!("{}/setgroups", proc_dir), b"deny").map_err(|e| {
                TavikError::Execution(format!(
                    "Failed to write 'deny' to {}/setgroups: {}",
                    proc_dir, e
                ))
            })?;
            setgroups_denied = true;
        }
        let content = format_id_map(gid_mappings);
        fs::write(format!("{}/gid_map", proc_dir), content.as_bytes()).map_err(|e| {
            TavikError::Execution(format!(
                "Failed to write {}/gid_map (check AppArmor/kernel userns policy): {}",
                proc_dir, e
            ))
        })?;
    }

    Ok(IdMappingResult { setgroups_denied })
}

#[cfg(target_os = "linux")]
fn invoke_idmap_helper(helper: &str, child_pid: u32, mappings: &[LinuxIdMapping]) -> Result<()> {
    let mut cmd = std::process::Command::new(helper);
    cmd.arg(child_pid.to_string());
    for m in mappings {
        cmd.arg(m.container_id.to_string())
            .arg(m.host_id.to_string())
            .arg(m.size.to_string());
    }
    let output = cmd.output().map_err(|e| {
        TavikError::Execution(format!(
            "Failed to execute '{}' for rootless ID mapping (is uidmap installed?): {}",
            helper, e
        ))
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(TavikError::Execution(format!(
            "'{}' exited with {}: {}",
            helper,
            output.status,
            stderr.trim()
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn current_username(uid: u32) -> Option<String> {
    use std::ffi::CStr;
    let pw = unsafe { libc::getpwuid(uid as libc::uid_t) };
    if pw.is_null() {
        return None;
    }
    let name_ptr = unsafe { (*pw).pw_name };
    if name_ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(name_ptr) }
        .to_str()
        .ok()
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::{Linux, LinuxNamespace};

    #[test]
    fn test_validate_id_mappings_accepts_valid() {
        let single = vec![LinuxIdMapping {
            container_id: 0,
            host_id: 1000,
            size: 1,
        }];
        assert!(validate_id_mappings(&single, "uid").is_ok());

        let multi = vec![
            LinuxIdMapping {
                container_id: 0,
                host_id: 1000,
                size: 1,
            },
            LinuxIdMapping {
                container_id: 1,
                host_id: 100000,
                size: 65536,
            },
        ];
        assert!(validate_id_mappings(&multi, "uid").is_ok());
    }

    #[test]
    fn test_validate_id_mappings_rejects_empty_zero_overflow_overlap() {
        assert!(validate_id_mappings(&[], "uid").is_err());
        assert!(validate_id_mappings(
            &[LinuxIdMapping {
                container_id: 0,
                host_id: 1000,
                size: 0,
            }],
            "uid"
        )
        .is_err());
        assert!(validate_id_mappings(
            &[LinuxIdMapping {
                container_id: u32::MAX,
                host_id: 1000,
                size: 2,
            }],
            "uid"
        )
        .is_err());
        assert!(validate_id_mappings(
            &[
                LinuxIdMapping {
                    container_id: 0,
                    host_id: 1000,
                    size: 10,
                },
                LinuxIdMapping {
                    container_id: 5,
                    host_id: 2000,
                    size: 10,
                },
            ],
            "uid"
        )
        .is_err());
        assert!(validate_id_mappings(
            &[
                LinuxIdMapping {
                    container_id: 0,
                    host_id: 1000,
                    size: 10,
                },
                LinuxIdMapping {
                    container_id: 20,
                    host_id: 1005,
                    size: 10,
                },
            ],
            "uid"
        )
        .is_err());
    }

    #[test]
    fn test_format_and_helper_detection() {
        let single = vec![LinuxIdMapping {
            container_id: 0,
            host_id: 1000,
            size: 1,
        }];
        assert_eq!(format_id_map(&single), "0 1000 1\n");
        assert!(!needs_idmap_helper(&single, 1000));
        assert!(needs_idmap_helper(&single, 1001));

        let multi = vec![
            LinuxIdMapping {
                container_id: 0,
                host_id: 1000,
                size: 1,
            },
            LinuxIdMapping {
                container_id: 1,
                host_id: 100000,
                size: 65536,
            },
        ];
        assert_eq!(format_id_map(&multi), "0 1000 1\n1 100000 65536\n");
        assert!(needs_idmap_helper(&multi, 1000));
    }

    #[test]
    fn test_subid_parsing_and_validation() {
        let content = "\
# comment
alice:100000:65536
bob:200000:65536
1000:300000:1000
malformed:line
";
        let ranges = parse_subid_ranges(content, Some("alice"), 1000);
        assert_eq!(ranges.len(), 2);
        assert_eq!(ranges[0].start, 100000);
        assert_eq!(ranges[0].count, 65536);
        assert_eq!(ranges[1].start, 300000);
        assert_eq!(ranges[1].count, 1000);

        let ok_map = vec![
            LinuxIdMapping {
                container_id: 0,
                host_id: 1000,
                size: 1,
            },
            LinuxIdMapping {
                container_id: 1,
                host_id: 100000,
                size: 65536,
            },
        ];
        assert!(validate_mappings_against_subids(&ok_map, 1000, &ranges, "uid").is_ok());

        let bad_map = vec![LinuxIdMapping {
            container_id: 1,
            host_id: 200000,
            size: 10,
        }];
        assert!(validate_mappings_against_subids(&bad_map, 1000, &ranges, "uid").is_err());
    }

    #[test]
    fn test_has_user_namespace_and_config_validation() {
        let mut spec = Spec::default_linux();
        assert!(!has_user_namespace(&spec));
        assert!(validate_userns_config(&spec).is_ok());

        spec.linux = Some(Linux {
            namespaces: vec![LinuxNamespace {
                ns_type: LinuxNamespaceType::User,
                path: None,
            }],
            ..Default::default()
        });
        assert!(has_user_namespace(&spec));
        assert!(validate_userns_config(&spec).is_err());

        spec.linux
            .as_mut()
            .unwrap()
            .uid_mappings
            .push(LinuxIdMapping {
                container_id: 0,
                host_id: 1000,
                size: 1,
            });
        spec.linux
            .as_mut()
            .unwrap()
            .gid_mappings
            .push(LinuxIdMapping {
                container_id: 0,
                host_id: 1000,
                size: 1,
            });
        assert!(validate_userns_config(&spec).is_ok());
    }
}
