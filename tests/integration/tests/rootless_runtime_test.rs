#[cfg(target_os = "linux")]
mod linux_rootless_tests {
    use std::fs;
    use std::path::Path;
    use std::time::{Duration, Instant};
    use tavik_runtime::bundle::remove_bundle;
    use tavik_runtime::spec::{
        Linux, LinuxIdMapping, LinuxNamespace, LinuxNamespaceType, Mount, Process, Root, User,
    };
    use tavik_runtime::{ContainerExecutor, ContainerStatus, Spec};
    use tempfile::tempdir;

    fn copy_busybox_rootfs(bundle_dir: &Path) -> std::path::PathBuf {
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        let tmp_dir = rootfs.join("tmp");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        fs::create_dir_all(&tmp_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));

        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dev_dir.join("null"), fs::Permissions::from_mode(0o666));
        let _ = fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o777));

        let busybox_path = if Path::new("/usr/bin/busybox").exists() {
            "/usr/bin/busybox"
        } else {
            "/bin/busybox"
        };
        let dst = bin_dir.join("busybox");
        fs::copy(busybox_path, &dst).unwrap();
        let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o755));
        rootfs
    }

    fn base_rootless_spec(
        uid_mappings: Vec<LinuxIdMapping>,
        gid_mappings: Vec<LinuxIdMapping>,
        user: User,
        args: Vec<String>,
    ) -> Spec {
        Spec {
            oci_version: tavik_runtime::spec::OCI_SPEC_VERSION.to_string(),
            process: Some(Process {
                terminal: false,
                user,
                args,
                env: vec!["PATH=/bin".to_string()],
                cwd: "/".to_string(),
                capabilities: None,
                no_new_privileges: true,
            }),
            root: Some(Root {
                path: "rootfs".to_string(),
                readonly: false,
            }),
            hostname: Some("tavik-rootless".to_string()),
            mounts: vec![],
            linux: Some(Linux {
                namespaces: vec![
                    LinuxNamespace {
                        ns_type: LinuxNamespaceType::User,
                        path: None,
                    },
                    LinuxNamespace {
                        ns_type: LinuxNamespaceType::Pid,
                        path: None,
                    },
                    LinuxNamespace {
                        ns_type: LinuxNamespaceType::Mount,
                        path: None,
                    },
                    LinuxNamespace {
                        ns_type: LinuxNamespaceType::Ipc,
                        path: None,
                    },
                    LinuxNamespace {
                        ns_type: LinuxNamespaceType::Uts,
                        path: None,
                    },
                    LinuxNamespace {
                        ns_type: LinuxNamespaceType::Network,
                        path: None,
                    },
                ],
                uid_mappings,
                gid_mappings,
                cgroups_path: None,
                resources: None,
                seccomp: None,
                masked_paths: vec![],
                readonly_paths: vec![],
            }),
            annotations: std::collections::HashMap::new(),
        }
    }

    fn wait_stopped(executor: &ContainerExecutor, id: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let state = executor.load_state(id).unwrap();
            if state.status == ContainerStatus::Stopped {
                return;
            }
            if Instant::now() >= deadline {
                let logs = executor.logs(id).unwrap_or_default();
                panic!(
                    "Container '{}' did not reach Stopped state (last: {:?}, stdout: {:?}, stderr: {:?})",
                    id, state.status, logs.0, logs.1
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn current_username(uid: u32) -> Option<String> {
        let pw = unsafe { libc::getpwuid(uid as libc::uid_t) };
        if pw.is_null() {
            return None;
        }
        let name_ptr = unsafe { (*pw).pw_name };
        if name_ptr.is_null() {
            return None;
        }
        unsafe { std::ffi::CStr::from_ptr(name_ptr) }
            .to_str()
            .ok()
            .map(str::to_owned)
    }

    #[test]
    fn test_rootless_single_id_mapping_lifecycle() {
        let euid = unsafe { libc::geteuid() };
        let egid = unsafe { libc::getegid() };
        if euid == 0 {
            eprintln!("Skipping unprivileged rootless single-ID test (running as root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = copy_busybox_rootfs(&bundle_dir);

        let spec = base_rootless_spec(
            vec![LinuxIdMapping {
                container_id: 0,
                host_id: euid,
                size: 1,
            }],
            vec![LinuxIdMapping {
                container_id: 0,
                host_id: egid,
                size: 1,
            }],
            User {
                uid: 0,
                gid: 0,
                additional_gids: vec![],
            },
            vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "echo pid=$$ uid=$(/bin/busybox id -u) gid=$(/bin/busybox id -g) host=$(/bin/busybox hostname) > /tmp/out; /bin/busybox cat /proc/self/uid_map > /tmp/uid_map; /bin/busybox cat /proc/self/setgroups > /tmp/setgroups".to_string(),
            ],
        );
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
        let id = "rootless-single-01";
        let created = executor.create(id, &bundle_dir).unwrap();
        assert_eq!(created.status, ContainerStatus::Created);

        executor.start(id).unwrap();
        wait_stopped(&executor, id);

        let out = fs::read_to_string(rootfs.join("tmp/out")).unwrap();
        assert_eq!(out.trim(), "pid=1 uid=0 gid=0 host=tavik-rootless");

        let uid_map = fs::read_to_string(rootfs.join("tmp/uid_map")).unwrap();
        let fields: Vec<&str> = uid_map.split_whitespace().collect();
        assert_eq!(fields, vec!["0", &euid.to_string(), "1"]);

        let setgroups = fs::read_to_string(rootfs.join("tmp/setgroups")).unwrap();
        assert_eq!(setgroups.trim(), "deny");

        executor.delete(id, false).unwrap();
        assert!(!state_dir.join(id).exists());
    }

    #[test]
    fn test_rootless_readonly_rootfs() {
        let euid = unsafe { libc::geteuid() };
        let egid = unsafe { libc::getegid() };
        if euid == 0 {
            eprintln!("Skipping unprivileged read-only rootfs test (running as root)");
            return;
        }

        let temp = tempdir().unwrap();
        let bundle_dir = temp.path().join("bundle");
        let rootfs = copy_busybox_rootfs(&bundle_dir);
        let map = |host_id| {
            vec![LinuxIdMapping {
                container_id: 0,
                host_id,
                size: 1,
            }]
        };
        let mut spec = base_rootless_spec(
            map(euid),
            map(egid),
            User {
                uid: 0,
                gid: 0,
                additional_gids: vec![],
            },
            vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "echo x > /tmp/written; test -r /proc/self/status && echo proc-ok; echo done"
                    .to_string(),
            ],
        );
        spec.root.as_mut().unwrap().readonly = true;
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let executor = ContainerExecutor::new(temp.path().join("state")).unwrap();
        let id = "rootless-readonly-01";
        executor.create(id, &bundle_dir).unwrap();
        executor.start(id).unwrap();
        wait_stopped(&executor, id);

        let (stdout, stderr) = executor.logs(id).unwrap();
        assert_eq!(stdout, "proc-ok\ndone\n", "stderr: {stderr}");
        assert!(stderr.contains("Read-only file system"), "stderr: {stderr}");
        assert!(!rootfs.join("tmp/written").exists());
        executor.delete(id, false).unwrap();
    }

    /// Spec for a shell script run as container root, mapped to the current user only.
    fn single_id_script_spec(script: &str) -> Spec {
        let map = |host_id| {
            vec![LinuxIdMapping {
                container_id: 0,
                host_id,
                size: 1,
            }]
        };
        base_rootless_spec(
            map(unsafe { libc::geteuid() }),
            map(unsafe { libc::getegid() }),
            User {
                uid: 0,
                gid: 0,
                additional_gids: vec![],
            },
            ["/bin/busybox", "sh", "-c", script]
                .map(String::from)
                .to_vec(),
        )
    }

    fn bind(source: &Path, destination: &str, options: &[&str]) -> Mount {
        Mount {
            destination: destination.to_string(),
            source: Some(source.to_str().unwrap().to_string()),
            mount_type: Some("bind".to_string()),
            options: options.iter().map(|o| o.to_string()).collect(),
        }
    }

    fn write_spec(bundle_dir: &Path, spec: &Spec) {
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(spec).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn test_rootless_mounts_are_applied() {
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("Skipping unprivileged mounts test (running as root)");
            return;
        }

        let temp = tempdir().unwrap();
        let bundle_dir = temp.path().join("bundle");
        let rootfs = copy_busybox_rootfs(&bundle_dir);
        let shared = temp.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::write(shared.join("hello"), "from-host\n").unwrap();

        let mut spec = single_id_script_spec(
            "/bin/busybox cat /data/ro/hello /data/file; \
             echo x > /data/ro/blocked || echo ro-blocked; \
             echo out > /data/rw/written && echo rw-ok; \
             echo x > /tmp/scratch && echo tmp-ok; \
             echo x > /blocked || echo root-blocked; \
             echo x > /dev/null && echo null-ok; \
             test -c /dev/urandom && test -d /dev/shm && test -e /dev/ptmx && echo dev-ok; \
             test -d /sys/class && echo sys-ok; \
             /bin/busybox ls -A / | /bin/busybox grep pivot; echo done",
        );
        spec.root.as_mut().unwrap().readonly = true;
        spec.mounts = Spec::default_linux().mounts;
        spec.mounts.extend([
            Mount {
                destination: "/tmp".to_string(),
                source: None,
                mount_type: Some("tmpfs".to_string()),
                options: vec!["nosuid".to_string(), "size=64k".to_string()],
            },
            bind(&shared, "/data/ro", &["rbind", "ro"]),
            bind(&shared, "/data/rw", &["bind", "nosuid"]),
            bind(&shared.join("hello"), "/data/file", &[]),
        ]);
        write_spec(&bundle_dir, &spec);

        let executor = ContainerExecutor::new(temp.path().join("state")).unwrap();
        let id = "rootless-mounts-01";
        executor.create(id, &bundle_dir).unwrap();
        executor.start(id).unwrap();
        wait_stopped(&executor, id);

        let (stdout, stderr) = executor.logs(id).unwrap();
        assert_eq!(
            stdout.lines().collect::<Vec<_>>(),
            [
                "from-host",
                "from-host",
                "ro-blocked",
                "rw-ok",
                "tmp-ok",
                "root-blocked",
                "null-ok",
                "dev-ok",
                "sys-ok",
                "done"
            ],
            "stderr: {stderr}"
        );
        assert_eq!(fs::read_to_string(shared.join("written")).unwrap(), "out\n");
        assert!(!shared.join("blocked").exists());
        assert!(!rootfs.join("tmp/scratch").exists());
        executor.delete(id, false).unwrap();
    }

    #[test]
    fn test_rootless_mount_destination_cannot_escape_rootfs() {
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("Skipping unprivileged mount escape test (running as root)");
            return;
        }

        let temp = tempdir().unwrap();
        let host_dir = temp.path().join("host");
        fs::create_dir(&host_dir).unwrap();
        let host = host_dir.to_str().unwrap();

        // The first link stays inside the rootfs and must work, which shows that the
        // others fail because of where they point.
        for (n, (link_target, destination, refusal)) in [
            ("/tmp".to_string(), "/link/evil", None),
            (
                format!("/.pivot_root{host}"),
                "/link/evil",
                Some("File exists"),
            ),
            (host.to_string(), "/link/evil", Some("File exists")),
            (
                "/proc/self/root".to_string(),
                "/link/evil",
                Some("symbolic links"),
            ),
            (
                "/proc/sys".to_string(),
                "/link",
                Some("over /proc is not allowed"),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let bundle_dir = temp.path().join(format!("bundle-{n}"));
            let rootfs = copy_busybox_rootfs(&bundle_dir);
            std::os::unix::fs::symlink(&link_target, rootfs.join("link")).unwrap();
            let mut spec = single_id_script_spec("true");
            spec.mounts = vec![Mount {
                destination: destination.to_string(),
                source: None,
                mount_type: Some("tmpfs".to_string()),
                options: vec![],
            }];
            write_spec(&bundle_dir, &spec);

            let executor = ContainerExecutor::new(temp.path().join("state")).unwrap();
            let id = format!("rootless-escape-{n}");
            match (executor.create(&id, &bundle_dir), refusal) {
                (Ok(_), None) => executor.delete(&id, true).unwrap(),
                (Err(e), Some(reason)) => assert!(
                    e.to_string().contains(reason),
                    "link to {link_target}: expected {reason:?}, got: {e}"
                ),
                (result, _) => panic!("mount through link to {link_target}: {result:?}"),
            }
            assert_eq!(fs::read_dir(&host_dir).unwrap().count(), 0);
        }
    }

    #[test]
    fn test_rootless_create_reports_full_setup_error() {
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("Skipping unprivileged setup error test (running as root)");
            return;
        }

        let temp = tempdir().unwrap();
        let bundle_dir = temp.path().join("bundle");
        copy_busybox_rootfs(&bundle_dir);
        // The reason comes after a long path, so a short buffer would cut it off.
        let destination = format!("/{}", ["d".repeat(200).as_str(); 4].join("/"));
        let mut spec = single_id_script_spec("true");
        spec.mounts = vec![Mount {
            destination: destination.clone(),
            source: None,
            mount_type: Some("nosuchfs".to_string()),
            options: vec![],
        }];
        write_spec(&bundle_dir, &spec);

        let executor = ContainerExecutor::new(temp.path().join("state")).unwrap();
        let err = executor
            .create("rootless-setup-error", &bundle_dir)
            .unwrap_err()
            .to_string();
        assert!(err.contains(&destination), "unexpected error: {err}");
        assert!(
            err.contains("nosuchfs: No such device"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_rootless_single_id_rejects_additional_gids() {
        let euid = unsafe { libc::geteuid() };
        let egid = unsafe { libc::getegid() };
        if euid == 0 {
            eprintln!("Skipping unprivileged setgroups-denied test (running as root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let _rootfs = copy_busybox_rootfs(&bundle_dir);

        let spec = base_rootless_spec(
            vec![LinuxIdMapping {
                container_id: 0,
                host_id: euid,
                size: 1,
            }],
            vec![LinuxIdMapping {
                container_id: 0,
                host_id: egid,
                size: 1,
            }],
            User {
                uid: 0,
                gid: 0,
                additional_gids: vec![0],
            },
            vec!["/bin/busybox".to_string(), "true".to_string()],
        );
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
        let id = "rootless-setgroups-deny-01";
        executor.create(id, &bundle_dir).unwrap();
        let err = executor.start(id).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("setgroups"),
            "Expected setgroups error, got: {}",
            msg
        );

        executor.delete(id, true).unwrap();
        assert!(!state_dir.join(id).exists());
    }

    #[test]
    fn test_rootless_multi_range_subid_mapping() {
        let euid = unsafe { libc::geteuid() };
        let egid = unsafe { libc::getegid() };
        if euid == 0 {
            eprintln!("Skipping unprivileged subuid/subgid test (running as root)");
            return;
        }
        let Ok(subuid) = fs::read_to_string("/etc/subuid") else {
            eprintln!("Skipping subuid/subgid test (/etc/subuid missing)");
            return;
        };
        let Ok(subgid) = fs::read_to_string("/etc/subgid") else {
            eprintln!("Skipping subuid/subgid test (/etc/subgid missing)");
            return;
        };
        let username = current_username(euid);
        let u_ranges =
            tavik_runtime::userns::parse_subid_ranges(&subuid, username.as_deref(), euid);
        let g_ranges =
            tavik_runtime::userns::parse_subid_ranges(&subgid, username.as_deref(), egid);
        let (Some(u_range), Some(g_range)) = (u_ranges.first(), g_ranges.first()) else {
            eprintln!("Skipping subuid/subgid test (no subordinate ID ranges for current user)");
            return;
        };
        if u_range.count < 2001 || g_range.count < 2001 {
            eprintln!("Skipping subuid/subgid test (subordinate range too small)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = copy_busybox_rootfs(&bundle_dir);

        let spec = base_rootless_spec(
            vec![
                LinuxIdMapping {
                    container_id: 0,
                    host_id: euid,
                    size: 1,
                },
                LinuxIdMapping {
                    container_id: 1,
                    host_id: u_range.start,
                    size: u_range.count,
                },
            ],
            vec![
                LinuxIdMapping {
                    container_id: 0,
                    host_id: egid,
                    size: 1,
                },
                LinuxIdMapping {
                    container_id: 1,
                    host_id: g_range.start,
                    size: g_range.count,
                },
            ],
            User {
                uid: 1000,
                gid: 1000,
                additional_gids: vec![2000],
            },
            vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "echo pid=$$ uid=$(/bin/busybox id -u) gid=$(/bin/busybox id -g) groups=$(/bin/busybox id -G) > /tmp/out; /bin/busybox cat /proc/self/uid_map > /tmp/uid_map; /bin/busybox mkdir /tmp/private; echo x > /tmp/private/f".to_string(),
            ],
        );
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
        let id = "rootless-subid-01";
        executor.create(id, &bundle_dir).unwrap();
        executor.start(id).unwrap();
        wait_stopped(&executor, id);

        let out = fs::read_to_string(rootfs.join("tmp/out")).unwrap();
        assert!(
            out.trim().contains("pid=1 uid=1000 gid=1000"),
            "Unexpected output: {}",
            out
        );
        assert!(
            out.contains("2000"),
            "Expected supplementary gid 2000 in output: {}",
            out
        );

        let uid_map = fs::read_to_string(rootfs.join("tmp/uid_map")).unwrap();
        let lines: Vec<Vec<&str>> = uid_map
            .lines()
            .map(|l| l.split_whitespace().collect())
            .collect();
        assert_eq!(lines.len(), 2, "Expected 2 uid_map entries: {}", uid_map);
        assert_eq!(lines[0], vec!["0", &euid.to_string(), "1"]);
        assert_eq!(
            lines[1],
            vec!["1", &u_range.start.to_string(), &u_range.count.to_string()]
        );

        executor.delete(id, false).unwrap();
        assert!(!state_dir.join(id).exists());

        // We cannot remove a subordinate user's directory ourselves, only inside the userns.
        assert!(fs::remove_dir_all(rootfs.join("tmp/private")).is_err());
        remove_bundle(&bundle_dir).unwrap();
        assert!(!bundle_dir.exists());
    }

    #[test]
    fn test_rootless_empty_mappings_fail_closed() {
        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let _rootfs = copy_busybox_rootfs(&bundle_dir);

        let spec = base_rootless_spec(
            vec![],
            vec![],
            User {
                uid: 0,
                gid: 0,
                additional_gids: vec![],
            },
            vec!["/bin/busybox".to_string(), "true".to_string()],
        );
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
        let id = "rootless-empty-map-01";
        let err = executor.create(id, &bundle_dir).unwrap_err();
        assert!(
            err.to_string().contains("uidMappings"),
            "Unexpected error: {}",
            err
        );
        let _ = executor.delete(id, true);
    }

    #[test]
    fn test_rootless_delegated_cgroup_v2_limits() {
        let euid = unsafe { libc::geteuid() };
        let egid = unsafe { libc::getegid() };
        if euid == 0 {
            eprintln!("Skipping rootless delegated cgroup v2 test (running as root)");
            return;
        }
        let Ok(mgr) = tavik_cgroups::CgroupManager::for_process(None) else {
            eprintln!(
                "Skipping rootless delegated cgroup v2 test (no delegated writable cgroup scope; run inside `systemd-run --user --scope -p Delegate=yes ...`)"
            );
            return;
        };

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = copy_busybox_rootfs(&bundle_dir);

        let mut spec = base_rootless_spec(
            vec![LinuxIdMapping {
                container_id: 0,
                host_id: euid,
                size: 1,
            }],
            vec![LinuxIdMapping {
                container_id: 0,
                host_id: egid,
                size: 1,
            }],
            User {
                uid: 0,
                gid: 0,
                additional_gids: vec![],
            },
            vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "echo ok > /tmp/cg.out; /bin/busybox sleep 0.2".to_string(),
            ],
        );
        spec.linux.as_mut().unwrap().resources = Some(tavik_cgroups::CgroupResources {
            cpu: None,
            memory: Some(tavik_cgroups::MemoryResources {
                limit: Some(64 * 1024 * 1024),
                high: None,
                swap: None,
            }),
            pids: Some(tavik_cgroups::PidResources { limit: Some(16) }),
        });
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
        let id = "rootless-cgroup-01";
        let created = executor.create(id, &bundle_dir).unwrap();
        assert_eq!(created.status, ContainerStatus::Created);

        let parent_file = state_dir.join(id).join("cgroup.parent");
        let persisted_parent = fs::read_to_string(&parent_file)
            .expect("Expected cgroup.parent marker for rootless container");
        let expected_parent = mgr.parent_path().to_string_lossy().to_string();
        assert_eq!(persisted_parent.trim(), expected_parent);

        let container_cg = mgr.container_cgroup_dir(id).unwrap();
        assert_eq!(
            fs::read_to_string(container_cg.join("memory.max"))
                .unwrap()
                .trim(),
            "67108864"
        );
        assert_eq!(
            fs::read_to_string(container_cg.join("pids.max"))
                .unwrap()
                .trim(),
            "16"
        );

        executor.start(id).unwrap();
        wait_stopped(&executor, id);

        let out = fs::read_to_string(rootfs.join("tmp/cg.out")).unwrap();
        assert_eq!(out.trim(), "ok");

        executor.delete(id, false).unwrap();
        assert!(
            !container_cg.exists(),
            "Delegated cgroup dir should be removed on delete"
        );
        assert!(!state_dir.join(id).exists());
    }

    #[test]
    fn test_rootless_overlayfs_two_container_isolation() {
        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let lower_bundle = temp.path().join("lower_bundle");
        let lower_dir = copy_busybox_rootfs(&lower_bundle);
        fs::write(lower_dir.join("shared.txt"), "from-lower\n").unwrap();

        let euid = unsafe { libc::geteuid() };
        let egid = unsafe { libc::getegid() };

        let make_overlay_bundle = |name: &str, cmd: &str| {
            let bundle_dir = temp.path().join(name);
            let rootfs = bundle_dir.join("rootfs");
            let upper = bundle_dir.join("upper");
            let work = bundle_dir.join("work");
            fs::create_dir_all(&rootfs).unwrap();
            fs::create_dir_all(&upper).unwrap();
            fs::create_dir_all(&work).unwrap();

            let mut spec = base_rootless_spec(
                vec![LinuxIdMapping {
                    container_id: 0,
                    host_id: euid,
                    size: 1,
                }],
                vec![LinuxIdMapping {
                    container_id: 0,
                    host_id: egid,
                    size: 1,
                }],
                User {
                    uid: 0,
                    gid: 0,
                    additional_gids: vec![],
                },
                vec![
                    "/bin/busybox".to_string(),
                    "sh".to_string(),
                    "-c".to_string(),
                    cmd.to_string(),
                ],
            );
            spec.annotations.insert(
                "tavik.overlay.lowerdir".to_string(),
                lower_dir.to_string_lossy().into_owned(),
            );
            spec.annotations.insert(
                "tavik.overlay.upperdir".to_string(),
                upper.to_string_lossy().into_owned(),
            );
            spec.annotations.insert(
                "tavik.overlay.workdir".to_string(),
                work.to_string_lossy().into_owned(),
            );
            fs::write(
                bundle_dir.join("config.json"),
                serde_json::to_string_pretty(&spec).unwrap(),
            )
            .unwrap();
            (bundle_dir, upper)
        };

        let (bundle_a, upper_a) = make_overlay_bundle(
            "bundle-a",
            "echo only-in-a > /marker-a && echo from-a > /shared.txt",
        );
        let (bundle_b, upper_b) = make_overlay_bundle(
            "bundle-b",
            "test ! -e /marker-a && echo B_ISOLATED > /marker-b && /bin/busybox cat /shared.txt > /seen-shared.txt",
        );

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let id_a = "rootless-overlay-a";
        let id_b = "rootless-overlay-b";

        executor.create(id_a, &bundle_a).unwrap();
        executor.start(id_a).unwrap();
        wait_stopped(&executor, id_a);

        let (_, stderr_a) = executor.logs(id_a).unwrap();
        assert!(
            stderr_a.is_empty(),
            "Container A stderr was not empty: {}",
            stderr_a
        );
        assert_eq!(
            fs::read_to_string(upper_a.join("marker-a")).unwrap().trim(),
            "only-in-a"
        );
        assert_eq!(
            fs::read_to_string(upper_a.join("shared.txt"))
                .unwrap()
                .trim(),
            "from-a"
        );
        assert!(
            !lower_dir.join("marker-a").exists(),
            "Container A write leaked into shared lowerdir"
        );
        assert_eq!(
            fs::read_to_string(lower_dir.join("shared.txt"))
                .unwrap()
                .trim(),
            "from-lower",
            "Container A copy-up modified shared lowerdir"
        );

        // Delete container A and its bundle before starting container B.
        executor.delete(id_a, false).unwrap();
        remove_bundle(&bundle_a).unwrap();

        executor.create(id_b, &bundle_b).unwrap();
        executor.start(id_b).unwrap();
        wait_stopped(&executor, id_b);

        let (_, stderr_b) = executor.logs(id_b).unwrap();
        assert!(
            stderr_b.is_empty(),
            "Container B stderr was not empty: {}",
            stderr_b
        );
        assert_eq!(
            fs::read_to_string(upper_b.join("marker-b")).unwrap().trim(),
            "B_ISOLATED"
        );
        assert_eq!(
            fs::read_to_string(upper_b.join("seen-shared.txt"))
                .unwrap()
                .trim(),
            "from-lower"
        );
        assert!(!lower_dir.join("marker-b").exists());
        assert_eq!(
            fs::read_to_string(lower_dir.join("shared.txt"))
                .unwrap()
                .trim(),
            "from-lower"
        );

        executor.delete(id_b, false).unwrap();
        remove_bundle(&bundle_b).unwrap();
    }

    #[test]
    fn test_rootless_stale_control_socket_recovery_and_force_delete() {
        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let _rootfs = copy_busybox_rootfs(&bundle_dir);

        let euid = unsafe { libc::geteuid() };
        let egid = unsafe { libc::getegid() };
        let spec = base_rootless_spec(
            vec![LinuxIdMapping {
                container_id: 0,
                host_id: euid,
                size: 1,
            }],
            vec![LinuxIdMapping {
                container_id: 0,
                host_id: egid,
                size: 1,
            }],
            User {
                uid: 0,
                gid: 0,
                additional_gids: vec![],
            },
            vec![
                "/bin/busybox".to_string(),
                "sleep".to_string(),
                "30".to_string(),
            ],
        );
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
        let id = "rootless-stale-sock";
        let created = executor.create(id, &bundle_dir).unwrap();
        let init = executor.load_init_identity(id, &created).unwrap().unwrap();
        let supervisor = executor
            .load_supervisor_identity(id, &created)
            .unwrap()
            .unwrap();
        assert!(init.is_alive().unwrap() && supervisor.is_alive().unwrap());

        // Replace control.sock with a dead bound Unix socket (no active listener).
        let sock_path = executor.container_dir(id).join("control.sock");
        let _ = fs::remove_file(&sock_path);
        let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        drop(listener);
        assert!(sock_path.exists());

        // Force delete must recover cleanly from the stale control socket.
        executor.delete(id, true).unwrap();
        assert!(!executor.container_dir(id).exists());
        assert!(executor.list().unwrap().is_empty());
        let deadline = Instant::now() + Duration::from_secs(5);
        while init.is_alive().unwrap() || supervisor.is_alive().unwrap() {
            assert!(Instant::now() < deadline, "delete left processes running");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The process that creates and starts the container exits, as a daemon would when it
    /// restarts. The container must keep running, and a new process must be able to stop it.
    #[test]
    fn test_rootless_container_outlives_its_creator() {
        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let _rootfs = copy_busybox_rootfs(&bundle_dir);

        let euid = unsafe { libc::geteuid() };
        let egid = unsafe { libc::getegid() };
        let spec = base_rootless_spec(
            vec![LinuxIdMapping {
                container_id: 0,
                host_id: euid,
                size: 1,
            }],
            vec![LinuxIdMapping {
                container_id: 0,
                host_id: egid,
                size: 1,
            }],
            User {
                uid: 0,
                gid: 0,
                additional_gids: vec![],
            },
            vec![
                "/bin/busybox".to_string(),
                "sleep".to_string(),
                "30".to_string(),
            ],
        );
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let id = "rootless-restart-01";
        // Not `output()`: the supervisor keeps its caller's stdout and stderr open, so waiting
        // for them to close would block until the container exits.
        let tavikr = |args: &[&std::ffi::OsStr]| {
            let status = std::process::Command::new(tavikr_path())
                .arg("--root")
                .arg(&state_dir)
                .args(args)
                .status()
                .unwrap();
            assert!(status.success(), "tavikr {:?}: {}", args, status);
        };
        tavikr(&[
            "create".as_ref(),
            id.as_ref(),
            "--bundle".as_ref(),
            bundle_dir.as_ref(),
        ]);
        tavikr(&["start".as_ref(), id.as_ref()]);

        let executor2 = ContainerExecutor::new(state_dir.clone()).unwrap();
        let listed = executor2.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, id);
        assert_eq!(listed[0].status, ContainerStatus::Running);
        let init = executor2.load_init_identity(id, &listed[0]).unwrap();
        assert!(init.unwrap().is_alive().unwrap());

        let stopped = executor2
            .stop(id, Some(15), Some(Duration::from_secs(5)))
            .unwrap();
        assert_eq!(stopped.status, ContainerStatus::Stopped);

        executor2.delete(id, false).unwrap();
        assert!(executor2.list().unwrap().is_empty());
    }

    #[test]
    fn test_rootless_overlayfs_state_retained_and_repeated_delete_errors() {
        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let lower_bundle = temp.path().join("lower_bundle");
        let lower_dir = copy_busybox_rootfs(&lower_bundle);
        fs::write(lower_dir.join("base.txt"), "base-data\n").unwrap();

        let bundle_dir = temp.path().join("overlay-bundle");
        let rootfs = bundle_dir.join("rootfs");
        let upper = bundle_dir.join("upper");
        let work = bundle_dir.join("work");
        fs::create_dir_all(&rootfs).unwrap();
        fs::create_dir_all(&upper).unwrap();
        fs::create_dir_all(&work).unwrap();

        let euid = unsafe { libc::geteuid() };
        let egid = unsafe { libc::getegid() };
        let mut spec = base_rootless_spec(
            vec![LinuxIdMapping {
                container_id: 0,
                host_id: euid,
                size: 1,
            }],
            vec![LinuxIdMapping {
                container_id: 0,
                host_id: egid,
                size: 1,
            }],
            User {
                uid: 0,
                gid: 0,
                additional_gids: vec![],
            },
            vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "echo retained-value > /persisted.txt; mkdir /ro; echo x > /ro/f; chmod 555 /ro"
                    .to_string(),
            ],
        );
        spec.annotations.insert(
            "tavik.overlay.lowerdir".to_string(),
            lower_dir.to_string_lossy().into_owned(),
        );
        spec.annotations.insert(
            "tavik.overlay.upperdir".to_string(),
            upper.to_string_lossy().into_owned(),
        );
        spec.annotations.insert(
            "tavik.overlay.workdir".to_string(),
            work.to_string_lossy().into_owned(),
        );
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let id = "rootless-overlay-retain";
        {
            let executor1 = ContainerExecutor::new(state_dir.clone()).unwrap();
            executor1.create(id, &bundle_dir).unwrap();
            executor1.start(id).unwrap();
            wait_stopped(&executor1, id);
        }

        // Fresh executor sees retained stopped state and untouched lowerdir.
        let executor2 = ContainerExecutor::new(state_dir).unwrap();
        let state = executor2.load_state(id).unwrap();
        assert_eq!(state.status, ContainerStatus::Stopped);
        assert_eq!(
            fs::read_to_string(upper.join("persisted.txt"))
                .unwrap()
                .trim(),
            "retained-value"
        );
        assert!(!lower_dir.join("persisted.txt").exists());
        assert_eq!(
            fs::read_to_string(lower_dir.join("base.txt"))
                .unwrap()
                .trim(),
            "base-data"
        );

        // First delete succeeds; repeated delete fails cleanly (no panic, no leftover state).
        executor2.delete(id, false).unwrap();
        assert!(
            executor2.delete(id, false).is_err(),
            "repeated delete of removed container should return an error"
        );
        assert!(executor2.list().unwrap().is_empty());

        remove_bundle(&bundle_dir).unwrap();
        assert!(!bundle_dir.exists());
    }

    #[test]
    fn test_rootless_exec_enters_container_namespaces() {
        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = copy_busybox_rootfs(&bundle_dir);

        let euid = unsafe { libc::geteuid() };
        let egid = unsafe { libc::getegid() };
        let spec = base_rootless_spec(
            vec![LinuxIdMapping {
                container_id: 0,
                host_id: euid,
                size: 1,
            }],
            vec![LinuxIdMapping {
                container_id: 0,
                host_id: egid,
                size: 1,
            }],
            User {
                uid: 0,
                gid: 0,
                additional_gids: vec![],
            },
            vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "echo inside-rootless > /tmp/exec_probe.txt && /bin/busybox sleep 30".to_string(),
            ],
        );
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let id = "rootless-exec-01";
        executor.create(id, &bundle_dir).unwrap();
        executor.start(id).unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while !rootfs.join("tmp/exec_probe.txt").exists() {
            assert!(
                Instant::now() < deadline,
                "Container did not write /tmp/exec_probe.txt in time"
            );
            std::thread::sleep(Duration::from_millis(20));
        }

        let (code, stdout, stderr) = executor
            .exec(
                id,
                &[
                    "/bin/busybox".to_string(),
                    "sh".to_string(),
                    "-c".to_string(),
                    "cat /tmp/exec_probe.txt && echo EXEC_ENV=$MY_VAR && /bin/busybox id -u"
                        .to_string(),
                ],
                &[("MY_VAR".to_string(), "hello".to_string())],
                Some("/tmp"),
            )
            .unwrap();
        assert_eq!(code, 0, "exec stderr: {}", stderr);
        assert!(stdout.contains("inside-rootless"), "stdout: {:?}", stdout);
        assert!(stdout.contains("EXEC_ENV=hello"), "stdout: {:?}", stdout);
        assert!(stdout.contains("0"), "stdout: {:?}", stdout);

        let (exit42, _, _) = executor
            .exec(
                id,
                &[
                    "/bin/busybox".to_string(),
                    "sh".to_string(),
                    "-c".to_string(),
                    "exit 42".to_string(),
                ],
                &[],
                None,
            )
            .unwrap();
        assert_eq!(exit42, 42);

        executor
            .stop(id, Some(15), Some(Duration::from_secs(5)))
            .unwrap();
        executor.delete(id, false).unwrap();
    }

    /// An exec'd command must be confined exactly like the container's init process.
    #[test]
    fn test_rootless_exec_matches_init_restrictions() {
        const STATUS: &str =
            "/bin/busybox grep -E '^(Uid|Gid|Groups|Cap|NoNewPrivs|Seccomp)' /proc/self/status";

        let temp = tempdir().unwrap();
        let bundle_dir = temp.path().join("bundle");
        let rootfs = copy_busybox_rootfs(&bundle_dir);
        let mapping = |host_id| {
            vec![LinuxIdMapping {
                container_id: 0,
                host_id,
                size: 1,
            }]
        };
        let sh = |script: String| {
            vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                script,
            ]
        };
        let mut spec = base_rootless_spec(
            mapping(unsafe { libc::geteuid() }),
            mapping(unsafe { libc::getegid() }),
            User {
                uid: 0,
                gid: 0,
                additional_gids: vec![],
            },
            sh(format!(
                "{STATUS} > /tmp/s && /bin/busybox mv /tmp/s /tmp/status; /bin/busybox sleep 30"
            )),
        );
        let proc = spec.process.as_mut().unwrap();
        proc.cwd = "/tmp".to_string();
        proc.env.push("FROM_SPEC=yes".to_string());
        let caps = vec!["CAP_CHOWN".to_string()];
        proc.capabilities = Some(tavik_runtime::LinuxCapabilities {
            bounding: caps.clone(),
            effective: caps.clone(),
            permitted: caps,
            inheritable: vec![],
            ambient: vec![],
        });
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let executor = ContainerExecutor::new(temp.path().join("state")).unwrap();
        let id = "rootless-exec-confined";
        executor.create(id, &bundle_dir).unwrap();
        executor.start(id).unwrap();
        let status_file = rootfs.join("tmp/status");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !status_file.exists() {
            assert!(Instant::now() < deadline, "init did not write its status");
            std::thread::sleep(Duration::from_millis(20));
        }

        let (code, stdout, stderr) = executor
            .exec(id, &sh(STATUS.to_string()), &[], None)
            .unwrap();
        assert_eq!(code, 0, "stderr: {}", stderr);
        assert!(stdout.contains("NoNewPrivs:\t1"), "{}", stdout);
        assert!(stdout.contains("CapEff:\t0000000000000001"), "{}", stdout);
        assert_eq!(stdout, fs::read_to_string(&status_file).unwrap());

        let (code, stdout, stderr) = executor
            .exec(
                id,
                &sh("pwd; /bin/busybox env".to_string()),
                &[("EXTRA".to_string(), "1".to_string())],
                None,
            )
            .unwrap();
        assert_eq!(code, 0, "stderr: {}", stderr);
        assert!(stdout.starts_with("/tmp\n"), "{}", stdout);
        assert!(stdout.contains("FROM_SPEC=yes"), "{}", stdout);
        assert!(stdout.contains("EXTRA=1"), "{}", stdout);
        // Cargo always sets this for tests, so it stands in for a daemon secret.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        assert!(!stdout.contains("CARGO_MANIFEST_DIR"), "{}", stdout);

        // A missing command is the command's failure; a broken setup is an error.
        let missing = ["/no/such/command".to_string()];
        assert_eq!(executor.exec(id, &missing, &[], None).unwrap().0, 127);
        let config = bundle_dir.join("config.json");
        fs::rename(&config, bundle_dir.join("moved")).unwrap();
        let err = executor
            .exec(id, &sh("true".into()), &[], None)
            .unwrap_err();
        assert!(err.to_string().contains("config.json"), "{}", err);
        fs::rename(bundle_dir.join("moved"), &config).unwrap();

        executor.delete(id, true).unwrap();
        assert!(executor.exec(id, &sh("true".into()), &[], None).is_err());
    }

    /// Finds the helper the same way as the runtime does for tests.
    fn tavikr_path() -> std::path::PathBuf {
        if let Some(path) = std::env::var_os("TAVIKR_PATH") {
            return path.into();
        }
        let exe = std::env::current_exe().unwrap();
        exe.ancestors()
            .map(|dir| dir.join("tavikr"))
            .find(|path| path.is_file())
            .expect("build tavikr first")
    }
}
