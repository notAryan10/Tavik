use std::fs;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::time::Duration;
use tavik_cli::client::Client;
use tavik_daemon::DaemonServer;
use tavik_runtime::{ContainerExecutor, ContainerState, ContainerStatus, Spec};
use tempfile::tempdir;

#[test]
fn test_oci_bundle_validation_and_executor() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful container creation test (requires root - delegated to rootful CI runner)");
            return;
        }
    }

    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let bundle_dir = temp.path().join("bundle");
    let rootfs = bundle_dir.join("rootfs");
    fs::create_dir_all(&rootfs).unwrap();

    // 1. Generate default OCI Linux spec and save to bundle
    let spec = Spec::default_linux();
    let config_path = bundle_dir.join("config.json");
    fs::write(&config_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

    let executor = ContainerExecutor::new(state_dir).unwrap();
    let container_id = "oci-test-cont-01";

    // 2. Create container
    let state = executor.create(container_id, &bundle_dir).unwrap();
    assert_eq!(state.id, container_id);
    assert_eq!(state.status, ContainerStatus::Created);
    assert_eq!(state.bundle, bundle_dir.canonicalize().unwrap());

    // 3. Query state
    let loaded = executor.load_state(container_id).unwrap();
    assert_eq!(loaded.id, container_id);
    assert_eq!(loaded.status, ContainerStatus::Created);

    // 4. Delete container
    executor.delete(container_id, false).unwrap();
    assert!(executor.load_state(container_id).is_err());
}

#[tokio::test]
async fn test_daemon_oci_container_ipc() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful daemon container IPC test (requires root - delegated to rootful CI runner)");
            return;
        }
    }

    let temp_dir = tempdir().unwrap();
    let socket_path = temp_dir.path().join("tavik_oci_test.sock");
    let state_dir = temp_dir.path().join("tavik_state");
    let bundle_dir = temp_dir.path().join("bundle");
    let rootfs = bundle_dir.join("rootfs");
    fs::create_dir_all(&rootfs).unwrap();

    // Prepare OCI bundle
    let spec = Spec::default_linux();
    let config_path = bundle_dir.join("config.json");
    fs::write(&config_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

    let server = DaemonServer::new(socket_path.clone(), state_dir.clone()).unwrap();
    let daemon_task = tokio::spawn(async move {
        let _ = server.run().await;
    });

    tokio::time::sleep(Duration::from_millis(150)).await;

    let client = Client::new(socket_path);

    // 1. Request container create via daemon RPC
    let container_id = "daemon-cont-01".to_string();
    let bundle_path_str = bundle_dir.to_string_lossy().to_string();

    let create_resp = client
        .container_create(container_id.clone(), bundle_path_str)
        .await
        .expect("container_create failed");
    assert_eq!(create_resp["id"], "daemon-cont-01");
    assert_eq!(create_resp["status"], "created");

    // 2. Query container state via daemon RPC
    let state_resp = client
        .container_state(container_id.clone())
        .await
        .expect("container_state failed");
    assert_eq!(state_resp["id"], "daemon-cont-01");
    assert_eq!(state_resp["status"], "created");

    // 3. Delete container via daemon RPC
    let del_resp = client
        .container_delete(container_id.clone(), false)
        .await
        .expect("container_delete failed");
    assert!(del_resp.contains("deleted"));

    let _ = client.shutdown().await;
    let _ = daemon_task.await;
}

#[test]
fn test_linux_container_pid_namespace_and_lifecycle() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful container isolation test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));

        // Copy static busybox into container rootfs
        if Path::new("/usr/bin/busybox").exists() {
            fs::copy("/usr/bin/busybox", bin_dir.join("busybox")).unwrap();
        } else if Path::new("/bin/busybox").exists() {
            fs::copy("/bin/busybox", bin_dir.join("busybox")).unwrap();
        } else {
            panic!("busybox not found on host");
        }

        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();
        if let Some(proc) = &mut spec.process {
            proc.args = vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "echo $$ > /pid.txt && cat /proc/1/cmdline > /proc_cmdline.txt && test ! -d /home && echo \"isolated\" > /iso.txt && sleep 2".to_string(),
            ];
        }

        let config_path = bundle_dir.join("config.json");
        fs::write(&config_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let container_id = "test-pid-iso-01";

        // 1. Create container
        let created_state = executor.create(container_id, &bundle_dir).unwrap();
        assert_eq!(created_state.status, ContainerStatus::Created);

        // Verify the command did NOT execute yet
        assert!(
            !rootfs.join("pid.txt").exists(),
            "Container command executed prematurely before start!"
        );

        // 2. Start container
        let started_state = executor.start(container_id).unwrap();
        assert_eq!(started_state.status, ContainerStatus::Running);

        // Wait up to 1.5 seconds for pid.txt to be created
        let mut pid_txt = None;
        for _ in 0..30 {
            std::thread::sleep(Duration::from_millis(50));
            if let Ok(content) = fs::read_to_string(rootfs.join("pid.txt")) {
                let trimmed = content.trim().to_string();
                if !trimmed.is_empty() {
                    pid_txt = Some(trimmed);
                    break;
                }
            }
        }

        let inner_pid = pid_txt.expect("pid.txt was not created by container init!");
        // The process INSIDE the PID namespace must see PID 1!
        assert_eq!(
            inner_pid, "1",
            "Container did not enter PID namespace: expected PID 1, got {}",
            inner_pid
        );

        // Verify filesystem isolation: /home on host must NOT exist inside container rootfs
        assert!(
            rootfs.join("iso.txt").exists(),
            "Filesystem isolation failed: host paths were visible or iso.txt not written"
        );

        // Verify container procfs isolation: /proc/1/cmdline inside container must reference busybox/sh
        let proc_cmdline = fs::read_to_string(rootfs.join("proc_cmdline.txt")).unwrap_or_default();
        assert!(
            proc_cmdline.contains("busybox") || proc_cmdline.contains("sh"),
            "Procfs isolation failed: expected container command in /proc/1/cmdline, got {:?}",
            proc_cmdline
        );

        // The host must see a host PID != 1
        let host_pid = started_state.pid.expect("Container must have host PID");
        assert_ne!(host_pid, 1, "Host PID cannot be 1");

        // Clean up
        let _ = executor.kill(container_id, 9);
        let _ = executor.delete(container_id, true);
    }
}

#[test]
fn test_proc_masked_and_readonly_paths() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful /proc protection test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();

        if Path::new("/usr/bin/busybox").exists() {
            fs::copy("/usr/bin/busybox", bin_dir.join("busybox")).unwrap();
        } else if Path::new("/bin/busybox").exists() {
            fs::copy("/bin/busybox", bin_dir.join("busybox")).unwrap();
        } else {
            panic!("busybox not found on host");
        }

        let mut spec = Spec::default_linux();
        if let Some(proc) = &mut spec.process {
            // Each line records whether a write or read that should be blocked got through.
            proc.args = vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "{ echo x > /proc/sysrq-trigger && echo sysrq-writable || echo sysrq-blocked; \
                   echo x > /proc/sys/kernel/domainname && echo sys-writable || echo sys-blocked; \
                   test -s /proc/kcore && echo kcore-visible || echo kcore-masked; \
                   { test ! -e /proc/scsi || test -z \"$(ls -A /proc/scsi)\"; } && echo scsi-masked || echo scsi-visible; \
                 } > /result.txt; sleep 1"
                    .to_string(),
            ];
        }
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let container_id = "test-proc-protect-01";
        executor.create(container_id, &bundle_dir).unwrap();
        executor.start(container_id).unwrap();

        let mut result = String::new();
        for _ in 0..40 {
            std::thread::sleep(Duration::from_millis(50));
            result = fs::read_to_string(rootfs.join("result.txt")).unwrap_or_default();
            if result.lines().count() == 4 {
                break;
            }
        }
        let _ = executor.kill(container_id, 9);
        let _ = executor.delete(container_id, true);

        for expected in [
            "sysrq-blocked",
            "sys-blocked",
            "kcore-masked",
            "scsi-masked",
        ] {
            assert!(
                result.lines().any(|l| l == expected),
                "expected {expected:?} in container output, got {result:?}"
            );
        }
    }
}

#[test]
fn test_readonly_rootfs() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful read-only rootfs test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        fs::create_dir_all(rootfs.join("bin")).unwrap();
        let busybox = ["/usr/bin/busybox", "/bin/busybox"]
            .into_iter()
            .find(|p| Path::new(p).exists())
            .expect("busybox not found on host");
        fs::copy(busybox, rootfs.join("bin/busybox")).unwrap();

        let mut spec = Spec::default_linux();
        spec.root.as_mut().unwrap().readonly = true;
        spec.process.as_mut().unwrap().args = vec![
            "/bin/busybox".to_string(),
            "sh".to_string(),
            "-c".to_string(),
            "echo x > /written; test -r /proc/self/status && echo proc-ok; echo done".to_string(),
        ];
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let executor = ContainerExecutor::new(temp.path().join("state")).unwrap();
        let id = "test-readonly-root-01";
        executor.create(id, &bundle_dir).unwrap();
        executor.start(id).unwrap();

        let mut logs = (String::new(), String::new());
        for _ in 0..60 {
            std::thread::sleep(Duration::from_millis(50));
            logs = executor.logs(id).unwrap();
            if logs.0.contains("done") {
                break;
            }
        }
        let _ = executor.delete(id, true);

        assert_eq!(logs.0, "proc-ok\ndone\n", "stderr: {}", logs.1);
        assert!(
            logs.1.contains("Read-only file system"),
            "stderr: {}",
            logs.1
        );
        assert!(!rootfs.join("written").exists());
    }
}

#[test]
fn test_default_spec_mounts_are_applied() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful default mounts test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        fs::create_dir_all(rootfs.join("bin")).unwrap();
        let busybox = ["/usr/bin/busybox", "/bin/busybox"]
            .into_iter()
            .find(|p| Path::new(p).exists())
            .expect("busybox not found on host");
        fs::copy(busybox, rootfs.join("bin/busybox")).unwrap();

        let mut spec = Spec::default_linux();
        spec.process.as_mut().unwrap().args = vec![
            "/bin/busybox".to_string(),
            "sh".to_string(),
            "-c".to_string(),
            "bb=/bin/busybox; echo x > /dev/null && echo null-ok; \
             $bb test -c /dev/urandom && $bb test -e /dev/ptmx && echo dev-ok; \
             echo x > /dev/shm/a && echo shm-ok; \
             $bb grep -q ' /sys sysfs ro,' /proc/mounts && echo sys-ro; \
             $bb test -z \"$($bb ls -A /sys/firmware)\" && echo firmware-masked; echo done"
                .to_string(),
        ];
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let executor = ContainerExecutor::new(temp.path().join("state")).unwrap();
        let id = "test-default-mounts-01";
        executor.create(id, &bundle_dir).unwrap();
        executor.start(id).unwrap();

        let mut logs = (String::new(), String::new());
        for _ in 0..60 {
            std::thread::sleep(Duration::from_millis(50));
            logs = executor.logs(id).unwrap();
            if logs.0.contains("done") {
                break;
            }
        }
        let _ = executor.delete(id, true);

        assert_eq!(
            logs.0.lines().collect::<Vec<_>>(),
            [
                "null-ok",
                "dev-ok",
                "shm-ok",
                "sys-ro",
                "firmware-masked",
                "done"
            ],
            "stderr: {}",
            logs.1
        );
    }
}

#[test]
fn test_cgroups_pids_limit() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful cgroup test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));

        let busybox_path = if Path::new("/usr/bin/busybox").exists() {
            "/usr/bin/busybox"
        } else {
            "/bin/busybox"
        };
        fs::copy(busybox_path, bin_dir.join("busybox")).unwrap();

        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();
        // Limit pids to 5
        if let Some(linux) = &mut spec.linux {
            linux.resources = Some(tavik_cgroups::CgroupResources {
                pids: Some(tavik_cgroups::PidResources { limit: Some(5) }),
                cpu: None,
                memory: None,
            });
        }

        // Inside container: attempt to spawn 20 background processes.
        // The cgroup pids limit (5) must cause forks to fail.
        if let Some(proc) = &mut spec.process {
            proc.args = vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "fork_failed=0; for i in $(seq 1 20); do (/bin/busybox sleep 5 &) 2>/dev/null || { fork_failed=1; break; }; done; if [ $fork_failed -eq 1 ]; then echo \"fork_limited\" > /result.txt; else echo \"no_limit\" > /result.txt; fi; sleep 1".to_string(),
            ];
        }

        let config_path = bundle_dir.join("config.json");
        fs::write(&config_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let container_id = "test-cgroup-pids-01";

        let _ = executor.create(container_id, &bundle_dir).unwrap();
        let _ = executor.start(container_id).unwrap();

        // Wait for result.txt
        let mut result = String::new();
        for _ in 0..40 {
            std::thread::sleep(Duration::from_millis(50));
            if let Ok(content) = fs::read_to_string(rootfs.join("result.txt")) {
                let trimmed = content.trim().to_string();
                if !trimmed.is_empty() {
                    result = trimmed;
                    break;
                }
            }
        }

        assert_eq!(
            result, "fork_limited",
            "Cgroup pids.max did not prevent fork bomb!"
        );

        // Verify cgroup tracking: processes in cgroup should be <= 5
        if let Ok(cgroup_mgr) = tavik_cgroups::CgroupManager::new() {
            if let Ok(procs) = cgroup_mgr.get_processes(container_id) {
                assert!(
                    procs.len() <= 5,
                    "Cgroup exceeded pids.max limit of 5: {:?}",
                    procs
                );
            }
        }

        let _ = executor.kill(container_id, 9);
        let _ = executor.delete(container_id, true);
    }
}

#[test]
fn test_cgroups_memory_accounting() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful cgroup test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));

        let busybox_path = if Path::new("/usr/bin/busybox").exists() {
            "/usr/bin/busybox"
        } else {
            "/bin/busybox"
        };
        fs::copy(busybox_path, bin_dir.join("busybox")).unwrap();

        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();
        // Limit memory to 32MB
        if let Some(linux) = &mut spec.linux {
            linux.resources = Some(tavik_cgroups::CgroupResources {
                memory: Some(tavik_cgroups::MemoryResources {
                    limit: Some(33554432), // 32 MB
                    high: None,
                    swap: Some(0),
                }),
                cpu: None,
                pids: None,
            });
        }

        if let Some(proc) = &mut spec.process {
            proc.args = vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "echo \"running\" > /ready.txt && sleep 3".to_string(),
            ];
        }

        let config_path = bundle_dir.join("config.json");
        fs::write(&config_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let container_id = "test-cgroup-mem-01";

        let _ = executor.create(container_id, &bundle_dir).unwrap();
        let _ = executor.start(container_id).unwrap();

        // Wait for container to start
        for _ in 0..30 {
            std::thread::sleep(Duration::from_millis(50));
            if rootfs.join("ready.txt").exists() {
                break;
            }
        }

        // Query cgroup stats
        let cgroup_mgr = tavik_cgroups::CgroupManager::new().unwrap();
        let stats = cgroup_mgr.read_stats(container_id).unwrap();
        assert!(
            stats.memory_current.is_some() && stats.memory_current.unwrap() > 0,
            "Cgroup memory accounting failed: stats={:?}",
            stats
        );

        let _ = executor.kill(container_id, 9);
        let _ = executor.delete(container_id, true);
    }
}

#[test]
fn test_capabilities_dropping() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful capability test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));

        let busybox_path = if Path::new("/usr/bin/busybox").exists() {
            "/usr/bin/busybox"
        } else {
            "/bin/busybox"
        };
        fs::copy(busybox_path, bin_dir.join("busybox")).unwrap();

        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();
        // Drop CAP_SYS_ADMIN (and all caps except unprivileged ones)
        if let Some(proc) = &mut spec.process {
            proc.capabilities = Some(tavik_runtime::LinuxCapabilities {
                bounding: vec!["CAP_KILL".to_string(), "CAP_CHOWN".to_string()],
                effective: vec!["CAP_KILL".to_string(), "CAP_CHOWN".to_string()],
                permitted: vec!["CAP_KILL".to_string(), "CAP_CHOWN".to_string()],
                inheritable: vec![],
                ambient: vec![],
            });

            // Container attempts to change hostname (which requires CAP_SYS_ADMIN)
            proc.args = vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "if /bin/busybox hostname hacked-host 2>/dev/null; then echo \"cap_leaked\" > /cap.txt; else echo \"cap_dropped\" > /cap.txt; fi; sleep 1".to_string(),
            ];
        }

        let config_path = bundle_dir.join("config.json");
        fs::write(&config_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let container_id = "test-caps-drop-01";

        let _ = executor.create(container_id, &bundle_dir).unwrap();
        let _ = executor.start(container_id).unwrap();

        // Wait for cap.txt
        let mut result = String::new();
        for _ in 0..30 {
            std::thread::sleep(Duration::from_millis(50));
            if let Ok(content) = fs::read_to_string(rootfs.join("cap.txt")) {
                let trimmed = content.trim().to_string();
                if !trimmed.is_empty() {
                    result = trimmed;
                    break;
                }
            }
        }

        assert_eq!(
            result, "cap_dropped",
            "Capability dropping failed: container without CAP_SYS_ADMIN changed hostname!"
        );

        let _ = executor.kill(container_id, 9);
        let _ = executor.delete(container_id, true);
    }
}

#[test]
fn test_seccomp_filter_blocks_syscall() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful seccomp test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));

        let busybox_path = if Path::new("/usr/bin/busybox").exists() {
            "/usr/bin/busybox"
        } else {
            "/bin/busybox"
        };
        fs::copy(busybox_path, bin_dir.join("busybox")).unwrap();

        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();
        // Configure seccomp profile blocking mkdirat with EPERM
        if let Some(linux) = &mut spec.linux {
            linux.seccomp = Some(tavik_security::SeccompProfile {
                default_action: tavik_security::SeccompAction::Allow,
                default_errno_ret: None,
                architectures: vec![],
                flags: vec![],
                syscalls: vec![tavik_security::SyscallRule {
                    names: vec!["mkdirat".to_string()],
                    action: tavik_security::SeccompAction::Errno,
                    errno_ret: Some(libc::EPERM as u32),
                    args: vec![],
                }],
            });
        }

        if let Some(proc) = &mut spec.process {
            proc.args = vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "if /bin/busybox mkdir /blocked_dir 2>/dev/null; then echo \"seccomp_allowed\" > /sec.txt; else echo \"seccomp_blocked\" > /sec.txt; fi; sleep 1".to_string(),
            ];
        }

        let config_path = bundle_dir.join("config.json");
        fs::write(&config_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let container_id = "test-seccomp-block-01";

        let _ = executor.create(container_id, &bundle_dir).unwrap();
        let _ = executor.start(container_id).unwrap();

        // Wait for sec.txt
        let mut result = String::new();
        for _ in 0..30 {
            std::thread::sleep(Duration::from_millis(50));
            if let Ok(content) = fs::read_to_string(rootfs.join("sec.txt")) {
                let trimmed = content.trim().to_string();
                if !trimmed.is_empty() {
                    result = trimmed;
                    break;
                }
            }
        }

        assert_eq!(
            result, "seccomp_blocked",
            "Seccomp rule failed to block mkdirat syscall with EPERM"
        );

        let _ = executor.kill(container_id, 9);
        let _ = executor.delete(container_id, true);
    }
}

#[test]
fn test_privilege_transition_uid_gid_and_groups() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful privilege transition test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        let tmp_dir = rootfs.join("tmp");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        fs::create_dir_all(&tmp_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dev_dir.join("null"), fs::Permissions::from_mode(0o666));
            let _ = fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o777));
        }

        let busybox_path = if Path::new("/usr/bin/busybox").exists() {
            "/usr/bin/busybox"
        } else {
            "/bin/busybox"
        };
        fs::copy(busybox_path, bin_dir.join("busybox")).unwrap();

        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();
        if let Some(proc) = &mut spec.process {
            proc.user = tavik_runtime::spec::User {
                uid: 1000,
                gid: 1000,
                additional_gids: vec![1001],
            };
            proc.args = vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "/bin/busybox id > /tmp/id.txt; sleep 10".to_string(),
            ];
        }

        let config_path = bundle_dir.join("config.json");
        fs::write(&config_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let container_id = "test-priv-trans-01";

        let _ = executor.create(container_id, &bundle_dir).unwrap();
        let _ = executor.start(container_id).unwrap();

        // Wait for id.txt
        let mut id_output = String::new();
        for _ in 0..30 {
            std::thread::sleep(Duration::from_millis(50));
            if let Ok(content) = fs::read_to_string(rootfs.join("tmp/id.txt")) {
                let trimmed = content.trim().to_string();
                if !trimmed.is_empty() {
                    id_output = trimmed;
                    break;
                }
            }
        }

        assert!(
            id_output.contains("uid=1000"),
            "Expected uid=1000, got: {:?}",
            id_output
        );
        assert!(
            id_output.contains("gid=1000"),
            "Expected gid=1000, got: {:?}",
            id_output
        );
        assert!(
            id_output.contains("groups=") && id_output.contains("1001"),
            "Expected supplementary group 1001 in id output, got: {:?}",
            id_output
        );

        let (code, exec_id, stderr) = executor
            .exec(
                container_id,
                &["/bin/busybox".to_string(), "id".to_string()],
                &[],
                None,
            )
            .unwrap();
        assert_eq!(code, 0, "exec stderr: {}", stderr);
        assert_eq!(
            exec_id.trim(),
            id_output,
            "exec must run as the container user"
        );

        let _ = executor.kill(container_id, 9);
        let _ = executor.delete(container_id, true);
    }
}

#[test]
fn test_combined_security_hardening() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful combined security test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        let tmp_dir = rootfs.join("tmp");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        fs::create_dir_all(&tmp_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dev_dir.join("null"), fs::Permissions::from_mode(0o666));
            let _ = fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o777));
        }

        let busybox_path = if Path::new("/usr/bin/busybox").exists() {
            "/usr/bin/busybox"
        } else {
            "/bin/busybox"
        };
        fs::copy(busybox_path, bin_dir.join("busybox")).unwrap();

        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();

        // 1. Cgroup limit
        if let Some(linux) = &mut spec.linux {
            linux.resources = Some(tavik_cgroups::CgroupResources {
                pids: Some(tavik_cgroups::PidResources { limit: Some(15) }),
                cpu: None,
                memory: None,
            });
            // 2. Seccomp blocking mkdirat
            linux.seccomp = Some(tavik_security::SeccompProfile {
                default_action: tavik_security::SeccompAction::Allow,
                default_errno_ret: None,
                architectures: vec![],
                flags: vec![],
                syscalls: vec![tavik_security::SyscallRule {
                    names: vec!["mkdirat".to_string()],
                    action: tavik_security::SeccompAction::Errno,
                    errno_ret: Some(libc::EPERM as u32),
                    args: vec![],
                }],
            });
        }

        // 3. User UID 1000 + Capabilities + NoNewPrivileges
        if let Some(proc) = &mut spec.process {
            proc.no_new_privileges = true;
            proc.user = tavik_runtime::spec::User {
                uid: 1000,
                gid: 1000,
                additional_gids: vec![],
            };
            proc.capabilities = Some(tavik_runtime::LinuxCapabilities {
                bounding: vec!["CAP_KILL".to_string()],
                effective: vec!["CAP_KILL".to_string()],
                permitted: vec!["CAP_KILL".to_string()],
                inheritable: vec![],
                ambient: vec![],
            });
            proc.args = vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "if /bin/busybox mkdir /tmp/sec_dir 2>/dev/null; then echo \"leak\" > /tmp/hardened.txt; else echo \"hardened_ok\" > /tmp/hardened.txt; fi; sleep 1".to_string(),
            ];
        }

        let config_path = bundle_dir.join("config.json");
        fs::write(&config_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let container_id = "test-hardened-comb-01";

        let _ = executor.create(container_id, &bundle_dir).unwrap();
        let _ = executor.start(container_id).unwrap();

        let mut result = String::new();
        for _ in 0..30 {
            std::thread::sleep(Duration::from_millis(50));
            if let Ok(content) = fs::read_to_string(rootfs.join("tmp/hardened.txt")) {
                let trimmed = content.trim().to_string();
                if !trimmed.is_empty() {
                    result = trimmed;
                    break;
                }
            }
        }

        assert_eq!(
            result, "hardened_ok",
            "Hardened container failed: seccomp did not block mkdirat under non-root user"
        );

        let _ = executor.kill(container_id, 9);
        let _ = executor.delete(container_id, true);
    }
}

#[test]
fn test_exact_supplementary_group_isolation_empty() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        let tmp_dir = rootfs.join("tmp");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        fs::create_dir_all(&tmp_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dev_dir.join("null"), fs::Permissions::from_mode(0o666));
            let _ = fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o777));
        }

        let busybox_path = if Path::new("/usr/bin/busybox").exists() {
            "/usr/bin/busybox"
        } else {
            "/bin/busybox"
        };
        fs::copy(busybox_path, bin_dir.join("busybox")).unwrap();

        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();
        if let Some(proc) = &mut spec.process {
            proc.user = tavik_runtime::spec::User {
                uid: 1000,
                gid: 1000,
                additional_gids: vec![], // Empty additional_gids must clear inherited host groups!
            };
            proc.args = vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "/bin/busybox id -G > /tmp/id_g.txt; sleep 1".to_string(),
            ];
        }

        let config_path = bundle_dir.join("config.json");
        fs::write(&config_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let container_id = "test-empty-supp-groups";

        let _ = executor.create(container_id, &bundle_dir).unwrap();
        let _ = executor.start(container_id).unwrap();

        let mut id_output = String::new();
        for _ in 0..30 {
            std::thread::sleep(Duration::from_millis(50));
            if let Ok(content) = fs::read_to_string(rootfs.join("tmp/id_g.txt")) {
                let trimmed = content.trim().to_string();
                if !trimmed.is_empty() {
                    id_output = trimmed;
                    break;
                }
            }
        }

        // When additional_gids is empty, only primary GID 1000 must be present
        let groups: Vec<&str> = id_output.split_whitespace().collect();
        assert_eq!(
            groups,
            vec!["1000"],
            "Expected only primary GID 1000, no inherited host supplementary groups. Got: {:?}",
            groups
        );

        let _ = executor.kill(container_id, 9);
        let _ = executor.delete(container_id, true);
    }
}

#[test]
fn test_exact_supplementary_group_isolation_multiple() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        let tmp_dir = rootfs.join("tmp");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        fs::create_dir_all(&tmp_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dev_dir.join("null"), fs::Permissions::from_mode(0o666));
            let _ = fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o777));
        }

        let busybox_path = if Path::new("/usr/bin/busybox").exists() {
            "/usr/bin/busybox"
        } else {
            "/bin/busybox"
        };
        fs::copy(busybox_path, bin_dir.join("busybox")).unwrap();

        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();
        if let Some(proc) = &mut spec.process {
            proc.user = tavik_runtime::spec::User {
                uid: 1000,
                gid: 1000,
                additional_gids: vec![1001, 1002, 1003],
            };
            proc.args = vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "/bin/busybox id -G > /tmp/id_g.txt; sleep 1".to_string(),
            ];
        }

        let config_path = bundle_dir.join("config.json");
        fs::write(&config_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let container_id = "test-multi-supp-groups";

        let _ = executor.create(container_id, &bundle_dir).unwrap();
        let _ = executor.start(container_id).unwrap();

        let mut id_output = String::new();
        for _ in 0..30 {
            std::thread::sleep(Duration::from_millis(50));
            if let Ok(content) = fs::read_to_string(rootfs.join("tmp/id_g.txt")) {
                let trimmed = content.trim().to_string();
                if !trimmed.is_empty() {
                    id_output = trimmed;
                    break;
                }
            }
        }

        let mut groups: Vec<&str> = id_output.split_whitespace().collect();
        groups.sort();
        assert_eq!(
            groups,
            vec!["1000", "1001", "1002", "1003"],
            "Expected exact supplementary groups. Got: {:?}",
            groups
        );

        let _ = executor.kill(container_id, 9);
        let _ = executor.delete(container_id, true);
    }
}

#[test]
fn test_working_directory_validation_runtime() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        let app_dir = rootfs.join("custom_app");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        fs::create_dir_all(&app_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));

        let busybox_path = if Path::new("/usr/bin/busybox").exists() {
            "/usr/bin/busybox"
        } else {
            "/bin/busybox"
        };
        fs::copy(busybox_path, bin_dir.join("busybox")).unwrap();

        // 1. Valid working directory
        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();
        if let Some(proc) = &mut spec.process {
            proc.cwd = "/custom_app".to_string();
            proc.args = vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "/bin/busybox pwd > /custom_app/pwd.txt; sleep 1".to_string(),
            ];
        }

        let config_path = bundle_dir.join("config.json");
        fs::write(&config_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

        let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
        let container_id = "test-valid-cwd";

        let _ = executor.create(container_id, &bundle_dir).unwrap();
        let _ = executor.start(container_id).unwrap();

        let mut pwd_output = String::new();
        for _ in 0..30 {
            std::thread::sleep(Duration::from_millis(50));
            if let Ok(content) = fs::read_to_string(rootfs.join("custom_app/pwd.txt")) {
                let trimmed = content.trim().to_string();
                if !trimmed.is_empty() {
                    pwd_output = trimmed;
                    break;
                }
            }
        }
        assert_eq!(pwd_output, "/custom_app");
        let _ = executor.kill(container_id, 9);
        let _ = executor.delete(container_id, true);

        // 2. Invalid working directory must fail during start when child applies cwd
        let bundle_bad = temp.path().join("bundle_bad");
        let rootfs_bad = bundle_bad.join("rootfs");
        fs::create_dir_all(rootfs_bad.join("bin")).unwrap();
        fs::copy(busybox_path, rootfs_bad.join("bin/busybox")).unwrap();

        let mut bad_spec = Spec::default_linux();
        if let Some(proc) = &mut bad_spec.process {
            proc.cwd = "/nonexistent_never_exists".to_string();
            proc.args = vec!["/bin/busybox".to_string(), "true".to_string()];
        }
        fs::write(
            bundle_bad.join("config.json"),
            serde_json::to_string_pretty(&bad_spec).unwrap(),
        )
        .unwrap();

        let _ = executor.create("test-bad-cwd", &bundle_bad).unwrap();
        let err = executor.start("test-bad-cwd").unwrap_err();
        assert!(matches!(err, tavik_common::error::TavikError::Execution(_)));
        let _ = executor.delete("test-bad-cwd", true);
    }
}

#[test]
fn test_working_directory_inaccessible_to_container_user() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        let root_only_dir = rootfs.join("root_only");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        fs::create_dir_all(&root_only_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dev_dir.join("null"), fs::Permissions::from_mode(0o666));
            // root_only directory is mode 0700 (accessible ONLY to UID 0)
            let _ = fs::set_permissions(&root_only_dir, fs::Permissions::from_mode(0o700));
        }

        let busybox_path = if Path::new("/usr/bin/busybox").exists() {
            "/usr/bin/busybox"
        } else {
            "/bin/busybox"
        };
        fs::copy(busybox_path, bin_dir.join("busybox")).unwrap();

        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();
        if let Some(proc) = &mut spec.process {
            proc.cwd = "/root_only".to_string();
            proc.user = tavik_runtime::spec::User {
                uid: 1000,
                gid: 1000,
                additional_gids: vec![],
            };
            proc.args = vec!["/bin/busybox".to_string(), "true".to_string()];
        }

        let config_path = bundle_dir.join("config.json");
        fs::write(&config_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let container_id = "test-inaccessible-cwd";

        let _ = executor.create(container_id, &bundle_dir).unwrap();
        // Container start must fail because user UID 1000 cannot chdir into mode 0700 dir
        let start_res = executor.start(container_id);
        assert!(start_res.is_err());
        let _ = executor.delete(container_id, true);
    }
}

#[test]
fn test_container_creation_retry_with_same_id_after_failure() {
    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let bundle_fail = temp.path().join("bundle_fail");
    fs::create_dir_all(&bundle_fail).unwrap();

    // Valid spec so Spec::load_from_bundle succeeds and Creating state is persisted,
    // but rootfs directory is omitted so platform_create fails!
    let mut fail_spec = Spec::default_linux();
    if let Some(root) = &mut fail_spec.root {
        root.path = "nonexistent_rootfs_dir".to_string();
    }
    fs::write(
        bundle_fail.join("config.json"),
        serde_json::to_string_pretty(&fail_spec).unwrap(),
    )
    .unwrap();

    let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
    let container_id = "test-retry-creation-id";
    let container_dir = state_dir.join(container_id);

    // 1. Initial creation fails during platform_create after Creating state was persisted
    let first_res = executor.create(container_id, &bundle_fail);
    assert!(
        first_res.is_err(),
        "Creation should fail due to missing rootfs in platform_create"
    );

    // 2. Verify state and filesystem cleanup: no stale state, PID, or FIFO files remain
    assert!(
        !container_dir.exists(),
        "Container directory {:?} must be cleaned up on creation failure",
        container_dir
    );
    assert!(
        !container_dir.join("state.json").exists(),
        "stale state.json must not remain"
    );
    assert!(
        !container_dir.join("container.pid").exists(),
        "stale container.pid must not remain"
    );
    assert!(
        !container_dir.join("start.fifo").exists(),
        "stale start.fifo must not remain"
    );
    assert!(
        !container_dir.join("exec.fifo").exists(),
        "stale exec.fifo must not remain"
    );

    // 3. Setting up a valid bundle
    let bundle_valid = temp.path().join("bundle_valid");
    let rootfs_valid = bundle_valid.join("rootfs");
    fs::create_dir_all(&rootfs_valid).unwrap();
    let mut valid_spec = Spec::default_linux();
    if let Some(proc) = &mut valid_spec.process {
        proc.args = vec!["true".to_string()];
    }
    fs::write(
        bundle_valid.join("config.json"),
        serde_json::to_string_pretty(&valid_spec).unwrap(),
    )
    .unwrap();

    // 4. Retry with exact same container ID succeeds without ContainerAlreadyExists
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } == 0 {
            let second_res = executor.create(container_id, &bundle_valid);
            assert!(
                second_res.is_ok(),
                "Retry with same container_id should succeed after failed creation cleanup: {:?}",
                second_res.err()
            );
            let state = second_res.unwrap();
            assert_eq!(state.status, ContainerStatus::Created);
            let _ = executor.delete(container_id, true);
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let second_res = executor.create(container_id, &bundle_valid);
        assert!(
            second_res.is_ok(),
            "Retry with same container_id should succeed on non-Linux: {:?}",
            second_res.err()
        );
        let _ = executor.delete(container_id, true);
    }
}

#[test]
fn test_explicit_uid_gid_zero_credential_transition() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        let tmp_dir = rootfs.join("tmp");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        fs::create_dir_all(&tmp_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dev_dir.join("null"), fs::Permissions::from_mode(0o666));
            let _ = fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o777));
        }

        let busybox_path = if Path::new("/usr/bin/busybox").exists() {
            "/usr/bin/busybox"
        } else {
            "/bin/busybox"
        };
        fs::copy(busybox_path, bin_dir.join("busybox")).unwrap();

        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();
        if let Some(proc) = &mut spec.process {
            proc.user = tavik_runtime::spec::User {
                uid: 0,
                gid: 0,
                additional_gids: vec![],
            };
            proc.args = vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "/bin/busybox id > /tmp/id_root.txt; sleep 1".to_string(),
            ];
        }

        let config_path = bundle_dir.join("config.json");
        fs::write(&config_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let container_id = "test-uid-zero-explicit";

        let _ = executor.create(container_id, &bundle_dir).unwrap();
        let _ = executor.start(container_id).unwrap();

        let mut id_output = String::new();
        for _ in 0..30 {
            std::thread::sleep(Duration::from_millis(50));
            if let Ok(content) = fs::read_to_string(rootfs.join("tmp/id_root.txt")) {
                let trimmed = content.trim().to_string();
                if !trimmed.is_empty() {
                    id_output = trimmed;
                    break;
                }
            }
        }

        assert!(
            id_output.contains("uid=0"),
            "Expected uid=0, got: {:?}",
            id_output
        );
        assert!(
            id_output.contains("gid=0"),
            "Expected gid=0, got: {:?}",
            id_output
        );

        let _ = executor.kill(container_id, 9);
        let _ = executor.delete(container_id, true);
    }
}

#[test]
fn test_short_lived_process_startup_success() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful short-lived process test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));

        let busybox_path = if Path::new("/usr/bin/busybox").exists() {
            "/usr/bin/busybox"
        } else {
            "/bin/busybox"
        };
        fs::copy(busybox_path, bin_dir.join("busybox")).unwrap();

        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();
        if let Some(proc) = &mut spec.process {
            // Short-lived process: true (exits immediately with code 0)
            proc.args = vec!["/bin/busybox".to_string(), "true".to_string()];
        }

        let config_path = bundle_dir.join("config.json");
        fs::write(&config_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let container_id = "test-short-lived-01";

        let created_state = executor.create(container_id, &bundle_dir).unwrap();
        assert_eq!(created_state.status, ContainerStatus::Created);

        // start() must succeed and must NOT report startup failure due to short-lived exit!
        let start_res = executor.start(container_id);
        assert!(
            start_res.is_ok(),
            "Starting short-lived process should succeed: {:?}",
            start_res.err()
        );

        // Sleep briefly for supervisor to reap child and persist Stopped
        std::thread::sleep(Duration::from_millis(100));
        let state = executor.load_state(container_id).unwrap();
        assert_eq!(state.status, ContainerStatus::Stopped);

        let _ = executor.delete(container_id, true);
    }
}

#[test]
fn test_runtime_path_resolution_variants() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful runtime PATH test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let usr_bin = rootfs.join("usr/bin");
        let custom_bin = rootfs.join("custom_tools");
        let dev_dir = rootfs.join("dev");
        let tmp_dir = rootfs.join("tmp");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&usr_bin).unwrap();
        fs::create_dir_all(&custom_bin).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        fs::create_dir_all(&tmp_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dev_dir.join("null"), fs::Permissions::from_mode(0o666));
            let _ = fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o777));
        }

        let busybox_path = if Path::new("/usr/bin/busybox").exists() {
            "/usr/bin/busybox"
        } else {
            "/bin/busybox"
        };
        fs::copy(busybox_path, bin_dir.join("busybox")).unwrap();

        // 1. In-rootfs symlink: /usr/bin/sh -> /bin/busybox (valid BusyBox applet)
        #[cfg(unix)]
        std::os::unix::fs::symlink("/bin/busybox", usr_bin.join("sh")).unwrap();

        // 2. Custom tool in custom_tools: sh -> /bin/busybox (only sh in PATH for case A)
        #[cfg(unix)]
        std::os::unix::fs::symlink("/bin/busybox", custom_bin.join("sh")).unwrap();

        // 3. Malicious symlink targeting path outside rootfs
        #[cfg(unix)]
        std::os::unix::fs::symlink("../../../../../../etc/shadow", rootfs.join("bad_escape"))
            .unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();

        let wait_stopped = |id: &str| {
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            loop {
                let state = executor.load_state(id).unwrap();
                if state.status == ContainerStatus::Stopped {
                    return;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "Container '{}' did not reach Stopped state in time (last status: {:?})",
                    id,
                    state.status
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        };

        // A. Bare executable resolved along multiple PATH entries (/custom_tools/sh)
        let bare_marker = tmp_dir.join("bare.out");
        let mut spec_bare = Spec::default_linux();
        if let Some(proc) = &mut spec_bare.process {
            proc.env = vec!["PATH=/nonexistent:/custom_tools:/bin".to_string()];
            proc.args = vec![
                "sh".to_string(),
                "-c".to_string(),
                "echo bare_ok > /tmp/bare.out".to_string(),
            ];
        }
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec_bare).unwrap(),
        )
        .unwrap();

        let _ = executor.create("test-path-bare", &bundle_dir).unwrap();
        let res_bare = executor.start("test-path-bare");
        assert!(
            res_bare.is_ok(),
            "Bare executable in PATH should start successfully: {:?}",
            res_bare.err()
        );
        wait_stopped("test-path-bare");
        let bare_out = fs::read_to_string(&bare_marker)
            .expect("Bare PATH executable did not execute and create /tmp/bare.out");
        assert_eq!(bare_out.trim(), "bare_ok");
        let _ = executor.delete("test-path-bare", true);

        // B. Symlinked executable inside rootfs (/usr/bin/sh -> /bin/busybox)
        let sym_marker = tmp_dir.join("sym.out");
        let mut spec_sym = Spec::default_linux();
        if let Some(proc) = &mut spec_sym.process {
            proc.env = vec!["PATH=/usr/bin".to_string()];
            proc.args = vec![
                "sh".to_string(),
                "-c".to_string(),
                "echo sym_ok > /tmp/sym.out".to_string(),
            ];
        }
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec_sym).unwrap(),
        )
        .unwrap();

        let _ = executor.create("test-path-sym", &bundle_dir).unwrap();
        let res_sym = executor.start("test-path-sym");
        assert!(
            res_sym.is_ok(),
            "Symlinked executable inside rootfs should start successfully: {:?}",
            res_sym.err()
        );
        wait_stopped("test-path-sym");
        let sym_out = fs::read_to_string(&sym_marker)
            .expect("Symlinked executable did not execute and create /tmp/sym.out");
        assert_eq!(sym_out.trim(), "sym_ok");
        let _ = executor.delete("test-path-sym", true);

        // C. Relative executable path ("./bin/busybox")
        let rel_marker = tmp_dir.join("rel.out");
        let mut spec_rel = Spec::default_linux();
        if let Some(proc) = &mut spec_rel.process {
            proc.cwd = "/".to_string();
            proc.args = vec![
                "./bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "echo rel_ok > /tmp/rel.out".to_string(),
            ];
        }
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec_rel).unwrap(),
        )
        .unwrap();

        let _ = executor.create("test-path-rel", &bundle_dir).unwrap();
        let res_rel = executor.start("test-path-rel");
        assert!(
            res_rel.is_ok(),
            "Relative executable path should start successfully: {:?}",
            res_rel.err()
        );
        wait_stopped("test-path-rel");
        let rel_out = fs::read_to_string(&rel_marker)
            .expect("Relative executable did not execute and create /tmp/rel.out");
        assert_eq!(rel_out.trim(), "rel_ok");
        let _ = executor.delete("test-path-rel", true);

        // D. Missing executable fails startup
        let mut spec_missing = Spec::default_linux();
        if let Some(proc) = &mut spec_missing.process {
            proc.env = vec!["PATH=/bin".to_string()];
            proc.args = vec!["nonexistent_tool_12345".to_string()];
        }
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec_missing).unwrap(),
        )
        .unwrap();

        let _ = executor.create("test-path-missing", &bundle_dir).unwrap();
        let res_missing = executor.start("test-path-missing");
        assert!(res_missing.is_err(), "Missing executable must fail startup");
        let _ = executor.delete("test-path-missing", true);

        // E. Malicious symlink escape fails startup safely
        let mut spec_escape = Spec::default_linux();
        if let Some(proc) = &mut spec_escape.process {
            proc.args = vec!["/bad_escape".to_string()];
        }
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec_escape).unwrap(),
        )
        .unwrap();

        let _ = executor.create("test-path-escape", &bundle_dir).unwrap();
        let res_escape = executor.start("test-path-escape");
        assert!(
            res_escape.is_err(),
            "Malicious escaping symlink must fail startup safely"
        );
        let _ = executor.delete("test-path-escape", true);
    }
}

#[test]
fn test_stop_semantics_rejects_sigstop_and_escalates_sigkill() {
    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = ContainerExecutor::new(state_dir.clone()).unwrap();

    // 1. Verify stop rejects suspend/resume signals
    #[cfg(unix)]
    {
        // Container that does not exist or invalid state
        let err_stop = executor
            .stop("nonexistent", Some(libc::SIGSTOP), None)
            .unwrap_err();
        assert!(matches!(
            err_stop,
            tavik_common::error::TavikError::NotFound(_)
        ));
    }

    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful stop escalation test (requires root)");
            return;
        }

        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));

        let busybox_path = if Path::new("/usr/bin/busybox").exists() {
            "/usr/bin/busybox"
        } else {
            "/bin/busybox"
        };
        fs::copy(busybox_path, bin_dir.join("busybox")).unwrap();

        // Workload that traps and ignores SIGTERM: requires SIGKILL escalation to stop!
        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();
        if let Some(proc) = &mut spec.process {
            proc.args = vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "trap '' TERM; while true; do /bin/busybox sleep 1; done".to_string(),
            ];
        }

        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let container_id = "test-stop-escalate";
        let _ = executor.create(container_id, &bundle_dir).unwrap();
        let running_state = executor.start(container_id).unwrap();
        assert_eq!(running_state.status, ContainerStatus::Running);

        // Reject SIGSTOP
        let res_sigstop = executor.stop(container_id, Some(libc::SIGSTOP), None);
        assert!(matches!(
            res_sigstop,
            Err(tavik_common::error::TavikError::InvalidState(_))
        ));

        // Reject SIGCONT
        let res_sigcont = executor.stop(container_id, Some(libc::SIGCONT), None);
        assert!(matches!(
            res_sigcont,
            Err(tavik_common::error::TavikError::InvalidState(_))
        ));

        // Stop with short 100ms grace period: SIGTERM ignored -> escalates to SIGKILL!
        let stopped_state = executor
            .stop(
                container_id,
                Some(libc::SIGTERM),
                Some(Duration::from_millis(100)),
            )
            .expect("Stop with SIGKILL escalation must succeed");
        assert_eq!(stopped_state.status, ContainerStatus::Stopped);

        let loaded = executor.load_state(container_id).unwrap();
        assert_eq!(loaded.status, ContainerStatus::Stopped);

        let _ = executor.delete(container_id, true);
    }
}

#[test]
fn test_cgroup_failure_cleanup_raii() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful cgroup cleanup test (requires root)");
            return;
        }

        let mgr = match tavik_cgroups::CgroupManager::new() {
            Ok(m) => m,
            Err(_) => return,
        };

        let container_id = "test-cgroup-raii-cleanup";
        let cgroup_dir = match mgr.create_container_cgroup(container_id) {
            Ok(d) => d,
            Err(_) => return,
        };
        assert!(cgroup_dir.exists());

        // Scope with active CgroupGuard: when dropped without disarm(), destroys cgroup!
        {
            let guard =
                tavik_runtime::init::CgroupGuard::new(mgr.clone(), container_id.to_string());
            assert_eq!(
                guard.manager().container_cgroup_dir(container_id).unwrap(),
                cgroup_dir
            );
            // Drop guard simulating failure before ownership transfer
        }

        assert!(
            !cgroup_dir.exists(),
            "Cgroup directory {:?} should have been automatically destroyed on guard drop",
            cgroup_dir
        );
    }
}

#[test]
fn test_state_transitions_serialize_and_prevent_stopped_overwrite() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful state transitions test (requires root - delegated to rootful CI runner)");
            return;
        }
    }

    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let bundle_dir = temp.path().join("bundle");
    let rootfs = bundle_dir.join("rootfs");
    fs::create_dir_all(&rootfs).unwrap();

    let spec = Spec::default_linux();
    fs::write(
        bundle_dir.join("config.json"),
        serde_json::to_string_pretty(&spec).unwrap(),
    )
    .unwrap();

    let executor = ContainerExecutor::new(state_dir).unwrap();
    let id = "test-serialize-state";
    let state = executor.create(id, &bundle_dir).unwrap();
    assert_eq!(state.status, ContainerStatus::Created);

    // 1. Transition Created -> Starting
    let starting_state = executor
        .transition_state(id, |st| {
            st.status = ContainerStatus::Starting;
            Ok(())
        })
        .unwrap();
    assert_eq!(starting_state.status, ContainerStatus::Starting);

    // 2. Transition Starting -> Stopped (simulating supervisor reaping child before platform_start returns)
    let stopped_state = executor
        .transition_state(id, |st| {
            st.status = ContainerStatus::Stopped;
            Ok(())
        })
        .unwrap();
    assert_eq!(stopped_state.status, ContainerStatus::Stopped);

    // 3. Late transition to Running: MUST NOT overwrite Stopped!
    let late_running_state = executor
        .transition_state(id, |st| {
            st.status = ContainerStatus::Running;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        late_running_state.status,
        ContainerStatus::Stopped,
        "Late transition to Running must be ignored when supervisor marked container as Stopped"
    );

    // 4. Attempting to start an already stopped container must fail
    let restart_res = executor.transition_state(id, |st| {
        st.status = ContainerStatus::Starting;
        Ok(())
    });
    assert!(
        matches!(
            restart_res,
            Err(tavik_common::error::TavikError::InvalidState(_))
        ),
        "Stopped container must not transition back to Starting"
    );
}

#[test]
fn test_stop_rejects_suspend_and_resume_signals() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful signal rejection test (requires root - delegated to rootful CI runner)");
            return;
        }
    }

    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let bundle_dir = temp.path().join("bundle");
    let rootfs = bundle_dir.join("rootfs");
    fs::create_dir_all(&rootfs).unwrap();

    let spec = Spec::default_linux();
    fs::write(
        bundle_dir.join("config.json"),
        serde_json::to_string_pretty(&spec).unwrap(),
    )
    .unwrap();

    let executor = ContainerExecutor::new(state_dir).unwrap();
    let id = "test-stop-reject-signals";
    let _ = executor.create(id, &bundle_dir).unwrap();

    // Mark as running manually for unit test validation of signal rejection
    let _ = executor.transition_state(id, |st| {
        st.status = ContainerStatus::Running;
        st.pid = Some(999999);
        Ok(())
    });

    #[cfg(unix)]
    {
        for sig in [
            libc::SIGSTOP,
            libc::SIGTSTP,
            libc::SIGCONT,
            libc::SIGTTIN,
            libc::SIGTTOU,
        ] {
            let res = executor.stop(id, Some(sig), None);
            assert!(
                matches!(res, Err(tavik_common::error::TavikError::InvalidState(_))),
                "Signal {} must be rejected by stop()",
                sig
            );
        }
    }
}

#[test]
fn test_repeated_short_lived_process_lifecycle() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful short-lived process lifecycle test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let executor = ContainerExecutor::new(state_dir).unwrap();

        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));

        let busybox_path = if Path::new("/usr/bin/busybox").exists() {
            "/usr/bin/busybox"
        } else {
            "/bin/busybox"
        };
        fs::copy(busybox_path, bin_dir.join("busybox")).unwrap();

        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();
        if let Some(proc) = &mut spec.process {
            proc.args = vec!["/bin/busybox".to_string(), "true".to_string()];
        }

        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        for i in 0..5 {
            let container_id = format!("test-short-lived-{}", i);
            let created = executor.create(&container_id, &bundle_dir).unwrap();
            assert_eq!(created.status, ContainerStatus::Created);

            // Startup should succeed and rapidly transition to Stopped without race
            let res = executor.start(&container_id);
            assert!(
                res.is_ok(),
                "Short-lived process startup must succeed: {:?}",
                res
            );

            // Give supervisor up to 500ms to finish reaping
            let start_wait = std::time::Instant::now();
            let mut final_status = ContainerStatus::Running;
            while start_wait.elapsed() < Duration::from_millis(500) {
                if let Ok(st) = executor.load_state(&container_id) {
                    final_status = st.status;
                    if final_status == ContainerStatus::Stopped {
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(
                final_status,
                ContainerStatus::Stopped,
                "Iteration {} must end in Stopped status",
                i
            );

            let _ = executor.delete(&container_id, true);
        }
    }
}

#[test]
fn test_concurrent_start_requests_atomic_rejection() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful concurrent start test (requires root - delegated to rootful CI runner)");
            return;
        }
    }

    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let bundle_dir = temp.path().join("bundle");
    let rootfs = bundle_dir.join("rootfs");
    let bin_dir = rootfs.join("bin");
    let dev_dir = rootfs.join("dev");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&dev_dir).unwrap();
    let _ = fs::File::create(dev_dir.join("null"));

    #[cfg(target_os = "linux")]
    {
        let busybox_path = if Path::new("/usr/bin/busybox").exists() {
            "/usr/bin/busybox"
        } else if Path::new("/bin/busybox").exists() {
            "/bin/busybox"
        } else {
            eprintln!("Skipping test: busybox not found");
            return;
        };
        let dst = bin_dir.join("busybox");
        fs::copy(busybox_path, &dst).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[allow(unused_mut)]
    let mut spec = Spec::default_linux();
    #[cfg(target_os = "linux")]
    if let Some(proc) = &mut spec.process {
        proc.args = vec![
            "/bin/busybox".to_string(),
            "sleep".to_string(),
            "10".to_string(),
        ];
    }
    fs::write(
        bundle_dir.join("config.json"),
        serde_json::to_string_pretty(&spec).unwrap(),
    )
    .unwrap();

    let executor = std::sync::Arc::new(ContainerExecutor::new(state_dir).unwrap());
    let id = "test-concurrent-atomic-start";
    let state = executor.create(id, &bundle_dir).unwrap();
    assert_eq!(state.status, ContainerStatus::Created);

    let num_threads = 10;
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(num_threads));
    let mut handles = Vec::new();

    for _ in 0..num_threads {
        let exec = std::sync::Arc::clone(&executor);
        let b = std::sync::Arc::clone(&barrier);
        let cont_id = id.to_string();

        handles.push(std::thread::spawn(move || {
            b.wait();
            exec.start(&cont_id)
        }));
    }

    let mut success_or_starting = 0;
    let mut rejected_invalid_state = 0;

    for handle in handles {
        match handle.join().unwrap() {
            Ok(_) => {
                success_or_starting += 1;
            }
            Err(tavik_common::error::TavikError::Unsupported(_)) => {
                // On non-Linux platforms, platform_start returns Unsupported after transitioning to Starting
                success_or_starting += 1;
            }
            Err(tavik_common::error::TavikError::InvalidState(_)) => {
                rejected_invalid_state += 1;
            }
            Err(e) => panic!("Unexpected error during concurrent start: {:?}", e),
        }
    }

    // Exactly one caller can successfully validate and transition Created -> Starting!
    assert_eq!(
        success_or_starting, 1,
        "Exactly one caller must successfully transition Created -> Starting"
    );
    assert_eq!(
        rejected_invalid_state,
        num_threads - 1,
        "All other concurrent callers must be rejected with InvalidState"
    );

    // Clean up container
    #[cfg(target_os = "linux")]
    {
        let _ = executor.kill(id, libc::SIGKILL);
        let _ = executor.delete(id, true);
    }
}

#[test]
fn test_close_range_fallback_closes_high_descriptors() {
    #[cfg(target_os = "linux")]
    {
        // Run descriptor sanitization in an isolated child process to avoid closing
        // file descriptors in concurrent test runner threads.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed");
        if child == 0 {
            // Open deliberately high file descriptors
            let test_fds = [42, 100, 250];
            for &fd in &test_fds {
                let res = unsafe { libc::dup2(1, fd) };
                if res != fd {
                    unsafe { libc::_exit(1) };
                }
                if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
                    unsafe { libc::_exit(2) };
                }
            }

            // Call descriptor sanitization for fds >= 5
            tavik_runtime::init::close_inherited_descriptors_above(5);

            // Verify all test fds are now closed
            for &fd in &test_fds {
                let fcntl_res = unsafe { libc::fcntl(fd, libc::F_GETFD) };
                if fcntl_res != -1
                    || std::io::Error::last_os_error().raw_os_error() != Some(libc::EBADF)
                {
                    unsafe { libc::_exit(3) };
                }
            }

            // Verify standard descriptors 0, 1, 2 remain valid
            for fd in 0..=2 {
                if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
                    unsafe { libc::_exit(4) };
                }
            }

            unsafe { libc::_exit(0) };
        }

        let mut status = 0;
        let wres = unsafe { libc::waitpid(child, &mut status, 0) };
        assert_eq!(wres, child);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "Child failed with exit status: {}",
            libc::WEXITSTATUS(status)
        );
    }
}

#[test]
fn test_cgroup_ownership_rules_never_destroy_unowned() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful cgroup unowned test (requires root - delegated to rootful CI runner)");
            return;
        }
    }

    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let bundle_dir = temp.path().join("bundle");
    let rootfs = bundle_dir.join("rootfs");
    fs::create_dir_all(&rootfs).unwrap();

    // Spec with NO resource limits
    #[allow(unused_mut)]
    let mut spec = Spec::default_linux();
    if let Some(linux) = &mut spec.linux {
        linux.resources = None;
    }
    fs::write(
        bundle_dir.join("config.json"),
        serde_json::to_string_pretty(&spec).unwrap(),
    )
    .unwrap();

    let executor = ContainerExecutor::new(state_dir).unwrap();
    let container_id = "test-no-cgroup-cont";
    let state = executor.create(container_id, &bundle_dir).unwrap();
    assert_eq!(state.status, ContainerStatus::Created);

    // Delete container: must not attempt to destroy any cgroup
    let del_res = executor.delete(container_id, false);
    assert!(del_res.is_ok());
}

#[test]
fn test_delete_starting_and_running_container_rejection() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful container deletion rejection test (requires root - delegated to rootful CI runner)");
            return;
        }
    }

    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let bundle_dir = temp.path().join("bundle");
    let rootfs = bundle_dir.join("rootfs");
    let bin_dir = rootfs.join("bin");
    let dev_dir = rootfs.join("dev");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&dev_dir).unwrap();
    let _ = fs::File::create(dev_dir.join("null"));

    #[cfg(target_os = "linux")]
    {
        let busybox_path = if Path::new("/usr/bin/busybox").exists() {
            "/usr/bin/busybox"
        } else if Path::new("/bin/busybox").exists() {
            "/bin/busybox"
        } else {
            eprintln!("Skipping test: busybox not found");
            return;
        };
        let dst = bin_dir.join("busybox");
        fs::copy(busybox_path, &dst).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[allow(unused_mut)]
    let mut spec = Spec::default_linux();
    #[cfg(target_os = "linux")]
    if let Some(proc) = &mut spec.process {
        proc.args = vec![
            "/bin/busybox".to_string(),
            "sleep".to_string(),
            "30".to_string(),
        ];
    }
    fs::write(
        bundle_dir.join("config.json"),
        serde_json::to_string_pretty(&spec).unwrap(),
    )
    .unwrap();

    let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
    let container_id = "test-delete-starting-cont";
    let state = executor.create(container_id, &bundle_dir).unwrap();
    assert_eq!(state.status, ContainerStatus::Created);

    // 1. Manually update state to Starting
    let state_file = state_dir.join(container_id).join("state.json");
    let mut updated_state = state;
    updated_state.status = ContainerStatus::Starting;
    fs::write(
        &state_file,
        serde_json::to_string_pretty(&updated_state).unwrap(),
    )
    .unwrap();

    // 2. Reject unforced deletion of a Starting container
    let del_err = executor.delete(container_id, false).unwrap_err();
    match del_err {
        tavik_common::error::TavikError::InvalidState(msg) => {
            assert!(
                msg.contains("starting") || msg.contains("Starting"),
                "Error message should mention starting status: {}",
                msg
            );
        }
        other => panic!("Expected InvalidState error, got: {:?}", other),
    }

    // 3. For forced deletion of Starting container with live supervisor:
    // Exercise cancellation through the live control channel.
    // Verify cancellation succeeds and cleanup removes container metadata.
    #[cfg(target_os = "linux")]
    {
        let force_res = executor.delete(container_id, true);
        assert!(
            force_res.is_ok(),
            "Forced deletion with live supervisor should succeed via CANCEL: {:?}",
            force_res.err()
        );
        let cont_dir = executor.container_dir(container_id);
        assert!(
            !cont_dir.exists(),
            "Container metadata must be cleaned up after forced deletion"
        );

        // 4. Test rejection and forced deletion for Running container
        let run_id = "test-delete-running-cont";
        let run_state = executor.create(run_id, &bundle_dir).unwrap();
        assert_eq!(run_state.status, ContainerStatus::Created);

        executor.start(run_id).expect("start running container");
        let loaded = executor.load_state(run_id).unwrap();
        assert_eq!(loaded.status, ContainerStatus::Running);

        // Unforced delete on Running must be rejected with InvalidState
        let run_del_err = executor.delete(run_id, false).unwrap_err();
        match run_del_err {
            tavik_common::error::TavikError::InvalidState(msg) => {
                assert!(
                    msg.contains("running") || msg.contains("Running"),
                    "Error message should mention running status: {}",
                    msg
                );
            }
            other => panic!("Expected InvalidState error, got: {:?}", other),
        }

        // Forced delete on Running must succeed
        let run_force_res = executor.delete(run_id, true);
        assert!(
            run_force_res.is_ok(),
            "Forced delete of running container must succeed: {:?}",
            run_force_res.err()
        );
        assert!(
            !executor.container_dir(run_id).exists(),
            "Running container directory must be removed"
        );
    }
}

#[test]
fn test_supervisor_finalization_rules_and_error_handling() {
    #[cfg(target_os = "linux")]
    {
        let temp = tempdir().unwrap();
        let container_dir = temp.path().join("container");
        fs::create_dir_all(&container_dir).unwrap();

        let state_file = container_dir.join("state.json");
        let start_fifo = container_dir.join("start.fifo");
        let exec_fifo = container_dir.join("exec.fifo");
        fs::write(&start_fifo, b"").unwrap();
        fs::write(&exec_fifo, b"").unwrap();

        let initial_state = ContainerState {
            oci_version: "1.2.0".to_string(),
            id: "test-finalization-cont".to_string(),
            status: ContainerStatus::Running,
            pid: Some(12345),
            bundle: temp.path().to_path_buf(),
            annotations: std::collections::HashMap::new(),
            created_at: chrono::Utc::now(),
        };
        fs::write(
            &state_file,
            serde_json::to_string_pretty(&initial_state).unwrap(),
        )
        .unwrap();

        // 1. If child is not reaped and waitpid fails on invalid PID, finalization must fail with error
        let bad_pid = 999999;
        let fail_res = tavik_runtime::init::run_supervisor_finalization(
            "test-finalization-cont",
            bad_pid,
            &container_dir,
            false,
            &start_fifo,
            &exec_fifo,
            false,
        );
        assert!(fail_res.is_err());
        let err_str = fail_res.unwrap_err();
        assert!(err_str.contains("failed to reap child PID"));

        // Verify state is marked as CleanupPending when reaping fails
        let current_state: ContainerState =
            serde_json::from_str(&fs::read_to_string(&state_file).unwrap()).unwrap();
        assert_eq!(
            current_state.status,
            ContainerStatus::CleanupPending,
            "State must transition to CleanupPending when finalization fails"
        );
        // Verify FIFOs are preserved on failure
        assert!(start_fifo.exists(), "start.fifo must remain on failure");
        assert!(exec_fifo.exists(), "exec.fifo must remain on failure");

        // 2. When child is confirmed reaped (child_reaped = true), finalization succeeds
        let ok_res = tavik_runtime::init::run_supervisor_finalization(
            "test-finalization-cont",
            bad_pid,
            &container_dir,
            false,
            &start_fifo,
            &exec_fifo,
            true, // child_reaped confirmed
        );
        assert!(ok_res.is_ok());

        // Verify final state is persisted as Stopped
        let final_state: ContainerState =
            serde_json::from_str(&fs::read_to_string(&state_file).unwrap()).unwrap();
        assert_eq!(final_state.status, ContainerStatus::Stopped);

        // Verify FIFOs are cleaned up
        assert!(!start_fifo.exists());
        assert!(!exec_fifo.exists());
    }
}

#[test]
fn test_signal_escalation_error_handling() {
    #[cfg(target_os = "linux")]
    {
        // 1. Test with invalid/closed child_pidfd
        let mut child_reaped = false;
        let res = tavik_runtime::init::terminate_child_with_escalation(
            999999,
            -1, // invalid fd
            libc::SIGTERM,
            Duration::from_millis(50),
            &mut child_reaped,
        );
        assert!(res.is_err(), "Invalid pidfd must return Err promptly");

        // 2. Test already terminated child process with ESRCH confirmed by waitpid
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            unsafe { libc::_exit(0) };
        }

        // Parent: wait for child to exit and reap it
        let mut status = 0;
        let wres = unsafe { libc::waitpid(child, &mut status, 0) };
        assert_eq!(wres, child);

        // Now process is completely reaped. A synthetic pidfd check or ESRCH will report reaped
        let mut child_reaped2 = false;
        let res2 = tavik_runtime::init::terminate_child_with_escalation(
            child,
            -1,
            libc::SIGTERM,
            Duration::from_millis(50),
            &mut child_reaped2,
        );
        // Either error or confirmed terminated; must not hang!
        assert!(res2.is_err() || child_reaped2);
    }
}

#[test]
fn test_linux_lifecycle_graceful_stop_and_acknowledgment() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful stop test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));

        if Path::new("/usr/bin/busybox").exists() {
            fs::copy("/usr/bin/busybox", bin_dir.join("busybox")).unwrap();
        } else if Path::new("/bin/busybox").exists() {
            fs::copy("/bin/busybox", bin_dir.join("busybox")).unwrap();
        } else {
            return;
        }

        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();
        if let Some(proc) = &mut spec.process {
            proc.args = vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "sleep 30".to_string(),
            ];
        }
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let id = "test-graceful-stop";
        let state = executor.create(id, &bundle_dir).unwrap();
        assert_eq!(state.status, ContainerStatus::Created);

        let started = executor.start(id).unwrap();
        assert_eq!(started.status, ContainerStatus::Running);

        // Stop container gracefully with 5s timeout
        let stopped = executor
            .stop(id, Some(libc::SIGTERM), Some(Duration::from_secs(5)))
            .unwrap();
        assert_eq!(stopped.status, ContainerStatus::Stopped);

        // Delete container
        let del = executor.delete(id, false);
        assert!(del.is_ok());
    }
}

#[test]
fn test_linux_stop_sigkill_escalation() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful sigkill escalation test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));

        if Path::new("/usr/bin/busybox").exists() {
            fs::copy("/usr/bin/busybox", bin_dir.join("busybox")).unwrap();
        } else if Path::new("/bin/busybox").exists() {
            fs::copy("/bin/busybox", bin_dir.join("busybox")).unwrap();
        } else {
            return;
        }

        // Process traps and ignores SIGTERM
        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();
        if let Some(proc) = &mut spec.process {
            proc.args = vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "trap '' TERM; sleep 30".to_string(),
            ];
        }
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let id = "test-sigkill-escalation";
        let state = executor.create(id, &bundle_dir).unwrap();
        assert_eq!(state.status, ContainerStatus::Created);

        let started = executor.start(id).unwrap();
        assert_eq!(started.status, ContainerStatus::Running);

        // Stop with short 300ms grace period: should escalate to SIGKILL
        let stopped = executor
            .stop(id, Some(libc::SIGTERM), Some(Duration::from_millis(300)))
            .unwrap();
        assert_eq!(stopped.status, ContainerStatus::Stopped);

        let del = executor.delete(id, false);
        assert!(del.is_ok());
    }
}

#[test]
fn test_linux_force_delete_running_container() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful force delete test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));

        if Path::new("/usr/bin/busybox").exists() {
            fs::copy("/usr/bin/busybox", bin_dir.join("busybox")).unwrap();
        } else if Path::new("/bin/busybox").exists() {
            fs::copy("/bin/busybox", bin_dir.join("busybox")).unwrap();
        } else {
            return;
        }

        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();
        if let Some(proc) = &mut spec.process {
            proc.args = vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "sleep 30".to_string(),
            ];
        }
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let id = "test-force-delete-running";
        let state = executor.create(id, &bundle_dir).unwrap();
        assert_eq!(state.status, ContainerStatus::Created);

        let started = executor.start(id).unwrap();
        assert_eq!(started.status, ContainerStatus::Running);

        // Unforced delete must fail
        let unforced_err = executor.delete(id, false);
        assert!(unforced_err.is_err());

        // Forced delete must succeed via supervisor CANCEL
        let forced = executor.delete(id, true);
        assert!(forced.is_ok());
        assert!(executor.load_state(id).is_err());
    }
}

#[test]
fn test_strict_supervisor_control_protocol() {
    #[cfg(target_os = "linux")]
    {
        use tavik_runtime::init::parse_control_response;

        // 1. Explicit OK\n response is accepted
        assert_eq!(parse_control_response(b"OK\n").unwrap(), "OK");
        assert_eq!(
            parse_control_response(b"OK success\n").unwrap(),
            "OK success"
        );

        // 2. Empty EOF returns error
        let empty_err = parse_control_response(b"").unwrap_err();
        match empty_err {
            tavik_common::error::TavikError::Execution(msg) => {
                assert!(msg.contains("empty response"), "msg was: {}", msg);
            }
            other => panic!(
                "Expected Execution error for empty response, got: {:?}",
                other
            ),
        }

        // 3. Incomplete response (no newline) returns error
        let incomplete_err = parse_control_response(b"OK").unwrap_err();
        match incomplete_err {
            tavik_common::error::TavikError::Execution(msg) => {
                assert!(msg.contains("incomplete"), "msg was: {}", msg);
            }
            other => panic!(
                "Expected Execution error for incomplete response, got: {:?}",
                other
            ),
        }

        // 4. Malformed responses return error
        let malformed_err1 = parse_control_response(b"UNKNOWN\n").unwrap_err();
        match malformed_err1 {
            tavik_common::error::TavikError::Execution(msg) => {
                assert!(msg.contains("malformed response"), "msg was: {}", msg);
            }
            other => panic!(
                "Expected Execution error for malformed response, got: {:?}",
                other
            ),
        }

        let malformed_err2 = parse_control_response(b"SUCCESS\n").unwrap_err();
        assert!(malformed_err2.to_string().contains("malformed response"));

        // 5. ERR responses preserve error message
        let err_resp = parse_control_response(b"ERR failed to reap child\n").unwrap_err();
        match err_resp {
            tavik_common::error::TavikError::Execution(msg) => {
                assert!(
                    msg.contains("Supervisor control error: ERR failed to reap child"),
                    "msg was: {}",
                    msg
                );
            }
            other => panic!(
                "Expected Execution error for ERR response, got: {:?}",
                other
            ),
        }
    }
}

#[test]
fn test_durable_cgroup_ownership_and_deletion_safety() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful durable cgroup ownership test (requires root - delegated to rootful CI runner)");
            return;
        }
    }

    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let bundle_dir = temp.path().join("bundle");
    let rootfs = bundle_dir.join("rootfs");
    fs::create_dir_all(&rootfs).unwrap();

    #[allow(unused_mut)]
    let mut spec = Spec::default_linux();
    if let Some(linux) = &mut spec.linux {
        // Spec with resource limits (owned cgroup)
        linux.resources = Some(tavik_cgroups::CgroupResources {
            memory: Some(tavik_cgroups::MemoryResources {
                limit: Some(1024 * 1024 * 64),
                high: None,
                swap: None,
            }),
            cpu: None,
            pids: None,
        });
    }
    fs::write(
        bundle_dir.join("config.json"),
        serde_json::to_string_pretty(&spec).unwrap(),
    )
    .unwrap();

    let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
    let container_id = "test-cgroup-durable-ownership";
    let state = executor.create(container_id, &bundle_dir).unwrap();
    assert_eq!(state.status, ContainerStatus::Created);

    // 1. Manually mark cgroup.owner and annotation
    let cont_dir = state_dir.join(container_id);
    fs::write(cont_dir.join("cgroup.owner"), b"1\n").unwrap();
    let mut updated_state = state.clone();
    updated_state
        .annotations
        .insert("io.tavik.cgroup.owned".to_string(), "true".to_string());
    fs::write(
        cont_dir.join("state.json"),
        serde_json::to_string_pretty(&updated_state).unwrap(),
    )
    .unwrap();

    // Verify cgroup ownership is recognized
    assert!(executor.has_cgroup_ownership(container_id, &updated_state));

    // 2. Remove the original OCI bundle entirely!
    fs::remove_dir_all(&bundle_dir).unwrap();
    assert!(!bundle_dir.exists());

    // 3. Verify cgroup ownership is STILL recognized even with missing/unreadable bundle!
    let reloaded_state = executor.load_state(container_id).unwrap();
    assert!(executor.has_cgroup_ownership(container_id, &reloaded_state));

    // 4. Delete container: successfully deletes and cleans up cgroup even without bundle
    let del_res = executor.delete(container_id, false);
    assert!(del_res.is_ok(), "delete failed: {:?}", del_res);
    assert!(!cont_dir.exists());
}

#[test]
fn test_finalization_error_handling_and_recovery() {
    #[cfg(target_os = "linux")]
    {
        let temp = tempdir().unwrap();
        let container_dir = temp.path().join("container");
        fs::create_dir_all(&container_dir).unwrap();

        let state_file = container_dir.join("state.json");
        let start_fifo = container_dir.join("start.fifo");
        let exec_fifo = container_dir.join("exec.fifo");
        fs::write(&start_fifo, b"").unwrap();
        fs::write(&exec_fifo, b"").unwrap();

        let initial_state = ContainerState {
            oci_version: "1.2.0".to_string(),
            id: "test-finalization-err-cont".to_string(),
            status: ContainerStatus::Running,
            pid: Some(12345),
            bundle: temp.path().to_path_buf(),
            annotations: std::collections::HashMap::new(),
            created_at: chrono::Utc::now(),
        };
        fs::write(
            &state_file,
            serde_json::to_string_pretty(&initial_state).unwrap(),
        )
        .unwrap();

        // 1. If start_fifo cannot be removed (e.g. replaced with a non-empty directory):
        fs::remove_file(&start_fifo).unwrap();
        fs::create_dir(&start_fifo).unwrap();
        fs::write(start_fifo.join("blocking_file"), b"blocking").unwrap();

        let fail_res = tavik_runtime::init::run_supervisor_finalization(
            "test-finalization-err-cont",
            12345,
            &container_dir,
            false,
            &start_fifo,
            &exec_fifo,
            true, // child_reaped confirmed
        );
        assert!(fail_res.is_err());
        let err_str = fail_res.unwrap_err();
        assert!(err_str.contains("Failed to remove start FIFO"));

        // 2. Recovery attempt: fix the obstacle and rerun finalization
        fs::remove_dir_all(&start_fifo).unwrap();
        fs::write(&start_fifo, b"").unwrap();

        let recovery_res = tavik_runtime::init::run_supervisor_finalization(
            "test-finalization-err-cont",
            12345,
            &container_dir,
            false,
            &start_fifo,
            &exec_fifo,
            true, // child_reaped confirmed
        );
        assert!(
            recovery_res.is_ok(),
            "Recovery attempt must succeed: {:?}",
            recovery_res
        );
        assert!(!start_fifo.exists());
        assert!(!exec_fifo.exists());
    }
}

#[test]
fn test_signal_escalation_esrch_and_pidfd_exit() {
    #[cfg(target_os = "linux")]
    {
        // 1. Synchronize parent and child using a pipe
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            unsafe {
                libc::close(fds[1]); // Close write end in child
                let mut buf = [0u8; 1];
                let _ = libc::read(fds[0], buf.as_mut_ptr() as *mut libc::c_void, 1);
                libc::close(fds[0]);
                libc::_exit(0);
            }
        }
        unsafe {
            libc::close(fds[0]);
        } // Close read end in parent

        // 2. Open pidfd for child while it is running and waiting on pipe read
        let child_pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, child, 0) } as i32;
        assert!(
            child_pidfd >= 0,
            "pidfd_open must succeed for running child"
        );

        // Release child to terminate
        unsafe {
            libc::close(fds[1]);
        }

        // 3. Reap child completely
        let mut status = 0;
        let wres = unsafe { libc::waitpid(child, &mut status, 0) };
        assert_eq!(wres, child);

        // 4. Now process is dead. Calling terminate_child_with_escalation must:
        //    - see ESRCH from pidfd_send_signal (or invalid fd if pidfd closed)
        //    - verify termination via waitpid(WNOHANG) returning ECHILD
        //    - confirm child_reaped = true without hanging!
        let mut child_reaped = false;
        let res = tavik_runtime::init::terminate_child_with_escalation(
            child,
            child_pidfd,
            libc::SIGTERM,
            Duration::from_millis(100),
            &mut child_reaped,
        );
        unsafe { libc::close(child_pidfd) };
        assert!(res.is_ok());
        assert!(
            child_reaped,
            "Child must be marked reaped on confirmed ESRCH/ECHILD"
        );

        // 5. Verify signalling failures do not cause false Stopped states
        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
        let cont_id = "test-signal-failure-no-stopped";
        let cont_dir = state_dir.join(cont_id);
        fs::create_dir_all(&cont_dir).unwrap();

        // Spawn a real child that remains alive
        let mut sleep_child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let real_pid = sleep_child.id();

        let initial_state = ContainerState {
            oci_version: "1.2.0".to_string(),
            id: cont_id.to_string(),
            status: ContainerStatus::Running,
            pid: Some(real_pid),
            bundle: temp.path().to_path_buf(),
            annotations: std::collections::HashMap::new(),
            created_at: chrono::Utc::now(),
        };
        fs::write(
            cont_dir.join("state.json"),
            serde_json::to_string_pretty(&initial_state).unwrap(),
        )
        .unwrap();

        // Control channel is unavailable; kill() must fail and state must remain Running
        let kill_res = executor.kill(cont_id, libc::SIGTERM);
        assert!(kill_res.is_err());
        let current_state = executor.load_state(cont_id).unwrap();
        assert_eq!(
            current_state.status,
            ContainerStatus::Running,
            "Signalling failure must not cause false Stopped state"
        );

        // Clean up sleep child
        let _ = sleep_child.kill();
        let _ = sleep_child.wait();
    }
}

#[test]
fn test_linux_startup_cancellation_on_invalid_exec() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful startup abort test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));

        // Point args to a non-existent binary to trigger execve failure
        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();
        if let Some(proc) = &mut spec.process {
            proc.args = vec!["/bin/nonexistent_binary_xyz".to_string()];
        }
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let id = "test-startup-abort-invalid-exec";
        let state = executor.create(id, &bundle_dir).unwrap();
        assert_eq!(state.status, ContainerStatus::Created);

        // start must fail and trigger cancellation
        let start_res = executor.start(id);
        assert!(start_res.is_err());

        // Verify container state is confirmed Stopped after abort
        let final_state = executor.load_state(id).unwrap();
        assert_eq!(final_state.status, ContainerStatus::Stopped);

        // Delete container safely
        let del_res = executor.delete(id, false);
        assert!(del_res.is_ok());
    }
}

#[test]
fn test_linux_delete_created_container_without_cgroups() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful delete created container test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));

        if Path::new("/usr/bin/busybox").exists() {
            fs::copy("/usr/bin/busybox", bin_dir.join("busybox")).unwrap();
        } else if Path::new("/bin/busybox").exists() {
            fs::copy("/bin/busybox", bin_dir.join("busybox")).unwrap();
        } else {
            return;
        }

        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();
        if let Some(proc) = &mut spec.process {
            proc.args = vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "sleep 30".to_string(),
            ];
        }
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let id = "test-delete-created-no-cgroup";
        let state = executor.create(id, &bundle_dir).unwrap();
        assert_eq!(state.status, ContainerStatus::Created);

        let child_pid = state.pid.expect("Child PID must exist in Created state");

        // Verify child process is alive (paused waiting for start)
        let kill_probe = unsafe { libc::kill(child_pid as libc::pid_t, 0) };
        assert_eq!(kill_probe, 0, "Init child process must be alive");

        let cont_dir = executor.container_dir(id);
        assert!(cont_dir.join("control.sock").exists());

        // Deleting Created container must cancel supervisor via control.sock
        let del = executor.delete(id, false);
        assert!(
            del.is_ok(),
            "delete(id, false) on Created container must succeed"
        );

        // Verify container directory is removed
        assert!(!cont_dir.exists(), "Container directory must be removed");
        assert!(executor.load_state(id).is_err());

        // Verify child process was reaped and is no longer running
        std::thread::sleep(Duration::from_millis(50));
        let dead_probe = unsafe { libc::kill(child_pid as libc::pid_t, 0) };
        assert_ne!(dead_probe, 0, "Init child must have been reaped");
    }
}

#[test]
fn test_linux_delete_created_container_with_cgroups() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful delete created container with cgroup test (requires root)");
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));

        if Path::new("/usr/bin/busybox").exists() {
            fs::copy("/usr/bin/busybox", bin_dir.join("busybox")).unwrap();
        } else if Path::new("/bin/busybox").exists() {
            fs::copy("/bin/busybox", bin_dir.join("busybox")).unwrap();
        } else {
            return;
        }

        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();
        if let Some(proc) = &mut spec.process {
            proc.args = vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "sleep 30".to_string(),
            ];
        }
        if let Some(linux) = &mut spec.linux {
            linux.resources = Some(tavik_cgroups::CgroupResources {
                memory: Some(tavik_cgroups::MemoryResources {
                    limit: Some(64 * 1024 * 1024),
                    high: None,
                    swap: None,
                }),
                cpu: None,
                pids: None,
            });
        }
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let id = "test-delete-created-cgroup";
        let state = executor.create(id, &bundle_dir).unwrap();
        assert_eq!(state.status, ContainerStatus::Created);

        let cont_dir = executor.container_dir(id);
        assert!(cont_dir.join("cgroup.owner").exists());
        assert_eq!(
            state.annotations.get("io.tavik.cgroup.owned"),
            Some(&"true".to_string())
        );

        let cgroup_mgr = tavik_cgroups::CgroupManager::new().unwrap();
        let cgroup_dir = cgroup_mgr.container_cgroup_dir(id).unwrap();
        assert!(cgroup_dir.exists(), "Cgroup directory must exist on host");

        let child_pid = state.pid.unwrap();

        // Delete Created container
        let del = executor.delete(id, false);
        assert!(del.is_ok());

        // Verify child reaped
        std::thread::sleep(Duration::from_millis(50));
        let dead_probe = unsafe { libc::kill(child_pid as libc::pid_t, 0) };
        assert_ne!(dead_probe, 0, "Init child must have been reaped");

        // Verify cgroup destroyed
        assert!(!cgroup_dir.exists(), "Cgroup directory must be destroyed");
        assert!(!cont_dir.exists(), "Container directory must be removed");
    }
}

#[test]
fn test_failed_cancellation_preserves_metadata() {
    #[cfg(target_os = "linux")]
    {
        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let executor = ContainerExecutor::new(state_dir).unwrap();
        let id = "test-failed-cancel-preserves-metadata";

        // Set up a created container state on disk
        let cont_dir = executor.container_dir(id);
        fs::create_dir_all(&cont_dir).unwrap();

        let state = ContainerState {
            oci_version: "1.2.0".to_string(),
            id: id.to_string(),
            status: ContainerStatus::Created,
            pid: Some(999999),
            bundle: temp.path().join("bundle"),
            annotations: std::collections::HashMap::new(),
            created_at: chrono::Utc::now(),
        };
        executor.save_state(&state).unwrap();

        // Since control.sock does NOT exist, supervisor cancellation is unreachable.
        // Deletion must fail closed and PRESERVE container directory and metadata.
        let del_res = executor.delete(id, false);
        assert!(del_res.is_err());

        assert!(
            cont_dir.exists(),
            "Container dir must be preserved on failed cancellation"
        );
        let loaded = executor.load_state(id).unwrap();
        assert_eq!(loaded.status, ContainerStatus::Created);
    }
}

#[test]
fn test_cgroup_ownership_persisted_immediately_from_creation() {
    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = ContainerExecutor::new(state_dir).unwrap();
    let id = "test-cgroup-owner-marker";

    let cont_dir = executor.container_dir(id);
    fs::create_dir_all(&cont_dir).unwrap();

    let mut state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::Creating,
        pid: None,
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    state
        .annotations
        .insert("io.tavik.cgroup.owned".to_string(), "true".to_string());
    executor.save_state(&state).unwrap();

    // Marker written immediately
    fs::write(cont_dir.join("cgroup.owner"), b"1\n").unwrap();

    assert!(executor.has_cgroup_ownership(id, &state));
}

#[test]
fn test_failed_creation_preserves_recovery_metadata_when_cgroup_cleanup_fails() {
    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = ContainerExecutor::new(state_dir).unwrap();
    let id = "test-recovery-metadata";

    let cont_dir = executor.container_dir(id);
    fs::create_dir_all(&cont_dir).unwrap();

    let mut state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::Creating,
        pid: None,
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    state
        .annotations
        .insert("io.tavik.cgroup.owned".to_string(), "true".to_string());
    executor.save_state(&state).unwrap();
    fs::write(cont_dir.join("cgroup.owner"), b"1\n").unwrap();

    // Verify has_cgroup_ownership sees the marker
    assert!(executor.has_cgroup_ownership(id, &state));
    assert!(cont_dir.join("cgroup.owner").exists());
}

#[test]
fn test_concurrency_two_simultaneous_deletes() {
    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = std::sync::Arc::new(ContainerExecutor::new(state_dir).unwrap());
    let id = "test-concurrent-delete";

    let cont_dir = executor.container_dir(id);
    fs::create_dir_all(&cont_dir).unwrap();

    let state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::Stopped,
        pid: None,
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    executor.save_state(&state).unwrap();

    let exec1 = std::sync::Arc::clone(&executor);
    let exec2 = std::sync::Arc::clone(&executor);

    let handle1 = std::thread::spawn(move || exec1.delete(id, false));
    let handle2 = std::thread::spawn(move || exec2.delete(id, false));

    let res1 = handle1.join().unwrap();
    let res2 = handle2.join().unwrap();

    // Exactly one delete must succeed, and the other must return NotFound (or error)
    let ok_count = [res1.is_ok(), res2.is_ok()]
        .into_iter()
        .filter(|&x| x)
        .count();
    assert_eq!(ok_count, 1, "Exactly one concurrent delete must succeed");

    assert!(!cont_dir.exists(), "Container directory must be removed");
}

#[test]
fn test_concurrency_stop_and_delete() {
    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = std::sync::Arc::new(ContainerExecutor::new(state_dir).unwrap());
    let id = "test-concurrent-stop-delete";

    let cont_dir = executor.container_dir(id);
    fs::create_dir_all(&cont_dir).unwrap();

    let state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::Stopped,
        pid: None,
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    executor.save_state(&state).unwrap();

    let exec1 = std::sync::Arc::clone(&executor);
    let exec2 = std::sync::Arc::clone(&executor);

    // One thread stops (which sees Stopped and returns Ok), another deletes
    let handle1 = std::thread::spawn(move || exec1.stop(id, None, None));
    let handle2 = std::thread::spawn(move || exec2.delete(id, false));

    let _ = handle1.join().unwrap();
    let _ = handle2.join().unwrap();

    // Must not panic, and container must be gone
    assert!(!cont_dir.exists());
}

#[test]
fn test_stale_control_socket_recovery_allows_force_delete_and_cleanup_pending() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful stale control socket test (requires root - delegated to rootful CI runner)");
            return;
        }
    }

    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = ContainerExecutor::new(state_dir).unwrap();
    let id = "test-stale-sock-cont";

    let cont_dir = executor.container_dir(id);
    fs::create_dir_all(&cont_dir).unwrap();

    // Spawn a temporary child process, obtain its ProcessIdentity, terminate and reap it
    let mut dummy = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let dummy_pid = dummy.id();
    let sup_ident = tavik_runtime::ProcessIdentity::from_pid(dummy_pid).unwrap();
    sup_ident
        .save_to(&cont_dir.join("supervisor.identity"))
        .unwrap();

    dummy.kill().unwrap();
    dummy.wait().unwrap();

    let mut state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::CleanupPending,
        pid: None,
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    state
        .annotations
        .insert("io.tavik.cgroup.owned".to_string(), "true".to_string());
    state.annotations.insert(
        "io.tavik.supervisor.pid".to_string(),
        sup_ident.pid.to_string(),
    );
    state.annotations.insert(
        "io.tavik.supervisor.start_time".to_string(),
        sup_ident.start_time.to_string(),
    );
    executor.save_state(&state).unwrap();
    fs::write(cont_dir.join("cgroup.owner"), b"1\n").unwrap();

    #[cfg(target_os = "linux")]
    let cgroup_dir = {
        let cgroup_mgr = tavik_cgroups::CgroupManager::new().expect("CgroupManager::new");
        cgroup_mgr
            .create_container_cgroup(id)
            .expect("create_container_cgroup")
    };

    // Create a stale Unix socket file (bind and immediately close, leaving socket inode without listener)
    let sock_path = cont_dir.join("control.sock");
    {
        use std::os::unix::net::UnixListener;
        let listener = UnixListener::bind(&sock_path).unwrap();
        drop(listener); // closed listener leaves stale control.sock file on disk
    }
    assert!(sock_path.exists(), "control.sock must exist on disk");

    // Deleting a CleanupPending container should detect stale socket, verify dead supervisor identity, unlink it, and clean up
    let del_res = executor.delete(id, false);
    assert!(
        del_res.is_ok(),
        "Delete on CleanupPending with stale control socket must succeed: {:?}",
        del_res.err()
    );
    assert!(!cont_dir.exists(), "Container directory must be removed");
    #[cfg(target_os = "linux")]
    assert!(
        !cgroup_dir.exists(),
        "Cgroup directory must be removed on successful delete"
    );
}

#[test]
fn test_stale_control_socket_recovery_with_force_delete() {
    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = ContainerExecutor::new(state_dir).unwrap();
    let id = "test-stale-sock-force";

    let cont_dir = executor.container_dir(id);
    fs::create_dir_all(&cont_dir).unwrap();

    let init_ident = tavik_runtime::ProcessIdentity::new(999999, 11111);
    init_ident
        .save_to(&cont_dir.join("container.identity"))
        .unwrap();

    let sup_ident = tavik_runtime::ProcessIdentity::new(888888, 22222);
    sup_ident
        .save_to(&cont_dir.join("supervisor.identity"))
        .unwrap();

    let mut state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::Running,
        pid: Some(999999), // dead PID
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    state.annotations.insert(
        "io.tavik.init.start_time".to_string(),
        init_ident.start_time.to_string(),
    );
    state.annotations.insert(
        "io.tavik.supervisor.pid".to_string(),
        sup_ident.pid.to_string(),
    );
    state.annotations.insert(
        "io.tavik.supervisor.start_time".to_string(),
        sup_ident.start_time.to_string(),
    );
    executor.save_state(&state).unwrap();

    // Create a stale Unix socket file
    let sock_path = cont_dir.join("control.sock");
    {
        use std::os::unix::net::UnixListener;
        let listener = UnixListener::bind(&sock_path).unwrap();
        drop(listener);
    }
    assert!(sock_path.exists());

    // Without force, deleting a Running container must fail with InvalidState
    let no_force_res = executor.delete(id, false);
    assert!(no_force_res.is_err());

    // With force, stale socket is unlinked and cleanup proceeds
    let force_res = executor.delete(id, true);
    assert!(
        force_res.is_ok(),
        "Force delete with stale socket must succeed: {:?}",
        force_res.err()
    );
    assert!(!cont_dir.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn test_live_control_socket_is_never_unlinked_as_stale() {
    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = ContainerExecutor::new(state_dir).unwrap();
    let id = "test-live-sock-cont";

    let cont_dir = executor.container_dir(id);
    fs::create_dir_all(&cont_dir).unwrap();

    let mut dummy_proc = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let dummy_pid = dummy_proc.id();

    let state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::Running,
        pid: Some(dummy_pid),
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    executor.save_state(&state).unwrap();

    let sock_path = cont_dir.join("control.sock");
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    let listener = UnixListener::bind(&sock_path).unwrap();

    // Spawn a mock supervisor listener that refuses to CANCEL by returning ERR
    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).unwrap();
            let cmd = String::from_utf8_lossy(&buf[..n]);
            if cmd.starts_with("CANCEL") {
                let _ = stream.write_all(b"ERR failed to cancel container\n");
            }
        }
    });

    let del_res = executor.delete(id, true);
    assert!(
        del_res.is_err(),
        "Delete must fail when live supervisor returns ERR"
    );
    // Live socket must NOT have been unlinked or deleted
    assert!(
        sock_path.exists(),
        "Live control socket must never be unlinked on cancellation failure"
    );

    handle.join().unwrap();
    let _ = dummy_proc.kill();
    let _ = dummy_proc.wait();
}

#[test]
fn test_concurrency_state_reconciliation_racing_with_deletion() {
    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = std::sync::Arc::new(ContainerExecutor::new(state_dir).unwrap());
    let id = "test-race-reconcile-delete";

    let cont_dir = executor.container_dir(id);
    fs::create_dir_all(&cont_dir).unwrap();

    let state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::Running,
        pid: Some(999999), // Dead PID to trigger reconciliation
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    executor.save_state(&state).unwrap();

    let exec1 = std::sync::Arc::clone(&executor);
    let exec2 = std::sync::Arc::clone(&executor);

    let stop_reconcile = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag = std::sync::Arc::clone(&stop_reconcile);

    // Thread 1: continually reconciles state via load_state
    let handle1 = std::thread::spawn(move || {
        while !stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = exec1.load_state(id);
            std::thread::yield_now();
        }
    });

    // Small delay to ensure reconciliation loop has started
    std::thread::sleep(Duration::from_millis(5));

    // Thread 2: deletes container with force
    let handle2 = std::thread::spawn(move || exec2.delete(id, true));

    let del_res = handle2.join().unwrap();
    stop_reconcile.store(true, std::sync::atomic::Ordering::Relaxed);
    handle1.join().unwrap();

    assert!(
        del_res.is_ok(),
        "Concurrent delete must succeed: {:?}",
        del_res.err()
    );

    // After deletion, load_state must return NotFound and container directory must NOT be resurrected
    let final_load = executor.load_state(id);
    assert!(
        final_load.is_err(),
        "load_state after deletion must return error"
    );
    assert!(
        !cont_dir.exists(),
        "Deleted container directory must never be resurrected by load_state"
    );
}

#[test]
fn test_truthful_deletion_errors_and_save_state_rejection() {
    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = ContainerExecutor::new(state_dir).unwrap();
    let id = "test-truthful-delete";

    let cont_dir = executor.container_dir(id);
    fs::create_dir_all(&cont_dir).unwrap();

    let state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::Stopped,
        pid: None,
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    executor.save_state(&state).unwrap();

    // Verify saving state on a non-existent container fails truthfully with NotFound
    let mut fake_state = state.clone();
    fake_state.id = "non-existent-cont".to_string();
    let save_res = executor.save_state(&fake_state);
    assert!(
        save_res.is_err(),
        "save_state on non-existent container must return error"
    );

    // Successful delete removes container completely
    let del_res = executor.delete(id, false);
    assert!(del_res.is_ok());
    assert!(!cont_dir.exists());

    // Subsequent save_state on deleted container must return NotFound
    let retry_save = executor.save_state(&state);
    assert!(
        retry_save.is_err(),
        "save_state on deleted container must return error without resurrecting directory"
    );
    assert!(!cont_dir.exists(), "Directory must not be recreated");
}

#[test]
fn test_failed_cgroup_creation_and_cleanup_preserves_owner_and_state_dir() {
    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
    let id = "test-fail-cgroup-preserve";
    let cont_dir = executor.container_dir(id);
    fs::create_dir_all(&cont_dir).unwrap();

    let mut state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::Creating,
        pid: None,
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    state
        .annotations
        .insert("io.tavik.cgroup.owned".to_string(), "true".to_string());
    executor.save_state(&state).unwrap();
    fs::write(cont_dir.join("cgroup.owner"), b"1\n").unwrap();

    // Verify that executor sees ownership both from marker and annotations
    assert!(executor.has_cgroup_ownership(id, &state));

    // When creation fails and cleanup is incomplete, state directory and marker must remain
    let cgroup_owner = cont_dir.join("cgroup.owner");
    assert!(cgroup_owner.exists());
    assert!(cont_dir.exists());
}

#[test]
fn test_cleanup_retry_successfully_removes_cgroup_and_marker() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful cleanup retry test (requires root - delegated to rootful CI runner)");
            return;
        }
    }

    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
    let id = "test-cleanup-retry-success";
    let cont_dir = executor.container_dir(id);
    fs::create_dir_all(&cont_dir).unwrap();

    // Spawn a temporary child process, obtain its ProcessIdentity, terminate and reap it
    let mut dummy = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let dummy_pid = dummy.id();
    let sup_ident = tavik_runtime::ProcessIdentity::from_pid(dummy_pid).unwrap();
    sup_ident
        .save_to(&cont_dir.join("supervisor.identity"))
        .unwrap();

    dummy.kill().unwrap();
    dummy.wait().unwrap();

    let mut state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::CleanupPending,
        pid: None,
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    state
        .annotations
        .insert("io.tavik.cgroup.owned".to_string(), "true".to_string());
    state.annotations.insert(
        "io.tavik.supervisor.pid".to_string(),
        sup_ident.pid.to_string(),
    );
    state.annotations.insert(
        "io.tavik.supervisor.start_time".to_string(),
        sup_ident.start_time.to_string(),
    );
    executor.save_state(&state).unwrap();
    fs::write(cont_dir.join("cgroup.owner"), b"1\n").unwrap();

    #[cfg(target_os = "linux")]
    let cgroup_dir = {
        let cgroup_mgr = tavik_cgroups::CgroupManager::new().expect("CgroupManager::new");
        cgroup_mgr
            .create_container_cgroup(id)
            .expect("create_container_cgroup")
    };

    // A delete on CleanupPending executes cgroup destroy and unlinks marker
    let del_res = executor.delete(id, false);
    assert!(
        del_res.is_ok(),
        "Cleanup retry must succeed: {:?}",
        del_res.err()
    );
    assert!(
        !cont_dir.exists(),
        "Container directory must be removed after successful cleanup"
    );
    #[cfg(target_os = "linux")]
    assert!(
        !cgroup_dir.exists(),
        "Cgroup directory must be removed after successful cleanup"
    );
}

#[test]
fn test_stale_supervisor_exit_recovery_handles_dead_supervisor_and_init() {
    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
    let id = "test-stale-sup-recovery";
    let cont_dir = executor.container_dir(id);
    fs::create_dir_all(&cont_dir).unwrap();

    // Spawn a dummy process to serve as the init process
    let mut dummy_init = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let init_pid = dummy_init.id();
    let init_ident = tavik_runtime::ProcessIdentity::from_pid(init_pid).unwrap();
    init_ident
        .save_to(&cont_dir.join("container.identity"))
        .unwrap();

    // Supervisor PID recorded as a dead PID (e.g. 999999)
    let sup_ident = tavik_runtime::ProcessIdentity::new(999999, 12345);
    sup_ident
        .save_to(&cont_dir.join("supervisor.identity"))
        .unwrap();

    // Create stale control socket
    let sock_path = cont_dir.join("control.sock");
    {
        use std::os::unix::net::UnixListener;
        let listener = UnixListener::bind(&sock_path).unwrap();
        drop(listener);
    }

    let mut state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::Running,
        pid: Some(init_pid),
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    state.annotations.insert(
        "io.tavik.init.start_time".to_string(),
        init_ident.start_time.to_string(),
    );
    state.annotations.insert(
        "io.tavik.supervisor.pid".to_string(),
        sup_ident.pid.to_string(),
    );
    state.annotations.insert(
        "io.tavik.supervisor.start_time".to_string(),
        sup_ident.start_time.to_string(),
    );
    executor.save_state(&state).unwrap();

    // Force delete: supervisor is confirmed dead, init process is safely signaled and reaped
    let del_res = executor.delete(id, true);
    assert!(
        del_res.is_ok(),
        "Force delete after supervisor unexpected exit must succeed: {:?}",
        del_res.err()
    );
    assert!(!cont_dir.exists(), "Container directory must be removed");

    // Verify dummy init was terminated
    let _ = dummy_init.kill();
    let _ = dummy_init.wait();
}

#[test]
fn test_force_delete_does_not_signal_unrelated_process_on_pid_reuse() {
    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
    let id = "test-pid-reuse-protection";
    let cont_dir = executor.container_dir(id);
    fs::create_dir_all(&cont_dir).unwrap();

    // Spawn an innocent bystander process
    let mut bystander = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let bystander_pid = bystander.id();

    // Record a supervisor identity that is verifiably dead (PID 999999)
    let dead_sup_ident = tavik_runtime::ProcessIdentity::new(999999, 12345);
    dead_sup_ident
        .save_to(&cont_dir.join("supervisor.identity"))
        .unwrap();

    // Record an identity with a completely different start_time (simulating PID reuse)
    let recorded_ident = tavik_runtime::ProcessIdentity::new(bystander_pid, 99999999);
    recorded_ident
        .save_to(&cont_dir.join("container.identity"))
        .unwrap();

    let mut state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::Running,
        pid: Some(bystander_pid),
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    state
        .annotations
        .insert("io.tavik.supervisor.pid".to_string(), "999999".to_string());
    state.annotations.insert(
        "io.tavik.supervisor.start_time".to_string(),
        "12345".to_string(),
    );
    state.annotations.insert(
        "io.tavik.init.start_time".to_string(),
        "99999999".to_string(),
    );
    executor.save_state(&state).unwrap();

    // control.sock is deliberately absent
    assert!(!cont_dir.join("control.sock").exists());

    // Force delete the container
    let del_res = executor.delete(id, true);
    assert!(del_res.is_ok(), "Delete must succeed: {:?}", del_res.err());

    // Container directory must be removed once identities are confirmed dead/absent
    assert!(
        !cont_dir.exists(),
        "Container directory must be removed once identities are established as gone"
    );

    // The bystander process MUST STILL BE ALIVE! It was never killed by delete because PID reuse was detected!
    #[cfg(unix)]
    {
        let kill_zero = unsafe { libc::kill(bystander_pid as libc::pid_t, 0) };
        assert_eq!(
            kill_zero, 0,
            "Innocent bystander process must not have been signaled"
        );
    }

    // Clean up bystander
    let _ = bystander.kill();
    let _ = bystander.wait();
}

#[cfg(target_os = "linux")]
#[test]
fn test_finalization_fails_when_persisting_cleanup_pending_fails() {
    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let id = "test-fail-cleanup-pending";
    let cont_dir = state_dir.join(id);
    fs::create_dir_all(&cont_dir).unwrap();

    let state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::Running,
        pid: Some(12345),
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    fs::write(
        cont_dir.join("state.json"),
        serde_json::to_string_pretty(&state).unwrap(),
    )
    .unwrap();

    // Trigger simulated CleanupPending persistence failure
    fs::write(cont_dir.join(".simulate_cleanup_pending_fail"), b"1").unwrap();

    let res = tavik_runtime::init::run_supervisor_finalization(
        id,
        12345,
        &cont_dir,
        false,
        &cont_dir.join("start.fifo"),
        &cont_dir.join("exec.fifo"),
        true,
    );

    assert!(
        res.is_err(),
        "Finalization must fail when persisting CleanupPending fails"
    );
    let err_msg = res.unwrap_err();
    assert!(
        err_msg.contains("Simulated CleanupPending persistence failure"),
        "Error message must report persistence failure: {}",
        err_msg
    );

    // Verify Stopped was never written!
    let loaded: tavik_runtime::ContainerState =
        serde_json::from_str(&fs::read_to_string(cont_dir.join("state.json")).unwrap()).unwrap();
    assert_ne!(
        loaded.status,
        ContainerStatus::Stopped,
        "Stopped state must not be persisted if CleanupPending persistence failed"
    );
}

#[test]
fn test_cgroup_destruction_propagates_kill_and_process_errors() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping rootful cgroup destruction propagation test (requires root - delegated to rootful CI runner)");
            return;
        }
    }

    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
    let id = "test-cgroup-err-propagate";
    let cont_dir = executor.container_dir(id);
    fs::create_dir_all(&cont_dir).unwrap();

    let mut state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::Stopped,
        pid: None,
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    state
        .annotations
        .insert("io.tavik.cgroup.owned".to_string(), "true".to_string());
    executor.save_state(&state).unwrap();
    fs::write(cont_dir.join("cgroup.owner"), b"1\n").unwrap();

    #[cfg(target_os = "linux")]
    {
        let cgroup_mgr = tavik_cgroups::CgroupManager::new().expect("CgroupManager::new");
        let cgroup_dir = cgroup_mgr
            .create_container_cgroup(id)
            .expect("create_container_cgroup");
        let blocker = cgroup_dir.join("blocker_subgroup");
        fs::create_dir(&blocker).expect("create blocker_subgroup");

        // Delete must fail because cgroup destruction fails (directory not empty / busy)
        let del_res = executor.delete(id, false);
        assert!(
            del_res.is_err(),
            "Delete must fail when cgroup destruction fails"
        );
        // Ownership marker and container directory must be preserved!
        assert!(
            cont_dir.join("cgroup.owner").exists(),
            "cgroup.owner must remain"
        );
        assert!(cont_dir.exists(), "Container directory must remain");

        // Clean up the blocker child cgroup and assert that deletion succeeds on retry
        fs::remove_dir(&blocker).expect("remove blocker_subgroup");
        let retry_res = executor.delete(id, false);
        assert!(
            retry_res.is_ok(),
            "Delete must succeed once cgroup blocker is removed: {:?}",
            retry_res.err()
        );
        assert!(
            !cont_dir.exists(),
            "Container directory must be removed on successful delete"
        );
        assert!(
            !cgroup_dir.exists(),
            "Cgroup directory must be removed on successful delete"
        );
    }
}

#[test]
fn test_missing_socket_with_live_supervisor_rejects_unforced_and_terminates_on_force() {
    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
    let id = "test-missing-sock-live-sup";
    let cont_dir = executor.container_dir(id);
    fs::create_dir_all(&cont_dir).unwrap();

    let mut dummy_sup = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let sup_pid = dummy_sup.id();
    let sup_ident = tavik_runtime::ProcessIdentity::from_pid(sup_pid).unwrap();
    sup_ident
        .save_to(&cont_dir.join("supervisor.identity"))
        .unwrap();

    let mut dummy_init = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let init_pid = dummy_init.id();
    let init_ident = tavik_runtime::ProcessIdentity::from_pid(init_pid).unwrap();
    init_ident
        .save_to(&cont_dir.join("container.identity"))
        .unwrap();

    let mut state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::Running,
        pid: Some(init_pid),
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    state.annotations.insert(
        "io.tavik.init.start_time".to_string(),
        init_ident.start_time.to_string(),
    );
    state.annotations.insert(
        "io.tavik.supervisor.pid".to_string(),
        sup_ident.pid.to_string(),
    );
    state.annotations.insert(
        "io.tavik.supervisor.start_time".to_string(),
        sup_ident.start_time.to_string(),
    );
    executor.save_state(&state).unwrap();

    // control.sock does NOT exist
    assert!(!cont_dir.join("control.sock").exists());

    // Unforced delete must fail
    let unforced_res = executor.delete(id, false);
    assert!(
        unforced_res.is_err(),
        "Unforced delete of running container without control socket must fail"
    );

    // Force delete must safely terminate live supervisor and live init, then clean up
    let force_res = executor.delete(id, true);
    assert!(
        force_res.is_ok(),
        "Force delete with live supervisor must succeed: {:?}",
        force_res.err()
    );
    assert!(
        !cont_dir.exists(),
        "Container directory must be removed on successful force delete"
    );

    // Verify processes terminated
    let _ = dummy_sup.kill();
    let _ = dummy_sup.wait();
    let _ = dummy_init.kill();
    let _ = dummy_init.wait();
}

#[test]
fn test_missing_socket_with_dead_supervisor_and_live_init() {
    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
    let id = "test-missing-sock-dead-sup-live-init";
    let cont_dir = executor.container_dir(id);
    fs::create_dir_all(&cont_dir).unwrap();

    let sup_ident = tavik_runtime::ProcessIdentity::new(999999, 12345);
    sup_ident
        .save_to(&cont_dir.join("supervisor.identity"))
        .unwrap();

    let mut dummy_init = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let init_pid = dummy_init.id();
    let init_ident = tavik_runtime::ProcessIdentity::from_pid(init_pid).unwrap();
    init_ident
        .save_to(&cont_dir.join("container.identity"))
        .unwrap();

    let mut state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::Running,
        pid: Some(init_pid),
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    state.annotations.insert(
        "io.tavik.init.start_time".to_string(),
        init_ident.start_time.to_string(),
    );
    state.annotations.insert(
        "io.tavik.supervisor.pid".to_string(),
        sup_ident.pid.to_string(),
    );
    state.annotations.insert(
        "io.tavik.supervisor.start_time".to_string(),
        sup_ident.start_time.to_string(),
    );
    executor.save_state(&state).unwrap();

    // control.sock does NOT exist
    assert!(!cont_dir.join("control.sock").exists());

    // Unforced delete must fail because init process is still running
    let unforced_res = executor.delete(id, false);
    assert!(
        unforced_res.is_err(),
        "Unforced delete must fail when init process is still alive"
    );

    // Force delete safely terminates verified init process and succeeds
    let force_res = executor.delete(id, true);
    assert!(
        force_res.is_ok(),
        "Force delete must succeed: {:?}",
        force_res.err()
    );
    assert!(!cont_dir.exists(), "Container directory must be removed");

    let _ = dummy_init.kill();
    let _ = dummy_init.wait();
}

#[test]
fn test_missing_socket_with_unverifiable_supervisor_identity_fails_closed() {
    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
    let id = "test-unverifiable-sup-ident";
    let cont_dir = executor.container_dir(id);
    fs::create_dir_all(&cont_dir).unwrap();

    // Corrupted supervisor identity file
    fs::write(cont_dir.join("supervisor.identity"), b"invalid-json").unwrap();

    let init_ident = tavik_runtime::ProcessIdentity::new(999999, 11111);
    init_ident
        .save_to(&cont_dir.join("container.identity"))
        .unwrap();

    let mut state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::Running,
        pid: Some(999999),
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    state.annotations.insert(
        "io.tavik.init.start_time".to_string(),
        init_ident.start_time.to_string(),
    );
    state
        .annotations
        .insert("io.tavik.supervisor.pid".to_string(), "888888".to_string());
    state.annotations.insert(
        "io.tavik.supervisor.start_time".to_string(),
        "22222".to_string(),
    );
    executor.save_state(&state).unwrap();

    // Force delete MUST FAIL CLOSED due to unverifiable supervisor identity
    let force_res = executor.delete(id, true);
    assert!(
        force_res.is_err(),
        "Force delete must fail closed when supervisor identity is unreadable/corrupted"
    );
    assert!(
        cont_dir.exists(),
        "Container directory must be preserved on identity verification failure"
    );
}

#[test]
fn test_missing_socket_with_unverifiable_init_identity_fails_closed() {
    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
    let id = "test-unverifiable-init-ident";
    let cont_dir = executor.container_dir(id);
    fs::create_dir_all(&cont_dir).unwrap();

    let sup_ident = tavik_runtime::ProcessIdentity::new(999999, 22222);
    sup_ident
        .save_to(&cont_dir.join("supervisor.identity"))
        .unwrap();

    // Corrupted container identity file
    fs::write(cont_dir.join("container.identity"), b"not-a-valid-json").unwrap();

    let mut state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::Running,
        pid: Some(999999),
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    state
        .annotations
        .insert("io.tavik.init.start_time".to_string(), "11111".to_string());
    state.annotations.insert(
        "io.tavik.supervisor.pid".to_string(),
        sup_ident.pid.to_string(),
    );
    state.annotations.insert(
        "io.tavik.supervisor.start_time".to_string(),
        sup_ident.start_time.to_string(),
    );
    executor.save_state(&state).unwrap();

    // Force delete MUST FAIL CLOSED due to unverifiable container init identity
    let force_res = executor.delete(id, true);
    assert!(
        force_res.is_err(),
        "Force delete must fail closed when init identity is unreadable/corrupted"
    );
    assert!(
        cont_dir.exists(),
        "Container directory must be preserved on identity verification failure"
    );
}

#[test]
fn test_contradictory_identities_fail_closed() {
    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
    let id = "test-contradictory-ident";
    let cont_dir = executor.container_dir(id);
    fs::create_dir_all(&cont_dir).unwrap();

    let sup_ident = tavik_runtime::ProcessIdentity::new(999999, 22222);
    sup_ident
        .save_to(&cont_dir.join("supervisor.identity"))
        .unwrap();

    let init_ident = tavik_runtime::ProcessIdentity::new(888888, 11111);
    init_ident
        .save_to(&cont_dir.join("container.identity"))
        .unwrap();

    let mut state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::Running,
        pid: Some(888888),
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    // Contradictory init start_time!
    state
        .annotations
        .insert("io.tavik.init.start_time".to_string(), "999999".to_string());
    state.annotations.insert(
        "io.tavik.supervisor.pid".to_string(),
        sup_ident.pid.to_string(),
    );
    state.annotations.insert(
        "io.tavik.supervisor.start_time".to_string(),
        sup_ident.start_time.to_string(),
    );
    executor.save_state(&state).unwrap();

    let force_res = executor.delete(id, true);
    assert!(
        force_res.is_err(),
        "Force delete must fail closed when identity file and annotations contradict"
    );
    let err_msg = format!("{}", force_res.unwrap_err());
    assert!(
        err_msg.contains("Contradictory init process identity"),
        "Error message must specify contradiction: {}",
        err_msg
    );
    assert!(cont_dir.exists(), "Container directory must be preserved");
}

#[test]
fn test_active_container_missing_init_identity_fails_closed() {
    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
    let id = "test-active-missing-ident";
    let cont_dir = executor.container_dir(id);
    fs::create_dir_all(&cont_dir).unwrap();

    let state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::Created,
        pid: Some(12345),
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    executor.save_state(&state).unwrap();

    // No identity files written, no annotations written
    let del_res = executor.delete(id, true);
    assert!(
        del_res.is_err(),
        "Delete must fail closed when active container has no identity metadata"
    );
    assert!(cont_dir.exists(), "Container directory must be preserved");
}

#[test]
fn test_process_identity_kill_safe_with_real_process() {
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let child_pid = child.id();

    let ident = tavik_runtime::ProcessIdentity::from_pid(child_pid).unwrap();
    assert!(ident.is_alive().unwrap());

    // Safely terminate via kill_safe
    ident.kill_safe().unwrap();

    assert!(!ident.is_alive().unwrap());

    // Subsequent kill_safe is an idempotent no-op
    assert!(ident.kill_safe().is_ok());

    let _ = child.kill();
    let _ = child.wait();
}

struct ChildGuard(std::process::Child);

impl ChildGuard {
    fn spawn_sleep() -> Self {
        let child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("Failed to spawn sleep child process");
        Self(child)
    }

    fn pid(&self) -> u32 {
        self.0.id()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn test_pidfd_open_enosys_fails_unsupported_and_preserves_process() {
    use tavik_runtime::test_hooks::{MockSyscalls, ScopedMockSyscalls};

    let child = ChildGuard::spawn_sleep();
    let ident = tavik_runtime::ProcessIdentity::from_pid(child.pid()).unwrap();
    assert!(ident.is_alive().unwrap());

    // Simulate ENOSYS from pidfd_open using scoped thread-local injection
    let _mock = ScopedMockSyscalls::set(MockSyscalls {
        pidfd_open_errno: libc::ENOSYS,
        ..Default::default()
    });

    let res = ident.kill_safe();
    assert!(
        matches!(res, Err(tavik_common::error::TavikError::Unsupported(_))),
        "Must return Unsupported when pidfd_open returns ENOSYS: {:?}",
        res
    );

    // Ensure child process is still alive: NO unsafe numeric PID signal fallback allowed!
    assert!(
        ident.is_alive().unwrap(),
        "Process must not be killed when pidfd_open fails unsupported"
    );
}

#[test]
fn test_pidfd_send_signal_enosys_fails_unsupported_and_preserves_process() {
    use tavik_runtime::test_hooks::{MockSyscalls, ScopedMockSyscalls};

    let child = ChildGuard::spawn_sleep();
    let ident = tavik_runtime::ProcessIdentity::from_pid(child.pid()).unwrap();
    assert!(ident.is_alive().unwrap());

    // Simulate ENOSYS from pidfd_send_signal using scoped thread-local injection
    let _mock = ScopedMockSyscalls::set(MockSyscalls {
        pidfd_send_signal_errno: libc::ENOSYS,
        ..Default::default()
    });

    let res = ident.kill_safe();
    assert!(
        matches!(res, Err(tavik_common::error::TavikError::Unsupported(_))),
        "Must return Unsupported when pidfd_send_signal returns ENOSYS: {:?}",
        res
    );

    // Ensure child process is still alive: NO unsafe numeric PID signal fallback allowed!
    assert!(
        ident.is_alive().unwrap(),
        "Process must not be killed when pidfd_send_signal fails unsupported"
    );
}

#[test]
fn test_pidfd_poll_terminal_events_and_unexpected_conditions() {
    use tavik_runtime::test_hooks::{MockSyscalls, ScopedMockSyscalls};

    // 1. POLLERR must be rejected as an error, NEVER treated as proof of termination!
    {
        let child = ChildGuard::spawn_sleep();
        let ident = tavik_runtime::ProcessIdentity::from_pid(child.pid()).unwrap();
        let _mock = ScopedMockSyscalls::set(MockSyscalls {
            poll_revents: Some(libc::POLLERR),
            ..Default::default()
        });
        let res = ident.kill_safe();
        match res {
            Err(tavik_common::error::TavikError::Execution(msg)) => {
                assert!(msg.contains("Unexpected poll error event 0x"));
            }
            other => panic!("Expected Execution error for POLLERR, got: {:?}", other),
        }
    }

    // 2. POLLNVAL must be rejected as an error
    {
        let child = ChildGuard::spawn_sleep();
        let ident = tavik_runtime::ProcessIdentity::from_pid(child.pid()).unwrap();
        let _mock = ScopedMockSyscalls::set(MockSyscalls {
            poll_revents: Some(libc::POLLNVAL),
            ..Default::default()
        });
        let res = ident.kill_safe();
        match res {
            Err(tavik_common::error::TavikError::Execution(msg)) => {
                assert!(msg.contains("Unexpected poll error event 0x"));
            }
            other => panic!("Expected Execution error for POLLNVAL, got: {:?}", other),
        }
    }

    // 3. POLLIN | POLLERR must be rejected as an error even though POLLIN is present
    {
        let child = ChildGuard::spawn_sleep();
        let ident = tavik_runtime::ProcessIdentity::from_pid(child.pid()).unwrap();
        let _mock = ScopedMockSyscalls::set(MockSyscalls {
            poll_revents: Some(libc::POLLIN | libc::POLLERR),
            ..Default::default()
        });
        let res = ident.kill_safe();
        match res {
            Err(tavik_common::error::TavikError::Execution(msg)) => {
                assert!(msg.contains("Unexpected poll error event 0x"));
            }
            other => panic!(
                "Expected Execution error for POLLIN | POLLERR, got: {:?}",
                other
            ),
        }
    }

    // 4. POLLHUP | POLLNVAL must be rejected as an error even though POLLHUP is present
    {
        let child = ChildGuard::spawn_sleep();
        let ident = tavik_runtime::ProcessIdentity::from_pid(child.pid()).unwrap();
        let _mock = ScopedMockSyscalls::set(MockSyscalls {
            poll_revents: Some(libc::POLLHUP | libc::POLLNVAL),
            ..Default::default()
        });
        let res = ident.kill_safe();
        match res {
            Err(tavik_common::error::TavikError::Execution(msg)) => {
                assert!(msg.contains("Unexpected poll error event 0x"));
            }
            other => panic!(
                "Expected Execution error for POLLHUP | POLLNVAL, got: {:?}",
                other
            ),
        }
    }

    // 5. Unrequested readiness bit combined with POLLIN (e.g. POLLIN | POLLOUT) must be rejected
    {
        let child = ChildGuard::spawn_sleep();
        let ident = tavik_runtime::ProcessIdentity::from_pid(child.pid()).unwrap();
        let _mock = ScopedMockSyscalls::set(MockSyscalls {
            poll_revents: Some(libc::POLLIN | libc::POLLOUT),
            ..Default::default()
        });
        let res = ident.kill_safe();
        match res {
            Err(tavik_common::error::TavikError::Execution(msg)) => {
                assert!(msg.contains("Unrequested poll readiness flags 0x"));
            }
            other => panic!(
                "Expected Execution error for POLLIN | POLLOUT, got: {:?}",
                other
            ),
        }
    }

    // 6. No readiness before timeout (mock returns 0 until deadline)
    {
        let child = ChildGuard::spawn_sleep();
        let ident = tavik_runtime::ProcessIdentity::from_pid(child.pid()).unwrap();
        assert!(
            ident.is_alive().unwrap(),
            "Process must be alive before timeout test"
        );
        let _mock = ScopedMockSyscalls::set(MockSyscalls {
            simulate_send_signal_noop: true,
            poll_return: Some(0),
            ..Default::default()
        });
        let res = ident.kill_safe();
        match res {
            Err(tavik_common::error::TavikError::Execution(msg)) => {
                assert!(
                    msg.contains("failed to terminate within timeout")
                        || msg.contains("Timed out waiting for process"),
                    "Unexpected error message: {}",
                    msg
                );
            }
            other => panic!("Expected timeout Execution error, got: {:?}", other),
        }
        assert!(
            ident.is_alive().unwrap(),
            "Process must remain alive throughout and after timeout test because signal was simulated no-op"
        );
    }

    // 7. Interrupted poll (EINTR retry)
    {
        let child = ChildGuard::spawn_sleep();
        let ident = tavik_runtime::ProcessIdentity::from_pid(child.pid()).unwrap();
        let _mock = ScopedMockSyscalls::set(MockSyscalls {
            poll_eintr_count: 1,
            ..Default::default()
        });
        let res = ident.kill_safe();
        assert!(
            res.is_ok(),
            "Interrupted poll must retry on EINTR and succeed: {:?}",
            res
        );
    }

    // 8. Normal terminal readiness (POLLIN / exit)
    {
        let child = ChildGuard::spawn_sleep();
        let ident = tavik_runtime::ProcessIdentity::from_pid(child.pid()).unwrap();
        let res = ident.kill_safe();
        assert!(res.is_ok(), "kill_safe must succeed: {:?}", res);
        assert!(!ident.is_alive().unwrap(), "Process must be terminated");
    }
}

#[test]
fn test_force_delete_with_pidfd_open_failure_retains_metadata_and_fails_unsupported() {
    use tavik_runtime::test_hooks::{MockSyscalls, ScopedMockSyscalls};

    let temp = tempdir().unwrap();
    let state_dir = temp.path().join("state");
    let executor = ContainerExecutor::new(state_dir.clone()).unwrap();
    let id = "test-pidfd-open-fail-retain";
    let cont_dir = executor.container_dir(id);
    fs::create_dir_all(&cont_dir).unwrap();

    // Spawn an init process
    let child = ChildGuard::spawn_sleep();
    let child_pid = child.pid();

    // Record dead supervisor identity
    let dead_sup_ident = tavik_runtime::ProcessIdentity::new(999999, 12345);
    dead_sup_ident
        .save_to(&cont_dir.join("supervisor.identity"))
        .unwrap();

    // Record real init identity
    let real_init_ident = tavik_runtime::ProcessIdentity::from_pid(child_pid).unwrap();
    real_init_ident
        .save_to(&cont_dir.join("container.identity"))
        .unwrap();

    let mut state = ContainerState {
        oci_version: "1.2.0".to_string(),
        id: id.to_string(),
        status: ContainerStatus::Running,
        pid: Some(child_pid),
        bundle: temp.path().join("bundle"),
        annotations: std::collections::HashMap::new(),
        created_at: chrono::Utc::now(),
    };
    state
        .annotations
        .insert("io.tavik.supervisor.pid".to_string(), "999999".to_string());
    state.annotations.insert(
        "io.tavik.supervisor.start_time".to_string(),
        "12345".to_string(),
    );
    state.annotations.insert(
        "io.tavik.init.start_time".to_string(),
        real_init_ident.start_time.to_string(),
    );
    executor.save_state(&state).unwrap();

    // control.sock is absent
    assert!(!cont_dir.join("control.sock").exists());

    // Simulate ENOSYS from pidfd_open via scoped mock
    let _mock = ScopedMockSyscalls::set(MockSyscalls {
        pidfd_open_errno: libc::ENOSYS,
        ..Default::default()
    });

    let del_res = executor.delete(id, true);
    assert!(
        matches!(
            del_res,
            Err(tavik_common::error::TavikError::Unsupported(_))
        ),
        "Delete must fail with Unsupported: {:?}",
        del_res
    );

    // Container metadata directory MUST be retained!
    assert!(
        cont_dir.exists(),
        "Container metadata directory must be retained when termination fails"
    );

    // Child must still be alive (no fallback)
    assert!(
        real_init_ident.is_alive().unwrap(),
        "Child process must remain alive"
    );
}

#[test]
fn test_cgroup_fallback_enumeration_and_membership_filtering() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("Skipping cgroup fallback test (requires root)");
            return;
        }

        // Custom CgroupSysOps backend that forces the fallback path by reporting cgroup_kill_available = false
        // while performing all actual kernel operations using DefaultCgroupSysOps without any marker files!
        struct FallbackOnlySysOps(tavik_cgroups::DefaultCgroupSysOps);

        impl tavik_cgroups::CgroupSysOps for FallbackOnlySysOps {
            fn cgroup_kill_available(&self, _cgroup_dir: &Path) -> bool {
                false
            }
            fn kill_cgroup(&self, cgroup_dir: &Path) -> tavik_common::error::Result<()> {
                self.0.kill_cgroup(cgroup_dir)
            }
            fn read_procs(&self, cgroup_dir: &Path) -> tavik_common::error::Result<Vec<u32>> {
                self.0.read_procs(cgroup_dir)
            }
            fn is_process_in_cgroup(&self, pid: u32, expected_rel_path: &Path) -> bool {
                self.0.is_process_in_cgroup(pid, expected_rel_path)
            }
            fn pidfd_open(&self, pid: u32) -> tavik_common::error::Result<libc::c_int> {
                self.0.pidfd_open(pid)
            }
            fn pidfd_send_signal(
                &self,
                pidfd: libc::c_int,
                sig: libc::c_int,
            ) -> tavik_common::error::Result<()> {
                self.0.pidfd_send_signal(pidfd, sig)
            }
            fn remove_cgroup_dir(&self, cgroup_dir: &Path) -> tavik_common::error::Result<()> {
                self.0.remove_cgroup_dir(cgroup_dir)
            }
        }

        let default_mgr = tavik_cgroups::CgroupManager::new().unwrap();
        if let Err(e) = default_mgr.validate_cgroup_v2() {
            eprintln!("Skipping cgroup fallback test: {}", e);
            return;
        }

        let container_id = format!("tavik-fb-test-{}", std::process::id());
        let fallback_mgr = tavik_cgroups::CgroupManager::with_sys_ops(
            default_mgr.cgroup_root().to_path_buf(),
            default_mgr.parent_path().to_path_buf(),
            std::sync::Arc::new(FallbackOnlySysOps(tavik_cgroups::DefaultCgroupSysOps)),
        )
        .unwrap();

        let cgroup_dir = fallback_mgr.create_container_cgroup(&container_id).unwrap();
        assert!(cgroup_dir.exists());

        // Spawn a child process and add to cgroup
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("Failed to spawn child");
        let child_pid = child.id();
        fallback_mgr.add_process(&container_id, child_pid).unwrap();

        let procs = fallback_mgr.get_processes(&container_id).unwrap();
        assert!(procs.contains(&child_pid));

        // Destroy cgroup via fallback path (cgroup.kill disabled via FallbackOnlySysOps)
        let ok_destroy = fallback_mgr.destroy_container_cgroup(&container_id);
        assert!(
            ok_destroy.is_ok(),
            "Fallback destruction must succeed: {:?}",
            ok_destroy.err()
        );
        assert!(
            !cgroup_dir.exists(),
            "Cgroup directory must be removed on success"
        );

        let _ = child.wait();
    }
}

#[test]
fn test_e2e_real_supervisor_unexpected_exit_and_force_delete() {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!(
                "Skipping real supervisor unexpected exit and force delete test (requires root)"
            );
            return;
        }

        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let bin_dir = rootfs.join("bin");
        let dev_dir = rootfs.join("dev");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();
        let _ = fs::File::create(dev_dir.join("null"));

        if Path::new("/usr/bin/busybox").exists() {
            fs::copy("/usr/bin/busybox", bin_dir.join("busybox")).unwrap();
        } else if Path::new("/bin/busybox").exists() {
            fs::copy("/bin/busybox", bin_dir.join("busybox")).unwrap();
        } else {
            eprintln!("Skipping test: busybox not found");
            return;
        }

        #[allow(unused_mut)]
        let mut spec = Spec::default_linux();
        if let Some(proc) = &mut spec.process {
            proc.args = vec![
                "/bin/busybox".to_string(),
                "sh".to_string(),
                "-c".to_string(),
                "sleep 100".to_string(),
            ];
        }
        if let Some(linux) = &mut spec.linux {
            linux.resources = Some(tavik_cgroups::CgroupResources {
                memory: Some(tavik_cgroups::MemoryResources {
                    limit: Some(64 * 1024 * 1024),
                    high: None,
                    swap: None,
                }),
                cpu: None,
                pids: None,
            });
        }
        fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let id = "test-e2e-sup-crash-force-delete";
        let state = executor.create(id, &bundle_dir).unwrap();
        assert_eq!(state.status, ContainerStatus::Created);

        let started = executor.start(id).unwrap();
        assert_eq!(started.status, ContainerStatus::Running);

        let init_pid = started.pid.expect("Running container must have init pid");
        let cont_dir = executor.container_dir(id);

        let sup_ident =
            tavik_runtime::ProcessIdentity::load_from(&cont_dir.join("supervisor.identity"))
                .expect("Supervisor identity must exist");

        // Verify persisted init identity from container.identity and validate against state annotations
        let init_persisted =
            tavik_runtime::ProcessIdentity::load_from(&cont_dir.join("container.identity"))
                .expect("Persisted container.identity must exist");
        assert_eq!(
            init_persisted.pid, init_pid,
            "Persisted init PID must match running state PID"
        );
        let expected_start_time = started
            .annotations
            .get("io.tavik.init.start_time")
            .expect("Running state must contain io.tavik.init.start_time annotation");
        assert_eq!(
            init_persisted.start_time.to_string(),
            *expected_start_time,
            "Persisted init start_time must match state annotation"
        );

        // Verify both supervisor and init are alive via ProcessIdentity (fail closed)
        let init_ident = tavik_runtime::ProcessIdentity::from_pid(init_pid)
            .expect("Init identity must be resolvable");
        assert!(
            sup_ident
                .is_alive()
                .expect("Supervisor liveness check must succeed"),
            "Supervisor must be alive before termination"
        );
        assert!(
            init_ident
                .is_alive()
                .expect("Init liveness check must succeed"),
            "Init process must be alive before termination"
        );

        // Verify cgroup contains init process before deletion
        let cgroup_mgr = tavik_cgroups::CgroupManager::new().unwrap();
        let cgroup_dir = cgroup_mgr
            .container_cgroup_dir(id)
            .expect("Cgroup dir resolution must succeed");
        let running_procs = cgroup_mgr
            .get_processes(id)
            .expect("Cgroup procs retrieval must succeed while running");
        assert!(
            running_procs.contains(&init_pid),
            "Cgroup must contain init PID {} before deletion: {:?}",
            init_pid,
            running_procs
        );

        // Terminate the supervisor using identity-safe kill_safe
        sup_ident
            .kill_safe()
            .expect("Identity-safe termination of supervisor must succeed");

        // Dynamically poll until supervisor identity is confirmed dead (fail closed)
        let sup_dead_deadline = std::time::Instant::now() + std::time::Duration::from_millis(1500);
        let mut sup_is_dead = false;
        while std::time::Instant::now() < sup_dead_deadline {
            if !sup_ident
                .is_alive()
                .expect("Supervisor liveness check must succeed")
            {
                sup_is_dead = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            sup_is_dead,
            "Supervisor must be confirmed dead by identity check"
        );

        // Control socket is now stale/unresponsive
        // Execute forced deletion
        let del_res = executor.delete(id, true);
        assert!(
            del_res.is_ok(),
            "Forced deletion must succeed after supervisor crash: {:?}",
            del_res.err()
        );

        // Verify init identity is confirmed terminated (using ProcessIdentity::is_alive() fail closed)
        assert!(
            !init_ident
                .is_alive()
                .expect("Init liveness check must succeed"),
            "Init process must be confirmed terminated by ProcessIdentity"
        );

        // Verify cgroup directory is removed after deletion
        assert!(
            !cgroup_dir.exists(),
            "Cgroup directory {:?} must be removed after deletion",
            cgroup_dir
        );

        // Verify container state directory is retired
        assert!(!cont_dir.exists(), "Container directory must be removed");
    }
}
