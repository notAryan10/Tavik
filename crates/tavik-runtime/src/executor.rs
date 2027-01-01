use crate::spec::{ContainerState, ContainerStatus, Spec};
use crate::ProcessIdentity;
use std::fs;
use std::path::{Path, PathBuf};
use tavik_common::error::{Result, TavikError};
use tavik_common::protocol::ContainerLogsResponse;
#[allow(unused_imports)]
use tracing::{info, warn};

#[cfg(unix)]
pub(crate) struct StateLock {
    file: std::fs::File,
}

#[cfg(unix)]
impl StateLock {
    pub(crate) fn acquire(path: &Path) -> Result<Self> {
        let parent = path.parent();
        if let Some(p) = parent {
            if !p.exists() {
                return Err(TavikError::NotFound(format!(
                    "Cannot acquire lock: directory {:?} does not exist",
                    p
                )));
            }
        }

        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    TavikError::NotFound(format!("State lock file {:?} not found: {}", path, e))
                } else {
                    TavikError::Io(format!("Failed to open state lock file: {}", e))
                }
            })?;

        let res =
            unsafe { libc::flock(std::os::unix::io::AsRawFd::as_raw_fd(&file), libc::LOCK_EX) };
        if res != 0 {
            return Err(TavikError::Io(format!(
                "Failed to acquire flock: {}",
                std::io::Error::last_os_error()
            )));
        }

        // Verify that the file was not unlinked or retired between open and flock
        let mut st1: libc::stat = unsafe { std::mem::zeroed() };
        let mut st2: libc::stat = unsafe { std::mem::zeroed() };
        let fd = std::os::unix::io::AsRawFd::as_raw_fd(&file);
        let fstat_res = unsafe { libc::fstat(fd, &mut st1) };
        if fstat_res != 0 {
            return Err(TavikError::Io(format!(
                "Failed to fstat lock file descriptor: {}",
                std::io::Error::last_os_error()
            )));
        }

        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|e| TavikError::Config(format!("Invalid path for stat: {}", e)))?;
        let stat_res = unsafe { libc::stat(c_path.as_ptr(), &mut st2) };
        if stat_res != 0 || st1.st_dev != st2.st_dev || st1.st_ino != st2.st_ino {
            return Err(TavikError::NotFound(format!(
                "Lock file {:?} was unlinked or replaced before acquisition",
                path
            )));
        }

        Ok(Self { file })
    }
}

#[cfg(unix)]
impl Drop for StateLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(
                std::os::unix::io::AsRawFd::as_raw_fd(&self.file),
                libc::LOCK_UN,
            );
        }
    }
}

/// Environment variable that carries `tavikr exec`'s extra variables as a JSON array.
pub const EXEC_ENV_VAR: &str = "TAVIK_EXEC_ENV";

/// Most bytes of each stream in one log response.
const LOG_CHUNK_BYTES: u64 = 256 * 1024;

pub struct ContainerExecutor {
    state_dir: PathBuf,
}

impl ContainerExecutor {
    pub fn new(state_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&state_dir)?;
        Ok(Self { state_dir })
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn container_dir(&self, id: &str) -> PathBuf {
        self.state_dir.join(id)
    }

    /// Lists all OCI containers present in `state_dir`, newest first.
    ///
    /// Fails if any container state is unreadable, so callers such as image GC never
    /// act on an incomplete list. Use [`Self::list_readable`] for display.
    pub fn list(&self) -> Result<Vec<ContainerState>> {
        self.list_with(Err)
    }

    /// Like [`Self::list`], but logs a warning and skips containers with unreadable state.
    pub fn list_readable(&self) -> Result<Vec<ContainerState>> {
        self.list_with(|e| {
            warn!("Skipping container in listing: {}", e);
            Ok(())
        })
    }

    fn list_with(
        &self,
        on_unreadable: impl Fn(TavikError) -> Result<()>,
    ) -> Result<Vec<ContainerState>> {
        let mut states = Vec::new();
        if !self.state_dir.exists() {
            return Ok(states);
        }
        for entry in fs::read_dir(&self.state_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.starts_with('.') || name.contains(".deleting.") {
                continue;
            }
            if path.join("state.json").exists() {
                match self.load_state(&name) {
                    Ok(state) => states.push(state),
                    Err(e) => on_unreadable(TavikError::Io(format!(
                        "Failed to load state for container '{}': {}",
                        name, e
                    )))?,
                }
            }
        }
        states.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(states)
    }

    /// Reads captured stdout and stderr logs for a container.
    pub fn logs(&self, id: &str) -> Result<(String, String)> {
        let container_dir = self.container_dir(id);
        if !container_dir.exists() {
            return Err(TavikError::NotFound(format!(
                "Container '{}' not found",
                id
            )));
        }
        let read_opt = |name: &str| -> Result<String> {
            let path = container_dir.join(name);
            if !path.exists() {
                return Ok(String::new());
            }
            let bytes = fs::read(&path)?;
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        };
        Ok((read_opt("stdout.log")?, read_opt("stderr.log")?))
    }

    /// Returns the state and verified init identity of a running container. Unlike
    /// `load_state`, this detects a PID that now belongs to another process.
    pub(crate) fn running_init(&self, id: &str) -> Result<(ContainerState, ProcessIdentity)> {
        let state = self.load_state(id)?;
        if state.status != ContainerStatus::Running {
            return Err(TavikError::InvalidState(format!(
                "Cannot exec in container '{}': status is '{}' (expected 'running')",
                id, state.status
            )));
        }
        match self.load_init_identity(id, &state)? {
            Some(identity) if identity.is_alive()? => Ok((state, identity)),
            _ => Err(TavikError::InvalidState(format!(
                "Cannot exec in container '{}': its init process is gone",
                id
            ))),
        }
    }

    /// Reads the next chunk of each log stream, starting at the given byte offsets.
    pub fn read_logs(
        &self,
        id: &str,
        stdout_offset: u64,
        stderr_offset: u64,
    ) -> Result<ContainerLogsResponse> {
        // Check the state first: whatever a stopped container wrote is then in the files.
        let state = self.load_state(id)?;
        let running = match state.status {
            ContainerStatus::Running => true,
            ContainerStatus::Stopped | ContainerStatus::CleanupPending => false,
            // Nothing will ever start this container if its supervisor is gone.
            _ => match self.load_supervisor_identity(id, &state) {
                Ok(Some(supervisor)) => supervisor.is_alive().unwrap_or(true),
                _ => true,
            },
        };

        let mut more = false;
        let mut read = |name: &str, offset: u64| -> Result<Vec<u8>> {
            use std::io::{Read, Seek};
            let mut chunk = Vec::new();
            let mut len = 0;
            match fs::File::open(self.container_dir(id).join(name)) {
                Ok(mut file) => {
                    len = file.metadata()?.len();
                    file.seek(std::io::SeekFrom::Start(offset))?;
                    file.take(LOG_CHUNK_BYTES).read_to_end(&mut chunk)?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            if offset > len {
                return Err(TavikError::InvalidState(format!(
                    "Log of container '{}' was replaced while reading it",
                    id
                )));
            }
            more |= offset + (chunk.len() as u64) < len;
            Ok(chunk)
        };
        let stdout = read("stdout.log", stdout_offset)?;
        let stderr = read("stderr.log", stderr_offset)?;
        Ok(ContainerLogsResponse {
            stdout,
            stderr,
            more,
            running,
        })
    }

    /// Prepares the `tavikr exec` helper, which runs `command` inside a running container.
    /// It exits with the command's exit code, or dies from a signal if it could not run it.
    pub fn exec_command(
        &self,
        id: &str,
        command: &[String],
        env: &[(String, String)],
        working_dir: Option<&str>,
    ) -> Result<std::process::Command> {
        if command.is_empty() {
            return Err(TavikError::Config(
                "Exec command cannot be empty".to_string(),
            ));
        }
        if command.iter().any(|arg| arg.contains('\0')) {
            return Err(TavikError::Config(
                "Exec command argument contains NUL byte".to_string(),
            ));
        }
        for (k, v) in env {
            if k.is_empty() || k.contains(['=', '\0']) || v.contains('\0') {
                return Err(TavikError::Config(format!(
                    "Invalid exec environment variable {:?}",
                    k
                )));
            }
        }

        // The helper checks this again; doing it here too gives callers a proper error.
        self.running_init(id)?;

        #[cfg(target_os = "linux")]
        {
            let helper = find_tavikr_binary().ok_or_else(|| {
                TavikError::Execution(
                    "Dedicated 'tavikr' runtime helper binary not found for exec.".to_string(),
                )
            })?;
            let env: Vec<String> = env.iter().map(|(k, v)| format!("{}={}", k, v)).collect();

            let mut cmd = std::process::Command::new(sealed_helper(&helper)?);
            // Nothing from the daemon's environment may reach the container.
            cmd.env_clear();
            cmd.env(EXEC_ENV_VAR, serde_json::to_string(&env)?);
            cmd.arg("--root").arg(&self.state_dir).arg("exec");
            if let Some(cwd) = working_dir {
                cmd.arg("--cwd").arg(cwd);
            }
            cmd.arg("--").arg(id).args(command);
            Ok(cmd)
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = working_dir;
            Err(TavikError::Execution(
                "Container exec requires Linux namespaces (setns)".to_string(),
            ))
        }
    }

    /// Runs a command inside a running container and collects all of its output.
    /// Returns `(exit_code, stdout, stderr)`.
    pub fn exec(
        &self,
        id: &str,
        command: &[String],
        env: &[(String, String)],
        working_dir: Option<&str>,
    ) -> Result<(i32, String, String)> {
        let output = self
            .exec_command(id, command, env, working_dir)?
            .output()
            .map_err(|e| TavikError::Execution(format!("Failed to run 'tavikr exec': {}", e)))?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        match output.status.code() {
            Some(code) => Ok((code, stdout, stderr)),
            None => Err(TavikError::Execution(format!(
                "Could not run the command in container '{}': {}",
                id,
                stderr.trim()
            ))),
        }
    }

    fn state_file_path(&self, id: &str) -> PathBuf {
        self.container_dir(id).join("state.json")
    }

    /// Reads state directly from disk without locking or side-effects.
    pub(crate) fn load_state_raw(&self, id: &str) -> Result<ContainerState> {
        let container_dir = self.container_dir(id);
        if !container_dir.exists() {
            return Err(TavikError::NotFound(format!(
                "Container '{}' not found",
                id
            )));
        }

        let path = self.state_file_path(id);
        if !path.exists() {
            return Err(TavikError::NotFound(format!(
                "Container '{}' state not found at {:?}",
                id, path
            )));
        }

        let content = fs::read_to_string(&path)?;
        let state: ContainerState = serde_json::from_str(&content)?;
        Ok(state)
    }

    /// Loads the current container state from disk, reconciling dead processes under StateLock if needed.
    pub fn load_state(&self, id: &str) -> Result<ContainerState> {
        let state = self.load_state_raw(id)?;

        // Reconcile PID liveness if running and process is dead
        if state.status == ContainerStatus::Running {
            if let Some(pid) = state.pid {
                if !is_init_alive(&state, pid) {
                    return self.reconcile_dead_process(id, pid);
                }
            }
        }

        Ok(state)
    }

    fn reconcile_dead_process(&self, id: &str, expected_pid: u32) -> Result<ContainerState> {
        let container_dir = self.container_dir(id);
        if !container_dir.exists() {
            return Err(TavikError::NotFound(format!(
                "Container '{}' not found",
                id
            )));
        }

        #[cfg(unix)]
        let lock_path = container_dir.join("state.lock");
        #[cfg(unix)]
        let _lock = StateLock::acquire(&lock_path)?;

        // Re-check directory and state existence under lock
        if !container_dir.exists() {
            return Err(TavikError::NotFound(format!(
                "Container '{}' not found",
                id
            )));
        }

        let mut state = self.load_state_raw(id)?;

        if state.status == ContainerStatus::Running
            && state.pid == Some(expected_pid)
            && !is_init_alive(&state, expected_pid)
        {
            #[cfg(target_os = "linux")]
            {
                if self.has_cgroup_ownership(id, &state) {
                    state.status = ContainerStatus::CleanupPending;
                } else {
                    state.status = ContainerStatus::Stopped;
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                state.status = ContainerStatus::Stopped;
            }
            self.save_state(&state)?;
        }

        Ok(state)
    }

    /// Atomically persists container state. Never recreates a missing container directory.
    pub fn save_state(&self, state: &ContainerState) -> Result<()> {
        let container_dir = self.container_dir(&state.id);
        if !container_dir.exists() {
            return Err(TavikError::NotFound(format!(
                "Cannot save state: container '{}' directory does not exist",
                state.id
            )));
        }

        let target_path = self.state_file_path(&state.id);
        let tmp_path = container_dir.join("state.json.tmp");

        let json = serde_json::to_string_pretty(state)?;
        fs::write(&tmp_path, json)?;
        fs::rename(&tmp_path, &target_path)?;

        Ok(())
    }

    /// Atomically mutates and persists container state while holding a filesystem lock,
    /// enforcing strict lifecycle state transition rules.
    pub fn transition_state<F>(&self, id: &str, mutate: F) -> Result<ContainerState>
    where
        F: FnOnce(&mut ContainerState) -> Result<()>,
    {
        let container_dir = self.container_dir(id);
        if !container_dir.exists() {
            return Err(TavikError::NotFound(format!(
                "Container '{}' not found",
                id
            )));
        }

        #[cfg(unix)]
        let lock_path = container_dir.join("state.lock");
        #[cfg(unix)]
        let _lock = StateLock::acquire(&lock_path)?;

        let state_path = self.state_file_path(id);
        if !state_path.exists() {
            return Err(TavikError::NotFound(format!(
                "Container '{}' state not found at {:?}",
                id, state_path
            )));
        }

        let content = fs::read_to_string(&state_path)?;
        let mut state: ContainerState = serde_json::from_str(&content)?;
        let old_status = state.status;

        mutate(&mut state)?;

        // Enforce valid lifecycle state transitions
        match (old_status, state.status) {
            // Identity transitions are valid
            (s1, s2) if s1 == s2 => {}
            // Creating -> Created
            (ContainerStatus::Creating, ContainerStatus::Created) => {}
            // Created -> Starting
            (ContainerStatus::Created, ContainerStatus::Starting) => {}
            // Created -> CleanupPending / Stopped
            (ContainerStatus::Created, ContainerStatus::CleanupPending) => {}
            (ContainerStatus::Created, ContainerStatus::Stopped) => {}
            // Starting -> Running
            (ContainerStatus::Starting, ContainerStatus::Running) => {}
            // Starting -> CleanupPending / Stopped
            (ContainerStatus::Starting, ContainerStatus::CleanupPending) => {}
            (ContainerStatus::Starting, ContainerStatus::Stopped) => {}
            // Running -> CleanupPending
            (ContainerStatus::Running, ContainerStatus::CleanupPending) => {}
            // Running -> Stopped
            (ContainerStatus::Running, ContainerStatus::Stopped) => {}
            // CleanupPending -> Stopped
            (ContainerStatus::CleanupPending, ContainerStatus::Stopped) => {}
            // Stopped is a terminal state! Can never transition back to Running or Starting
            (ContainerStatus::Stopped, ContainerStatus::Running) => {
                // Ignore late Running transition if supervisor already reaped child and marked Stopped
                state.status = ContainerStatus::Stopped;
            }
            (ContainerStatus::Stopped, ContainerStatus::Starting) => {
                return Err(TavikError::InvalidState(format!(
                    "Container '{}' has already stopped and cannot be started again",
                    id
                )));
            }
            (from, to) => {
                return Err(TavikError::InvalidState(format!(
                    "Invalid container state transition from '{}' to '{}'",
                    from, to
                )));
            }
        }

        let tmp_path = container_dir.join("state.json.tmp");
        let json = serde_json::to_string_pretty(&state)?;
        fs::write(&tmp_path, json)?;
        fs::rename(&tmp_path, &state_path)?;

        Ok(state)
    }

    /// Creates an OCI container bundle instance (`create` command).
    pub fn create(&self, id: &str, bundle_dir: &Path) -> Result<ContainerState> {
        let container_dir = self.container_dir(id);
        if container_dir.exists() {
            return Err(TavikError::AlreadyExists(format!(
                "Container '{}' already exists",
                id
            )));
        }

        // Validate OCI configuration
        let spec = Spec::load_from_bundle(bundle_dir)?;
        crate::userns::validate_userns_config(&spec)?;
        let canonical_bundle = bundle_dir
            .canonicalize()
            .unwrap_or_else(|_| bundle_dir.to_path_buf());

        info!(
            "Creating OCI container '{}' from bundle {:?}",
            id, canonical_bundle
        );

        fs::create_dir_all(&container_dir)?;
        // Without a state file the directory could not be deleted again.
        let discard_dir = |e| {
            let _ = fs::remove_dir_all(&container_dir);
            e
        };

        let initial_state = ContainerState {
            oci_version: spec.oci_version.clone(),
            id: id.to_string(),
            status: ContainerStatus::Creating,
            pid: None,
            bundle: canonical_bundle.clone(),
            annotations: spec.annotations.clone(),
            created_at: chrono::Utc::now(),
        };

        self.save_state(&initial_state).map_err(discard_dir)?;

        // Platform-specific container init creation
        let _final_state = match self.platform_create(
            id,
            &spec,
            &canonical_bundle,
            initial_state.clone(),
        ) {
            Ok(s) => s,
            Err(e) => {
                let current_state = self.load_state_raw(id).unwrap_or(initial_state);
                let cgroup_owner = container_dir.join("cgroup.owner");
                let owns_cgroup = cgroup_owner.exists()
                    || current_state
                        .annotations
                        .get("io.tavik.cgroup.owned")
                        .map(|v| v == "true")
                        .unwrap_or(false);
                if owns_cgroup {
                    warn!(
                        "Container '{}' creation failed but cgroup cleanup was incomplete; preserving recovery metadata at {:?}",
                        id, container_dir
                    );
                    return Err(e);
                }
                // Clean up failed container state directory only if no recovery metadata remains
                let _ = fs::remove_dir_all(&container_dir);
                return Err(e);
            }
        };

        // Reload persisted state to guarantee synchronization
        self.load_state(id)
    }

    /// Starts a created OCI container (`start` command).
    pub fn start(&self, id: &str) -> Result<ContainerState> {
        info!("Starting OCI container '{}'", id);

        // 1. Atomic start: Validate Created -> Starting while holding StateLock
        let state = self.transition_state(id, |st| {
            if st.status != ContainerStatus::Created {
                return Err(TavikError::InvalidState(format!(
                    "Cannot start container '{}': status is '{}' (expected 'created')",
                    st.id, st.status
                )));
            }
            st.status = ContainerStatus::Starting;
            Ok(())
        })?;

        // 2. Perform platform start (wakes child, verifies execve EOF with timeout)
        match self.platform_start(id, &state) {
            Ok(()) => {
                // Transition to Running (or preserve Stopped if short-lived child already exited and reaped)
                let final_state = self.transition_state(id, |st| {
                    if st.status != ContainerStatus::Stopped {
                        st.status = ContainerStatus::Running;
                    }
                    Ok(())
                })?;
                Ok(final_state)
            }
            Err(e) => {
                // Do not transition to Stopped in start() without confirmed termination.
                let cur = self.load_state(id)?;
                if cur.status == ContainerStatus::Stopped {
                    return Err(e);
                }
                // Unsuccessful CANCEL leaves container in Starting or reports error clearly
                Err(e)
            }
        }
    }

    /// Stops a running container with graceful signal escalation (`stop` command).
    pub fn stop(
        &self,
        id: &str,
        signal: Option<i32>,
        grace_period: Option<std::time::Duration>,
    ) -> Result<ContainerState> {
        let state = self.load_state(id)?;

        if state.status == ContainerStatus::Stopped {
            return Ok(state);
        }

        if state.status != ContainerStatus::Running
            && state.status != ContainerStatus::Starting
            && state.status != ContainerStatus::CleanupPending
        {
            return Err(TavikError::InvalidState(format!(
                "Cannot stop container '{}': status is '{}' (expected 'running')",
                id, state.status
            )));
        }

        let pid = state.pid.ok_or_else(|| {
            TavikError::InvalidState(format!("Container '{}' has no active PID", id))
        })?;

        let sig = signal.unwrap_or(libc::SIGTERM);

        // Reject signals that only suspend or resume the process
        #[cfg(unix)]
        {
            if matches!(
                sig,
                libc::SIGSTOP | libc::SIGTSTP | libc::SIGCONT | libc::SIGTTIN | libc::SIGTTOU
            ) {
                return Err(TavikError::InvalidState(format!(
                    "Signal {} suspends/resumes process and cannot be used to stop container '{}'",
                    sig, id
                )));
            }
        }

        info!(
            "Stopping container '{}' (PID {}) with signal {}",
            id, pid, sig
        );

        #[cfg(target_os = "linux")]
        {
            let timeout = grace_period.unwrap_or(std::time::Duration::from_secs(10));
            let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as u64;
            let control_sock = self.container_dir(id).join("control.sock");

            if control_sock.exists() {
                let cmd = format!("STOP {} {}", sig, timeout_ms);
                crate::init::send_control_command(&control_sock, &cmd)?;
                let final_state = self.load_state(id)?;
                if final_state.status != ContainerStatus::Stopped {
                    return Err(TavikError::Execution(format!(
                        "Supervisor acknowledged stop for container '{}', but state is '{}' (expected 'stopped')",
                        id, final_state.status
                    )));
                }
                return Ok(final_state);
            }

            let current = self.load_state(id)?;
            if current.status == ContainerStatus::Stopped {
                return Ok(current);
            }

            Err(TavikError::Execution(format!(
                "Container '{}' supervisor control channel unavailable and container not stopped",
                id
            )))
        }

        #[cfg(all(unix, not(target_os = "linux")))]
        {
            let res = unsafe { libc::kill(pid as libc::pid_t, sig) };
            if res != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ESRCH) {
                    return Err(TavikError::Execution(format!(
                        "Failed to send stop signal {} to container PID {}: {}",
                        sig, pid, err
                    )));
                }
            }

            let timeout = grace_period.unwrap_or(std::time::Duration::from_secs(10));
            let start_time = std::time::Instant::now();
            let mut terminated = false;

            while start_time.elapsed() < timeout {
                if !is_pid_alive(pid) {
                    terminated = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }

            if !terminated {
                let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
                let kill_start = std::time::Instant::now();
                while kill_start.elapsed() < std::time::Duration::from_secs(2) {
                    if !is_pid_alive(pid) {
                        terminated = true;
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
            }

            if !terminated {
                return Err(TavikError::Execution(format!(
                    "Container '{}' (PID {}) failed to terminate even after SIGKILL escalation",
                    id, pid
                )));
            }

            let final_state = self.transition_state(id, |st| {
                st.status = ContainerStatus::Stopped;
                Ok(())
            })?;
            Ok(final_state)
        }

        #[cfg(not(unix))]
        {
            let _ = (pid, sig, grace_period);
            Err(TavikError::Unsupported(
                "Container stop is unsupported on non-Unix platforms".to_string(),
            ))
        }
    }

    /// Sends a signal to the container process (`kill` command).
    pub fn kill(&self, id: &str, signal: i32) -> Result<()> {
        let state = self.load_state(id)?;

        let pid = state.pid.ok_or_else(|| {
            TavikError::InvalidState(format!("Container '{}' has no active PID", id))
        })?;

        info!(
            "Sending signal {} to container '{}' (PID {})",
            signal, id, pid
        );

        #[cfg(target_os = "linux")]
        {
            let control_sock = self.container_dir(id).join("control.sock");
            if control_sock.exists() {
                crate::init::send_control_command(&control_sock, &format!("KILL {}", signal))?;
                return Ok(());
            }
            let state = self.load_state(id)?;
            if state.status == ContainerStatus::Stopped {
                return Err(TavikError::InvalidState(format!(
                    "Cannot signal container '{}': status is stopped",
                    id
                )));
            }
            Err(TavikError::Execution(format!(
                "Container '{}' supervisor control channel unavailable",
                id
            )))
        }

        #[cfg(all(unix, not(target_os = "linux")))]
        {
            let res = unsafe { libc::kill(pid as libc::pid_t, signal) };
            if res != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ESRCH) {
                    return Err(TavikError::Execution(format!(
                        "Failed to send signal {} to container PID {}: {}",
                        signal, pid, err
                    )));
                }
            }
            Ok(())
        }

        #[cfg(not(unix))]
        {
            let _ = (pid, signal);
            Err(TavikError::Unsupported(
                "Signal delivery is unsupported on non-Unix platforms".to_string(),
            ))
        }
    }

    /// Checks whether the container owns a dedicated cgroup, persisting independently of the OCI bundle.
    pub fn has_cgroup_ownership(&self, id: &str, state: &ContainerState) -> bool {
        let container_dir = self.container_dir(id);
        let marker = container_dir.join("cgroup.owner");
        if marker.exists() {
            return true;
        }
        if state
            .annotations
            .get("io.tavik.cgroup.owned")
            .map(|v| v == "true")
            .unwrap_or(false)
        {
            return true;
        }
        // Fallback for backwards compatibility if bundle is accessible
        Spec::load_from_bundle(&state.bundle)
            .ok()
            .and_then(|s| s.linux)
            .and_then(|l| l.resources)
            .is_some()
    }

    pub fn load_init_identity(
        &self,
        id: &str,
        state: &ContainerState,
    ) -> Result<Option<ProcessIdentity>> {
        let container_dir = self.container_dir(id);
        let identity_file = container_dir.join("container.identity");

        let file_ident = if identity_file.exists() {
            let ident = ProcessIdentity::load_from(&identity_file).map_err(|e| {
                TavikError::Execution(format!(
                    "Malformed or unreadable container identity file at {:?}: {}",
                    identity_file, e
                ))
            })?;
            Some(ident)
        } else {
            None
        };

        let pid = state.pid;
        let st_anno = state.annotations.get("io.tavik.init.start_time");

        let anno_ident = match (pid, st_anno) {
            (Some(p), Some(st_str)) => {
                let start_time = st_str.parse::<u64>().map_err(|e| {
                    TavikError::Execution(format!(
                        "Malformed init start_time annotation '{}': {}",
                        st_str, e
                    ))
                })?;
                Some(ProcessIdentity::new(p, start_time))
            }
            (None, None) => None,
            _ => {
                return Err(TavikError::Execution(format!(
                    "Incomplete init identity metadata in state for container '{}': pid={:?}, start_time={:?}",
                    id, pid, st_anno
                )));
            }
        };

        match (file_ident, anno_ident) {
            (Some(file), Some(anno)) => {
                if file.pid != anno.pid || file.start_time != anno.start_time {
                    return Err(TavikError::Execution(format!(
                        "Contradictory init process identity for container '{}': file has ({}, {}), annotations have ({}, {})",
                        id, file.pid, file.start_time, anno.pid, anno.start_time
                    )));
                }
                Ok(Some(file))
            }
            (Some(_), None) => Err(TavikError::Execution(format!(
                "Inconsistent init process identity for container '{}': container.identity file is present but state annotations/PID are missing",
                id
            ))),
            (None, Some(_)) => Err(TavikError::Execution(format!(
                "Inconsistent init process identity for container '{}': state annotations/PID are present but container.identity file is missing",
                id
            ))),
            (None, None) => {
                if state.status == ContainerStatus::Creating
                    || ((state.status == ContainerStatus::Stopped
                        || state.status == ContainerStatus::CleanupPending)
                        && state.pid.is_none())
                {
                    Ok(None)
                } else {
                    #[cfg(not(target_os = "linux"))]
                    {
                        Ok(None)
                    }
                    #[cfg(target_os = "linux")]
                    {
                        Err(TavikError::Execution(format!(
                            "Init process identity is unexpectedly missing for container '{}' with status '{}' (PID: {:?})",
                            id, state.status, state.pid
                        )))
                    }
                }
            }
        }
    }

    pub fn load_supervisor_identity(
        &self,
        id: &str,
        state: &ContainerState,
    ) -> Result<Option<ProcessIdentity>> {
        let container_dir = self.container_dir(id);
        let identity_file = container_dir.join("supervisor.identity");

        let file_ident = if identity_file.exists() {
            let ident = ProcessIdentity::load_from(&identity_file).map_err(|e| {
                TavikError::Execution(format!(
                    "Malformed or unreadable supervisor identity file at {:?}: {}",
                    identity_file, e
                ))
            })?;
            Some(ident)
        } else {
            None
        };

        let pid_anno = state.annotations.get("io.tavik.supervisor.pid");
        let st_anno = state.annotations.get("io.tavik.supervisor.start_time");

        let anno_ident = match (pid_anno, st_anno) {
            (Some(p_str), Some(st_str)) => {
                let pid = p_str.parse::<u32>().map_err(|e| {
                    TavikError::Execution(format!(
                        "Malformed supervisor PID annotation '{}': {}",
                        p_str, e
                    ))
                })?;
                let start_time = st_str.parse::<u64>().map_err(|e| {
                    TavikError::Execution(format!(
                        "Malformed supervisor start_time annotation '{}': {}",
                        st_str, e
                    ))
                })?;
                Some(ProcessIdentity::new(pid, start_time))
            }
            (None, None) => None,
            _ => {
                return Err(TavikError::Execution(format!(
                    "Incomplete supervisor annotations in state for container '{}': pid={:?}, start_time={:?}",
                    id, pid_anno, st_anno
                )));
            }
        };

        match (file_ident, anno_ident) {
            (Some(file), Some(anno)) => {
                if file.pid != anno.pid || file.start_time != anno.start_time {
                    return Err(TavikError::Execution(format!(
                        "Contradictory supervisor identity for container '{}': file has ({}, {}), annotations have ({}, {})",
                        id, file.pid, file.start_time, anno.pid, anno.start_time
                    )));
                }
                Ok(Some(file))
            }
            (Some(_), None) => Err(TavikError::Execution(format!(
                "Inconsistent supervisor identity for container '{}': supervisor.identity file is present but state annotations are missing",
                id
            ))),
            (None, Some(_)) => Err(TavikError::Execution(format!(
                "Inconsistent supervisor identity for container '{}': state annotations are present but supervisor.identity file is missing",
                id
            ))),
            (None, None) => {
                if state.status == ContainerStatus::Creating
                    || (state.status == ContainerStatus::Stopped && state.pid.is_none())
                {
                    Ok(None)
                } else {
                    #[cfg(not(target_os = "linux"))]
                    {
                        Ok(None)
                    }
                    #[cfg(target_os = "linux")]
                    {
                        Err(TavikError::Execution(format!(
                            "Supervisor identity is unexpectedly missing for container '{}' with status '{}'",
                            id, state.status
                        )))
                    }
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn handle_unreachable_supervisor(
        &self,
        id: &str,
        container_dir: &Path,
        state: &ContainerState,
        force: bool,
    ) -> Result<()> {
        let control_sock = container_dir.join("control.sock");

        // 1. Unforced deletion check:
        // A Created or active container cannot be deleted without supervisor cancellation unless forced.
        if !force {
            if state.status == ContainerStatus::Created {
                return Err(TavikError::Execution(format!(
                    "Cannot delete created container '{}': supervisor control socket is unreachable at {:?}",
                    id, control_sock
                )));
            } else if matches!(
                state.status,
                ContainerStatus::Running | ContainerStatus::Starting
            ) {
                return Err(TavikError::InvalidState(format!(
                    "Cannot delete container '{}' with status '{}' without force flag",
                    id, state.status
                )));
            }
        }

        // 2. Establish that the original supervisor has actually terminated before treating its socket as stale.
        // Do not assume that a missing or connection-refused socket alone proves that the supervisor is dead.
        match self.load_supervisor_identity(id, state)? {
            Some(sup_ident) => {
                match sup_ident.is_alive() {
                    Ok(true) => {
                        if !force {
                            return Err(TavikError::Execution(format!(
                                "Cannot delete container '{}': supervisor (PID {}) is still running but unreachable on control socket",
                                id, sup_ident.pid
                            )));
                        }
                        // For force deletion, safely terminate the unresponsive supervisor first
                        sup_ident.kill_safe().map_err(|e| match e {
                            TavikError::Unsupported(msg) => TavikError::Unsupported(format!(
                                "Failed to terminate unresponsive supervisor (PID {}) for container '{}': {}",
                                sup_ident.pid, id, msg
                            )),
                            other => TavikError::Execution(format!(
                                "Failed to terminate unresponsive supervisor (PID {}) for container '{}': {}",
                                sup_ident.pid, id, other
                            )),
                        })?;
                    }
                    Ok(false) => {
                        // Supervisor confirmed terminated
                    }
                    Err(e) => {
                        return Err(TavikError::Execution(format!(
                            "Cannot verify supervisor termination for container '{}': {}",
                            id, e
                        )));
                    }
                }
            }
            None => {
                if state.status != ContainerStatus::Stopped
                    && state.status != ContainerStatus::Creating
                {
                    return Err(TavikError::Execution(format!(
                        "Cannot verify supervisor identity for container '{}': supervisor identity metadata is unexpectedly missing",
                        id
                    )));
                }
            }
        }

        // 3. Handle the original container init process safely with PID-reuse protection
        match self.load_init_identity(id, state)? {
            Some(init_ident) => {
                match init_ident.is_alive() {
                    Ok(true) => {
                        if !force {
                            return Err(TavikError::Execution(format!(
                                "Cannot delete container '{}': process {} is still running but supervisor is dead",
                                id, init_ident.pid
                            )));
                        }
                        // Safely terminate verified process
                        init_ident.kill_safe().map_err(|e| match e {
                            TavikError::Unsupported(msg) => TavikError::Unsupported(format!(
                                "Failed to safely terminate process {} for container '{}': {}",
                                init_ident.pid, id, msg
                            )),
                            other => TavikError::Execution(format!(
                                "Failed to safely terminate process {} for container '{}': {}",
                                init_ident.pid, id, other
                            )),
                        })?;
                    }
                    Ok(false) => {
                        // Original process confirmed terminated
                    }
                    Err(e) => {
                        return Err(TavikError::Execution(format!(
                            "Cannot verify process termination for container '{}': {}",
                            id, e
                        )));
                    }
                }
            }
            None => {
                if let Some(pid) = state.pid {
                    if is_pid_alive(pid) {
                        return Err(TavikError::Execution(format!(
                            "Cannot safely terminate process {} for container '{}': process identity cannot be verified against PID reuse",
                            pid, id
                        )));
                    }
                }
            }
        }

        // 4. Clean up stale socket and identity files so they do not block recovery
        if control_sock.exists() {
            let _ = fs::remove_file(&control_sock);
        }
        let _ = fs::remove_file(container_dir.join("supervisor.identity"));
        let _ = fs::remove_file(container_dir.join("container.identity"));

        Ok(())
    }

    /// Deletes a stopped container and its state directory (`delete` command).
    pub fn delete(&self, id: &str, force: bool) -> Result<()> {
        let container_dir = self.container_dir(id);
        if !container_dir.exists() {
            return Err(TavikError::NotFound(format!(
                "Container '{}' not found",
                id
            )));
        }

        let lock_path = container_dir.join("state.lock");

        // 1. Initial state inspection under StateLock
        let state = {
            let _lock = StateLock::acquire(&lock_path)?;
            self.load_state_raw(id)?
        };

        let is_running_or_starting = matches!(
            state.status,
            ContainerStatus::Running | ContainerStatus::Starting
        );

        if is_running_or_starting && !force {
            return Err(TavikError::InvalidState(format!(
                "Cannot delete container '{}' with status '{}' without force flag",
                id, state.status
            )));
        }

        let needs_cancellation = state.status == ContainerStatus::Created
            || (is_running_or_starting && force)
            || state.status == ContainerStatus::CleanupPending;

        if needs_cancellation {
            #[cfg(target_os = "linux")]
            {
                let control_sock = container_dir.join("control.sock");
                let send_res = if control_sock.exists() {
                    Some(crate::init::send_control_command(&control_sock, "CANCEL"))
                } else {
                    None
                };

                match send_res {
                    Some(Ok(resp)) => {
                        if resp != "OK" && !resp.starts_with("OK ") {
                            return Err(TavikError::Execution(format!(
                                "Supervisor returned non-OK response during delete cancellation: {:?}",
                                resp
                            )));
                        }

                        let final_state = self.load_state_raw(id)?;
                        if final_state.status != ContainerStatus::Stopped
                            && final_state.status != ContainerStatus::CleanupPending
                        {
                            return Err(TavikError::Execution(format!(
                                "Container '{}' remained in status '{}' after supervisor cancellation during delete",
                                id, final_state.status
                            )));
                        }
                    }
                    Some(Err(TavikError::DaemonUnreachable(_))) | None => {
                        // The supervisor control socket is either missing or unreachable (ECONNREFUSED).
                        // Handle unreachable supervisor with rigorous identity verification.
                        self.handle_unreachable_supervisor(id, &container_dir, &state, force)?;
                    }
                    Some(Err(e)) => {
                        return Err(TavikError::Execution(format!(
                            "Failed to stop container '{}' via supervisor during delete: {}",
                            id, e
                        )));
                    }
                }
            }

            #[cfg(all(unix, not(target_os = "linux")))]
            {
                // Verify supervisor identity
                match self.load_supervisor_identity(id, &state) {
                    Ok(Some(sup_ident)) => {
                        if sup_ident.is_alive()? {
                            if !force {
                                return Err(TavikError::Execution(format!(
                                    "Cannot delete container '{}': supervisor (PID {}) is still running",
                                    id, sup_ident.pid
                                )));
                            }
                            sup_ident.kill_safe()?;
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        return Err(TavikError::Execution(format!(
                            "Cannot verify supervisor identity for container '{}': {}",
                            id, e
                        )));
                    }
                }

                if let Some(pid) = state.pid {
                    match self.load_init_identity(id, &state) {
                        Ok(Some(ident)) => {
                            if ident.is_alive()? {
                                if !force {
                                    return Err(TavikError::Execution(format!(
                                        "Cannot delete container '{}': process {} is still running",
                                        id, pid
                                    )));
                                }
                                ident.kill_safe()?;
                            }
                        }
                        Ok(None) => {
                            if is_pid_alive(pid) {
                                return Err(TavikError::Execution(format!(
                                    "Cannot safely terminate process {} for container '{}': process identity cannot be verified against PID reuse",
                                    pid, id
                                )));
                            }
                        }
                        Err(e) => {
                            return Err(TavikError::Execution(format!(
                                "Cannot verify process identity for container '{}': {}",
                                id, e
                            )));
                        }
                    }
                }
            }
        }

        // 2. Final deletion under StateLock
        if !container_dir.exists() {
            return Err(TavikError::NotFound(format!(
                "Container '{}' not found",
                id
            )));
        }

        let retired_dir = self
            .state_dir
            .join(format!(".retired-{}-{}", id, uuid::Uuid::new_v4()));

        {
            let _lock = StateLock::acquire(&lock_path)?;
            let final_state = match self.load_state_raw(id) {
                Ok(s) => s,
                Err(TavikError::NotFound(_)) => {
                    return Err(TavikError::NotFound(format!(
                        "Container '{}' not found",
                        id
                    )));
                }
                Err(e) => return Err(e),
            };

            #[cfg(all(unix, not(target_os = "linux")))]
            {
                let _ = final_state;
            }

            #[cfg(target_os = "linux")]
            {
                if final_state.status != ContainerStatus::Stopped
                    && final_state.status != ContainerStatus::CleanupPending
                    && !force
                {
                    return Err(TavikError::InvalidState(format!(
                        "Cannot delete container '{}' with status '{}' without force flag",
                        id, final_state.status
                    )));
                }

                let owns_cgroup = self.has_cgroup_ownership(id, &final_state);
                if owns_cgroup {
                    let cgroup_mgr = crate::init::load_cgroup_manager_for_container(&container_dir)
                        .map_err(|e| {
                            TavikError::Execution(format!(
                                "Failed to initialize cgroup manager during deletion of '{}': {}",
                                id, e
                            ))
                        })?;

                    cgroup_mgr.destroy_container_cgroup(id).map_err(|e| {
                        TavikError::Execution(format!(
                            "Failed to destroy cgroup for container '{}' on delete: {}",
                            id, e
                        ))
                    })?;

                    // After cgroup is successfully destroyed, remove cgroup markers
                    let _ = fs::remove_file(container_dir.join("cgroup.parent"));
                    let owner_path = container_dir.join("cgroup.owner");
                    if owner_path.exists() {
                        fs::remove_file(&owner_path).map_err(|e| {
                            TavikError::Io(format!(
                                "Failed to remove cgroup.owner marker for container '{}': {}",
                                id, e
                            ))
                        })?;
                    }
                }
            }

            // Atomically retire container directory to prevent concurrent recreation/races
            fs::rename(&container_dir, &retired_dir).map_err(|e| {
                TavikError::Io(format!(
                    "Failed to retire container directory for '{}' ({:?} -> {:?}): {}",
                    id, container_dir, retired_dir, e
                ))
            })?;
        } // _lock dropped here

        // Clean up retired directory and propagate any filesystem errors truthfully
        fs::remove_dir_all(&retired_dir).map_err(|e| {
            TavikError::Io(format!(
                "Failed to remove retired container directory {:?}: {}",
                retired_dir, e
            ))
        })?;

        info!("Deleted container '{}'", id);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn platform_create(
        &self,
        id: &str,
        _spec: &Spec,
        _bundle: &Path,
        _state: ContainerState,
    ) -> Result<ContainerState> {
        let state_dir_str = self.state_dir.to_str().ok_or_else(|| {
            TavikError::Config("Invalid UTF-8 in state directory path".to_string())
        })?;

        let tavikr_bin = find_tavikr_binary().ok_or_else(|| {
            TavikError::Execution(
                "Dedicated 'tavikr' runtime helper binary not found. A standalone single-threaded \
                 helper is required on Linux to ensure safe container initialization without \
                 multithreaded fork deadlocks."
                    .to_string(),
            )
        })?;

        info!(
            "Launching container init via dedicated helper: {:?}",
            tavikr_bin
        );
        let status = std::process::Command::new(tavikr_bin)
            .args(["init", "--state-dir", state_dir_str, id])
            .status()
            .map_err(|e| {
                TavikError::Execution(format!("Failed to spawn tavikr init helper: {}", e))
            })?;

        if !status.success() {
            // Without a saved reason, init was killed or crashed before it could report one.
            return Err(
                crate::init::read_init_error(&self.container_dir(id)).unwrap_or_else(|| {
                    TavikError::Execution(format!(
                        "tavikr init failed without reporting a reason ({})",
                        status
                    ))
                }),
            );
        }

        self.load_state(id)
    }

    #[cfg(not(target_os = "linux"))]
    fn platform_create(
        &self,
        id: &str,
        _spec: &Spec,
        _bundle: &Path,
        _state: ContainerState,
    ) -> Result<ContainerState> {
        // Honest non-Linux reporting: bundle is validated and created, but isolated execution is marked as requiring Linux.
        warn!(
            "Platform is not Linux. OCI bundle validated, container created in non-isolated mode."
        );
        self.transition_state(id, |st| {
            st.status = ContainerStatus::Created;
            Ok(())
        })
    }

    #[cfg(target_os = "linux")]
    fn abort_startup_and_cancel(&self, id: &str, orig_err: TavikError) -> Result<()> {
        let container_dir = self.container_dir(id);
        let control_sock = container_dir.join("control.sock");

        if !control_sock.exists() {
            if let Ok(st) = self.load_state(id) {
                if st.status == ContainerStatus::Stopped {
                    return Err(orig_err);
                }
            }
            return Err(TavikError::Execution(format!(
                "{}; additionally, mandatory startup cancellation failed: supervisor control socket missing at {:?}",
                orig_err, control_sock
            )));
        }

        match crate::init::send_control_command(&control_sock, "CANCEL") {
            Ok(resp) => {
                if resp != "OK" && !resp.starts_with("OK ") {
                    return Err(TavikError::Execution(format!(
                        "{}; additionally, mandatory startup cancellation failed: supervisor returned unexpected response {:?}",
                        orig_err, resp
                    )));
                }
            }
            Err(cancel_err) => {
                return Err(TavikError::Execution(format!(
                    "{}; additionally, mandatory startup cancellation failed: {}",
                    orig_err, cancel_err
                )));
            }
        }

        let final_state = self.load_state(id).map_err(|e| {
            TavikError::Execution(format!(
                "{}; additionally, failed to reload container state after cancellation: {}",
                orig_err, e
            ))
        })?;

        if final_state.status != ContainerStatus::Stopped {
            return Err(TavikError::Execution(format!(
                "{}; additionally, mandatory startup cancellation failed: container status is '{}' (expected 'stopped')",
                orig_err, final_state.status
            )));
        }

        Err(orig_err)
    }

    #[cfg(target_os = "linux")]
    fn platform_start(&self, id: &str, _state: &ContainerState) -> Result<()> {
        use std::io::Write;

        let container_dir = self.container_dir(id);
        let start_fifo = container_dir.join("start.fifo");
        let exec_fifo = container_dir.join("exec.fifo");

        if !start_fifo.exists() {
            let orig_err = TavikError::InvalidState(format!(
                "Container '{}' start FIFO not found at {:?}",
                id, start_fifo
            ));
            return self.abort_startup_and_cancel(id, orig_err);
        }

        // 1. Open exec.fifo for reading BEFORE triggering start signal
        let exec_fifo_c = std::ffi::CString::new(exec_fifo.to_str().unwrap()).unwrap();
        let exec_read_fd =
            unsafe { libc::open(exec_fifo_c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if exec_read_fd < 0 {
            let orig_err = TavikError::Io(format!(
                "Failed to open exec FIFO at {:?}: {}",
                exec_fifo,
                std::io::Error::last_os_error()
            ));
            return self.abort_startup_and_cancel(id, orig_err);
        }

        // 2. Open start FIFO and write start signal
        let mut file = match fs::OpenOptions::new().write(true).open(&start_fifo) {
            Ok(f) => f,
            Err(e) => {
                unsafe { libc::close(exec_read_fd) };
                let orig_err =
                    TavikError::Io(format!("Failed to open container start FIFO: {}", e));
                return self.abort_startup_and_cancel(id, orig_err);
            }
        };

        if let Err(e) = file.write_all(b"1") {
            unsafe { libc::close(exec_read_fd) };
            let orig_err = TavikError::Io(format!(
                "Failed to write start signal to container FIFO: {}",
                e
            ));
            return self.abort_startup_and_cancel(id, orig_err);
        }

        // 3. Read execution status from exec.fifo
        // If execve() succeeds, fd 4 in child is closed by kernel via FD_CLOEXEC, yielding EOF (0 bytes).
        // If execve() or child pre-exec fails, child writes the error string and exits.
        let mut pfd = libc::pollfd {
            fd: exec_read_fd,
            events: libc::POLLIN | libc::POLLHUP,
            revents: 0,
        };
        // Wait up to 15 seconds for startup handshake, retrying on EINTR
        let timeout = std::time::Duration::from_secs(15);
        let start_time = std::time::Instant::now();
        let mut poll_res = 0;
        let mut poll_err = None;

        while start_time.elapsed() < timeout {
            let rem_ms = (timeout.saturating_sub(start_time.elapsed()).as_millis() as i32).max(1);
            let pret = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
            if pret < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue; // Retry startup poll on EINTR
                }
                poll_res = pret;
                poll_err = Some(err);
                break;
            }
            if pret == 0 {
                poll_res = 0;
                break;
            }
            poll_res = pret;
            break;
        }

        if poll_res < 0 {
            unsafe { libc::close(exec_read_fd) };
            let orig_err = TavikError::Io(format!(
                "poll failed on exec.fifo: {}",
                poll_err.unwrap_or_else(std::io::Error::last_os_error)
            ));
            return self.abort_startup_and_cancel(id, orig_err);
        }

        if poll_res == 0 {
            unsafe { libc::close(exec_read_fd) };
            let orig_err = TavikError::Execution(format!(
                "Container '{}' startup timed out waiting for exec status",
                id
            ));
            return self.abort_startup_and_cancel(id, orig_err);
        }

        let mut err_buf = Vec::new();
        let mut chunk = [0u8; 512];
        loop {
            let n = unsafe {
                libc::read(
                    exec_read_fd,
                    chunk.as_mut_ptr() as *mut libc::c_void,
                    chunk.len(),
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue; // Retry read on EINTR
                }
                unsafe { libc::close(exec_read_fd) };
                let orig_err = TavikError::Io(format!("Failed to read from exec.fifo: {}", err));
                return self.abort_startup_and_cancel(id, orig_err);
            }
            if n == 0 {
                break; // EOF: kernel closed fd on successful execve!
            }
            err_buf.extend_from_slice(&chunk[..n as usize]);
        }
        unsafe { libc::close(exec_read_fd) };

        if !err_buf.is_empty() {
            let err_msg = String::from_utf8_lossy(&err_buf);
            let orig_err = TavikError::Execution(format!(
                "Container '{}' failed during startup: {}",
                id, err_msg
            ));
            return self.abort_startup_and_cancel(id, orig_err);
        }

        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn platform_start(&self, _id: &str, _state: &ContainerState) -> Result<()> {
        Err(TavikError::Unsupported(
            "OCI container namespace isolation and pivot_root execution require a Linux kernel."
                .to_string(),
        ))
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn find_tavikr_binary() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("TAVIKR_PATH") {
        let p = PathBuf::from(path);
        if p.exists() {
            return Some(p);
        }
    }
    if let Ok(path) = std::env::var("CARGO_BIN_EXE_tavikr") {
        let p = PathBuf::from(path);
        if p.exists() {
            return Some(p);
        }
    }
    if let Ok(cur) = std::env::current_exe() {
        // Walk up to 5 ancestors to cover both legacy `target/<profile>/deps/<test>`
        // and Cargo 1.100+ `target/<profile>/build/<pkg>/<hash>/out/<test>` layouts.
        let mut dir = cur.parent();
        for _ in 0..5 {
            let Some(d) = dir else { break };
            let candidate = d.join("tavikr");
            if candidate.exists() {
                return Some(candidate);
            }
            dir = d.parent();
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("tavikr");
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Like `is_pid_alive`, but false if the PID now belongs to a different process. A zombie
/// still counts as alive, since its supervisor is about to record the exit.
fn is_init_alive(state: &ContainerState, pid: u32) -> bool {
    let recorded = state
        .annotations
        .get("io.tavik.init.start_time")
        .and_then(|t| t.parse::<u64>().ok());
    is_pid_alive(pid)
        && match (recorded, ProcessIdentity::from_pid(pid)) {
            (Some(recorded), Ok(current)) => current.start_time == recorded,
            _ => true,
        }
}

/// Returns a path to a sealed in-memory copy of `helper`, valid in this process and its
/// children. The exec helper enters containers, whose processes can then reach its
/// executable through `/proc`; this keeps them away from the real file (CVE-2019-5736).
#[cfg(target_os = "linux")]
fn sealed_helper(helper: &Path) -> Result<PathBuf> {
    use std::os::fd::{AsRawFd, FromRawFd};
    const MFD_EXEC: libc::c_uint = 0x10;
    static COPY: std::sync::Mutex<Option<fs::File>> = std::sync::Mutex::new(None);

    let fd_path = |file: &fs::File| PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
    let mut copy = COPY.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(file) = copy.as_ref() {
        return Ok(fd_path(file));
    }

    let os_err = |what: &str| {
        TavikError::Execution(format!(
            "Failed to {} the exec helper: {}",
            what,
            std::io::Error::last_os_error()
        ))
    };
    let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
    let create = |flags| unsafe { libc::memfd_create(c"tavikr".as_ptr(), flags) };
    let mut fd = create(flags | MFD_EXEC);
    if fd < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
        fd = create(flags); // Linux < 6.3 does not know MFD_EXEC.
    }
    if fd < 0 {
        return Err(os_err("create a copy of"));
    }
    let mut writable = unsafe { fs::File::from_raw_fd(fd) };
    std::io::copy(&mut fs::File::open(helper)?, &mut writable)?;
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } != 0 {
        return Err(os_err("seal"));
    }
    // A file that is open for writing cannot be executed, so keep a read-only descriptor.
    let readonly = fs::File::open(fd_path(&writable))?;
    let path = fd_path(&readonly);
    *copy = Some(readonly);
    Ok(path)
}

fn is_pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let res = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if res == 0 {
            return true;
        }
        let err = std::io::Error::last_os_error();
        err.raw_os_error() == Some(libc::EPERM)
    }

    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    #[cfg_attr(
        target_os = "linux",
        ignore = "Requires rootful PID namespace creation (unshare(CLONE_NEWPID)); executed by rootful test runner"
    )]
    fn test_executor_create_state_and_delete() {
        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bundle_dir = temp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();

        let spec = Spec::default_linux();
        let config_path = bundle_dir.join("config.json");
        fs::write(&config_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let container_id = "test-container-1";

        let created_state = executor.create(container_id, &bundle_dir).unwrap();
        assert_eq!(created_state.id, container_id);
        assert_eq!(created_state.status, ContainerStatus::Created);

        let loaded_state = executor.load_state(container_id).unwrap();
        assert_eq!(loaded_state.id, container_id);
        assert_eq!(loaded_state.status, ContainerStatus::Created);

        // Delete container
        executor.delete(container_id, false).unwrap();
        assert!(executor.load_state(container_id).is_err());
    }

    #[test]
    fn test_exec_rejects_reused_pid() {
        let temp = tempdir().unwrap();
        let executor = ContainerExecutor::new(temp.path().to_path_buf()).unwrap();
        // A live process (this one), but not the one recorded as the container's init.
        let real = ProcessIdentity::from_pid(std::process::id()).unwrap();
        let stale = ProcessIdentity::new(real.pid, real.start_time + 1);
        let dir = executor.container_dir("c1");
        fs::create_dir_all(&dir).unwrap();
        stale.save_to(&dir.join("container.identity")).unwrap();
        let state = ContainerState {
            oci_version: "1.2.0".to_string(),
            id: "c1".to_string(),
            status: ContainerStatus::Running,
            pid: Some(stale.pid),
            bundle: temp.path().join("bundle"),
            annotations: std::collections::HashMap::from([(
                "io.tavik.init.start_time".to_string(),
                stale.start_time.to_string(),
            )]),
            created_at: chrono::Utc::now(),
        };
        fs::write(
            dir.join("state.json"),
            serde_json::to_string(&state).unwrap(),
        )
        .unwrap();

        let exec = || executor.exec("c1", &["true".to_string()], &[], None);
        let identity = executor.load_init_identity("c1", &state).unwrap().unwrap();
        assert!(!identity.is_alive().unwrap());
        let err = exec().unwrap_err();
        assert!(err.to_string().contains("status is 'stopped'"), "{}", err);
        assert_eq!(
            executor.load_state("c1").unwrap().status,
            ContainerStatus::Stopped
        );
    }

    #[test]
    fn test_read_logs_in_chunks() {
        let temp = tempdir().unwrap();
        let executor = ContainerExecutor::new(temp.path().to_path_buf()).unwrap();
        let dir = executor.container_dir("c1");
        fs::create_dir_all(&dir).unwrap();
        let state = ContainerState {
            oci_version: "1.2.0".to_string(),
            id: "c1".to_string(),
            status: ContainerStatus::CleanupPending,
            pid: None,
            bundle: temp.path().join("bundle"),
            annotations: Default::default(),
            created_at: chrono::Utc::now(),
        };
        executor.save_state(&state).unwrap();
        // Not valid UTF-8, and longer than one chunk.
        let log: Vec<u8> = (0..LOG_CHUNK_BYTES + 10).map(|i| i as u8).collect();
        fs::write(dir.join("stdout.log"), &log).unwrap();

        let first = executor.read_logs("c1", 0, 0).unwrap();
        assert!(first.more && !first.running && first.stderr.is_empty());
        let offset = first.stdout.len() as u64;
        let second = executor.read_logs("c1", offset, 0).unwrap();
        assert!(!second.more);
        assert_eq!([first.stdout, second.stdout].concat(), log);
        assert!(executor.read_logs("c1", log.len() as u64 + 1, 0).is_err());
    }

    #[test]
    fn test_init_error_keeps_type_and_message() {
        let temp = tempdir().unwrap();
        assert!(crate::init::read_init_error(temp.path()).is_none());

        let err = TavikError::Config("bad \"mount\"".to_string());
        crate::init::record_init_error(temp.path(), &err);
        let read = crate::init::read_init_error(temp.path()).unwrap();
        assert!(matches!(read, TavikError::Config(m) if m == "bad \"mount\""));
    }

    #[test]
    fn test_list_fails_on_corrupt_state_json() {
        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bad_dir = state_dir.join("corrupt-container");
        fs::create_dir_all(&bad_dir).unwrap();
        fs::write(bad_dir.join("state.json"), "{not valid json").unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let err = executor
            .list()
            .expect_err("corrupt state.json must fail list()");
        assert!(
            err.to_string().contains("corrupt-container"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_list_readable_skips_corrupt_and_keeps_healthy() {
        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let bad_dir = state_dir.join("corrupt-container");
        let good_dir = state_dir.join("healthy");
        fs::create_dir_all(&bad_dir).unwrap();
        fs::create_dir_all(&good_dir).unwrap();
        fs::write(bad_dir.join("state.json"), "{not valid json").unwrap();
        let state = ContainerState {
            oci_version: "1.2.0".to_string(),
            id: "healthy".to_string(),
            status: ContainerStatus::Stopped,
            pid: None,
            bundle: temp.path().join("bundle"),
            annotations: Default::default(),
            created_at: chrono::Utc::now(),
        };
        fs::write(
            good_dir.join("state.json"),
            serde_json::to_string(&state).unwrap(),
        )
        .unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        let ids: Vec<_> = executor
            .list_readable()
            .unwrap()
            .into_iter()
            .map(|c| c.id)
            .collect();
        assert_eq!(ids, ["healthy"]);
        assert!(executor.list().is_err());
    }

    #[test]
    fn test_list_skips_hidden_and_deleting_dirs() {
        let temp = tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let hidden = state_dir.join(".staging");
        let deleting = state_dir.join("old.deleting.123");
        fs::create_dir_all(&hidden).unwrap();
        fs::create_dir_all(&deleting).unwrap();
        fs::write(hidden.join("state.json"), "{bad").unwrap();
        fs::write(deleting.join("state.json"), "{bad").unwrap();

        let executor = ContainerExecutor::new(state_dir).unwrap();
        assert!(executor.list().unwrap().is_empty());
    }
}
