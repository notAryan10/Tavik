use futures_util::{SinkExt, StreamExt};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tavik_common::constants::ENGINE_VERSION;
use tavik_common::error::{Result, TavikError};
use tavik_common::protocol::{
    Action, ContainerExecEvent, ContainerRunParams, GcSummary, ImageSummary, Request, Response,
    TavikClientCodec, TavikServerCodec,
};
use tavik_common::system::SystemInfo;
use tavik_core::{ImageService, ProcessSupervisor, StateStore};
use tavik_image::config::ImageConfigOverrides;
use tavik_registry::{pull_image, ImageReference, RegistryClient};
use tavik_runtime::bundle::{remove_bundle, remove_tree};
use tavik_runtime::ContainerExecutor;
use tavik_store::ContentStore;
use tokio::io::AsyncReadExt;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::broadcast;
use tokio_util::codec::Framed;
use tracing::{debug, error, info, warn};

pub struct DaemonServer {
    socket_path: PathBuf,
    state_dir: PathBuf,
    supervisor: Arc<ProcessSupervisor>,
    runtime: Arc<ContainerExecutor>,
    image_service: Arc<ImageService>,
    registry: Arc<RegistryClient>,
    shutdown_tx: broadcast::Sender<()>,
}

impl DaemonServer {
    pub fn new(socket_path: PathBuf, state_dir: PathBuf) -> Result<Self> {
        let store = StateStore::new(state_dir.clone())?;
        let supervisor = Arc::new(ProcessSupervisor::new(store));
        let runtime = Arc::new(ContainerExecutor::new(state_dir.join("runtime"))?);
        let content_store = ContentStore::new(state_dir.join("store"))
            .map_err(|e| TavikError::Io(format!("Failed to initialize image store: {}", e)))?;
        let image_service = Arc::new(ImageService::new(Arc::new(content_store)));
        let registry = Arc::new(RegistryClient::new());
        let (shutdown_tx, _) = broadcast::channel(1);

        Ok(Self {
            socket_path,
            state_dir,
            supervisor,
            runtime,
            image_service,
            registry,
            shutdown_tx,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub async fn run(&self) -> Result<()> {
        // Ensure parent directory for socket exists
        if let Some(parent) = self.socket_path.parent() {
            fs::create_dir_all(parent)?;
        }

        // Clean up stale socket file if it exists
        if self.socket_path.exists() {
            // Check if another daemon is already responding
            if let Ok(mut stream) = UnixStream::connect(&self.socket_path).await {
                let mut framed = Framed::new(&mut stream, TavikClientCodec::default());
                let ping_req = Request::new(Action::Ping);
                if framed.send(ping_req).await.is_ok() {
                    return Err(TavikError::AlreadyExists(format!(
                        "A Tavik daemon is already running and responding at {:?}",
                        self.socket_path
                    )));
                }
            }
            warn!("Removing stale socket file at {:?}", self.socket_path);
            let _ = fs::remove_file(&self.socket_path);
        }

        let listener = UnixListener::bind(&self.socket_path).map_err(|e| {
            TavikError::Io(format!(
                "Failed to bind Unix socket at {:?}: {}",
                self.socket_path, e
            ))
        })?;

        // Set safe socket permissions (0600: read/write by owner only)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let permissions = fs::Permissions::from_mode(0o600);
            if let Err(e) = fs::set_permissions(&self.socket_path, permissions) {
                warn!("Failed to restrict socket permissions: {}", e);
            }
        }

        info!(
            "Tavik daemon listening on Unix domain socket: {:?}",
            self.socket_path
        );

        let mut shutdown_rx = self.shutdown_tx.subscribe();

        loop {
            tokio::select! {
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _)) => {
                            let supervisor = self.supervisor.clone();
                            let runtime = self.runtime.clone();
                            let image_service = self.image_service.clone();
                            let registry = self.registry.clone();
                            let shutdown_tx = self.shutdown_tx.clone();
                            let state_dir = self.state_dir.clone();
                            let socket_path = self.socket_path.clone();

                            tokio::spawn(async move {
                                if let Err(e) = handle_connection(
                                    stream,
                                    supervisor,
                                    runtime,
                                    image_service,
                                    registry,
                                    shutdown_tx,
                                    &state_dir,
                                    &socket_path
                                ).await {
                                    debug!("Connection closed with error: {}", e);
                                }
                            });
                        }
                        Err(e) => {
                            error!("Failed to accept incoming socket connection: {}", e);
                        }
                    }
                }
                _ = shutdown_rx.recv() => {
                    info!("Daemon received shutdown signal; terminating listener loop");
                    break;
                }
            }
        }

        // Clean up socket file on clean exit
        if self.socket_path.exists() {
            let _ = fs::remove_file(&self.socket_path);
        }

        info!("Tavik daemon stopped successfully");
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    stream: UnixStream,
    supervisor: Arc<ProcessSupervisor>,
    runtime: Arc<ContainerExecutor>,
    image_service: Arc<ImageService>,
    registry: Arc<RegistryClient>,
    shutdown_tx: broadcast::Sender<()>,
    state_dir: &Path,
    socket_path: &Path,
) -> Result<()> {
    let mut framed = Framed::new(stream, TavikServerCodec::default());

    while let Some(req_res) = framed.next().await {
        let req: Request = req_res?;
        let req_id = req.id.clone();

        let resp = match req.action {
            Action::Ping => Response::ok(req_id, &"pong")?,
            Action::Version => {
                let version_info = serde_json::json!({
                    "engine": tavik_common::constants::ENGINE_NAME,
                    "version": ENGINE_VERSION,
                });
                Response::ok(req_id, &version_info)?
            }
            Action::Info => {
                let info = SystemInfo::detect(state_dir, socket_path);
                Response::ok(req_id, &info)?
            }
            Action::ProcessStart(params) => match supervisor.spawn(params).await {
                Ok(proc_info) => Response::ok(req_id, &proc_info)?,
                Err(err) => Response::err(req_id, err),
            },
            Action::ProcessStop { id, signal } => match supervisor.stop(&id, signal).await {
                Ok(proc_info) => Response::ok(req_id, &proc_info)?,
                Err(err) => Response::err(req_id, err),
            },
            Action::ProcessList => {
                let list = supervisor.list().await;
                Response::ok(req_id, &list)?
            }
            Action::ProcessInspect { id } => match supervisor.inspect(&id).await {
                Ok(proc_info) => Response::ok(req_id, &proc_info)?,
                Err(err) => Response::err(req_id, err),
            },
            Action::ContainerCreate { id, bundle } => {
                if let Err(err) = validate_container_id(&id) {
                    Response::err(req_id, err)
                } else {
                    let created = IdClaim::new(state_dir, &id)
                        .and_then(|_claim| runtime.create(&id, Path::new(&bundle)));
                    match created {
                        Ok(state) => Response::ok(req_id, &state)?,
                        Err(err) => Response::err(req_id, err),
                    }
                }
            }
            Action::ContainerStart { id } => {
                if let Err(err) = validate_container_id(&id) {
                    Response::err(req_id, err)
                } else {
                    match runtime.start(&id) {
                        Ok(state) => Response::ok(req_id, &state)?,
                        Err(err) => Response::err(req_id, err),
                    }
                }
            }
            Action::ContainerStop {
                id,
                signal,
                timeout_secs,
            } => match handle_container_stop(&runtime, &id, signal.as_deref(), timeout_secs) {
                Ok(state) => Response::ok(req_id, &state)?,
                Err(err) => Response::err(req_id, err),
            },
            Action::ContainerState { id } => {
                if let Err(err) = validate_container_id(&id) {
                    Response::err(req_id, err)
                } else {
                    match runtime.load_state(&id) {
                        Ok(mut state) => {
                            // The PID of a stopped container may belong to another process.
                            if state.status == tavik_runtime::ContainerStatus::Stopped {
                                state.pid = None;
                            }
                            Response::ok(req_id, &state)?
                        }
                        Err(err) => Response::err(req_id, err),
                    }
                }
            }
            Action::ContainerList => match runtime.list_readable() {
                Ok(states) => Response::ok(req_id, &states)?,
                Err(err) => Response::err(req_id, err),
            },
            Action::ContainerKill { id, signal } => {
                match handle_container_kill(&runtime, &id, &signal) {
                    Ok(()) => Response::ok(req_id, &format!("Signal {} sent", signal))?,
                    Err(err) => Response::err(req_id, err),
                }
            }
            Action::ContainerDelete { id, force } => {
                match handle_container_delete(state_dir, &runtime, &id, force) {
                    Ok(()) => Response::ok(req_id, &format!("Container {} deleted", id))?,
                    Err(err) => Response::err(req_id, err),
                }
            }
            Action::ContainerLogs {
                id,
                stdout_offset,
                stderr_offset,
            } => {
                let logs = validate_container_id(&id)
                    .and_then(|_| runtime.read_logs(&id, stdout_offset, stderr_offset));
                match logs {
                    Ok(logs) => Response::ok(req_id, &logs)?,
                    Err(err) => Response::err(req_id, err),
                }
            }
            Action::ContainerExec(params) => {
                let env: Vec<(String, String)> = params.env.into_iter().collect();
                let cmd = validate_container_id(&params.id).and_then(|_| {
                    runtime.exec_command(
                        &params.id,
                        &params.command,
                        &env,
                        params.working_dir.as_deref(),
                    )
                });
                let result = match cmd {
                    Ok(cmd) => stream_command(&mut framed, &req_id, cmd).await?,
                    Err(err) => Err(err),
                };
                match result {
                    Ok(code) => Response::ok(req_id, &ContainerExecEvent::Exit(code))?,
                    Err(err) => Response::err(req_id, err),
                }
            }
            Action::ImageGc => match handle_image_gc(state_dir, &runtime, &image_service).await {
                Ok(summary) => Response::ok(req_id, &summary)?,
                Err(err) => Response::err(req_id, err),
            },
            Action::ContainerRun(params) => {
                match handle_container_run(state_dir, &runtime, &image_service, &registry, params)
                    .await
                {
                    Ok(state) => Response::ok(req_id, &state)?,
                    Err(err) => Response::err(req_id, err),
                }
            }
            Action::ImagePull { reference } => {
                match handle_image_pull(&image_service, &registry, &reference).await {
                    Ok(summary) => Response::ok(req_id, &summary)?,
                    Err(err) => Response::err(req_id, err),
                }
            }
            Action::ImageList => match image_service.store().metadata().list_images().await {
                Ok(records) => {
                    let summaries: Vec<ImageSummary> = records
                        .into_iter()
                        .map(|r| ImageSummary {
                            reference: r.reference,
                            manifest_digest: r.manifest_digest,
                            config_digest: r.config_digest,
                            size_bytes: r.size,
                            layers: r.layer_digests.len(),
                            created_at: r.created_at,
                        })
                        .collect();
                    Response::ok(req_id, &summaries)?
                }
                Err(e) => Response::err(
                    req_id,
                    TavikError::Execution(format!("Failed to list images: {}", e)),
                ),
            },
            Action::ImageRemove { reference } => {
                let canonical = ImageReference::parse(&reference)
                    .map(|r| r.canonical())
                    .unwrap_or_else(|_| reference.clone());
                let _lifecycle_guard = image_service.store().lock_lifecycle_write().await;
                match image_service
                    .store()
                    .metadata()
                    .remove_image(&canonical)
                    .await
                {
                    Ok(true) => Response::ok(req_id, &format!("Image {} removed", canonical))?,
                    Ok(false) => Response::err(
                        req_id,
                        TavikError::NotFound(format!("Image '{}' not found", reference)),
                    ),
                    Err(e) => Response::err(
                        req_id,
                        TavikError::Execution(format!("Failed to remove image: {}", e)),
                    ),
                }
            }
            Action::Shutdown => {
                info!("Shutdown request received via RPC");
                let _ = shutdown_tx.send(());
                Response::ok(req_id, &"shutting down")?
            }
        };

        framed.send(resp).await?;
    }

    Ok(())
}

fn oci_target_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        other => other,
    }
}

async fn handle_image_pull(
    image_service: &ImageService,
    registry: &RegistryClient,
    raw_ref: &str,
) -> Result<ImageSummary> {
    let img_ref = ImageReference::parse(raw_ref)
        .map_err(|e| TavikError::Config(format!("Invalid image reference '{}': {}", raw_ref, e)))?;
    let pull_res = pull_image(
        registry,
        image_service.store(),
        &img_ref,
        "linux",
        oci_target_arch(),
        None,
    )
    .await
    .map_err(|e| TavikError::Execution(format!("Failed to pull '{}': {}", raw_ref, e)))?;
    let r = pull_res.record;
    Ok(ImageSummary {
        reference: r.reference,
        manifest_digest: r.manifest_digest,
        config_digest: r.config_digest,
        size_bytes: r.size,
        layers: r.layer_digests.len(),
        created_at: r.created_at,
    })
}

fn validate_container_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id == "."
        || id.contains('/')
        || id.contains('\\')
        || id.contains("..")
        || id.contains('\0')
        || id.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(TavikError::Config(format!("Invalid container ID '{}'", id)));
    }
    Ok(())
}

fn handle_container_stop(
    runtime: &ContainerExecutor,
    id: &str,
    signal: Option<&str>,
    timeout_secs: Option<u64>,
) -> Result<tavik_runtime::ContainerState> {
    validate_container_id(id)?;
    let sig_num = match signal {
        Some(sig) => Some(parse_stop_signal(sig)?),
        None => {
            let state = runtime.load_state(id)?;
            match state.annotations.get("tavik.stop_signal") {
                Some(sig) => Some(parse_stop_signal(sig)?),
                None => None,
            }
        }
    };
    let timeout = timeout_secs.map(std::time::Duration::from_secs);
    runtime.stop(id, sig_num, timeout)
}

fn handle_container_kill(runtime: &ContainerExecutor, id: &str, signal: &str) -> Result<()> {
    validate_container_id(id)?;
    let sig_num = parse_kill_signal(signal)?;
    runtime.kill(id, sig_num)
}

/// Runs `cmd`, sending its output to the client as it arrives. The outer error means that
/// the client is gone; the inner one that the command could not be run.
async fn stream_command(
    framed: &mut Framed<UnixStream, TavikServerCodec>,
    req_id: &str,
    cmd: std::process::Command,
) -> Result<Result<i32>> {
    const CHUNK: usize = 32 * 1024;
    // More than a pipe can hold by default, so output written before the exit always fits.
    const MAX_AFTER_EXIT: usize = 1024 * 1024;

    let mut child = match tokio::process::Command::from(cmd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            return Ok(Err(TavikError::Execution(format!(
                "Failed to run the exec helper: {}",
                e
            ))))
        }
    };
    let (Some(mut stdout), Some(mut stderr)) = (child.stdout.take(), child.stderr.take()) else {
        return Ok(Err(TavikError::Execution("Missing output pipes".into())));
    };
    let (mut out_buf, mut err_buf) = (vec![0u8; CHUNK], vec![0u8; CHUNK]);
    let (mut out_open, mut err_open) = (true, true);
    let mut status = None;
    let mut after_exit = 0;

    while status.is_none() || ((out_open || err_open) && after_exit < MAX_AFTER_EXIT) {
        let event = tokio::select! {
            biased;
            // The client sends nothing during an exec, so this means that it disconnected.
            // As with Docker, the command keeps running, but its output pipes close.
            _ = framed.next() => {
                return Err(TavikError::Protocol("Client left during exec".into()));
            }
            n = stdout.read(&mut out_buf), if out_open => match n? {
                0 => { out_open = false; continue }
                n => ContainerExecEvent::Stdout(out_buf[..n].to_vec()),
            },
            n = stderr.read(&mut err_buf), if err_open => match n? {
                0 => { err_open = false; continue }
                n => ContainerExecEvent::Stderr(err_buf[..n].to_vec()),
            },
            exit = child.wait(), if status.is_none() => { status = Some(exit?); continue }
            // A background process can keep the pipes open after the command has exited.
            _ = tokio::time::sleep(Duration::from_millis(100)), if status.is_some() => break,
        };
        if status.is_some() {
            after_exit += CHUNK;
        }
        framed
            .send(Response::ok(req_id.to_string(), &event)?)
            .await?;
    }

    Ok(match status.and_then(|s| s.code()) {
        Some(code) => Ok(code),
        None => Err(TavikError::Execution(
            "The command could not be run in the container".to_string(),
        )),
    })
}

fn handle_container_delete(
    state_dir: &Path,
    runtime: &ContainerExecutor,
    id: &str,
    force: bool,
) -> Result<()> {
    validate_container_id(id)?;
    // Held until the bundle is gone too, so a new container cannot claim it.
    let _claim = IdClaim::new(state_dir, id)?;
    let bundle = state_dir.join("bundles").join(id);
    match runtime.delete(id, force) {
        Ok(()) => {}
        // An earlier delete removed the container, but could not remove its bundle.
        Err(TavikError::NotFound(_)) if bundle.exists() && !runtime.container_dir(id).exists() => {}
        Err(e) => return Err(e),
    }
    if bundle.exists() {
        remove_bundle(&bundle).map_err(|e| {
            TavikError::Io(format!(
                "Container '{}' deleted, but failed to remove its bundle {:?}: {}. Delete it again to retry",
                id, bundle, e
            ))
        })?;
    }
    Ok(())
}

async fn handle_image_gc(
    state_dir: &Path,
    runtime: &ContainerExecutor,
    image_service: &ImageService,
) -> Result<GcSummary> {
    let gc_guard = image_service.store().lock_lifecycle_write().await;
    let mut protected = std::collections::HashSet::new();
    let mut protected_manifests = std::collections::HashSet::new();

    let images = image_service
        .store()
        .metadata()
        .list_images()
        .await
        .map_err(|e| TavikError::Execution(format!("GC aborted: failed to list images: {}", e)))?;
    for img in images {
        let key = img
            .manifest_digest
            .strip_prefix("sha256:")
            .unwrap_or(&img.manifest_digest)
            .to_string();
        protected_manifests.insert(key);
    }

    let containers = runtime.list().map_err(|e| {
        TavikError::Execution(format!("GC aborted: failed to list containers: {}", e))
    })?;
    for c in containers {
        if let Some(m) = c.annotations.get("tavik.image.manifest_digest") {
            let key = m.strip_prefix("sha256:").unwrap_or(m).to_string();
            protected_manifests.insert(key);
        }
        if let Some(d) = c.annotations.get("tavik.image.config_digest") {
            protected.insert(d.clone());
        }
        if let Some(raw) = c.annotations.get("tavik.image.layer_digests") {
            let digests = serde_json::from_str::<Vec<String>>(raw).map_err(|e| {
                TavikError::Execution(format!(
                    "GC aborted: invalid layer_digests annotation on container '{}': {}",
                    c.id, e
                ))
            })?;
            protected.extend(digests);
        }
    }

    // Remove unused cached immutable image lowerdirs.
    const GC_PREFIX: &str = ".gc-";
    let images_cache = state_dir.join("images");
    match fs::read_dir(&images_cache) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(|e| {
                    TavikError::Io(format!(
                        "Failed to read cached image entry in {:?}: {}",
                        images_cache, e
                    ))
                })?;
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let file_name = entry.file_name();
                let Some(name) = file_name.to_str() else {
                    continue;
                };
                // Rename before removing, so that an interrupted GC cannot leave a partial
                // root filesystem under a name that later runs would use.
                let doomed = if name.starts_with(GC_PREFIX) {
                    path
                } else if name.starts_with('.') || protected_manifests.contains(name) {
                    continue;
                } else {
                    let doomed = images_cache.join(format!("{}{}", GC_PREFIX, name));
                    fs::rename(&path, &doomed)?;
                    doomed
                };
                remove_tree(&doomed).map_err(|e| {
                    TavikError::Io(format!(
                        "Failed to remove cached image rootfs {:?}: {}",
                        doomed, e
                    ))
                })?;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(TavikError::Io(format!(
                "GC aborted: failed to scan cached images directory {:?}: {}",
                images_cache, e
            )));
        }
    }

    let report = image_service
        .store()
        .gc_unreferenced_blobs_locked(&protected, &gc_guard)
        .await
        .map_err(|e| TavikError::Execution(format!("Failed to run image GC: {}", e)))?;
    Ok(GcSummary {
        removed_blobs: report.removed_blobs,
        kept_blobs: report.kept_blobs,
        reclaimed_bytes: report.reclaimed_bytes,
    })
}

/// Exclusive claim on a container ID while it is being created or deleted.
/// A second claim fails instead of waiting. Released on drop.
#[derive(Debug)]
struct IdClaim(PathBuf);

static CLAIMED_IDS: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

impl IdClaim {
    fn new(state_dir: &Path, id: &str) -> Result<Self> {
        // Keyed by path, so daemons with different state directories do not interfere.
        let key = state_dir.join(id);
        let mut claimed = CLAIMED_IDS.lock().unwrap_or_else(|e| e.into_inner());
        if !claimed.insert(key.clone()) {
            return Err(TavikError::InvalidState(format!(
                "Container '{}' is already being created or deleted",
                id
            )));
        }
        Ok(Self(key))
    }
}

impl Drop for IdClaim {
    fn drop(&mut self) {
        let mut claimed = CLAIMED_IDS.lock().unwrap_or_else(|e| e.into_inner());
        claimed.remove(&self.0);
    }
}

async fn handle_container_run(
    state_dir: &Path,
    runtime: &ContainerExecutor,
    image_service: &ImageService,
    registry: &RegistryClient,
    params: ContainerRunParams,
) -> Result<tavik_runtime::ContainerState> {
    let id = match params.id {
        Some(explicit) => {
            validate_container_id(&explicit)?;
            explicit
        }
        None => tavik_common::id::Id::generate(),
    };
    let _claim = IdClaim::new(state_dir, &id)?;
    // `create` checks this too, but by then a bundle has been built for nothing.
    if runtime.container_dir(&id).exists() {
        return Err(TavikError::AlreadyExists(format!(
            "Container '{}' already exists",
            id
        )));
    }

    let lookup_ref = ImageReference::parse(&params.image)
        .map(|r| r.canonical())
        .unwrap_or_else(|_| params.image.clone());
    // Acquire the shared lifecycle guard before checking metadata, preparing the
    // bundle, and creating the container so GC/rmi cannot delete live content in
    // the window before container state.json pins it. If an auto-pull is needed,
    // drop the read guard first to avoid writer-starvation deadlocks on RwLock.
    let (resolved_ref, _lifecycle_guard) = {
        let guard = image_service.store().lock_lifecycle_read().await;
        let existing = image_service
            .store()
            .metadata()
            .get_image(&lookup_ref)
            .await
            .map_err(|e| TavikError::Execution(format!("Failed to query image store: {}", e)))?;
        if let Some(rec) = existing {
            (rec.reference, guard)
        } else {
            drop(guard);
            info!("Image '{}' not found locally; pulling...", params.image);
            let pulled = handle_image_pull(image_service, registry, &params.image).await?;
            let guard = image_service.store().lock_lifecycle_read().await;
            let confirmed = image_service
                .store()
                .metadata()
                .get_image(&pulled.reference)
                .await
                .map_err(|e| TavikError::Execution(format!("Failed to query image store: {}", e)))?
                .ok_or_else(|| {
                    TavikError::NotFound(format!(
                        "Image '{}' was removed before container '{}' could be created",
                        pulled.reference, id
                    ))
                })?;
            (confirmed.reference, guard)
        }
    };

    let bundles_root = state_dir.join("bundles");
    fs::create_dir_all(&bundles_root)?;
    let bundle_dir = bundles_root.join(&id);
    if bundle_dir.exists() {
        return Err(TavikError::AlreadyExists(format!(
            "Bundle directory for container '{}' already exists at {:?}",
            id, bundle_dir
        )));
    }

    let env_vec: Vec<String> = params
        .env
        .into_iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect();
    let overrides = ImageConfigOverrides {
        entrypoint: None,
        command: if params.command.is_empty() {
            None
        } else {
            Some(params.command)
        },
        env: env_vec,
        working_dir: params.working_dir,
        user: params.user,
        stop_signal: None,
    };

    let images_cache = state_dir.join("images");
    let bundle_info = match image_service
        .create_overlay_bundle(
            &resolved_ref,
            &images_cache,
            &bundle_dir,
            Some(&overrides),
            true,
        )
        .await
    {
        Ok(info) => info,
        Err(e) => {
            // Renaming into `bundle_dir` is the last step of a successful build, so
            // anything there now belongs to another container. Never remove it here.
            return Err(TavikError::Execution(format!(
                "Failed to prepare OverlayFS bundle for '{}' from '{}': {}",
                id, resolved_ref, e
            )));
        }
    };

    if let Err(e) = runtime.create(&id, &bundle_info.bundle_dir) {
        return Err(finish_failed_create(
            runtime,
            &id,
            &resolved_ref,
            e,
            &bundle_dir,
        ));
    }
    drop(_lifecycle_guard);

    match runtime.start(&id) {
        Ok(state) => Ok(state),
        Err(e) => {
            match runtime.delete(&id, true) {
                Ok(()) => {
                    if bundle_dir.exists() {
                        if let Err(rm_err) = remove_bundle(&bundle_dir) {
                            return Err(TavikError::Execution(format!(
                                "Failed to start container '{}' from image '{}': {}; runtime deleted, but failed to remove bundle {:?}: {}",
                                id, resolved_ref, e, bundle_dir, rm_err
                            )));
                        }
                    }
                    Err(TavikError::Execution(format!(
                        "Failed to start container '{}' from image '{}': {}",
                        id, resolved_ref, e
                    )))
                }
                Err(del_err) => Err(TavikError::Execution(format!(
                    "Failed to start container '{}' from image '{}': {}; runtime cleanup also failed ({}), bundle preserved at {:?} for recovery",
                    id, resolved_ref, e, del_err, bundle_dir
                ))),
            }
        }
    }
}

fn finish_failed_create(
    runtime: &ContainerExecutor,
    id: &str,
    resolved_ref: &str,
    create_err: TavikError,
    bundle_dir: &Path,
) -> TavikError {
    let container_dir = runtime.container_dir(id);
    if container_dir.exists() {
        return TavikError::Execution(format!(
            "Failed to create container '{}' from image '{}': {}; recovery metadata preserved at {:?}, bundle preserved at {:?}",
            id, resolved_ref, create_err, container_dir, bundle_dir
        ));
    }
    if bundle_dir.exists() {
        if let Err(rm_err) = remove_bundle(bundle_dir) {
            return TavikError::Execution(format!(
                "Failed to create container '{}' from image '{}': {}; failed to remove bundle {:?}: {}",
                id, resolved_ref, create_err, bundle_dir, rm_err
            ));
        }
    }
    TavikError::Execution(format!(
        "Failed to create container '{}' from image '{}': {}",
        id, resolved_ref, create_err
    ))
}

fn parse_stop_signal(sig: &str) -> Result<i32> {
    tavik_core::image_service::parse_signal(sig)
        .map_err(|e| TavikError::Config(format!("Invalid stop signal '{}': {}", sig, e)))
}

fn parse_kill_signal(sig: &str) -> Result<i32> {
    let trimmed = sig.trim();
    match trimmed.to_ascii_uppercase().as_str() {
        "SIGSTOP" | "STOP" | "19" => Ok(19),
        "SIGCONT" | "CONT" | "18" => Ok(18),
        _ => tavik_core::image_service::parse_signal(sig)
            .map_err(|e| TavikError::Config(format!("Invalid kill signal '{}': {}", sig, e))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_container_id() {
        assert!(validate_container_id("my-container_1.2").is_ok());
        assert!(validate_container_id("abc123").is_ok());

        for bad in [
            "", ".", "..", "a/b", "a\\b", "foo..bar", "foo\0bar", "foo bar", "foo\tbar", "foo\nbar",
        ] {
            assert!(
                validate_container_id(bad).is_err(),
                "expected {:?} to be rejected",
                bad
            );
        }
    }

    #[test]
    fn test_parse_stop_signal() {
        assert_eq!(parse_stop_signal("SIGTERM").unwrap(), 15);
        assert_eq!(parse_stop_signal("term").unwrap(), 15);
        assert_eq!(parse_stop_signal("SIGQUIT").unwrap(), 3);
        assert_eq!(parse_stop_signal("9").unwrap(), 9);

        for bad in [
            "", "   ", "SIGNOPE", "0", "-1", "99", "SIGSTOP", "SIGCONT", "19", "18",
        ] {
            assert!(
                parse_stop_signal(bad).is_err(),
                "expected stop signal {:?} to be rejected",
                bad
            );
        }
    }

    #[test]
    fn test_parse_kill_signal() {
        assert_eq!(parse_kill_signal("SIGKILL").unwrap(), 9);
        assert_eq!(parse_kill_signal("SIGSTOP").unwrap(), 19);
        assert_eq!(parse_kill_signal("stop").unwrap(), 19);
        assert_eq!(parse_kill_signal("19").unwrap(), 19);
        assert_eq!(parse_kill_signal("SIGCONT").unwrap(), 18);
        assert_eq!(parse_kill_signal("18").unwrap(), 18);

        for bad in ["", "SIGNOPE", "0", "-5", "65"] {
            assert!(
                parse_kill_signal(bad).is_err(),
                "expected kill signal {:?} to be rejected",
                bad
            );
        }
    }

    #[tokio::test]
    async fn test_handle_image_gc_fails_closed_on_corrupt_container_state() {
        let temp = tempfile::tempdir().unwrap();
        let state_dir = temp.path().to_path_buf();
        let runtime_dir = state_dir.join("runtime");
        let bad_container = runtime_dir.join("broken-1");
        fs::create_dir_all(&bad_container).unwrap();
        fs::write(bad_container.join("state.json"), "{corrupt").unwrap();

        let runtime = ContainerExecutor::new(runtime_dir).unwrap();
        let store = ContentStore::new(state_dir.join("store")).unwrap();
        let image_service = ImageService::new(Arc::new(store));

        let err = handle_image_gc(&state_dir, &runtime, &image_service)
            .await
            .expect_err("GC must fail closed when container state is corrupt");
        assert!(
            err.to_string().contains("GC aborted"),
            "unexpected error: {}",
            err
        );
    }

    #[tokio::test]
    async fn test_handle_image_gc_fails_closed_on_invalid_layer_digests() {
        let temp = tempfile::tempdir().unwrap();
        let state_dir = temp.path().to_path_buf();
        let runtime_dir = state_dir.join("runtime");
        let c_dir = runtime_dir.join("bad-layers");
        fs::create_dir_all(&c_dir).unwrap();

        let mut annotations = std::collections::HashMap::new();
        annotations.insert(
            "tavik.image.layer_digests".to_string(),
            "not-a-json-array".to_string(),
        );
        let state = tavik_runtime::ContainerState {
            oci_version: "1.2.0".to_string(),
            id: "bad-layers".to_string(),
            status: tavik_runtime::ContainerStatus::Stopped,
            pid: None,
            bundle: temp.path().join("bundle"),
            annotations,
            created_at: chrono::Utc::now(),
        };
        fs::write(
            c_dir.join("state.json"),
            serde_json::to_string_pretty(&state).unwrap(),
        )
        .unwrap();

        let runtime = ContainerExecutor::new(runtime_dir).unwrap();
        let store = ContentStore::new(state_dir.join("store")).unwrap();
        let image_service = ImageService::new(Arc::new(store));

        let err = handle_image_gc(&state_dir, &runtime, &image_service)
            .await
            .expect_err("GC must fail closed when layer_digests annotation is invalid");
        assert!(
            err.to_string().contains("invalid layer_digests"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_handle_container_stop_rejects_invalid_annotation_signal() {
        let temp = tempfile::tempdir().unwrap();
        let runtime_dir = temp.path().join("runtime");
        let c_dir = runtime_dir.join("bad-sig");
        fs::create_dir_all(&c_dir).unwrap();

        let mut annotations = std::collections::HashMap::new();
        annotations.insert("tavik.stop_signal".to_string(), "SIGSTOP".to_string());
        let state = tavik_runtime::ContainerState {
            oci_version: "1.2.0".to_string(),
            id: "bad-sig".to_string(),
            status: tavik_runtime::ContainerStatus::Stopped,
            pid: None,
            bundle: temp.path().join("bundle"),
            annotations,
            created_at: chrono::Utc::now(),
        };
        fs::write(
            c_dir.join("state.json"),
            serde_json::to_string_pretty(&state).unwrap(),
        )
        .unwrap();

        let runtime = ContainerExecutor::new(runtime_dir).unwrap();
        let err = handle_container_stop(&runtime, "bad-sig", None, None)
            .expect_err("stop must reject invalid tavik.stop_signal annotation");
        assert!(
            err.to_string().contains("Invalid stop signal"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_lifecycle_handlers_reject_malformed_ids() {
        let temp = tempfile::tempdir().unwrap();
        let runtime = ContainerExecutor::new(temp.path().join("runtime")).unwrap();
        assert!(handle_container_stop(&runtime, "../escape", None, None).is_err());
        assert!(handle_container_kill(&runtime, "a/b", "SIGTERM").is_err());
    }

    #[test]
    fn test_id_claim_is_exclusive_until_dropped() {
        let (a, b) = (Path::new("/claims-a"), Path::new("/claims-b"));
        let claim = IdClaim::new(a, "c1").unwrap();
        assert!(IdClaim::new(a, "c1").is_err());
        assert!(IdClaim::new(a, "c2").is_ok());
        assert!(IdClaim::new(b, "c1").is_ok());
        drop(claim);
        assert!(IdClaim::new(a, "c1").is_ok());
    }

    #[test]
    fn test_finish_failed_create_preserves_bundle_when_recovery_metadata_exists() {
        let temp = tempfile::tempdir().unwrap();
        let runtime = ContainerExecutor::new(temp.path().join("runtime")).unwrap();
        let bundle_dir = temp.path().join("bundles").join("c1");
        fs::create_dir_all(&bundle_dir).unwrap();
        let container_dir = runtime.container_dir("c1");
        fs::create_dir_all(&container_dir).unwrap();
        fs::write(container_dir.join("cgroup.owner"), "owned").unwrap();

        let err = finish_failed_create(
            &runtime,
            "c1",
            "docker.io/library/alpine:latest",
            TavikError::Execution("cgroup cleanup incomplete".to_string()),
            &bundle_dir,
        );
        assert!(bundle_dir.exists(), "bundle must be preserved for recovery");
        assert!(err.to_string().contains("recovery metadata preserved"));
        assert!(err.to_string().contains("bundle preserved"));
    }

    #[test]
    fn test_finish_failed_create_removes_bundle_when_no_recovery_metadata_exists() {
        let temp = tempfile::tempdir().unwrap();
        let runtime = ContainerExecutor::new(temp.path().join("runtime")).unwrap();
        let bundle_dir = temp.path().join("bundles").join("c2");
        fs::create_dir_all(&bundle_dir).unwrap();

        let err = finish_failed_create(
            &runtime,
            "c2",
            "docker.io/library/alpine:latest",
            TavikError::Execution("bad spec".to_string()),
            &bundle_dir,
        );
        assert!(
            !bundle_dir.exists(),
            "bundle should be removed when no recovery metadata remains"
        );
        assert!(err.to_string().contains("bad spec"));
    }

    #[test]
    fn test_delete_removes_bundle_left_by_failed_delete() {
        let temp = tempfile::tempdir().unwrap();
        let runtime = ContainerExecutor::new(temp.path().join("runtime")).unwrap();
        let bundle = temp.path().join("bundles").join("c1");
        fs::create_dir_all(bundle.join("upper")).unwrap();

        handle_container_delete(temp.path(), &runtime, "c1", false).unwrap();
        assert!(!bundle.exists());
        let err = handle_container_delete(temp.path(), &runtime, "c1", false).unwrap_err();
        assert!(matches!(err, TavikError::NotFound(_)), "{}", err);
    }

    #[tokio::test]
    async fn test_run_with_existing_id_leaves_no_bundle() {
        let temp = tempfile::tempdir().unwrap();
        let runtime = ContainerExecutor::new(temp.path().join("runtime")).unwrap();
        let store = ContentStore::new(temp.path().join("store")).unwrap();
        fs::create_dir_all(runtime.container_dir("c1")).unwrap();
        let params = ContainerRunParams {
            id: Some("c1".to_string()),
            image: "alpine".to_string(),
            command: vec![],
            env: Default::default(),
            working_dir: None,
            user: None,
        };
        let err = handle_container_run(
            temp.path(),
            &runtime,
            &ImageService::new(Arc::new(store)),
            &RegistryClient::new(),
            params,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, TavikError::AlreadyExists(_)), "{}", err);
        assert!(!temp.path().join("bundles").exists());
    }

    /// Runs a shell script through `stream_command`; returns its result and output.
    async fn stream(script: &str) -> (Result<i32>, Vec<u8>, Vec<u8>) {
        let (server, client) = UnixStream::pair().unwrap();
        let mut cmd = std::process::Command::new("sh");
        cmd.arg("-c").arg(script);
        let task = tokio::spawn(async move {
            let mut framed = Framed::new(server, TavikServerCodec::default());
            stream_command(&mut framed, "r1", cmd).await.unwrap()
        });
        let mut framed = Framed::new(client, TavikClientCodec::default());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        while let Some(resp) = framed.next().await {
            match serde_json::from_value(resp.unwrap().result.unwrap()).unwrap() {
                ContainerExecEvent::Stdout(d) => out.extend(d),
                ContainerExecEvent::Stderr(d) => err.extend(d),
                ContainerExecEvent::Exit(_) => unreachable!("sent by the caller"),
            }
        }
        (task.await.unwrap(), out, err)
    }

    #[tokio::test]
    async fn test_stream_command() {
        let (code, out, err) = stream("printf '\\377\\000x'; echo oops >&2; exit 3").await;
        assert_eq!(code.unwrap(), 3);
        assert_eq!(out, b"\xff\0x");
        assert_eq!(err, b"oops\n");

        // Larger than one protocol frame.
        let (code, out, _) = stream("head -c 17000000 /dev/zero").await;
        assert_eq!(code.unwrap(), 0);
        assert_eq!(out.len(), 17_000_000);

        // A background process that keeps the pipes open must not delay the result.
        let started = std::time::Instant::now();
        let (code, out, _) = stream("sleep 20 & echo done").await;
        assert_eq!(code.unwrap(), 0);
        assert_eq!(out, b"done\n");
        assert!(started.elapsed() < Duration::from_secs(10));

        // Death by signal is how the helper says that it could not run the command.
        assert!(stream("kill -USR1 $$").await.0.is_err());
    }

    #[tokio::test]
    async fn test_stream_command_ends_when_client_leaves() {
        let (server, client) = UnixStream::pair().unwrap();
        drop(client);
        let mut framed = Framed::new(server, TavikServerCodec::default());
        let mut cmd = std::process::Command::new("sleep");
        cmd.arg("5");
        assert!(stream_command(&mut framed, "r1", cmd).await.is_err());
    }
}
