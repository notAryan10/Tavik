use futures_util::{SinkExt, StreamExt};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tavik_common::constants::ENGINE_VERSION;
use tavik_common::error::{Result, TavikError};
use tavik_common::protocol::{
    Action, ContainerExecResponse, ContainerLogsResponse, ContainerRunParams, GcSummary,
    ImageSummary, Request, Response, TavikClientCodec, TavikServerCodec,
};
use tavik_common::system::SystemInfo;
use tavik_core::{ImageService, ProcessSupervisor, StateStore};
use tavik_image::config::ImageConfigOverrides;
use tavik_registry::{pull_image, ImageReference, RegistryClient};
use tavik_runtime::ContainerExecutor;
use tavik_store::ContentStore;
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
                        Ok(state) => Response::ok(req_id, &state)?,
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
                if let Err(err) = validate_container_id(&id) {
                    Response::err(req_id, err)
                } else {
                    // Held until the bundle is gone too, so a new container cannot claim it.
                    let claim = IdClaim::new(state_dir, &id);
                    let deleted = match &claim {
                        Ok(_) => runtime.delete(&id, force),
                        Err(err) => Err(TavikError::InvalidState(err.to_string())),
                    };
                    match deleted {
                        Ok(()) => {
                            let managed_bundle = state_dir.join("bundles").join(&id);
                            if managed_bundle.exists() {
                                if let Err(e) = remove_managed_bundle(&managed_bundle) {
                                    Response::err(
                                        req_id,
                                        TavikError::Io(format!(
                                            "Container '{}' deleted, but failed to remove managed bundle {:?}: {}",
                                            id, managed_bundle, e
                                        )),
                                    )
                                } else {
                                    Response::ok(req_id, &format!("Container {} deleted", id))?
                                }
                            } else {
                                Response::ok(req_id, &format!("Container {} deleted", id))?
                            }
                        }
                        Err(err) => Response::err(req_id, err),
                    }
                }
            }
            Action::ContainerLogs { id } => {
                if let Err(err) = validate_container_id(&id) {
                    Response::err(req_id, err)
                } else {
                    match runtime.logs(&id) {
                        Ok((stdout, stderr)) => {
                            Response::ok(req_id, &ContainerLogsResponse { id, stdout, stderr })?
                        }
                        Err(err) => Response::err(req_id, err),
                    }
                }
            }
            Action::ContainerExec(params) => {
                if let Err(err) = validate_container_id(&params.id) {
                    Response::err(req_id, err)
                } else {
                    let env_vec: Vec<(String, String)> = params.env.into_iter().collect();
                    match runtime.exec(
                        &params.id,
                        &params.command,
                        &env_vec,
                        params.working_dir.as_deref(),
                    ) {
                        Ok((exit_code, stdout, stderr)) => Response::ok(
                            req_id,
                            &ContainerExecResponse {
                                id: params.id,
                                exit_code,
                                stdout,
                                stderr,
                            },
                        )?,
                        Err(err) => Response::err(req_id, err),
                    }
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
                if let Some(name) = entry.file_name().to_str() {
                    if !name.starts_with('.') && !protected_manifests.contains(name) {
                        fs::remove_dir_all(&path).map_err(|e| {
                            TavikError::Io(format!(
                                "Failed to remove cached image rootfs {:?}: {}",
                                path, e
                            ))
                        })?;
                    }
                }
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
                        if let Err(rm_err) = remove_managed_bundle(&bundle_dir) {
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

/// Removes a daemon-managed bundle directory, relaxing OverlayFS `work/`
/// subdirectory permissions (which Linux creates with mode `0o000`) so
/// rootless `remove_dir_all` can unlink it.
fn remove_managed_bundle(bundle_dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let work_dir = bundle_dir.join("work");
        match fs::symlink_metadata(&work_dir) {
            Ok(meta) if meta.file_type().is_dir() => {
                relax_dir_perms_for_removal(&work_dir)?;
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!("Failed to stat OverlayFS workdir {:?}: {}", work_dir, e),
                ));
            }
        }
    }
    fs::remove_dir_all(bundle_dir)
}

#[cfg(unix)]
fn relax_dir_perms_for_removal(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::symlink_metadata(dir).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!("Failed to stat directory {:?} for removal: {}", dir, e),
        )
    })?;
    if !meta.file_type().is_dir() {
        return Ok(());
    }
    let mode = meta.permissions().mode();
    if mode & 0o700 != 0o700 {
        fs::set_permissions(dir, fs::Permissions::from_mode(mode | 0o700)).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!(
                    "Failed to relax permissions on {:?} (mode {:o}) for removal: {}",
                    dir, mode, e
                ),
            )
        })?;
    }
    let entries = fs::read_dir(dir).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!("Failed to read directory {:?} for removal: {}", dir, e),
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("Failed to iterate directory {:?} for removal: {}", dir, e),
            )
        })?;
        relax_dir_perms_for_removal(&entry.path())?;
    }
    Ok(())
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
        if let Err(rm_err) = remove_managed_bundle(bundle_dir) {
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

    #[cfg(unix)]
    #[test]
    fn test_remove_managed_bundle_handles_unreadable_workdir() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let bundle_dir = temp.path().join("bundle");
        let nested_work = bundle_dir.join("work").join("work");
        fs::create_dir_all(&nested_work).unwrap();
        fs::set_permissions(&nested_work, fs::Permissions::from_mode(0o000)).unwrap();

        remove_managed_bundle(&bundle_dir).expect("remove_managed_bundle must clear 0o000 workdir");
        assert!(!bundle_dir.exists());
    }
}
