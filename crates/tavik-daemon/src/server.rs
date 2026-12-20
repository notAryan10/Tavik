use futures_util::{SinkExt, StreamExt};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tavik_common::constants::ENGINE_VERSION;
use tavik_common::error::{Result, TavikError};
use tavik_common::protocol::{
    Action, ContainerLogsResponse, ContainerRunParams, GcSummary, ImageSummary, Request, Response,
    TavikClientCodec, TavikServerCodec,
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
                match runtime.create(&id, Path::new(&bundle)) {
                    Ok(state) => Response::ok(req_id, &state)?,
                    Err(err) => Response::err(req_id, err),
                }
            }
            Action::ContainerStart { id } => match runtime.start(&id) {
                Ok(state) => Response::ok(req_id, &state)?,
                Err(err) => Response::err(req_id, err),
            },
            Action::ContainerStop {
                id,
                signal,
                timeout_secs,
            } => {
                let sig_num = signal.as_deref().map(parse_signal);
                let timeout = timeout_secs.map(std::time::Duration::from_secs);
                match runtime.stop(&id, sig_num, timeout) {
                    Ok(state) => Response::ok(req_id, &state)?,
                    Err(err) => Response::err(req_id, err),
                }
            }
            Action::ContainerState { id } => match runtime.load_state(&id) {
                Ok(state) => Response::ok(req_id, &state)?,
                Err(err) => Response::err(req_id, err),
            },
            Action::ContainerList => match runtime.list() {
                Ok(states) => Response::ok(req_id, &states)?,
                Err(err) => Response::err(req_id, err),
            },
            Action::ContainerKill { id, signal } => {
                let sig_num = parse_signal(&signal);
                match runtime.kill(&id, sig_num) {
                    Ok(()) => Response::ok(req_id, &format!("Signal {} sent", signal))?,
                    Err(err) => Response::err(req_id, err),
                }
            }
            Action::ContainerDelete { id, force } => match runtime.delete(&id, force) {
                Ok(()) => {
                    let managed_bundle = state_dir.join("bundles").join(&id);
                    if managed_bundle.exists() {
                        if let Err(e) = fs::remove_dir_all(&managed_bundle) {
                            warn!(
                                "Failed to remove managed bundle {:?} after deleting '{}': {}",
                                managed_bundle, id, e
                            );
                        }
                    }
                    Response::ok(req_id, &format!("Container {} deleted", id))?
                }
                Err(err) => Response::err(req_id, err),
            },
            Action::ContainerLogs { id } => match runtime.logs(&id) {
                Ok((stdout, stderr)) => {
                    Response::ok(req_id, &ContainerLogsResponse { id, stdout, stderr })?
                }
                Err(err) => Response::err(req_id, err),
            },
            Action::ImageGc => {
                let mut protected = std::collections::HashSet::new();
                let mut protected_manifests = std::collections::HashSet::new();
                if let Ok(images) = image_service.store().metadata().list_images().await {
                    for img in images {
                        let key = img
                            .manifest_digest
                            .strip_prefix("sha256:")
                            .unwrap_or(&img.manifest_digest)
                            .to_string();
                        protected_manifests.insert(key);
                    }
                }
                if let Ok(containers) = runtime.list() {
                    for c in containers {
                        if let Some(m) = c.annotations.get("tavik.image.manifest_digest") {
                            let key = m.strip_prefix("sha256:").unwrap_or(m).to_string();
                            protected_manifests.insert(key);
                        }
                        if let Some(d) = c.annotations.get("tavik.image.config_digest") {
                            protected.insert(d.clone());
                        }
                        if let Some(raw) = c.annotations.get("tavik.image.layer_digests") {
                            if let Ok(digests) = serde_json::from_str::<Vec<String>>(raw) {
                                protected.extend(digests);
                            }
                        }
                    }
                }
                // Remove unused cached immutable image lowerdirs.
                let images_cache = state_dir.join("images");
                if let Ok(entries) = fs::read_dir(&images_cache) {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if !path.is_dir() {
                            continue;
                        }
                        if let Some(name) = entry.file_name().to_str() {
                            if !name.starts_with('.') && !protected_manifests.contains(name) {
                                if let Err(e) = fs::remove_dir_all(&path) {
                                    warn!("Failed to remove cached image rootfs {:?}: {}", path, e);
                                }
                            }
                        }
                    }
                }
                match image_service
                    .store()
                    .gc_unreferenced_blobs(&protected)
                    .await
                {
                    Ok(report) => Response::ok(
                        req_id,
                        &GcSummary {
                            removed_blobs: report.removed_blobs,
                            kept_blobs: report.kept_blobs,
                            reclaimed_bytes: report.reclaimed_bytes,
                        },
                    )?,
                    Err(e) => Response::err(
                        req_id,
                        TavikError::Execution(format!("Failed to run image GC: {}", e)),
                    ),
                }
            }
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
        || id.contains('/')
        || id.contains('\\')
        || id.contains("..")
        || id.contains('\0')
    {
        return Err(TavikError::Config(format!("Invalid container ID '{}'", id)));
    }
    Ok(())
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

    let lookup_ref = ImageReference::parse(&params.image)
        .map(|r| r.canonical())
        .unwrap_or_else(|_| params.image.clone());
    let existing = image_service
        .store()
        .metadata()
        .get_image(&lookup_ref)
        .await
        .map_err(|e| TavikError::Execution(format!("Failed to query image store: {}", e)))?;
    let resolved_ref = if let Some(rec) = existing {
        rec.reference
    } else {
        info!("Image '{}' not found locally; pulling...", params.image);
        handle_image_pull(image_service, registry, &params.image)
            .await?
            .reference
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
            if bundle_dir.exists() {
                let _ = fs::remove_dir_all(&bundle_dir);
            }
            return Err(TavikError::Execution(format!(
                "Failed to prepare OverlayFS bundle for '{}' from '{}': {}",
                id, resolved_ref, e
            )));
        }
    };

    if let Err(e) = runtime.create(&id, &bundle_info.bundle_dir) {
        let _ = fs::remove_dir_all(&bundle_dir);
        return Err(TavikError::Execution(format!(
            "Failed to create container '{}' from image '{}': {}",
            id, resolved_ref, e
        )));
    }

    match runtime.start(&id) {
        Ok(state) => Ok(state),
        Err(e) => {
            let _ = runtime.delete(&id, true);
            if bundle_dir.exists() {
                let _ = fs::remove_dir_all(&bundle_dir);
            }
            Err(TavikError::Execution(format!(
                "Failed to start container '{}' from image '{}': {}",
                id, resolved_ref, e
            )))
        }
    }
}

fn parse_signal(sig: &str) -> i32 {
    match sig.to_uppercase().as_str() {
        "SIGTERM" | "15" => 15,
        "SIGKILL" | "9" => 9,
        "SIGINT" | "2" => 2,
        "SIGHUP" | "1" => 1,
        "SIGQUIT" | "3" => 3,
        "SIGSTOP" | "19" => 19,
        "SIGCONT" | "18" => 18,
        other => other.parse::<i32>().unwrap_or(15),
    }
}
