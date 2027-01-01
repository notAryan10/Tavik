use crate::client::RegistryClient;
use crate::error::RegistryError;
use crate::reference::ImageReference;
use chrono::Utc;
use std::collections::HashMap;
use std::path::PathBuf;
use tavik_store::{ContentStore, ImageRecord};
use tracing::{debug, info};

/// Result of an image pull operation into local content-addressable storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullResult {
    pub record: ImageRecord,
    pub newly_downloaded_blobs: usize,
    pub reused_blobs: usize,
}

/// A downloaded blob, removed on drop.
struct TempDownload(PathBuf);

impl Drop for TempDownload {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Orchestrates pulling an OCI image from a registry and ingesting all manifests,
/// configs, and layers into local content-addressable storage (CAS).
///
/// Ensures:
/// 1. Manifest is resolved for the target platform.
/// 2. Config and layer blobs are streamed, hashed with SHA-256, and verified.
/// 3. Blobs already present in CAS are reused without re-downloading.
/// 4. Temporary download files are cleaned up only after CAS ingestion succeeds.
/// 5. Image metadata is recorded as the final atomic operation once all content is verified.
pub async fn pull_image(
    client: &RegistryClient,
    store: &ContentStore,
    reference: &ImageReference,
    target_os: &str,
    target_arch: &str,
    target_variant: Option<&str>,
) -> Result<PullResult, RegistryError> {
    info!(
        "Resolving manifest for image '{}' on platform '{}/{}'...",
        reference, target_os, target_arch
    );

    // 1. Resolve manifest for the target platform
    let (manifest, manifest_digest) = client
        .resolve_manifest_for_platform(reference, target_os, target_arch, target_variant)
        .await?;

    // 2. Download missing blobs without holding the store lock: a slow registry must not
    // hold up GC or rmi, and with them every later run.
    let config_digest = &manifest.config.digest;
    let blobs: HashMap<&String, u64> = std::iter::once(&manifest.config)
        .chain(&manifest.layers)
        .map(|d| (&d.digest, d.size))
        .collect();
    let mut downloaded: HashMap<&String, TempDownload> = HashMap::new();
    let _lifecycle_guard = loop {
        let guard = store.lock_lifecycle_read().await;
        // GC may have removed a blob since the last check, so check again under the lock.
        let missing: Vec<_> = blobs
            .iter()
            .filter(|(d, _)| !store.has_blob(d) && !downloaded.contains_key(*d))
            .collect();
        if missing.is_empty() {
            break guard;
        }
        drop(guard);
        for (digest, size) in missing {
            debug!("Downloading blob {} ({} bytes)...", digest, size);
            let temp = TempDownload(
                store
                    .root()
                    .join("tmp")
                    .join(format!("pull.tmp.{}", uuid::Uuid::new_v4())),
            );
            client
                .download_blob_stream(reference, digest, Some(*size), &temp.0)
                .await?;
            downloaded.insert(*digest, temp);
        }
    };

    // 3. Ingest under the lock, which is held until the metadata below references the blobs.
    for (digest, temp) in &downloaded {
        store.ingest_file(&temp.0, Some(digest.as_str())).await?;
    }
    let newly_downloaded_blobs = downloaded.len();
    let reused_blobs = 1 + manifest.layers.len() - newly_downloaded_blobs;
    let layer_digests: Vec<String> = manifest.layers.iter().map(|l| l.digest.clone()).collect();
    let total_size = manifest.config.size + manifest.layers.iter().map(|l| l.size).sum::<u64>();

    // 4. Record image metadata entry as the final atomic operation
    let now = Utc::now();
    let record = ImageRecord {
        reference: reference.canonical(),
        manifest_digest,
        config_digest: config_digest.clone(),
        layer_digests,
        size: total_size,
        created_at: now,
        updated_at: now,
    };

    store.metadata().save_image(record.clone()).await?;

    info!(
        "Image '{}' successfully pulled and stored in CAS ({} bytes, {} new blobs, {} reused blobs)",
        reference, total_size, newly_downloaded_blobs, reused_blobs
    );

    Ok(PullResult {
        record,
        newly_downloaded_blobs,
        reused_blobs,
    })
}
