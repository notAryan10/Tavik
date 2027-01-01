use sha2::{Digest, Sha256};
use std::time::Duration;
use tavik_registry::{pull_image, ImageReference, RegistryClient};
use tavik_store::ContentStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

const CONFIG: &[u8] = b"{}";
const LAYER: &[u8] = b"layer";

fn digest(data: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(data)))
}

/// Serves one image. Blob requests are reported on `requested` and wait for `release`.
async fn serve(
    listener: TcpListener,
    requested: watch::Sender<bool>,
    release: watch::Receiver<bool>,
) {
    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": digest(CONFIG),
            "size": CONFIG.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": digest(LAYER),
            "size": LAYER.len(),
        }],
    })
    .to_string();
    loop {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (manifest, requested, mut release) =
            (manifest.clone(), requested.clone(), release.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).await.unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).into_owned();
            let body = if request.contains("/manifests/") {
                manifest.as_bytes()
            } else {
                requested.send_replace(true);
                release.wait_for(|r| *r).await.unwrap();
                if request.contains(&digest(CONFIG)) {
                    CONFIG
                } else {
                    LAYER
                }
            };
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.oci.image.manifest.v1+json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
        });
    }
}

#[tokio::test]
async fn test_stalled_pull_does_not_hold_the_store_lock() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let image = format!("{}/test/image:latest", listener.local_addr().unwrap());
    let (requested_tx, mut requested) = watch::channel(false);
    let (release, release_rx) = watch::channel(false);
    tokio::spawn(serve(listener, requested_tx, release_rx));

    let temp = tempfile::tempdir().unwrap();
    let store = std::sync::Arc::new(ContentStore::new(temp.path().join("store")).unwrap());
    let pull = tokio::spawn({
        let store = store.clone();
        async move {
            let reference = ImageReference::parse(&image).unwrap();
            pull_image(
                &RegistryClient::new(),
                &store,
                &reference,
                "linux",
                "amd64",
                None,
            )
            .await
        }
    });

    // While the download hangs, GC and rmi can still take the exclusive lock.
    requested.wait_for(|r| *r).await.unwrap();
    let guard = tokio::time::timeout(Duration::from_secs(5), store.lock_lifecycle_write())
        .await
        .expect("a stalled download must not hold the store lock");
    drop(guard);

    release.send_replace(true);
    let result = pull.await.unwrap().unwrap();
    assert_eq!((result.newly_downloaded_blobs, result.reused_blobs), (2, 0));
    assert!(store.has_blob(&digest(CONFIG)) && store.has_blob(&digest(LAYER)));
    let leftovers = std::fs::read_dir(temp.path().join("store/tmp")).unwrap();
    assert_eq!(leftovers.count(), 0, "temporary downloads must be removed");
}
