use super::*;
use std::sync::atomic::AtomicBool;
use tokio::{
    io::AsyncReadExt,
    net::TcpListener,
    task::{JoinHandle, JoinSet},
};

#[derive(Clone, Debug)]
struct Request {
    method: String,
    headers: HashMap<String, String>,
}

impl Request {
    fn range(&self) -> Option<(usize, usize)> {
        let (start, end) = self
            .headers
            .get("range")?
            .strip_prefix("bytes=")?
            .split_once('-')?;
        Some((start.parse().ok()?, end.parse().ok()?))
    }
}

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    truncate: Option<usize>,
    delay: Duration,
    chunked: bool,
    head_delay: Duration,
}

impl Reply {
    fn file(request: &Request, bytes: &[u8]) -> Self {
        let (status, body, mut headers) = if let Some((start, end)) = request.range() {
            if start >= bytes.len() {
                (
                    416,
                    Vec::new(),
                    vec![("Content-Range".into(), format!("bytes */{}", bytes.len()))],
                )
            } else {
                let end = end.min(bytes.len() - 1);
                (
                    206,
                    bytes[start..=end].to_vec(),
                    vec![(
                        "Content-Range".into(),
                        format!("bytes {start}-{end}/{}", bytes.len()),
                    )],
                )
            }
        } else {
            (200, bytes.to_vec(), vec![])
        };
        headers.push(("ETag".into(), "\"version-1\"".into()));
        Self {
            status,
            headers,
            body,
            truncate: None,
            delay: Duration::ZERO,
            chunked: false,
            head_delay: Duration::ZERO,
        }
    }
    fn status(status: u16) -> Self {
        Self {
            status,
            headers: vec![],
            body: b"error".to_vec(),
            truncate: None,
            delay: Duration::ZERO,
            chunked: false,
            head_delay: Duration::ZERO,
        }
    }
}

struct Server {
    url: String,
    max_active: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<Request>>>,
    task: JoinHandle<()>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Server {
    async fn new(handler: impl Fn(&Request) -> Reply + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/file.bin", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let max_seen = max_active.clone();
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            let mut workers = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((mut socket, _)) = accepted else { break };
                        let handler = handler.clone();
                        let seen = seen.clone();
                        let active = active.clone();
                        let max_seen = max_seen.clone();
                        workers.spawn(async move {
                            let mut bytes = Vec::new();
                            let mut buffer = [0; 1024];
                            while !bytes.windows(4).any(|s| s == b"\r\n\r\n") {
                                let Ok(n) = socket.read(&mut buffer).await else { return };
                                if n == 0 || bytes.len() > 16384 { return; }
                                bytes.extend_from_slice(&buffer[..n]);
                            }
                            let text = String::from_utf8(bytes).unwrap();
                            let mut lines = text.split("\r\n");
                            let method = lines.next().unwrap().split_whitespace().next().unwrap().to_string();
                            let headers = lines.filter_map(|line| line.split_once(':')).map(|(k,v)| (k.to_ascii_lowercase(), v.trim().to_string())).collect();
                            let request = Request { method, headers };
                            seen.lock().unwrap().push(request.clone());
                            let reply = handler(&request);
                            struct Active(Arc<AtomicUsize>);
                            impl Drop for Active { fn drop(&mut self) { self.0.fetch_sub(1, Ordering::SeqCst); } }
                            max_seen.fetch_max(active.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                            let _active = Active(active);
                            let mut head = format!("HTTP/1.1 {} Test\r\nConnection: close\r\n", reply.status);
                            for (k,v) in &reply.headers { head += &format!("{k}: {v}\r\n"); }
                            head += &if reply.chunked { "Transfer-Encoding: chunked\r\n\r\n".to_string() } else { format!("Content-Length: {}\r\n\r\n", reply.body.len()) };
                            if !reply.head_delay.is_zero() { tokio::time::sleep(reply.head_delay).await; }
                            if socket.write_all(head.as_bytes()).await.is_err() || request.method == "HEAD" { return; }
                            let body = &reply.body[..reply.truncate.unwrap_or(reply.body.len())];
                            for bytes in body.chunks(if reply.delay.is_zero() { 64 * 1024 } else { 512 }) {
                                if !reply.delay.is_zero() { tokio::time::sleep(reply.delay).await; }
                                if reply.chunked && socket.write_all(format!("{:x}\r\n", bytes.len()).as_bytes()).await.is_err() { return; }
                                if socket.write_all(bytes).await.is_err() { return; }
                                if reply.chunked && socket.write_all(b"\r\n").await.is_err() { return; }
                            }
                            if reply.chunked { let _ = socket.write_all(b"0\r\n\r\n").await; }
                        });
                    }
                    _ = workers.join_next(), if !workers.is_empty() => {}
                }
            }
        });
        Self {
            url,
            requests,
            task,
            max_active,
        }
    }
}

fn payload() -> Vec<u8> {
    (0..40_000)
        .map(|n| ((n * 17 + n / 97) % 256) as u8)
        .collect()
}
fn request(root: &Path, server: &Server, bytes: &[u8]) -> DownloadRequest {
    DownloadRequest {
        identity: "test-resource-version".into(),
        sources: vec![DownloadSource::new(
            Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            server.url.clone(),
        )],
        resume_root: root.join("parts"),
        destination: unique_path(root, "result.bin"),
        sha256: Some(digest(bytes)),
        cancel: CancellationToken::new(),
        options: DownloadOptions {
            retry_delay: Duration::ZERO,
            chunk_size: 4096,
            parallel_threshold: 4096,
            ..Default::default()
        },
    }
}

#[tokio::test]
async fn parallel_download_validates_and_does_not_cache_completed_files() {
    let bytes = payload();
    let body = bytes.clone();
    let server = Server::new(move |req| Reply::file(req, &body)).await;
    let root = tempfile::tempdir().unwrap();
    let manager = DownloadManager::default();
    let first = manager
        .download(request(root.path(), &server, &bytes), |_| {})
        .await
        .unwrap();
    assert_eq!(fs::read(first.path).await.unwrap(), bytes);
    let before = server.requests.lock().unwrap().len();
    let second = manager
        .download(request(root.path(), &server, &bytes), |_| {})
        .await
        .unwrap();
    assert_eq!(fs::read(second.path).await.unwrap(), bytes);
    assert_eq!(server.requests.lock().unwrap().len(), before * 2);
    assert!(
        std::fs::read_dir(root.path().join("parts"))
            .unwrap()
            .next()
            .is_none()
    );
    assert!(
        server
            .requests
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.headers.get("accept-encoding").unwrap() == "identity")
    );
}

#[tokio::test]
async fn interrupted_piece_resumes_inside_its_range() {
    let bytes = payload();
    let body = bytes.clone();
    let failed = AtomicBool::new(false);
    let server = Server::new(move |req| {
        let mut reply = Reply::file(req, &body);
        if req.range() == Some((0, 4095)) && !failed.swap(true, Ordering::SeqCst) {
            reply.truncate = Some(1536);
        }
        reply
    })
    .await;
    let root = tempfile::tempdir().unwrap();
    let result = DownloadManager::default()
        .download(request(root.path(), &server, &bytes), |_| {})
        .await
        .unwrap();
    assert_eq!(fs::read(result.path).await.unwrap(), bytes);
    assert!(
        server
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.range() == Some((1536, 4095)))
    );
}

#[tokio::test]
async fn supports_full_stream_when_range_is_ignored_or_length_unknown() {
    for chunked in [false, true] {
        let bytes = payload();
        let body = bytes.clone();
        let server = Server::new(move |req| {
            let mut req = req.clone();
            req.headers.remove("range");
            let mut reply = Reply::file(&req, &body);
            reply.chunked = chunked;
            reply
        })
        .await;
        let root = tempfile::tempdir().unwrap();
        let result = DownloadManager::default()
            .download(request(root.path(), &server, &bytes), |_| {})
            .await
            .unwrap();
        assert_eq!(result.size, bytes.len() as u64);
        assert_eq!(fs::read(result.path).await.unwrap(), bytes);
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn range_disappearing_after_probe_downgrades_without_appending() {
    let bytes = payload();
    let body = bytes.clone();
    let server = Server::new(move |req| {
        let mut req = req.clone();
        if req.range() != Some((0, 0)) {
            req.headers.remove("range");
        }
        Reply::file(&req, &body)
    })
    .await;
    let root = tempfile::tempdir().unwrap();
    let result = DownloadManager::default()
        .download(request(root.path(), &server, &bytes), |_| {})
        .await
        .unwrap();
    assert_eq!(fs::read(result.path).await.unwrap(), bytes);
}

#[tokio::test]
async fn retry_limit_is_initial_attempt_plus_three() {
    let server = Server::new(|_| Reply::status(503)).await;
    let root = tempfile::tempdir().unwrap();
    assert!(
        DownloadManager::default()
            .download(request(root.path(), &server, &payload()), |_| {})
            .await
            .is_err()
    );
    assert_eq!(server.requests.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn permanent_errors_do_not_retry() {
    for status in [401, 403, 404] {
        let server = Server::new(move |_| Reply::status(status)).await;
        let root = tempfile::tempdir().unwrap();
        assert!(
            DownloadManager::default()
                .download(request(root.path(), &server, &payload()), |_| {})
                .await
                .is_err()
        );
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn respects_retry_after_instead_of_hammering_rate_limited_server() {
    let server = Server::new(|_| {
        let mut reply = Reply::status(429);
        reply.headers.push(("Retry-After".into(), "3600".into()));
        reply
    })
    .await;
    let root = tempfile::tempdir().unwrap();
    assert!(
        DownloadManager::default()
            .download(request(root.path(), &server, &payload()), |_| {})
            .await
            .is_err()
    );
    assert_eq!(server.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn sha_mismatch_never_publishes_an_artifact() {
    let bytes = payload();
    let body = bytes.clone();
    let server = Server::new(move |req| Reply::file(req, &body)).await;
    let root = tempfile::tempdir().unwrap();
    let mut req = request(root.path(), &server, &bytes);
    req.sha256 = Some("0".repeat(64));
    let destination = req.destination.clone();
    let err = DownloadManager::default()
        .download(req, |_| {})
        .await
        .unwrap_err();
    assert!(err.to_string().contains("SHA-256 mismatch"));
    assert!(!destination.exists());
}

#[tokio::test]
async fn changed_etag_never_splices_versions() {
    let bytes = payload();
    let body = bytes.clone();
    let server = Server::new(move |req| {
        let mut reply = Reply::file(req, &body);
        if req.range() != Some((0, 0)) {
            reply.headers.retain(|(k, _)| k != "ETag");
            reply.headers.push(("ETag".into(), "\"changed\"".into()));
        }
        reply
    })
    .await;
    let root = tempfile::tempdir().unwrap();
    let err = DownloadManager::default()
        .download(request(root.path(), &server, &bytes), |_| {})
        .await
        .unwrap_err();
    assert!(err.to_string().contains("content changed"));
}

#[tokio::test]
async fn cancellation_retains_parts_and_next_invocation_resumes() {
    let bytes = payload();
    let body = bytes.clone();
    let slow = Arc::new(AtomicBool::new(true));
    let slow_server = slow.clone();
    let server = Server::new(move |req| {
        let mut reply = Reply::file(req, &body);
        if req.range() != Some((0, 0)) && slow_server.load(Ordering::SeqCst) {
            reply.delay = Duration::from_millis(25);
        }
        reply
    })
    .await;
    let root = tempfile::tempdir().unwrap();
    let req = request(root.path(), &server, &bytes);
    let cancel = req.cancel.clone();
    let err = DownloadManager::default()
        .download(req, move |p| {
            if p.downloaded_bytes > 0 {
                cancel.cancel();
            }
        })
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "download_cancelled");
    slow.store(false, Ordering::SeqCst);
    server.requests.lock().unwrap().clear();
    // A different manager instance models an application restart.
    let result = DownloadManager::default()
        .download(request(root.path(), &server, &bytes), |_| {})
        .await
        .unwrap();
    assert_eq!(fs::read(result.path).await.unwrap(), bytes);
    assert!(
        server
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter_map(Request::range)
            .any(|(start, _)| start > 0 && start % 4096 != 0)
            || !server
                .requests
                .lock()
                .unwrap()
                .iter()
                .any(|r| r.range() == Some((0, 4095)))
    );
}

#[tokio::test]
async fn slow_progress_is_allowed_but_stalled_reads_timeout() {
    for stalled in [false, true] {
        let bytes = payload();
        let body = bytes.clone();
        let server = Server::new(move |req| {
            let mut reply = Reply::file(req, &body);
            if req.range() != Some((0, 0)) {
                reply.delay = Duration::from_millis(if stalled { 150 } else { 5 });
            }
            reply
        })
        .await;
        let root = tempfile::tempdir().unwrap();
        let mut req = request(root.path(), &server, &bytes);
        req.options.idle_timeout = Duration::from_millis(60);
        req.options.retries = 0;
        let result = DownloadManager::default().download(req, |_| {}).await;
        if stalled {
            assert!(result.unwrap_err().to_string().contains("stalled"));
        } else {
            assert_eq!(fs::read(result.unwrap().path).await.unwrap(), bytes);
        }
    }
}

#[tokio::test]
async fn head_size_probe_does_not_download_body() {
    let bytes = payload();
    let size = bytes.len() as u64;
    let server = Server::new(move |req| Reply::file(req, &bytes)).await;
    assert_eq!(
        probe_size(&DownloadSource::new(Client::new(), server.url.clone()))
            .await
            .unwrap(),
        Some(size)
    );
    assert_eq!(server.requests.lock().unwrap()[0].method, "HEAD");
    assert_eq!(server.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn same_resource_downloads_are_serialized_but_not_reused() {
    let bytes = payload();
    let body = bytes.clone();
    let server = Server::new(move |req| Reply::file(req, &body)).await;
    let root = tempfile::tempdir().unwrap();
    let manager = DownloadManager::default();
    let (a, b) = tokio::join!(
        manager.download(request(root.path(), &server, &bytes), |_| {}),
        manager.download(request(root.path(), &server, &bytes), |_| {})
    );
    assert_eq!(fs::read(a.unwrap().path).await.unwrap(), bytes);
    assert_eq!(fs::read(b.unwrap().path).await.unwrap(), bytes);
    assert_eq!(
        server
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.range() == Some((0, 0)))
            .count(),
        2
    );
}

#[test]
fn range_parser_and_weak_etags_are_strict() {
    for value in ["bytes 3-2/4", "bytes 0-4/4", "bytes 0-0/*", "garbage"] {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_RANGE, value.parse().unwrap());
        assert!(content_range(&headers).is_none());
    }
    let mut headers = HeaderMap::new();
    headers.insert(header::ETAG, "W/\"123\"".parse().unwrap());
    assert!(strong_etag(&headers).is_none());
}

#[tokio::test]
async fn invalid_ranges_and_unsatisfied_nonempty_ranges_never_publish() {
    for kind in [0, 1, 2] {
        let bytes = payload();
        let body = bytes.clone();
        let server = Server::new(move |req| {
            if req.range() != Some((0, 0)) {
                if kind == 2 {
                    return Reply::status(416);
                }
                let mut reply = Reply::file(req, &body);
                reply.headers.retain(|(k, _)| k != "Content-Range");
                reply.headers.push((
                    "Content-Range".into(),
                    if kind == 0 {
                        "bytes 1-4096/40000"
                    } else {
                        "bytes 0-4095/39999"
                    }
                    .into(),
                ));
                return reply;
            }
            Reply::file(req, &body)
        })
        .await;
        let root = tempfile::tempdir().unwrap();
        let mut req = request(root.path(), &server, &bytes);
        req.options.retries = 0;
        let destination = req.destination.clone();
        assert!(
            DownloadManager::default()
                .download(req, |_| {})
                .await
                .is_err()
        );
        assert!(!destination.exists());
    }
}

#[tokio::test]
async fn empty_artifact_handles_416_probe() {
    let server = Server::new(|req| Reply::file(req, &[])).await;
    let root = tempfile::tempdir().unwrap();
    let result = DownloadManager::default()
        .download(request(root.path(), &server, &[]), |_| {})
        .await
        .unwrap();
    assert_eq!(result.size, 0);
    assert!(fs::read(result.path).await.unwrap().is_empty());
}

#[tokio::test]
async fn weak_validator_without_hash_uses_a_single_full_response() {
    let bytes = payload();
    let body = bytes.clone();
    let server = Server::new(move |req| {
        let mut reply = Reply::file(req, &body);
        reply.headers.retain(|(k, _)| k != "ETag");
        reply.headers.push(("ETag".into(), "W/\"version\"".into()));
        reply
    })
    .await;
    let root = tempfile::tempdir().unwrap();
    let mut req = request(root.path(), &server, &bytes);
    req.sha256 = None;
    let result = DownloadManager::default()
        .download(req, |_| {})
        .await
        .unwrap();
    assert_eq!(fs::read(result.path).await.unwrap(), bytes);
    let seen = server.requests.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].range(), Some((0, 0)));
    assert_eq!(seen[1].range(), None);
}

#[tokio::test]
async fn response_headers_have_an_independent_timeout() {
    let bytes = payload();
    let body = bytes.clone();
    let server = Server::new(move |req| {
        let mut reply = Reply::file(req, &body);
        reply.head_delay = Duration::from_millis(150);
        reply
    })
    .await;
    let root = tempfile::tempdir().unwrap();
    let mut req = request(root.path(), &server, &bytes);
    req.options.header_timeout = Duration::from_millis(30);
    req.options.retries = 0;
    let error = DownloadManager::default()
        .download(req, |_| {})
        .await
        .unwrap_err();
    assert!(error.to_string().contains("header timeout"));
}

#[tokio::test]
async fn mirror_retries_never_copy_primary_credentials() {
    let bytes = payload();
    let primary_body = bytes.clone();
    let backup_body = bytes.clone();
    let primary = Server::new(move |req| {
        if req.range() == Some((0, 0)) {
            Reply::file(req, &primary_body)
        } else {
            Reply::status(503)
        }
    })
    .await;
    let backup = Server::new(move |req| Reply::file(req, &backup_body)).await;
    let root = tempfile::tempdir().unwrap();
    let mut req = request(root.path(), &primary, &bytes);
    req.sources[0]
        .headers
        .insert("x-private-token", "private".parse().unwrap());
    req.sources
        .push(DownloadSource::new(Client::new(), backup.url.clone()));
    let result = DownloadManager::default()
        .download(req, |_| {})
        .await
        .unwrap();
    assert_eq!(fs::read(result.path).await.unwrap(), bytes);
    let seen = backup.requests.lock().unwrap();
    assert!(!seen.is_empty());
    assert!(
        seen.iter()
            .all(|r| !r.headers.contains_key("x-private-token"))
    );
}

#[tokio::test]
async fn cross_origin_redirects_strip_even_custom_auth_headers() {
    let bytes = payload();
    let body = bytes.clone();
    let target = Server::new(move |req| Reply::file(req, &body)).await;
    let url = target.url.clone();
    let redirect = Server::new(move |_| {
        let mut reply = Reply::status(302);
        reply.headers.push(("Location".into(), url.clone()));
        reply
    })
    .await;
    let root = tempfile::tempdir().unwrap();
    let mut req = request(root.path(), &redirect, &bytes);
    req.sources[0]
        .headers
        .insert("x-private-token", "private".parse().unwrap());
    let result = DownloadManager::default()
        .download(req, |_| {})
        .await
        .unwrap();
    assert_eq!(fs::read(result.path).await.unwrap(), bytes);
    assert!(
        target
            .requests
            .lock()
            .unwrap()
            .iter()
            .all(|r| !r.headers.contains_key("x-private-token"))
    );
    assert!(
        redirect
            .requests
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.headers.contains_key("x-private-token"))
    );
}

#[tokio::test]
async fn local_output_errors_are_not_network_retries() {
    let bytes = payload();
    let body = bytes.clone();
    let server = Server::new(move |req| Reply::file(req, &body)).await;
    let root = tempfile::tempdir().unwrap();
    let mut req = request(root.path(), &server, &bytes);
    fs::write(&req.resume_root, b"not a directory")
        .await
        .unwrap();
    req.options.retries = 3;
    let error = DownloadManager::default()
        .download(req, |_| {})
        .await
        .unwrap_err();
    assert!(error.to_string().contains("I/O"));
    assert_eq!(server.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn size_probe_falls_back_to_one_byte_range_when_head_is_rejected() {
    let bytes = payload();
    let size = bytes.len() as u64;
    let server = Server::new(move |req| {
        if req.method == "HEAD" {
            Reply::status(405)
        } else {
            Reply::file(req, &bytes)
        }
    })
    .await;
    assert_eq!(
        probe_size(&DownloadSource::new(Client::new(), server.url.clone()))
            .await
            .unwrap(),
        Some(size)
    );
    let seen = server.requests.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[1].range(), Some((0, 0)));
}

#[tokio::test]
async fn active_connections_are_parallel_and_bounded() {
    let bytes = payload();
    let body = bytes.clone();
    let server = Server::new(move |req| {
        let mut reply = Reply::file(req, &body);
        if req.range() != Some((0, 0)) {
            reply.delay = Duration::from_millis(3);
        }
        reply
    })
    .await;
    let root = tempfile::tempdir().unwrap();
    DownloadManager::default()
        .download(request(root.path(), &server, &bytes), |_| {})
        .await
        .unwrap();
    let max = server.max_active.load(Ordering::SeqCst);
    assert!(
        (2..=4).contains(&max),
        "expected 2–4 concurrent connections, got {max}"
    );
}

#[tokio::test]
async fn downloads_100_mib_with_bounded_ranges_and_validates_the_whole_file() {
    let bytes = Arc::new(vec![0xA5; 100 * 1024 * 1024]);
    let body = bytes.clone();
    let server = Server::new(move |req| Reply::file(req, &body)).await;
    let root = tempfile::tempdir().unwrap();
    let mut req = request(root.path(), &server, &bytes);
    req.options = DownloadOptions::default();
    let result = DownloadManager::default()
        .download(req, |_| {})
        .await
        .unwrap();
    assert_eq!(result.size, 100 * 1024 * 1024);
    assert_eq!(fs::metadata(result.path).await.unwrap().len(), result.size);
    let seen = server.requests.lock().unwrap();
    assert_eq!(seen.len(), 51);
    assert!(
        seen.iter()
            .filter_map(Request::range)
            .all(|(start, end)| end - start < 2 * 1024 * 1024)
    );
}
