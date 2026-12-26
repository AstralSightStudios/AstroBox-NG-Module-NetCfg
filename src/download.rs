//! Bounded, resumable HTTP downloads. Only unfinished transfers are retained;
//! successful artifacts are delivered to a caller-owned, unique output path.

mod jobs;
#[cfg(test)]
mod tests;
mod transfer;

use anyhow::{Result, anyhow, bail};
pub use jobs::{Job, JobRegistry};
use reqwest::{
    Client, Response, StatusCode,
    header::{self, HeaderMap},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Mutex as AsyncMutex,
};
pub use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub struct DownloadSource {
    /// Disable automatic redirects/decompression (use download_client_builder).
    /// The engine follows redirects while stripping caller headers across origins.
    pub client: Client,
    pub url: String,
    /// Headers belong to this source only; never copy credentials to a mirror.
    pub headers: HeaderMap,
    /// The caller guarantees that this URL identifies immutable content (e.g. a commit).
    pub immutable: bool,
}

impl DownloadSource {
    pub fn new(client: Client, url: String) -> Self {
        Self {
            client,
            url,
            headers: HeaderMap::new(),
            immutable: false,
        }
    }

    fn fingerprint(&self) -> String {
        let mut entries = self
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_bytes()))
            .collect::<Vec<_>>();
        entries.sort_unstable();
        let mut hash = Sha256::new();
        hash.update(self.url.as_bytes());
        for (key, value) in entries {
            hash.update([0]);
            hash.update(key.as_bytes());
            hash.update([0]);
            hash.update(value);
        }
        hex_lower(&hash.finalize())
    }
}

#[derive(Clone)]
pub struct DownloadOptions {
    pub header_timeout: Duration,
    pub idle_timeout: Duration,
    pub retry_delay: Duration,
    pub max_retry_after: Duration,
    pub retries: usize,
    pub task_retry_budget: usize,
    pub chunk_size: u64,
    pub parallel_threshold: u64,
    pub max_connections: usize,
}

impl Default for DownloadOptions {
    fn default() -> Self {
        Self {
            header_timeout: Duration::from_secs(20),
            idle_timeout: Duration::from_secs(30),
            retry_delay: Duration::from_millis(500),
            max_retry_after: Duration::from_secs(60),
            retries: 3,
            task_retry_budget: 12,
            chunk_size: 2 * 1024 * 1024,
            parallel_threshold: 8 * 1024 * 1024,
            max_connections: 4,
        }
    }
}

pub struct DownloadRequest {
    /// Stable logical identity, not a task id. Never written verbatim to disk.
    pub identity: String,
    pub sources: Vec<DownloadSource>,
    pub resume_root: PathBuf,
    pub destination: PathBuf,
    pub sha256: Option<String>,
    pub cancel: CancellationToken,
    pub options: DownloadOptions,
}

#[derive(Debug, Clone)]
pub struct DownloadProgress {
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub finished: bool,
}

impl DownloadProgress {
    pub fn fraction(&self) -> f64 {
        if self.finished {
            return 1.0;
        }
        self.total_bytes
            .filter(|n| *n > 0)
            .map(|n| (self.downloaded_bytes as f64 / n as f64).min(0.999))
            .unwrap_or(0.0)
    }
}

#[derive(Debug)]
pub struct DownloadResult {
    pub path: PathBuf,
    pub size: u64,
    pub final_url: String,
    pub content_type: Option<String>,
}

#[derive(Default)]
pub struct DownloadManager {
    locks: Mutex<HashMap<PathBuf, Weak<AsyncMutex<()>>>>,
}

#[derive(Debug)]
enum Failure {
    Retry(anyhow::Error, Option<Duration>),
    Fatal(anyhow::Error),
    RangeIgnored,
    Changed,
    Cancelled,
}

impl Failure {
    fn into_error(self) -> anyhow::Error {
        match self {
            Self::Retry(e, _) | Self::Fatal(e) => e,
            Self::RangeIgnored => anyhow!("server ignored the byte range"),
            Self::Changed => anyhow!("download content changed; please retry"),
            Self::Cancelled => anyhow!("download_cancelled"),
        }
    }
}

type Attempt<T> = std::result::Result<T, Failure>;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Checkpoint {
    version: u8,
    total: u64,
    chunk_size: u64,
    etag: Option<String>,
    source: String,
}

struct Probe {
    source: usize,
    total: Option<u64>,
    etag: Option<String>,
    ranges: bool,
    final_url: String,
    content_type: Option<String>,
    full_response: Option<Response>,
}

struct Transfer<'a> {
    request: &'a DownloadRequest,
    dir: PathBuf,
    budget: AtomicUsize,
}

impl DownloadManager {
    pub async fn download(
        &self,
        mut request: DownloadRequest,
        mut progress: impl FnMut(DownloadProgress) + Send,
    ) -> Result<DownloadResult> {
        if request.sources.is_empty() {
            bail!("download has no sources");
        }
        if request.options.chunk_size == 0 || request.options.max_connections == 0 {
            bail!("invalid download options");
        }
        request.options.max_connections = request.options.max_connections.min(4);
        request.sha256 = request
            .sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        if let Some(hash) = &request.sha256 {
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("invalid expected SHA-256");
            }
        }
        let identity = digest(
            format!(
                "{}\0{}",
                request.identity,
                request.sha256.as_deref().unwrap_or("")
            )
            .as_bytes(),
        );
        let dir = request.resume_root.join(identity);
        let lock = {
            let mut locks = self.locks.lock().unwrap_or_else(|e| e.into_inner());
            locks.retain(|_, lock| lock.strong_count() > 0);
            let lock = locks
                .get(&dir)
                .and_then(Weak::upgrade)
                .unwrap_or_else(|| Arc::new(AsyncMutex::new(())));
            locks.insert(dir.clone(), Arc::downgrade(&lock));
            lock
        };
        let _guard = tokio::select! {
            biased;
            _ = request.cancel.cancelled() => bail!("download_cancelled"),
            guard = lock.lock() => guard,
        };
        if fs::try_exists(&request.destination).await? {
            bail!("download destination already exists");
        }
        let transfer = Transfer {
            dir,
            budget: AtomicUsize::new(request.options.task_retry_budget),
            request: &request,
        };
        let result = transfer.run(&mut progress).await;
        if matches!(&result, Err(Failure::Changed)) {
            transfer.discard().await.map_err(Failure::into_error)?;
        }
        result.map_err(Failure::into_error)
    }
}

impl Transfer<'_> {
    async fn run(
        &self,
        progress: &mut (impl FnMut(DownloadProgress) + Send),
    ) -> Attempt<DownloadResult> {
        let mut probe = self.probe().await?;
        let source = &self.request.sources[probe.source];
        let resumable = self.request.sha256.is_some() || probe.etag.is_some() || source.immutable;
        let mut parts = if probe.ranges && resumable {
            let total = probe
                .total
                .ok_or_else(|| Failure::Fatal(anyhow!("range response lacks total size")))?;
            let chunk_size = if total < self.request.options.parallel_threshold {
                total.max(1)
            } else {
                self.request.options.chunk_size.max(total.div_ceil(4096))
            };
            let checkpoint = Checkpoint {
                version: 1,
                total,
                chunk_size,
                etag: probe.etag.clone(),
                source: source.fingerprint(),
            };
            self.prepare(&checkpoint, source.immutable).await?;
            match self.ranged(&checkpoint, probe.source, progress).await {
                Ok(parts) => parts,
                Err(Failure::RangeIgnored) => {
                    self.discard().await?;
                    fs::create_dir_all(&self.dir).await.map_err(io_failure)?;
                    // Exactly one downgrade. Never append a 200 to a range part.
                    probe.ranges = false;
                    vec![self.stream(&mut probe, progress).await?]
                }
                Err(error) => return Err(error),
            }
        } else {
            self.discard().await?;
            fs::create_dir_all(&self.dir).await.map_err(io_failure)?;
            vec![self.stream(&mut probe, progress).await?]
        };
        let assembled = self.dir.join("assembled.tmp");
        let size = self.assemble(&mut parts, &assembled, probe.total).await?;
        if let Some(parent) = self.request.destination.parent() {
            fs::create_dir_all(parent).await.map_err(io_failure)?;
        }
        if self.request.cancel.is_cancelled() {
            return Err(Failure::Cancelled);
        }
        fs::rename(&assembled, &self.request.destination)
            .await
            .map_err(io_failure)?;
        // Deleting metadata first prevents a completed artifact becoming a cache
        // even if removal of an obsolete part fails afterwards.
        let metadata = self.dir.join("state.json");
        if fs::try_exists(&metadata).await.map_err(io_failure)? {
            fs::remove_file(&metadata).await.map_err(io_failure)?;
        }
        self.discard().await?;
        progress(DownloadProgress {
            downloaded_bytes: size,
            total_bytes: Some(size),
            finished: true,
        });
        Ok(DownloadResult {
            path: self.request.destination.clone(),
            size,
            final_url: probe.final_url,
            content_type: probe.content_type,
        })
    }

    async fn discard(&self) -> Attempt<()> {
        match fs::remove_dir_all(&self.dir).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_failure(e)),
        }
    }

    async fn prepare(&self, next: &Checkpoint, immutable: bool) -> Attempt<()> {
        let path = self.dir.join("state.json");
        let old = match fs::metadata(&path).await {
            Ok(meta) if meta.len() <= 16 * 1024 => fs::read(&path)
                .await
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Checkpoint>(&bytes).ok()),
            _ => None,
        };
        let reusable = old.as_ref().is_some_and(|old| {
            old.version == next.version
                && old.total == next.total
                && old.chunk_size == next.chunk_size
                && (self.request.sha256.is_some()
                    || (old.source == next.source
                        && (immutable || (next.etag.is_some() && old.etag == next.etag))))
        });
        if !reusable {
            self.discard().await?;
        }
        fs::create_dir_all(&self.dir).await.map_err(io_failure)?;
        let mut file = fs::File::create(self.dir.join("state.tmp"))
            .await
            .map_err(io_failure)?;
        let bytes = serde_json::to_vec(next).map_err(|e| Failure::Fatal(e.into()))?;
        file.write_all(&bytes).await.map_err(io_failure)?;
        file.sync_all().await.map_err(io_failure)?;
        drop(file);
        fs::rename(self.dir.join("state.tmp"), path)
            .await
            .map_err(io_failure)?;
        Ok(())
    }

    async fn probe(&self) -> Attempt<Probe> {
        let mut last = None;
        for attempt in 0..=self.request.options.retries {
            let index = attempt % self.request.sources.len();
            match self.probe_source(index).await {
                Ok(value) => return Ok(value),
                Err(error) => {
                    self.retry(&error, attempt, &self.request.cancel).await?;
                    last = Some(error);
                }
            }
        }
        Err(last.unwrap_or(Failure::Cancelled))
    }

    async fn probe_source(&self, index: usize) -> Attempt<Probe> {
        let mut response = self
            .send(index, Some((0, 0)), None, &self.request.cancel)
            .await?;
        let status = response.status();
        let etag = strong_etag(response.headers());
        let final_url = response.url().to_string();
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        if status == StatusCode::PARTIAL_CONTENT {
            let (start, end, total) = content_range(response.headers())
                .ok_or_else(|| protocol("invalid range probe response"))?;
            if start != 0 || end != 0 || total == 0 {
                return Err(protocol("invalid range probe offsets"));
            }
            let mut read = 0;
            while let Some(bytes) = self.chunk(&mut response, &self.request.cancel).await? {
                read += bytes.len();
                if read > 1 {
                    return Err(protocol("oversized range probe response"));
                }
            }
            if read != 1 {
                return Err(protocol("truncated range probe response"));
            }
            Ok(Probe {
                source: index,
                total: Some(total),
                etag,
                ranges: true,
                final_url,
                content_type,
                full_response: None,
            })
        } else if status == StatusCode::RANGE_NOT_SATISFIABLE
            && response
                .headers()
                .get(header::CONTENT_RANGE)
                .is_some_and(|v| v == "bytes */0")
        {
            Ok(Probe {
                source: index,
                total: Some(0),
                etag,
                ranges: false,
                final_url,
                content_type,
                full_response: None,
            })
        } else {
            check_status(&response)?;
            if status != StatusCode::OK {
                return Err(protocol("unexpected download response status"));
            }
            let total = response.content_length();
            Ok(Probe {
                source: index,
                total,
                etag,
                ranges: false,
                final_url,
                content_type,
                full_response: Some(response),
            })
        }
    }

    async fn send(
        &self,
        source: usize,
        range: Option<(u64, u64)>,
        etag: Option<&str>,
        cancel: &CancellationToken,
    ) -> Attempt<Response> {
        send_request(
            &self.request.sources[source],
            reqwest::Method::GET,
            range,
            etag,
            self.request.options.header_timeout,
            cancel,
        )
        .await
    }

    async fn chunk(
        &self,
        response: &mut Response,
        cancel: &CancellationToken,
    ) -> Attempt<Option<bytes::Bytes>> {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(Failure::Cancelled),
            chunk = tokio::time::timeout(self.request.options.idle_timeout, async {
                loop {
                    let chunk = response.chunk().await.map_err(|e| Failure::Retry(e.without_url().into(), None))?;
                    if chunk.as_ref().is_none_or(|bytes| !bytes.is_empty()) { return Ok(chunk); }
                }
            }) => chunk.map_err(|_| protocol("download stalled (no data received)"))?,
        }
    }

    async fn retry(
        &self,
        error: &Failure,
        attempt: usize,
        cancel: &CancellationToken,
    ) -> Attempt<()> {
        let Failure::Retry(_, retry_after) = error else {
            return Err(clone_failure(error));
        };
        if attempt >= self.request.options.retries
            || self
                .budget
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                .is_err()
        {
            return Err(clone_failure(error));
        }
        let base = self
            .request
            .options
            .retry_delay
            .saturating_mul(1 << attempt.min(8));
        let jitter = Duration::from_millis(rand::random_range(0..=250));
        let delay = retry_after.unwrap_or(base + jitter);
        if delay > self.request.options.max_retry_after {
            return Err(clone_failure(error));
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(Failure::Cancelled),
            _ = tokio::time::sleep(delay) => Ok(()),
        }
    }

    async fn assemble(
        &self,
        parts: &mut [PathBuf],
        output: &Path,
        total: Option<u64>,
    ) -> Attempt<u64> {
        let mut out = fs::File::create(output).await.map_err(io_failure)?;
        let mut hash = Sha256::new();
        let mut buffer = vec![0u8; 64 * 1024];
        let mut size = 0u64;
        for path in parts {
            let mut input = fs::File::open(&*path).await.map_err(io_failure)?;
            loop {
                if self.request.cancel.is_cancelled() {
                    return Err(Failure::Cancelled);
                }
                let count = input.read(&mut buffer).await.map_err(io_failure)?;
                if count == 0 {
                    break;
                }
                size += count as u64;
                hash.update(&buffer[..count]);
                out.write_all(&buffer[..count]).await.map_err(io_failure)?;
            }
            drop(input);
            // Keep peak disk usage near one copy of the artifact. If assembly is
            // interrupted, the missing piece is simply downloaded again.
            fs::remove_file(&*path).await.map_err(io_failure)?;
        }
        if total.is_some_and(|expected| expected != size) {
            return Err(protocol("download length mismatch"));
        }
        if self
            .request
            .sha256
            .as_ref()
            .is_some_and(|expected| *expected != hex_lower(&hash.finalize()))
        {
            drop(out);
            self.discard().await?;
            return Err(Failure::Fatal(anyhow!("download SHA-256 mismatch")));
        }
        out.sync_all().await.map_err(io_failure)?;
        Ok(size)
    }
}

async fn send_request(
    source: &DownloadSource,
    method: reqwest::Method,
    range: Option<(u64, u64)>,
    etag: Option<&str>,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Attempt<Response> {
    let send = async {
        let mut url = reqwest::Url::parse(&source.url)
            .map_err(|_| Failure::Fatal(anyhow!("invalid download URL")))?;
        let mut headers = source.headers.clone();
        for name in [
            header::RANGE,
            header::IF_RANGE,
            header::IF_NONE_MATCH,
            header::IF_MODIFIED_SINCE,
        ] {
            headers.remove(name);
        }
        for hop in 0..=5 {
            if !matches!(url.scheme(), "https" | "http") {
                return Err(Failure::Fatal(anyhow!("download requires HTTP(S)")));
            }
            let mut request = source
                .client
                .request(method.clone(), url.clone())
                .headers(headers.clone())
                .header(header::ACCEPT_ENCODING, "identity");
            if let Some((start, end)) = range {
                request = request.header(header::RANGE, format!("bytes={start}-{end}"));
            }
            if let Some(etag) = etag {
                request = request.header(header::IF_RANGE, etag);
            }
            let response = request
                .send()
                .await
                .map_err(|e| Failure::Retry(e.without_url().into(), None))?;
            if response.status().is_redirection() && response.status() != StatusCode::NOT_MODIFIED {
                if hop == 5 {
                    return Err(Failure::Fatal(anyhow!("too many download redirects")));
                }
                let location = response
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| protocol("download redirect lacks Location"))?;
                let next = url
                    .join(location)
                    .map_err(|_| protocol("invalid download redirect"))?;
                if url.scheme() == "https" && next.scheme() != "https" {
                    return Err(Failure::Fatal(anyhow!("insecure download redirect")));
                }
                if url.origin() != next.origin() {
                    // Includes nonstandard authentication headers, unlike the
                    // HTTP client's built-in sensitive-header list.
                    headers.clear();
                }
                url = next;
                continue;
            }
            if response
                .headers()
                .get(header::CONTENT_ENCODING)
                .is_some_and(|v| v != "identity")
            {
                return Err(Failure::Fatal(anyhow!(
                    "server did not honor identity content encoding"
                )));
            }
            return Ok(response);
        }
        unreachable!()
    };
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(Failure::Cancelled),
        response = tokio::time::timeout(timeout, send) => response.map_err(|_| protocol("download response header timeout"))?,
    }
}

fn clone_failure(error: &Failure) -> Failure {
    match error {
        Failure::Retry(e, delay) => Failure::Retry(anyhow!("{e:#}"), *delay),
        Failure::Fatal(e) => Failure::Fatal(anyhow!("{e:#}")),
        Failure::RangeIgnored => Failure::RangeIgnored,
        Failure::Changed => Failure::Changed,
        Failure::Cancelled => Failure::Cancelled,
    }
}

fn check_status(response: &Response) -> Attempt<()> {
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    let error = anyhow!("download returned HTTP {status}");
    if status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::REQUEST_TIMEOUT
        || status.is_server_error()
    {
        let retry_after = response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| {
                v.parse::<u64>().ok().map(Duration::from_secs).or_else(|| {
                    httpdate::parse_http_date(v)
                        .ok()
                        .map(|date| date.duration_since(SystemTime::now()).unwrap_or_default())
                })
            });
        Err(Failure::Retry(error, retry_after))
    } else {
        Err(Failure::Fatal(error))
    }
}

fn content_range(headers: &HeaderMap) -> Option<(u64, u64, u64)> {
    let value = headers
        .get(header::CONTENT_RANGE)?
        .to_str()
        .ok()?
        .strip_prefix("bytes ")?;
    let (range, total) = value.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    let (start, end, total) = (start.parse().ok()?, end.parse().ok()?, total.parse().ok()?);
    (start <= end && end < total).then_some((start, end, total))
}

fn strong_etag(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::ETAG)?.to_str().ok()?;
    (value.starts_with('"') && value.ends_with('"')).then(|| value.to_owned())
}

fn protocol(message: &str) -> Failure {
    Failure::Retry(anyhow!("{message}"), None)
}
fn io_failure(error: std::io::Error) -> Failure {
    Failure::Fatal(anyhow!(error).context("download file I/O failed"))
}
pub fn digest(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// A new output for every invocation; completed files are never looked up/reused.
pub fn unique_path(root: &Path, name: &str) -> PathBuf {
    let name = name
        .chars()
        .map(|c| {
            if c.is_control() || "/\\:*?\"<>|".contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect::<String>();
    let name = name.trim().trim_matches('.');
    let name = if name.is_empty() {
        "download.bin"
    } else {
        name
    };
    root.join(format!("{:016x}-{name}", rand::random::<u64>()))
}

/// HEAD when supported; otherwise obtain just the range headers, never a full GET body.
pub async fn probe_size(source: &DownloadSource) -> Result<Option<u64>> {
    let cancel = CancellationToken::new();
    let response = send_request(
        source,
        reqwest::Method::HEAD,
        None,
        None,
        Duration::from_secs(10),
        &cancel,
    )
    .await;
    if let Ok(response) = response {
        if response.status().is_success() {
            if let Some(size) = response
                .headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse().ok())
            {
                return Ok(Some(size));
            }
        }
    }
    let response = send_request(
        source,
        reqwest::Method::GET,
        Some((0, 0)),
        None,
        Duration::from_secs(10),
        &cancel,
    )
    .await
    .map_err(Failure::into_error)?;
    if response.status() == StatusCode::PARTIAL_CONTENT {
        return Ok(content_range(response.headers()).map(|(_, _, total)| total));
    }
    if response.status() == StatusCode::RANGE_NOT_SATISFIABLE
        && response
            .headers()
            .get(header::CONTENT_RANGE)
            .is_some_and(|v| v == "bytes */0")
    {
        return Ok(Some(0));
    }
    let response = response.error_for_status()?;
    Ok(response.content_length())
}
