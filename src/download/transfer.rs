use super::*;
use futures_util::{StreamExt, stream::FuturesUnordered};
use std::time::Instant;
use tokio::{fs::OpenOptions, sync::mpsc};

impl Transfer<'_> {
    pub(super) async fn ranged(
        &self,
        checkpoint: &Checkpoint,
        source: usize,
        progress: &mut (impl FnMut(DownloadProgress) + Send),
    ) -> Attempt<Vec<PathBuf>> {
        let count = checkpoint.total.div_ceil(checkpoint.chunk_size) as usize;
        let paths = (0..count)
            .map(|index| self.dir.join(format!("piece-{index}.part")))
            .collect::<Vec<_>>();
        let mut received = vec![0; count];
        let mut pending = Vec::new();
        for (index, path) in paths.iter().enumerate() {
            let size = match fs::metadata(path).await {
                Ok(meta) => meta.len(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
                Err(e) => return Err(io_failure(e)),
            };
            let expected = checkpoint
                .chunk_size
                .min(checkpoint.total - index as u64 * checkpoint.chunk_size);
            if size > expected {
                fs::remove_file(path).await.map_err(io_failure)?;
            } else {
                received[index] = size;
            }
            if received[index] != expected {
                pending.push(index);
            }
        }
        progress(DownloadProgress {
            downloaded_bytes: received.iter().sum(),
            total_bytes: Some(checkpoint.total),
            finished: false,
        });
        let cancel = self.request.cancel.child_token();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut workers = FuturesUnordered::new();
        let mut pending = pending.into_iter();
        let mut concurrency = self.request.options.max_connections.min(2);
        for index in pending.by_ref().take(concurrency) {
            workers.push(self.piece(
                index,
                &paths[index],
                checkpoint,
                source,
                tx.clone(),
                cancel.clone(),
            ));
        }
        let mut last_emit = Instant::now();
        let mut failure = None;
        while !workers.is_empty() {
            tokio::select! {
                event = rx.recv() => {
                    if let Some((index, bytes)) = event {
                        received[index] = bytes;
                        if last_emit.elapsed() >= Duration::from_millis(200) && failure.is_none() {
                            progress(DownloadProgress { downloaded_bytes: received.iter().sum(), total_bytes: Some(checkpoint.total), finished: false });
                            last_emit = Instant::now();
                        }
                    }
                }
                result = workers.next() => {
                    match result {
                        Some(Ok(index)) => {
                            received[index] = checkpoint.chunk_size.min(checkpoint.total - index as u64 * checkpoint.chunk_size);
                            if failure.is_none() {
                                // Ramp up only after a complete piece, never launch an
                                // unbounded number of requests for a large artifact.
                                concurrency = (concurrency + 1).min(self.request.options.max_connections);
                                while workers.len() < concurrency {
                                    let Some(index) = pending.next() else { break };
                                    workers.push(self.piece(index, &paths[index], checkpoint, source, tx.clone(), cancel.clone()));
                                }
                            }
                        }
                        Some(Err(error)) if failure.is_none() => {
                            failure = Some(error);
                            cancel.cancel();
                        }
                        _ => {}
                    }
                }
            }
        }
        // Drain workers after cancellation: Tokio file writes must finish before
        // a retry is allowed to reuse these paths.
        if let Some(error) = failure {
            return Err(error);
        }
        if self.request.cancel.is_cancelled() {
            return Err(Failure::Cancelled);
        }
        drop(workers);
        Ok(paths)
    }

    async fn piece(
        &self,
        index: usize,
        path: &Path,
        checkpoint: &Checkpoint,
        primary: usize,
        progress: mpsc::UnboundedSender<(usize, u64)>,
        cancel: CancellationToken,
    ) -> Attempt<usize> {
        let start = index as u64 * checkpoint.chunk_size;
        let end = start
            .saturating_add(checkpoint.chunk_size - 1)
            .min(checkpoint.total - 1);
        let expected = end - start + 1;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .await
            .map_err(io_failure)?;
        let mut written = file.metadata().await.map_err(io_failure)?.len();
        for attempt in 0..=self.request.options.retries {
            let source = if self.request.sha256.is_some() {
                (primary + attempt) % self.request.sources.len()
            } else {
                primary
            };
            let result: Attempt<()> = async {
                if written == expected {
                    return Ok(());
                }
                let validator = if source == primary {
                    checkpoint.etag.as_deref()
                } else {
                    None
                };
                let mut response = self
                    .send(source, Some((start + written, end)), validator, &cancel)
                    .await?;
                if response.status() == StatusCode::OK {
                    if validator.is_some()
                        && strong_etag(response.headers())
                            .is_some_and(|etag| Some(etag.as_str()) != validator)
                    {
                        return Err(Failure::Changed);
                    }
                    return Err(Failure::RangeIgnored);
                }
                if response.status() == StatusCode::RANGE_NOT_SATISFIABLE {
                    return Err(Failure::Changed);
                }
                check_status(&response)?;
                if response.status() != StatusCode::PARTIAL_CONTENT {
                    return Err(protocol("expected HTTP 206 for download part"));
                }
                let range = content_range(response.headers())
                    .ok_or_else(|| protocol("missing download Content-Range"))?;
                if range.2 != checkpoint.total {
                    return Err(Failure::Changed);
                }
                if range.0 != start + written || range.1 != end {
                    return Err(protocol("incorrect download Content-Range"));
                }
                if let Some(expected_etag) = validator {
                    match strong_etag(response.headers()) {
                        Some(actual) if actual != expected_etag => return Err(Failure::Changed),
                        None if self.request.sha256.is_none()
                            && !self.request.sources[source].immutable =>
                        {
                            return Err(Failure::RangeIgnored);
                        }
                        _ => {}
                    }
                }
                if response
                    .content_length()
                    .is_some_and(|len| len != expected - written)
                {
                    return Err(protocol("incorrect download part length"));
                }
                while let Some(bytes) = self.chunk(&mut response, &cancel).await? {
                    if bytes.len() as u64 > expected - written {
                        return Err(protocol("download part exceeded its range"));
                    }
                    file.write_all(&bytes).await.map_err(io_failure)?;
                    written += bytes.len() as u64;
                    let _ = progress.send((index, written));
                }
                if written != expected {
                    return Err(protocol("truncated download part"));
                }
                Ok(())
            }
            .await;
            file.flush().await.map_err(io_failure)?;
            match result {
                Ok(()) => {
                    file.sync_data().await.map_err(io_failure)?;
                    return Ok(index);
                }
                Err(error) => self.retry(&error, attempt, &cancel).await?,
            }
        }
        unreachable!("retry returns the final failure")
    }

    pub(super) async fn stream(
        &self,
        probe: &mut Probe,
        progress: &mut (impl FnMut(DownloadProgress) + Send),
    ) -> Attempt<PathBuf> {
        let path = self.dir.join("stream.part");
        for attempt in 0..=self.request.options.retries {
            let mut file = fs::File::create(&path).await.map_err(io_failure)?;
            let result: Attempt<()> = async {
                let mut response = match probe.full_response.take() {
                    Some(response) => response,
                    None => {
                        self.send(probe.source, None, None, &self.request.cancel)
                            .await?
                    }
                };
                check_status(&response)?;
                if response.status() != StatusCode::OK {
                    return Err(protocol("unexpected full download status"));
                }
                probe.total = response.content_length();
                probe.final_url = response.url().to_string();
                probe.content_type = response
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let mut written = 0;
                let mut last_emit = Instant::now();
                progress(DownloadProgress {
                    downloaded_bytes: 0,
                    total_bytes: probe.total,
                    finished: false,
                });
                while let Some(bytes) = self.chunk(&mut response, &self.request.cancel).await? {
                    if probe
                        .total
                        .is_some_and(|total| bytes.len() as u64 > total.saturating_sub(written))
                    {
                        return Err(protocol("full download exceeded its length"));
                    }
                    file.write_all(&bytes).await.map_err(io_failure)?;
                    written += bytes.len() as u64;
                    if last_emit.elapsed() >= Duration::from_millis(200) {
                        progress(DownloadProgress {
                            downloaded_bytes: written,
                            total_bytes: probe.total,
                            finished: false,
                        });
                        last_emit = Instant::now();
                    }
                }
                if probe.total.is_some_and(|total| total != written) {
                    return Err(protocol("truncated full download"));
                }
                probe.total = Some(written);
                Ok(())
            }
            .await;
            file.flush().await.map_err(io_failure)?;
            match result {
                Ok(()) => return Ok(path),
                Err(error) => self.retry(&error, attempt, &self.request.cancel).await?,
            }
        }
        unreachable!("retry returns the final failure")
    }
}
