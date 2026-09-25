use super::CancellationToken;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

type Key = (String, String);

#[derive(Default)]
struct Registry {
    active: HashMap<Key, CancellationToken>,
    cancelled_before_start: HashMap<Key, Instant>,
}

/// Maps caller-chosen request ids to cancellation tokens. Ids are scoped
/// (e.g. by window) so one caller cannot cancel another caller's download.
#[derive(Default)]
pub struct JobRegistry {
    registry: Arc<Mutex<Registry>>,
}

/// Unregisters its request id when dropped.
pub struct Job {
    registry: Arc<Mutex<Registry>>,
    key: Option<Key>,
    pub cancel: CancellationToken,
}

impl Drop for Job {
    fn drop(&mut self) {
        if let Some(key) = &self.key {
            self.registry
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .active
                .remove(key);
        }
    }
}

impl JobRegistry {
    pub fn begin(&self, scope: &str, request_id: Option<&str>) -> Result<Job, String> {
        let key = request_id
            .map(|id| validate_id(id).map(|()| (scope.to_string(), id.to_string())))
            .transpose()?;
        let cancel = CancellationToken::new();
        if let Some(key) = &key {
            let mut registry = self.registry.lock().unwrap_or_else(|e| e.into_inner());
            prune(&mut registry);
            if registry.active.contains_key(key) {
                return Err("download request id already active".into());
            }
            if registry.cancelled_before_start.remove(key).is_some() {
                cancel.cancel();
            }
            registry.active.insert(key.clone(), cancel.clone());
        }
        Ok(Job {
            registry: self.registry.clone(),
            key,
            cancel,
        })
    }

    pub fn cancel(&self, scope: &str, request_id: &str) -> Result<(), String> {
        validate_id(request_id)?;
        let key = (scope.to_string(), request_id.to_string());
        let mut registry = self.registry.lock().unwrap_or_else(|e| e.into_inner());
        prune(&mut registry);
        if let Some(cancel) = registry.active.get(&key) {
            cancel.cancel();
        } else {
            // IPC delivery can overtake a download that has not registered yet.
            // Bounded tombstones, pruned on use: no resident timer or task.
            if registry.cancelled_before_start.len() >= 256 {
                if let Some(oldest) = registry
                    .cancelled_before_start
                    .iter()
                    .min_by_key(|(_, time)| *time)
                    .map(|(key, _)| key.clone())
                {
                    registry.cancelled_before_start.remove(&oldest);
                }
            }
            registry.cancelled_before_start.insert(key, Instant::now());
        }
        Ok(())
    }
}

fn validate_id(id: &str) -> Result<(), String> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Err("invalid download request id".into())
    } else {
        Ok(())
    }
}

fn prune(registry: &mut Registry) {
    registry
        .cancelled_before_start
        .retain(|_, time| time.elapsed() < Duration::from_secs(60));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancellation_before_registration_is_not_lost() {
        let jobs = JobRegistry::default();
        jobs.cancel("main", "request").unwrap();
        let job = jobs.begin("main", Some("request")).unwrap();
        assert!(job.cancel.is_cancelled());
        drop(job);
        assert!(jobs.registry.lock().unwrap().active.is_empty());
        assert!(
            !jobs
                .begin("main", Some("request"))
                .unwrap()
                .cancel
                .is_cancelled()
        );
    }

    #[test]
    fn cancellation_is_scoped_and_duplicate_ids_are_rejected() {
        let jobs = JobRegistry::default();
        let job = jobs.begin("main", Some("request")).unwrap();
        jobs.cancel("plugin", "request").unwrap();
        assert!(!job.cancel.is_cancelled());
        assert!(jobs.begin("main", Some("request")).is_err());
        jobs.cancel("main", "request").unwrap();
        assert!(job.cancel.is_cancelled());
    }

    #[test]
    fn rejects_malformed_ids_and_bounds_tombstones() {
        let jobs = JobRegistry::default();
        assert!(jobs.cancel("main", "../x").is_err());
        assert!(jobs.begin("main", Some("")).is_err());
        for i in 0..300 {
            jobs.cancel("main", &format!("id-{i}")).unwrap();
        }
        assert!(jobs.registry.lock().unwrap().cancelled_before_start.len() <= 256);
    }

    #[test]
    fn anonymous_jobs_are_not_registered() {
        let jobs = JobRegistry::default();
        let job = jobs.begin("main", None).unwrap();
        assert!(!job.cancel.is_cancelled());
        assert!(jobs.registry.lock().unwrap().active.is_empty());
    }
}
