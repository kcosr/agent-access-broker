use super::*;
use serde_json::json;

impl ManagedStore {
    /// Local, aggregate diagnostics for authenticated config status. A present
    /// view describes retained data only. It grants no request authority.
    pub fn local_storage_status(&self) -> Value {
        let cache = &self.binding.requests;
        // Never use with_request_view here. That acquires a permit, counts
        // misses and conceals expired views. Copy only scalars under the lock.
        let driver = self.driver();
        let (start, dirty_keys, max_age) = {
            let state = cache.state.read().expect("request snapshot");
            match state.view.as_ref() {
                Some(view) => (Some(view.age), Some(view.dirty_count()), view.max_age),
                None => (None, None, driver.request_snapshot_max_age()),
            }
        };
        let age = start.map(Elapsed::elapsed);
        let state = match age {
            None => "absent",
            Some(age) if age >= max_age => "expired",
            Some(_) => "present",
        };
        let pool = driver.data_pool_status();
        json!({
            "sampledAt": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            "requestSnapshot": {
                "state": state,
                "fullReadAgeMs": age.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
                "dirtyKeys": dirty_keys,
                "reloadFailed": cache.metrics.snapshot().reload_failed,
                "pollIntervalMs": driver.request_snapshot_poll_interval().as_millis(),
                "refreshIntervalMs": driver.request_snapshot_refresh_interval().as_millis(),
                "maxAgeMs": max_age.as_millis()
            },
            "dataPool": {
                "size": pool.size,
                "maxSize": pool.max_size,
                "available": pool.available,
                "waiting": pool.waiting
            }
        })
    }
}

#[cfg(test)]
#[tokio::test]
async fn sampling_cold_dirty_and_expired_views_leaves_lookup_counters_unchanged() {
    use crate::postgresql::test_support::ManagedFixture;

    tokio::time::pause();
    let old = Elapsed::now();
    tokio::time::advance(Span::from_secs(300)).await;
    tokio::time::resume();
    let store = ManagedFixture::new().await.store();
    let before = store.request_snapshot_metrics();
    assert_eq!(
        store.local_storage_status()["requestSnapshot"],
        json!({"state":"absent","fullReadAgeMs":null,"dirtyKeys":null,"reloadFailed":0,
            "pollIntervalMs":5000,"refreshIntervalMs":240000,"maxAgeMs":300000})
    );
    assert_eq!(before, store.request_snapshot_metrics());

    store.refresh_request_snapshot().await.unwrap();
    let cache = &store.binding.requests;
    let held = store.driver().begin(Class::Read).await.unwrap();
    let counters = cache.metrics.snapshot();
    let sample = store.local_storage_status();
    assert_eq!(sample["requestSnapshot"]["state"], "present");
    assert_eq!(sample["requestSnapshot"]["dirtyKeys"], 0);
    let pool = &sample["dataPool"];
    let slots = pool["size"].as_u64().unwrap();
    assert_eq!(pool["available"], slots - 1);
    assert_eq!(pool["waiting"], 0);
    held.rollback().await.unwrap();
    assert_eq!(store.local_storage_status()["dataPool"]["available"], slots);
    assert_eq!(cache.metrics.snapshot(), counters);

    {
        let mut state = cache.state.write().unwrap();
        let view = state.view.as_mut().unwrap();
        view.dirty_principals.insert("private-name".into());
        Arc::get_mut(&mut view.records).unwrap().age = old;
    }
    cache.metrics.reload_failed();
    let counters = cache.metrics.snapshot();
    let sample = store.local_storage_status();
    assert!(!sample.to_string().contains("private-name"));
    let view = &sample["requestSnapshot"];
    assert_eq!(view["state"], "expired");
    assert!(view["fullReadAgeMs"].as_u64().unwrap() >= 300_000);
    assert_eq!(view["dirtyKeys"], 1);
    assert_eq!(view["reloadFailed"], 1);
    assert_eq!(cache.metrics.snapshot(), counters);
}
