//! Secondary storage & RRD probe resilience: bounded concurrency, per-probe timeout,
//! per-target circuit breaker with half-open single-probe recovery, and quiet `403` handling.
//!
//! Scope boundary (`docs/09` §4.4):
//! Applies strictly to secondary background/optional read probes (storage status/content/audit
//! and RRD telemetry). NEVER wraps primary `/cluster/resources`, `/cluster/status`,
//! `/cluster/tasks`, authentication, or user-initiated mutations.

use crate::error::{AppError, sanitize_json_value};
use axum::http::StatusCode;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::Instant;

/// Maximum duration allowed for a single secondary storage or RRD probe.
pub const SECONDARY_PROBE_TIMEOUT: Duration = Duration::from_secs(4);

/// Maximum concurrent in-flight secondary probes per cluster (protects Proxmox's 3-worker pool).
pub const SECONDARY_PROBE_MAX_CONCURRENCY: usize = 2;

/// Cooldown period before a failed/timed-out secondary probe target enters Half-Open recovery.
pub const SECONDARY_PROBE_COOLDOWN: Duration = Duration::from_secs(45);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerPhase {
    Closed,
    Open { opened_at: Instant },
    HalfOpen { in_flight: bool },
}

#[derive(Debug, Clone)]
struct TargetBreakerEntry {
    phase: BreakerPhase,
    cached_value: Option<serde_json::Value>,
}

impl Default for TargetBreakerEntry {
    fn default() -> Self {
        Self {
            phase: BreakerPhase::Closed,
            cached_value: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum SecondaryProbeOutcome<T> {
    /// Upstream responded `2xx`; last-known value cached and circuit closed.
    Fresh(T),
    /// Circuit is Open (`elapsed < cooldown`) or a Half-Open trial is already in flight;
    /// upstream was NOT called.
    CircuitOpen { cached: Option<T> },
    /// Probe timed out (`> 4s`), hit a transport error, or received HTTP `5xx`;
    /// circuit transitioned to Open for `SECONDARY_PROBE_COOLDOWN`.
    Degraded { cached: Option<T> },
    /// Upstream returned HTTP `403 Forbidden` (e.g. `PVEAuditor` / read-only token);
    /// logged quietly at `tracing::debug!` only and circuit was NOT tripped.
    PermissionLimited { cached: Option<T> },
}

impl<T> SecondaryProbeOutcome<T> {
    pub fn is_permission_limited(&self) -> bool {
        matches!(self, Self::PermissionLimited { .. })
    }

    pub fn is_degraded(&self) -> bool {
        matches!(self, Self::CircuitOpen { .. } | Self::Degraded { .. })
    }

    pub fn is_circuit_open(&self) -> bool {
        matches!(self, Self::CircuitOpen { .. })
    }

    pub fn into_data_or(self, default: T) -> T {
        match self {
            Self::Fresh(v) => v,
            Self::CircuitOpen { cached }
            | Self::Degraded { cached }
            | Self::PermissionLimited { cached } => cached.unwrap_or(default),
        }
    }
}

/// Drop guard that ensures a cancelled Half-Open trial probe does not leave `in_flight = true`
/// wedged forever; if dropped before completion, it safely re-opens the breaker.
struct HalfOpenTrialGuard<'a> {
    targets: &'a StdMutex<HashMap<String, TargetBreakerEntry>>,
    key: String,
    armed: bool,
}

impl<'a> HalfOpenTrialGuard<'a> {
    fn new(
        targets: &'a StdMutex<HashMap<String, TargetBreakerEntry>>,
        key: String,
        armed: bool,
    ) -> Self {
        Self {
            targets,
            key,
            armed,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for HalfOpenTrialGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut guard) = self.targets.lock()
            && let Some(entry) = guard.get_mut(&self.key)
            && matches!(entry.phase, BreakerPhase::HalfOpen { in_flight: true })
        {
            entry.phase = BreakerPhase::Open {
                opened_at: Instant::now(),
            };
        }
    }
}

/// Per-cluster secondary probe gate enforcing `Semaphore(2)`, `4s` per-probe timeout,
/// `45s` per-target circuit breaker with single-probe Half-Open recovery, and quiet `403`.
pub struct SecondaryProbeGate {
    semaphore: Arc<Semaphore>,
    timeout: Duration,
    cooldown: Duration,
    targets: StdMutex<HashMap<String, TargetBreakerEntry>>,
}

impl Default for SecondaryProbeGate {
    fn default() -> Self {
        Self::new()
    }
}

impl SecondaryProbeGate {
    pub fn new() -> Self {
        Self::with_limits(
            SECONDARY_PROBE_TIMEOUT,
            SECONDARY_PROBE_MAX_CONCURRENCY,
            SECONDARY_PROBE_COOLDOWN,
        )
    }

    pub fn with_limits(timeout: Duration, max_concurrency: usize, cooldown: Duration) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(max_concurrency.max(1))),
            timeout,
            cooldown,
            targets: StdMutex::new(HashMap::new()),
        }
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn cooldown(&self) -> Duration {
        self.cooldown
    }

    pub fn target_phase(&self, target_key: &str) -> BreakerPhase {
        let guard = self.targets.lock().expect("probe targets mutex poisoned");
        guard
            .get(target_key)
            .map(|e| e.phase)
            .unwrap_or(BreakerPhase::Closed)
    }

    /// Executes an optional secondary probe under concurrency, timeout, and circuit-breaker
    /// protection for `target_key`.
    pub async fn run_json<T, F, Fut>(
        &self,
        target_key: &str,
        probe_fn: F,
    ) -> Result<SecondaryProbeOutcome<T>, AppError>
    where
        T: Serialize + DeserializeOwned,
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, AppError>>,
    {
        let now = Instant::now();
        let is_half_open_trial = {
            let mut guard = self.targets.lock().expect("probe targets mutex poisoned");
            let entry = guard.entry(target_key.to_string()).or_default();
            match entry.phase {
                BreakerPhase::Closed => false,
                BreakerPhase::Open { opened_at } => {
                    if now.saturating_duration_since(opened_at) < self.cooldown {
                        let cached = decode_cached::<T>(entry.cached_value.as_ref());
                        return Ok(SecondaryProbeOutcome::CircuitOpen { cached });
                    }
                    entry.phase = BreakerPhase::HalfOpen { in_flight: true };
                    true
                }
                BreakerPhase::HalfOpen { in_flight: true } => {
                    let cached = decode_cached::<T>(entry.cached_value.as_ref());
                    return Ok(SecondaryProbeOutcome::CircuitOpen { cached });
                }
                BreakerPhase::HalfOpen { in_flight: false } => {
                    entry.phase = BreakerPhase::HalfOpen { in_flight: true };
                    true
                }
            }
        };

        let mut trial_guard =
            HalfOpenTrialGuard::new(&self.targets, target_key.to_string(), is_half_open_trial);

        let _permit = self
            .semaphore
            .acquire()
            .await
            .map_err(|_| AppError::Internal("secondary probe semaphore closed".to_string()))?;

        // Re-check after waiting for semaphore permit in case a sibling caller opened the breaker
        if !is_half_open_trial {
            let now_after_wait = Instant::now();
            let guard = self.targets.lock().expect("probe targets mutex poisoned");
            if let Some(entry) = guard.get(target_key)
                && let BreakerPhase::Open { opened_at } = entry.phase
                && now_after_wait.saturating_duration_since(opened_at) < self.cooldown
            {
                let cached = decode_cached::<T>(entry.cached_value.as_ref());
                return Ok(SecondaryProbeOutcome::CircuitOpen { cached });
            }
        }

        let timed_res = tokio::time::timeout(self.timeout, probe_fn()).await;
        trial_guard.disarm();

        match timed_res {
            Ok(Ok(val)) => {
                let serialized = serde_json::to_value(&val).ok().map(sanitize_json_value);
                let mut guard = self.targets.lock().expect("probe targets mutex poisoned");
                let entry = guard.entry(target_key.to_string()).or_default();
                entry.phase = BreakerPhase::Closed;
                if serialized.is_some() {
                    entry.cached_value = serialized;
                }
                Ok(SecondaryProbeOutcome::Fresh(val))
            }
            Ok(Err(AppError::UpstreamStatus { status, .. })) if status == StatusCode::FORBIDDEN => {
                let cached = {
                    let mut guard = self.targets.lock().expect("probe targets mutex poisoned");
                    let entry = guard.entry(target_key.to_string()).or_default();
                    // 403 Forbidden is a valid RBAC response (e.g. PVEAuditor) — NEVER trip breaker
                    entry.phase = BreakerPhase::Closed;
                    decode_cached::<T>(entry.cached_value.as_ref())
                };
                tracing::debug!(
                    target_key = %target_key,
                    "secondary probe returned HTTP 403 Forbidden (permission-limited; circuit remains closed)"
                );
                Ok(SecondaryProbeOutcome::PermissionLimited { cached })
            }
            Err(_) => {
                let cached = self.open_target(target_key);
                tracing::debug!(
                    target_key = %target_key,
                    timeout_ms = self.timeout.as_millis() as u64,
                    "secondary probe timed out; opened circuit breaker"
                );
                Ok(SecondaryProbeOutcome::Degraded { cached })
            }
            Ok(Err(AppError::UpstreamUnreachable(msg))) => {
                let cached = self.open_target(target_key);
                tracing::debug!(
                    target_key = %target_key,
                    error = %msg,
                    "secondary probe transport failure; opened circuit breaker"
                );
                Ok(SecondaryProbeOutcome::Degraded { cached })
            }
            Ok(Err(AppError::UpstreamStatus {
                status, message, ..
            })) if status.is_server_error() => {
                let cached = self.open_target(target_key);
                tracing::debug!(
                    target_key = %target_key,
                    status = status.as_u16(),
                    error = %message,
                    "secondary probe returned HTTP 5xx; opened circuit breaker"
                );
                Ok(SecondaryProbeOutcome::Degraded { cached })
            }
            Ok(Err(other_err)) => {
                if is_half_open_trial {
                    let mut guard = self.targets.lock().expect("probe targets mutex poisoned");
                    if let Some(entry) = guard.get_mut(target_key) {
                        entry.phase = BreakerPhase::Closed;
                    }
                }
                Err(other_err)
            }
        }
    }

    fn open_target<T: DeserializeOwned>(&self, target_key: &str) -> Option<T> {
        let mut guard = self.targets.lock().expect("probe targets mutex poisoned");
        let entry = guard.entry(target_key.to_string()).or_default();
        entry.phase = BreakerPhase::Open {
            opened_at: Instant::now(),
        };
        decode_cached::<T>(entry.cached_value.as_ref())
    }
}

fn decode_cached<T: DeserializeOwned>(val: Option<&serde_json::Value>) -> Option<T> {
    val.and_then(|v| serde_json::from_value::<T>(v.clone()).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pve::client::{PveClient, PveClientOptions, UpstreamAuth};
    use axum::Router;
    use axum::extract::State as AxumState;
    use axum::routing::get;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;
    use tracing::Level;
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::{Context, SubscriberExt};
    use url::Url;

    #[derive(Clone)]
    struct FakeProbeUpstreamState {
        hits: Arc<AtomicUsize>,
        in_flight: Arc<AtomicUsize>,
        max_in_flight: Arc<AtomicUsize>,
        delay_ms: Arc<AtomicUsize>,
        status_code: Arc<AtomicUsize>,
        payload_seq: Arc<AtomicUsize>,
    }

    impl FakeProbeUpstreamState {
        fn new(status: u16, delay_ms: usize) -> Self {
            Self {
                hits: Arc::new(AtomicUsize::new(0)),
                in_flight: Arc::new(AtomicUsize::new(0)),
                max_in_flight: Arc::new(AtomicUsize::new(0)),
                delay_ms: Arc::new(AtomicUsize::new(delay_ms)),
                status_code: Arc::new(AtomicUsize::new(status as usize)),
                payload_seq: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    async fn fake_probe_handler(
        AxumState(st): AxumState<FakeProbeUpstreamState>,
    ) -> (StatusCode, axum::Json<serde_json::Value>) {
        st.hits.fetch_add(1, Ordering::SeqCst);
        let cur = st.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        st.max_in_flight.fetch_max(cur, Ordering::SeqCst);

        let d = st.delay_ms.load(Ordering::SeqCst);
        if d > 0 {
            tokio::time::sleep(Duration::from_millis(d as u64)).await;
        }

        st.in_flight.fetch_sub(1, Ordering::SeqCst);
        let code = StatusCode::from_u16(st.status_code.load(Ordering::SeqCst) as u16)
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        if code.is_success() {
            let seq = st.payload_seq.fetch_add(1, Ordering::SeqCst) + 1;
            (
                code,
                axum::Json(serde_json::json!({ "data": [{ "seq": seq }] })),
            )
        } else {
            (
                code,
                axum::Json(
                    serde_json::json!({ "message": format!("fake upstream error {}", code.as_u16()) }),
                ),
            )
        }
    }

    async fn spawn_fake_upstream(st: FakeProbeUpstreamState) -> (Url, tokio::task::JoinHandle<()>) {
        let app = Router::new()
            .route("/api2/json/nodes/pve-01/rrddata", get(fake_probe_handler))
            .route(
                "/api2/json/nodes/pve-01/storage/nfs-slow/content",
                get(fake_probe_handler),
            )
            .with_state(st);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (Url::parse(&format!("http://{addr}")).unwrap(), handle)
    }

    #[test]
    fn secondary_probe_constants_match_spec() {
        assert_eq!(SECONDARY_PROBE_TIMEOUT, Duration::from_secs(4));
        assert_eq!(SECONDARY_PROBE_MAX_CONCURRENCY, 2);
        assert_eq!(SECONDARY_PROBE_COOLDOWN, Duration::from_secs(45));
    }

    #[tokio::test]
    async fn burst_secondary_probes_cap_concurrency_at_two() {
        let st = FakeProbeUpstreamState::new(200, 120);
        let (base_url, server) = spawn_fake_upstream(st.clone()).await;
        let client = Arc::new(
            PveClient::new(PveClientOptions {
                urls: vec![base_url],
                insecure: true,
                use_system_proxy: false,
                ..Default::default()
            })
            .unwrap(),
        );

        let mut joins = Vec::new();
        for i in 0..8usize {
            let c = Arc::clone(&client);
            joins.push(tokio::spawn(async move {
                let key = format!("rrd:burst:{i}");
                c.probe_secondary_json::<Vec<serde_json::Value>>(
                    &key,
                    "/api2/json/nodes/pve-01/rrddata",
                    &UpstreamAuth::None,
                )
                .await
                .unwrap()
            }));
        }
        for j in joins {
            let out = j.await.unwrap();
            assert!(matches!(out, SecondaryProbeOutcome::Fresh(_)));
        }

        assert_eq!(st.hits.load(Ordering::SeqCst), 8);
        assert!(
            st.max_in_flight.load(Ordering::SeqCst) <= SECONDARY_PROBE_MAX_CONCURRENCY,
            "concurrency high-water mark {} exceeded cap {}",
            st.max_in_flight.load(Ordering::SeqCst),
            SECONDARY_PROBE_MAX_CONCURRENCY
        );
        assert_eq!(
            st.max_in_flight.load(Ordering::SeqCst),
            SECONDARY_PROBE_MAX_CONCURRENCY
        );
        server.abort();
    }

    #[tokio::test]
    async fn real_four_second_timeout_opens_breaker_and_skips_upstream_on_cooldown() {
        let st = FakeProbeUpstreamState::new(200, 10_000);
        let (base_url, server) = spawn_fake_upstream(st.clone()).await;
        let client = PveClient::new(PveClientOptions {
            urls: vec![base_url],
            insecure: true,
            use_system_proxy: false,
            ..Default::default()
        })
        .unwrap();

        let started = std::time::Instant::now();
        let outcome = client
            .probe_secondary_json::<Vec<serde_json::Value>>(
                "storage:pve-01:nfs-slow:content",
                "/api2/json/nodes/pve-01/storage/nfs-slow/content",
                &UpstreamAuth::None,
            )
            .await
            .unwrap();
        let elapsed = started.elapsed();

        assert!(matches!(
            outcome,
            SecondaryProbeOutcome::Degraded { cached: None }
        ));
        assert!(
            elapsed >= Duration::from_millis(3800) && elapsed < Duration::from_millis(5500),
            "expected ~4s timeout, got {elapsed:?}"
        );
        assert_eq!(st.hits.load(Ordering::SeqCst), 1);
        assert!(matches!(
            client
                .secondary_probes()
                .target_phase("storage:pve-01:nfs-slow:content"),
            BreakerPhase::Open { .. }
        ));

        // Follow-up calls during 45s cooldown must short-circuit with zero upstream hits
        let short_start = std::time::Instant::now();
        for _ in 0..5 {
            let open_out = client
                .probe_secondary_json::<Vec<serde_json::Value>>(
                    "storage:pve-01:nfs-slow:content",
                    "/api2/json/nodes/pve-01/storage/nfs-slow/content",
                    &UpstreamAuth::None,
                )
                .await
                .unwrap();
            assert!(matches!(
                open_out,
                SecondaryProbeOutcome::CircuitOpen { cached: None }
            ));
        }
        assert!(short_start.elapsed() < Duration::from_millis(200));
        assert_eq!(
            st.hits.load(Ordering::SeqCst),
            1,
            "open circuit must not hit upstream during cooldown"
        );
        server.abort();
    }

    #[tokio::test]
    async fn open_cooldown_serves_cached_and_half_open_allows_single_probe_recovery_and_reopen() {
        // Production default enforces exact 45s cooldown; use a 220ms cooldown here to exercise
        // the real wall-clock Instant Open -> Half-Open -> Closed / Re-Open transitions cleanly.
        assert_eq!(SecondaryProbeGate::new().cooldown, SECONDARY_PROBE_COOLDOWN);
        let test_cooldown = Duration::from_millis(220);
        let gate = Arc::new(SecondaryProbeGate::with_limits(
            SECONDARY_PROBE_TIMEOUT,
            SECONDARY_PROBE_MAX_CONCURRENCY,
            test_cooldown,
        ));
        let target = "storage:pve-01:pbs-backup:content";

        // 1. Initial success populates cache and stays Closed
        let ok1 = gate
            .run_json::<Vec<serde_json::Value>, _, _>(target, || async {
                Ok(vec![
                    serde_json::json!({"volid": "pbs-backup:backup/vm/100"}),
                ])
            })
            .await
            .unwrap();
        assert!(matches!(ok1, SecondaryProbeOutcome::Fresh(_)));
        assert_eq!(gate.target_phase(target), BreakerPhase::Closed);

        // 2. HTTP 500 failure opens the breaker and returns last cached value
        let fail_out = gate
            .run_json::<Vec<serde_json::Value>, _, _>(target, || async {
                Err(AppError::UpstreamStatus {
                    status: StatusCode::INTERNAL_SERVER_ERROR,
                    message: "storage offline".to_string(),
                    errors: None,
                })
            })
            .await
            .unwrap();
        match fail_out {
            SecondaryProbeOutcome::Degraded { cached: Some(v) } => {
                assert_eq!(v[0]["volid"], "pbs-backup:backup/vm/100");
            }
            other => panic!("expected Degraded with cached payload, got {other:?}"),
        }
        assert!(matches!(
            gate.target_phase(target),
            BreakerPhase::Open { .. }
        ));

        // 3. Before cooldown elapses, callers short-circuit with cached data and 0 upstream calls
        tokio::time::sleep(Duration::from_millis(60)).await;
        let skipped_hits = Arc::new(AtomicUsize::new(0));
        let h_clone = Arc::clone(&skipped_hits);
        let open_out = gate
            .run_json::<Vec<serde_json::Value>, _, _>(target, move || async move {
                h_clone.fetch_add(1, Ordering::SeqCst);
                Ok(Vec::new())
            })
            .await
            .unwrap();
        assert!(matches!(
            open_out,
            SecondaryProbeOutcome::CircuitOpen { cached: Some(_) }
        ));
        assert_eq!(skipped_hits.load(Ordering::SeqCst), 0);

        // 4. Wait past cooldown -> Half-Open allows strictly ONE in-flight probe; 4 concurrent callers get CircuitOpen
        tokio::time::sleep(Duration::from_millis(200)).await;
        let trial_hits = Arc::new(AtomicUsize::new(0));
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let started_notify = Arc::new(tokio::sync::Notify::new());

        let g1 = Arc::clone(&gate);
        let th1 = Arc::clone(&trial_hits);
        let sn1 = Arc::clone(&started_notify);
        let trial_task = tokio::spawn(async move {
            g1.run_json::<Vec<serde_json::Value>, _, _>(target, move || async move {
                th1.fetch_add(1, Ordering::SeqCst);
                sn1.notify_one();
                let _ = release_rx.await;
                Ok(vec![
                    serde_json::json!({"volid": "pbs-backup:backup/vm/100-fresh"}),
                ])
            })
            .await
            .unwrap()
        });

        started_notify.notified().await;
        assert_eq!(
            gate.target_phase(target),
            BreakerPhase::HalfOpen { in_flight: true }
        );

        // 4 concurrent callers during Half-Open in-flight must NOT stampede upstream
        for _ in 0..4 {
            let th = Arc::clone(&trial_hits);
            let out = gate
                .run_json::<Vec<serde_json::Value>, _, _>(target, move || async move {
                    th.fetch_add(1, Ordering::SeqCst);
                    Ok(Vec::new())
                })
                .await
                .unwrap();
            assert!(matches!(
                out,
                SecondaryProbeOutcome::CircuitOpen { cached: Some(_) }
            ));
        }
        assert_eq!(trial_hits.load(Ordering::SeqCst), 1);

        // Complete trial probe with 200 -> breaker closes & cache updates
        let _ = release_tx.send(());
        let recovered = trial_task.await.unwrap();
        match recovered {
            SecondaryProbeOutcome::Fresh(v) => {
                assert_eq!(v[0]["volid"], "pbs-backup:backup/vm/100-fresh");
            }
            other => panic!("expected Fresh recovery, got {other:?}"),
        }
        assert_eq!(gate.target_phase(target), BreakerPhase::Closed);

        // 5. Verify Half-Open failure re-opens breaker for another cooldown window
        let _ = gate
            .run_json::<Vec<serde_json::Value>, _, _>(target, || async {
                Err(AppError::UpstreamUnreachable("conn reset".into()))
            })
            .await
            .unwrap();
        assert!(matches!(
            gate.target_phase(target),
            BreakerPhase::Open { .. }
        ));
        tokio::time::sleep(test_cooldown + Duration::from_millis(40)).await;
        let failed_trial = gate
            .run_json::<Vec<serde_json::Value>, _, _>(target, || async {
                Err(AppError::UpstreamStatus {
                    status: StatusCode::SERVICE_UNAVAILABLE,
                    message: "still down".into(),
                    errors: None,
                })
            })
            .await
            .unwrap();
        assert!(matches!(
            failed_trial,
            SecondaryProbeOutcome::Degraded { cached: Some(_) }
        ));
        assert!(matches!(
            gate.target_phase(target),
            BreakerPhase::Open { .. }
        ));
    }

    struct LevelCaptureLayer {
        debug_count: Arc<AtomicUsize>,
        warn_or_error_count: Arc<AtomicUsize>,
    }

    impl<S: tracing::Subscriber> Layer<S> for LevelCaptureLayer {
        fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
            let level = *event.metadata().level();
            if level == Level::DEBUG {
                self.debug_count.fetch_add(1, Ordering::SeqCst);
            } else if level <= Level::WARN {
                self.warn_or_error_count.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    #[tokio::test]
    async fn forbidden_403_is_quiet_debug_only_and_never_trips_breaker() {
        let st = FakeProbeUpstreamState::new(403, 0);
        let (base_url, server) = spawn_fake_upstream(st.clone()).await;
        let client = PveClient::new(PveClientOptions {
            urls: vec![base_url],
            insecure: true,
            use_system_proxy: false,
            ..Default::default()
        })
        .unwrap();

        let debug_count = Arc::new(AtomicUsize::new(0));
        let warn_or_error_count = Arc::new(AtomicUsize::new(0));
        let subscriber = tracing_subscriber::registry().with(LevelCaptureLayer {
            debug_count: Arc::clone(&debug_count),
            warn_or_error_count: Arc::clone(&warn_or_error_count),
        });
        let _guard = tracing::subscriber::set_default(subscriber);

        let key = "storage:pve-01:restricted:content";
        let out1 = client
            .probe_secondary_json::<Vec<serde_json::Value>>(
                key,
                "/api2/json/nodes/pve-01/storage/nfs-slow/content",
                &UpstreamAuth::None,
            )
            .await
            .unwrap();
        assert!(matches!(
            out1,
            SecondaryProbeOutcome::PermissionLimited { cached: None }
        ));
        assert!(out1.is_permission_limited());
        assert!(!out1.is_degraded());
        assert_eq!(
            client.secondary_probes().target_phase(key),
            BreakerPhase::Closed
        );

        // Next call still hits upstream because 403 did NOT open the circuit breaker
        let out2 = client
            .probe_secondary_json::<Vec<serde_json::Value>>(
                key,
                "/api2/json/nodes/pve-01/storage/nfs-slow/content",
                &UpstreamAuth::None,
            )
            .await
            .unwrap();
        assert!(matches!(
            out2,
            SecondaryProbeOutcome::PermissionLimited { cached: None }
        ));
        assert_eq!(st.hits.load(Ordering::SeqCst), 2);
        assert_eq!(
            warn_or_error_count.load(Ordering::SeqCst),
            0,
            "403 secondary probe must never log WARN or ERROR"
        );
        assert!(
            debug_count.load(Ordering::SeqCst) >= 2,
            "expected tracing::debug! log entries for 403 secondary probes"
        );

        server.abort();
    }
}
