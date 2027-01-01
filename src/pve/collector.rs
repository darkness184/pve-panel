use crate::auth::{AuthManager, RequireSession};
use crate::config::ApiTokenConfig;
use crate::error::{AppError, sanitize_json_value, sanitize_secrets};
use crate::pve::client::{FailoverState, PveClient, UpstreamAuth};
use crate::pve::sensors::resolve_node_sensors;
use crate::pve::serde_flex::{
    PveClusterResource, PveClusterStatusEntry, PveTaskEntry, get_flex_u64, value_as_bool,
    value_as_u64,
};
use axum::Json;
use axum::extract::State;
use axum::http::HeaderValue;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::stream;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, Notify, RwLock, broadcast};
use tokio::task::JoinHandle;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuorumStatus {
    pub standalone: bool,
    pub quorate: bool,
    pub online_nodes: usize,
    pub total_nodes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_name: Option<String>,
    pub label: String,
    pub variant: String,
}

fn is_node_entry_online(entry: &serde_json::Value) -> bool {
    if let Some(b) = entry.get("online").and_then(value_as_bool) {
        return b;
    }
    entry
        .get("status")
        .and_then(|v| v.as_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("online"))
}

/// Derives cluster or standalone single-node quorum status per `docs/09` §4.3:
/// - When `cluster_status` contains `type == "cluster"`, `standalone = false` and `quorate`
///   strictly reflects that cluster row's `quorate` field (`0`/`false`/`"0"` stays non-quorate).
/// - When no `type == "cluster"` row exists, inspects `type == "node"` rows in `cluster_status`
///   (falling back to node rows in `resources` if `cluster_status` was unavailable on `403`/`501`).
///   Exactly 1 online node derives `standalone = true`, `quorate = true`, `"1/1 Quorate (Standalone)"`
///   (`variant = "ok"`). Offline, `0` nodes, or `> 1` nodes without a cluster row derive
///   `quorate = false` (`variant = "err"`).
pub fn derive_quorum_status(
    cluster_status: &[serde_json::Value],
    resources: &[serde_json::Value],
) -> QuorumStatus {
    let status_nodes: Vec<&serde_json::Value> = cluster_status
        .iter()
        .filter(|row| row.get("type").and_then(|v| v.as_str()) == Some("node"))
        .collect();
    let resource_nodes: Vec<&serde_json::Value> = resources
        .iter()
        .filter(|row| row.get("type").and_then(|v| v.as_str()) == Some("node"))
        .collect();

    if let Some(cluster_row) = cluster_status
        .iter()
        .find(|row| row.get("type").and_then(|v| v.as_str()) == Some("cluster"))
    {
        let cluster_name = cluster_row
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let quorate = cluster_row
            .get("quorate")
            .and_then(value_as_bool)
            .unwrap_or(false);

        let (total_nodes, online_nodes) = if !status_nodes.is_empty() {
            let total = status_nodes.len();
            let online = status_nodes
                .iter()
                .filter(|n| is_node_entry_online(n))
                .count();
            (total, online)
        } else if !resource_nodes.is_empty() {
            let total = resource_nodes.len();
            let online = resource_nodes
                .iter()
                .filter(|n| is_node_entry_online(n))
                .count();
            (total, online)
        } else {
            let total = cluster_row.get("nodes").and_then(value_as_u64).unwrap_or(0) as usize;
            let online = if quorate { total } else { 0 };
            (total, online)
        };

        let (variant, label) = if !quorate || total_nodes == 0 {
            (
                "err".to_string(),
                format!("{online_nodes}/{total_nodes} No Quorum"),
            )
        } else if online_nodes >= total_nodes {
            (
                "ok".to_string(),
                format!("{online_nodes}/{total_nodes} Quorate"),
            )
        } else {
            (
                "warn".to_string(),
                format!("{online_nodes}/{total_nodes} Quorate"),
            )
        };

        return QuorumStatus {
            standalone: false,
            quorate,
            online_nodes,
            total_nodes,
            cluster_name,
            label,
            variant,
        };
    }

    let node_rows = if !status_nodes.is_empty() {
        &status_nodes
    } else {
        &resource_nodes
    };
    let total_nodes = node_rows.len();
    let online_nodes = node_rows.iter().filter(|n| is_node_entry_online(n)).count();

    if total_nodes == 1 {
        let single_name = node_rows[0]
            .get("name")
            .or_else(|| node_rows[0].get("node"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if online_nodes == 1 {
            return QuorumStatus {
                standalone: true,
                quorate: true,
                online_nodes: 1,
                total_nodes: 1,
                cluster_name: single_name,
                label: "1/1 Quorate (Standalone)".to_string(),
                variant: "ok".to_string(),
            };
        }
        return QuorumStatus {
            standalone: true,
            quorate: false,
            online_nodes: 0,
            total_nodes: 1,
            cluster_name: single_name,
            label: "0/1 Offline (Standalone)".to_string(),
            variant: "err".to_string(),
        };
    }

    QuorumStatus {
        standalone: false,
        quorate: false,
        online_nodes,
        total_nodes,
        cluster_name: None,
        label: format!("{online_nodes}/{total_nodes} No Quorum"),
        variant: "err".to_string(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ClusterSnapshot {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub connected: bool,
    #[serde(default)]
    pub quorate: bool,
    #[serde(default)]
    pub standalone: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub failover: FailoverState,
    pub cluster_status: Vec<serde_json::Value>,
    pub resources: Vec<serde_json::Value>,
    pub tasks: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct CollectionDelta {
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub upserted: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub removed: Vec<String>,
}

impl CollectionDelta {
    pub fn is_empty(&self) -> bool {
        self.upserted.is_empty() && self.removed.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SnapshotDiff {
    pub seq: u64,
    pub prev_seq: u64,
    pub timestamp_ms: u64,
    pub connected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quorate: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standalone: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failover: Option<FailoverState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cluster_status: Option<Vec<serde_json::Value>>,
    pub resources: CollectionDelta,
    pub tasks: CollectionDelta,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HealthEvent {
    pub connected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub failover: FailoverState,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone)]
pub enum CollectorEvent {
    Diff(SnapshotDiff),
    Failover(FailoverState),
    Health(HealthEvent),
}

pub struct ClusterCollector {
    cluster_id: String,
    cluster_token: Option<ApiTokenConfig>,
    is_mock: AtomicBool,
    pve: Arc<PveClient>,
    auth: Arc<AuthManager>,
    poll_interval: Duration,
    snapshot: Arc<RwLock<ClusterSnapshot>>,
    tx: broadcast::Sender<CollectorEvent>,
    wake: Arc<Notify>,
    poll_mutex: Mutex<()>,
}

impl ClusterCollector {
    pub fn new(pve: Arc<PveClient>, auth: Arc<AuthManager>, poll_interval: Duration) -> Arc<Self> {
        let cluster_id = auth.primary_cluster_id.clone();
        Self::new_for_cluster(cluster_id, None, pve, auth, poll_interval)
    }

    pub fn new_for_cluster(
        cluster_id: String,
        cluster_token: Option<ApiTokenConfig>,
        pve: Arc<PveClient>,
        auth: Arc<AuthManager>,
        poll_interval: Duration,
    ) -> Arc<Self> {
        let initial = ClusterSnapshot {
            seq: 0,
            timestamp_ms: current_unix_ms(),
            connected: false,
            quorate: false,
            standalone: false,
            last_error: None,
            failover: pve.failover_state(),
            cluster_status: Vec::new(),
            resources: Vec::new(),
            tasks: Vec::new(),
        };
        let (tx, _) = broadcast::channel(64);
        let is_mock = AtomicBool::new(auth.mock_pve);
        Arc::new(Self {
            cluster_id,
            cluster_token,
            is_mock,
            pve,
            auth,
            poll_interval,
            snapshot: Arc::new(RwLock::new(initial)),
            tx,
            wake: Arc::new(Notify::new()),
            poll_mutex: Mutex::new(()),
        })
    }

    pub async fn snapshot(&self) -> ClusterSnapshot {
        self.snapshot.read().await.clone()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CollectorEvent> {
        self.tx.subscribe()
    }

    pub fn notify_wake(&self) {
        self.wake.notify_one();
    }

    pub fn set_is_mock(&self, is_mock: bool) {
        self.is_mock.store(is_mock, Ordering::Relaxed);
    }

    /// Ensures at least one poll has completed (single-flight protected) so newly connected
    /// SSE clients receive a populated initial snapshot immediately after login.
    pub async fn ensure_initial_poll(&self, fallback_auth: &UpstreamAuth) {
        if self.snapshot.read().await.seq > 0 {
            return;
        }
        let _ = self.poll_once(fallback_auth).await;
    }

    /// Performs a single-flight poll of `/cluster/resources`, `/cluster/tasks`, and
    /// `/cluster/status`, updates `Arc<RwLock<ClusterSnapshot>>`, and broadcasts the diff.
    pub async fn poll_once(&self, auth: &UpstreamAuth) -> Result<SnapshotDiff, AppError> {
        let _guard = self.poll_mutex.lock().await;

        let (res_result, tasks_result, status_result) = tokio::join!(
            self.pve
                .get_json::<Vec<PveClusterResource>>("/api2/json/cluster/resources", auth),
            self.pve
                .get_json::<Vec<PveTaskEntry>>("/api2/json/cluster/tasks", auth),
            self.pve
                .get_json::<Vec<PveClusterStatusEntry>>("/api2/json/cluster/status", auth),
        );

        let now_ms = current_unix_ms();
        let failover = self.pve.failover_state();

        let is_mock = self.is_mock.load(Ordering::Relaxed);
        let collected_at_secs = now_ms / 1000;
        let resources: Vec<serde_json::Value> = match res_result {
            Ok(mut list) => {
                let node_count = list
                    .iter()
                    .filter(|r| r.resource_type.as_deref() == Some("node"))
                    .count();
                let single_node = node_count == 1;
                for r in &mut list {
                    if r.resource_type.as_deref() == Some("node")
                        && let Some(node_name) = r.node.as_deref()
                    {
                        let snap = resolve_node_sensors(
                            node_name,
                            is_mock,
                            single_node,
                            collected_at_secs,
                        );
                        r.sensors = if snap.available { Some(snap) } else { None };
                    }
                }
                list.into_iter()
                    .map(|r| sanitize_json_value(r.into_value()))
                    .collect()
            }
            Err(err) => {
                self.record_poll_error(now_ms, failover, &err).await;
                return Err(err);
            }
        };

        let tasks: Vec<serde_json::Value> = match tasks_result {
            Ok(list) => list
                .into_iter()
                .map(|t| sanitize_json_value(t.into_value()))
                .collect(),
            Err(err) => {
                self.record_poll_error(now_ms, failover, &err).await;
                return Err(err);
            }
        };

        let cluster_status: Vec<serde_json::Value> = match status_result {
            Ok(list) => list
                .into_iter()
                .map(|s| sanitize_json_value(s.into_value()))
                .collect(),
            Err(err) => {
                // Non-clustered or older setups may return 403/501 on /cluster/status;
                // keep previous or empty status only if resources succeeded, else surface error.
                tracing::debug!(error = %err, "failed to poll /cluster/status; continuing with resources");
                Vec::new()
            }
        };

        let quorum = derive_quorum_status(&cluster_status, &resources);

        let (diff, _next_seq) = {
            let mut guard = self.snapshot.write().await;
            let prev = guard.clone();
            let next_seq = prev.seq.saturating_add(1);
            let next = ClusterSnapshot {
                seq: next_seq,
                timestamp_ms: now_ms,
                connected: true,
                quorate: quorum.quorate,
                standalone: quorum.standalone,
                last_error: None,
                failover,
                cluster_status,
                resources,
                tasks,
            };
            let diff = compute_snapshot_diff(&prev, &next);
            *guard = next;
            (diff, next_seq)
        };

        let _ = self.tx.send(CollectorEvent::Diff(diff.clone()));
        Ok(diff)
    }

    async fn record_poll_error(&self, now_ms: u64, failover: FailoverState, err: &AppError) {
        let clean_err = sanitize_secrets(&err.to_string());
        {
            let mut guard = self.snapshot.write().await;
            guard.timestamp_ms = now_ms;
            guard.connected = false;
            guard.quorate = false;
            guard.last_error = Some(clean_err.clone());
            guard.failover = failover.clone();
        }
        let _ = self.tx.send(CollectorEvent::Health(HealthEvent {
            connected: false,
            last_error: Some(clean_err),
            failover,
            timestamp_ms: now_ms,
        }));
    }

    /// Spawns the single-flight background poller and upstream failover event forwarder.
    pub fn spawn(self: &Arc<Self>) -> JoinHandle<()> {
        let collector = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(collector.poll_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut failover_rx = collector.pve.subscribe_failover();

            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if let Some(auth) = collector.auth.collector_upstream_auth_for_cluster(
                            &collector.cluster_id,
                            collector.cluster_token.as_ref(),
                        ) && let Err(err) = collector.poll_once(&auth).await
                        {
                            tracing::debug!(
                                cluster = %collector.cluster_id,
                                error = %err,
                                "background cluster collector poll failed"
                            );
                        }
                    }
                    _ = collector.wake.notified() => {
                        if let Some(auth) = collector.auth.collector_upstream_auth_for_cluster(
                            &collector.cluster_id,
                            collector.cluster_token.as_ref(),
                        ) && let Err(err) = collector.poll_once(&auth).await
                        {
                            tracing::debug!(
                                cluster = %collector.cluster_id,
                                error = %err,
                                "woken cluster collector poll failed"
                            );
                        }
                    }
                    res = failover_rx.recv() => {
                        if res.is_ok() {
                            let fstate = collector.pve.failover_state();
                            {
                                let mut guard = collector.snapshot.write().await;
                                guard.failover = fstate.clone();
                            }
                            let _ = collector.tx.send(CollectorEvent::Failover(fstate));
                        }
                    }
                }
            }
        })
    }
}

pub fn compute_snapshot_diff(prev: &ClusterSnapshot, next: &ClusterSnapshot) -> SnapshotDiff {
    let resources = diff_keyed_values(&prev.resources, &next.resources, resource_key);
    let tasks = diff_keyed_values(&prev.tasks, &next.tasks, task_key);

    let cluster_status = if prev.cluster_status != next.cluster_status {
        Some(next.cluster_status.clone())
    } else {
        None
    };

    let failover = if prev.failover != next.failover {
        Some(next.failover.clone())
    } else {
        None
    };

    let quorate = if prev.quorate != next.quorate || prev.seq == 0 {
        Some(next.quorate)
    } else {
        None
    };
    let standalone = if prev.standalone != next.standalone || prev.seq == 0 {
        Some(next.standalone)
    } else {
        None
    };

    SnapshotDiff {
        seq: next.seq,
        prev_seq: prev.seq,
        timestamp_ms: next.timestamp_ms,
        connected: next.connected,
        quorate,
        standalone,
        last_error: next.last_error.clone(),
        failover,
        cluster_status,
        resources,
        tasks,
    }
}

fn diff_keyed_values<F>(
    prev: &[serde_json::Value],
    next: &[serde_json::Value],
    key_fn: F,
) -> CollectionDelta
where
    F: Fn(&serde_json::Value) -> String,
{
    let prev_map: HashMap<String, &serde_json::Value> =
        prev.iter().map(|v| (key_fn(v), v)).collect();
    let mut next_keys = HashSet::with_capacity(next.len());
    let mut upserted = Vec::new();

    for item in next {
        let key = key_fn(item);
        let changed = match prev_map.get(&key) {
            Some(old) => *old != item,
            None => true,
        };
        if changed {
            upserted.push(item.clone());
        }
        next_keys.insert(key);
    }

    let mut removed = Vec::new();
    for item in prev {
        let key = key_fn(item);
        if !next_keys.contains(&key) {
            removed.push(key);
        }
    }

    CollectionDelta { upserted, removed }
}

fn resource_key(val: &serde_json::Value) -> String {
    if let Some(id) = val.get("id").and_then(|v| v.as_str())
        && !id.is_empty()
    {
        return id.to_string();
    }
    let kind = val.get("type").and_then(|v| v.as_str()).unwrap_or("item");
    if let Some(vmid) = get_flex_u64(val, "vmid") {
        return format!("{kind}/{vmid}");
    }
    if let Some(storage) = val.get("storage").and_then(|v| v.as_str()) {
        let node = val.get("node").and_then(|v| v.as_str()).unwrap_or("");
        return format!("storage/{node}/{storage}");
    }
    if let Some(node) = val.get("node").and_then(|v| v.as_str()) {
        return format!("{kind}/{node}");
    }
    if let Some(pool) = val.get("pool").and_then(|v| v.as_str()) {
        return format!("pool/{pool}");
    }
    val.to_string()
}

fn task_key(val: &serde_json::Value) -> String {
    if let Some(upid) = val.get("upid").and_then(|v| v.as_str())
        && !upid.is_empty()
    {
        return upid.to_string();
    }
    val.to_string()
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Authenticated REST snapshot endpoint (`GET /api/cluster/snapshot`).
pub async fn handle_cluster_snapshot(
    State(collector): State<Arc<ClusterCollector>>,
    req_session: RequireSession,
) -> Json<ClusterSnapshot> {
    collector
        .ensure_initial_poll(&req_session.upstream_auth)
        .await;
    Json(collector.snapshot().await)
}

struct SseStreamState {
    collector: Arc<ClusterCollector>,
    rx: broadcast::Receiver<CollectorEvent>,
    initial_snapshot: Option<ClusterSnapshot>,
    last_seq: u64,
}

/// Authenticated Server-Sent Events endpoint (`GET /api/events`).
/// Immediately replays the full `ClusterSnapshot` as `event: snapshot`, then streams
/// incremental `event: diff`, `event: failover`, and `event: health` frames with keepalives.
pub async fn handle_events(
    State(collector): State<Arc<ClusterCollector>>,
    req_session: RequireSession,
) -> Response {
    collector
        .ensure_initial_poll(&req_session.upstream_auth)
        .await;

    // Subscribe before snapshotting so no diff between initial replay and live stream is lost.
    let rx = collector.subscribe();
    let initial = collector.snapshot().await;
    let last_seq = initial.seq;

    let state = SseStreamState {
        collector,
        rx,
        initial_snapshot: Some(initial),
        last_seq,
    };

    let event_stream = stream::unfold(state, |mut st| async move {
        if let Some(snap) = st.initial_snapshot.take() {
            let ev = sse_json_event("snapshot", &snap);
            return Some((Ok::<Event, Infallible>(ev), st));
        }

        loop {
            match st.rx.recv().await {
                Ok(CollectorEvent::Diff(diff)) => {
                    if diff.seq <= st.last_seq {
                        continue;
                    }
                    if diff.prev_seq != st.last_seq {
                        let fresh = st.collector.snapshot().await;
                        st.last_seq = fresh.seq;
                        let ev = sse_json_event("snapshot", &fresh);
                        return Some((Ok(ev), st));
                    }
                    st.last_seq = diff.seq;
                    let ev = sse_json_event("diff", &diff);
                    return Some((Ok(ev), st));
                }
                Ok(CollectorEvent::Failover(failover)) => {
                    let ev = sse_json_event("failover", &failover);
                    return Some((Ok(ev), st));
                }
                Ok(CollectorEvent::Health(health)) => {
                    let ev = sse_json_event("health", &health);
                    return Some((Ok(ev), st));
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let fresh = st.collector.snapshot().await;
                    st.last_seq = fresh.seq;
                    let ev = sse_json_event("snapshot", &fresh);
                    return Some((Ok(ev), st));
                }
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    });

    let mut resp = Sse::new(event_stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("keepalive"),
        )
        .into_response();
    resp.headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    resp
}

fn sse_json_event<T: Serialize>(name: &str, payload: &T) -> Event {
    let serialized = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
    let clean = sanitize_secrets(&serialized);
    Event::default().event(name).data(clean)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::routes::auth_router;
    use crate::auth::session::SESSION_COOKIE_NAME;
    use crate::config::{AppConfig, CliArgs};
    use crate::pve::client::{PveClient, PveClientOptions};
    use crate::pve::mock::{DEFAULT_MOCK_PASSWORD, DEFAULT_MOCK_TOKEN, MockPveCluster};
    use axum::Router;
    use axum::extract::FromRef;
    use axum::routing::get;
    use clap::Parser;
    use futures_util::StreamExt;
    use tokio::net::TcpListener;

    #[derive(Clone)]
    struct TestSseState {
        auth: Arc<AuthManager>,
        collector: Arc<ClusterCollector>,
    }

    impl FromRef<TestSseState> for Arc<AuthManager> {
        fn from_ref(s: &TestSseState) -> Self {
            Arc::clone(&s.auth)
        }
    }

    impl FromRef<TestSseState> for Arc<ClusterCollector> {
        fn from_ref(s: &TestSseState) -> Self {
            Arc::clone(&s.collector)
        }
    }

    #[test]
    fn compute_snapshot_diff_emits_only_changed_and_removed_entries() {
        let prev = ClusterSnapshot {
            seq: 1,
            timestamp_ms: 1000,
            connected: true,
            quorate: true,
            standalone: false,
            last_error: None,
            failover: FailoverState {
                active_index: 0,
                active_url: "http://127.0.0.1:8006".into(),
                total_nodes: 2,
                failover_count: 0,
            },
            cluster_status: vec![serde_json::json!({"id": "cluster", "quorate": 1})],
            resources: vec![
                serde_json::json!({"id": "qemu/100", "status": "running", "cpu": 0.2}),
                serde_json::json!({"id": "qemu/103", "status": "stopped", "cpu": 0.0}),
                serde_json::json!({"id": "lxc/299", "status": "stopped", "cpu": 0.0}),
            ],
            tasks: vec![serde_json::json!({"upid": "UPID:pve-01:1", "status": "OK"})],
        };

        let next = ClusterSnapshot {
            seq: 2,
            timestamp_ms: 3500,
            connected: true,
            quorate: true,
            standalone: false,
            last_error: None,
            failover: prev.failover.clone(),
            cluster_status: prev.cluster_status.clone(),
            resources: vec![
                serde_json::json!({"id": "qemu/100", "status": "running", "cpu": 0.35}),
                serde_json::json!({"id": "qemu/103", "status": "stopped", "cpu": 0.0}),
                serde_json::json!({"id": "qemu/104", "status": "running", "cpu": 0.1}),
            ],
            tasks: vec![
                serde_json::json!({"upid": "UPID:pve-01:1", "status": "OK"}),
                serde_json::json!({"upid": "UPID:pve-01:2", "status": "OK"}),
            ],
        };

        let diff = compute_snapshot_diff(&prev, &next);
        assert_eq!(diff.prev_seq, 1);
        assert_eq!(diff.seq, 2);
        assert!(diff.failover.is_none());
        assert!(diff.cluster_status.is_none());

        // qemu/103 unchanged -> excluded; qemu/100 changed + qemu/104 added -> upserted; lxc/299 -> removed
        assert_eq!(diff.resources.upserted.len(), 2);
        assert!(
            diff.resources
                .upserted
                .iter()
                .all(|r| r["id"] != "qemu/103")
        );
        assert_eq!(diff.resources.removed, vec!["lxc/299".to_string()]);

        // Only the new task appears in tasks.upserted
        assert_eq!(diff.tasks.upserted.len(), 1);
        assert_eq!(diff.tasks.upserted[0]["upid"], "UPID:pve-01:2");
        assert!(diff.tasks.removed.is_empty());
        assert!(!diff.tasks.is_empty());
    }

    #[tokio::test]
    async fn collector_polls_initial_snapshot_and_computes_minimal_diffs() {
        let cluster = MockPveCluster::spawn(None).await.unwrap();
        let cli = CliArgs::parse_from(["pve-panel", "--mock-pve"]);
        let mut cfg =
            AppConfig::load_from_sources(&cli, &HashMap::new(), std::path::Path::new(".")).unwrap();
        cfg.pve_urls = cluster.urls();

        let pve = Arc::new(
            PveClient::new(PveClientOptions {
                urls: cluster.urls(),
                insecure: true,
                use_system_proxy: false,
                ..Default::default()
            })
            .unwrap(),
        );
        let caps = Arc::new(RwLock::new(None));
        let auth_mgr = AuthManager::new(&cfg, Arc::clone(&pve), caps);
        let collector = ClusterCollector::new(pve, auth_mgr, Duration::from_millis(250));

        let upstream = UpstreamAuth::ApiToken {
            header_value: format!("PVEAPIToken={DEFAULT_MOCK_TOKEN}"),
        };

        let diff1 = collector.poll_once(&upstream).await.unwrap();
        assert_eq!(diff1.prev_seq, 0);
        assert_eq!(diff1.seq, 1);
        assert!(!diff1.resources.upserted.is_empty());
        assert!(diff1.cluster_status.is_some());

        let snap = collector.snapshot().await;
        assert!(snap.connected);
        assert!(snap.resources.iter().any(|r| r["type"] == "node"));
        let pve01_node = snap
            .resources
            .iter()
            .find(|r| r["type"] == "node" && r["node"] == "pve-01")
            .expect("expected pve-01 node in snapshot");
        assert_eq!(pve01_node["sensors"]["available"], true);
        assert_eq!(pve01_node["sensors"]["hottest_celsius"], 58.5);
        assert_eq!(pve01_node["sensors"]["power_watts"], 64.2);
        assert!(snap.resources.iter().any(|r| r["type"] == "qemu"));
        assert!(snap.resources.iter().any(|r| r["type"] == "lxc"));
        assert!(snap.resources.iter().any(|r| r["type"] == "storage"));
        assert!(snap.resources.iter().any(|r| r["type"] == "pool"));
        assert!(snap.tasks.len() >= 3);

        // Second poll should not re-emit unchanged tasks or unchanged cluster_status
        let diff2 = collector.poll_once(&upstream).await.unwrap();
        assert_eq!(diff2.prev_seq, 1);
        assert_eq!(diff2.seq, 2);
        assert!(diff2.cluster_status.is_none());
        assert!(diff2.tasks.is_empty());
    }

    #[tokio::test]
    async fn sse_events_endpoint_requires_auth_replays_snapshot_streams_diffs_and_scrubs_secrets() {
        let cluster = MockPveCluster::spawn(None).await.unwrap();
        let cli = CliArgs::parse_from(["pve-panel", "--mock-pve", "--poll-interval-ms", "250"]);
        let mut cfg =
            AppConfig::load_from_sources(&cli, &HashMap::new(), std::path::Path::new(".")).unwrap();
        cfg.pve_urls = cluster.urls();

        let pve = Arc::new(
            PveClient::new(PveClientOptions {
                urls: cluster.urls(),
                insecure: true,
                use_system_proxy: false,
                ..Default::default()
            })
            .unwrap(),
        );
        let caps = Arc::new(RwLock::new(None));
        let auth_mgr = AuthManager::new(&cfg, Arc::clone(&pve), caps);
        let collector = ClusterCollector::new(
            Arc::clone(&pve),
            Arc::clone(&auth_mgr),
            Duration::from_millis(250),
        );
        let bg = collector.spawn();

        let state = TestSseState {
            auth: Arc::clone(&auth_mgr),
            collector: Arc::clone(&collector),
        };
        let app = Router::new()
            .route("/api/events", get(handle_events))
            .route("/api/cluster/snapshot", get(handle_cluster_snapshot))
            .merge(auth_router().with_state(Arc::clone(&auth_mgr)))
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let http = reqwest::Client::builder().no_proxy().build().unwrap();

        // Unauthenticated SSE must return 401
        let unauth = http
            .get(format!("http://{addr}/api/events"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), 401);

        // Login as root@pam
        let login = http
            .post(format!("http://{addr}/api/auth/login"))
            .json(&serde_json::json!({
                "username": "root",
                "realm": "pam",
                "password": DEFAULT_MOCK_PASSWORD
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(login.status(), 200);
        let set_cookie = login
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let sid = set_cookie
            .strip_prefix(&format!("{SESSION_COOKIE_NAME}="))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        // Connect to /api/events and read initial snapshot + subsequent diff
        let sse_resp = http
            .get(format!("http://{addr}/api/events"))
            .header(
                reqwest::header::COOKIE,
                format!("{SESSION_COOKIE_NAME}={sid}"),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(sse_resp.status(), 200);
        assert!(
            sse_resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("text/event-stream")
        );

        let mut stream = sse_resp.bytes_stream();
        let mut collected = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(Ok(chunk))) =
                tokio::time::timeout(Duration::from_millis(800), stream.next()).await
            {
                collected.push_str(&String::from_utf8_lossy(&chunk));
                if collected.contains("event: snapshot") && collected.contains("event: diff") {
                    break;
                }
            }
        }

        assert!(
            collected.contains("event: snapshot"),
            "expected initial snapshot frame, got: {collected}"
        );
        assert!(
            collected.contains("event: diff"),
            "expected subsequent diff frame, got: {collected}"
        );
        assert!(collected.contains("prod-dc-01"));
        assert!(collected.contains("k8s-cp-01"));

        // Verify zero secret leakage in SSE stream
        assert!(!collected.contains("PVEAPIToken"));
        assert!(!collected.contains("PVEAuthCookie"));
        assert!(!collected.contains("CSRFPreventionToken"));
        assert!(!collected.contains("PVE:root@pam:"));
        assert!(!collected.contains(&sid));

        bg.abort();
        server.abort();
    }

    #[test]
    fn derive_quorum_status_covers_standalone_clustered_and_perl_string_booleans() {
        // 1. Standalone single-node online via cluster_status node row (no type=="cluster")
        let s1 = derive_quorum_status(
            &[
                serde_json::json!({"id": "node/pve-solo", "type": "node", "name": "pve-solo", "online": 1}),
            ],
            &[],
        );
        assert!(s1.standalone);
        assert!(s1.quorate);
        assert_eq!(s1.online_nodes, 1);
        assert_eq!(s1.total_nodes, 1);
        assert_eq!(s1.label, "1/1 Quorate (Standalone)");
        assert_eq!(s1.variant, "ok");

        // 2. Standalone single-node online via resources fallback when /cluster/status failed (403/501)
        let s2 = derive_quorum_status(
            &[],
            &[
                serde_json::json!({"id": "node/pve-solo", "type": "node", "node": "pve-solo", "status": "online"}),
            ],
        );
        assert!(s2.standalone);
        assert!(s2.quorate);
        assert_eq!(s2.label, "1/1 Quorate (Standalone)");
        assert_eq!(s2.variant, "ok");

        // 3. Standalone single-node online with Perl string boolean "yes"/"1"
        let s3 = derive_quorum_status(
            &[serde_json::json!({"type": "node", "name": "pve-perl", "online": "yes"})],
            &[],
        );
        assert!(s3.standalone && s3.quorate);
        assert_eq!(s3.variant, "ok");

        // 4. Standalone single-node offline -> non-quorate err
        let s_off = derive_quorum_status(
            &[serde_json::json!({"type": "node", "name": "pve-solo", "online": "0"})],
            &[],
        );
        assert!(s_off.standalone);
        assert!(!s_off.quorate);
        assert_eq!(s_off.online_nodes, 0);
        assert_eq!(s_off.total_nodes, 1);
        assert_eq!(s_off.variant, "err");

        // 5. Multi-node clustered quorate (Perl "1" and bool true)
        for q_val in [
            serde_json::json!(1),
            serde_json::json!(true),
            serde_json::json!("1"),
        ] {
            let c_ok = derive_quorum_status(
                &[
                    serde_json::json!({"type": "cluster", "name": "prod", "quorate": q_val, "nodes": 2}),
                    serde_json::json!({"type": "node", "name": "pve-01", "online": "1"}),
                    serde_json::json!({"type": "node", "name": "pve-02", "online": true}),
                ],
                &[],
            );
            assert!(!c_ok.standalone);
            assert!(c_ok.quorate);
            assert_eq!(c_ok.online_nodes, 2);
            assert_eq!(c_ok.total_nodes, 2);
            assert_eq!(c_ok.variant, "ok");
        }

        // 6. Multi-node clustered non-quorate (0, false, "0" MUST stay non-quorate!)
        for q_val in [
            serde_json::json!(0),
            serde_json::json!(false),
            serde_json::json!("0"),
        ] {
            let c_bad = derive_quorum_status(
                &[
                    serde_json::json!({"type": "cluster", "name": "prod", "quorate": q_val, "nodes": 2}),
                    serde_json::json!({"type": "node", "name": "pve-01", "online": 1}),
                    serde_json::json!({"type": "node", "name": "pve-02", "online": 0}),
                ],
                &[],
            );
            assert!(!c_bad.standalone);
            assert!(!c_bad.quorate);
            assert_eq!(c_bad.variant, "err");
        }

        // 7. Multi-node (>1 online nodes) missing type=="cluster" row -> non-quorate err
        let multi_missing = derive_quorum_status(
            &[],
            &[
                serde_json::json!({"type": "node", "node": "pve-01", "status": "online"}),
                serde_json::json!({"type": "node", "node": "pve-02", "status": "online"}),
            ],
        );
        assert!(!multi_missing.standalone);
        assert!(!multi_missing.quorate);
        assert_eq!(multi_missing.online_nodes, 2);
        assert_eq!(multi_missing.total_nodes, 2);
        assert_eq!(multi_missing.variant, "err");

        // 8. Zero nodes -> non-quorate err
        let empty = derive_quorum_status(&[], &[]);
        assert!(!empty.standalone);
        assert!(!empty.quorate);
        assert_eq!(empty.variant, "err");
    }
}
