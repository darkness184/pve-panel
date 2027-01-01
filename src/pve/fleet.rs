use crate::auth::session::{PVE_TICKET_RENEW_AFTER, extract_session_cookie};
use crate::auth::{AuthManager, RequirePanelSession, ResolvedClusterAuthContext};
use crate::config::{ApiTokenConfig, AppConfig, ClusterProfileConfig, validate_cluster_id};
use crate::error::{AppError, sanitize_json_value, sanitize_secrets};
use crate::pve::blueprints::{BlueprintRouteState, BlueprintStore, blueprints_router};
use crate::pve::client::{FailoverState, PveClient, PveClientOptions};
use crate::pve::collector::{
    ClusterCollector, derive_quorum_status, handle_cluster_snapshot, handle_events,
};
use crate::pve::compat::PveCapabilities;
use crate::pve::journal::{
    JournalRouteState, RecordParams, RevisionJournal, guest_target, journal_router,
};
use crate::pve::serde_flex::{get_flex_bool, get_flex_f64, get_flex_u64};
use crate::pve::ws_proxy::{WsProxyState, ws_router};
use crate::routes::cluster::{ClusterState, cluster_router};
use crate::routes::guest::{GuestState, guest_router};
use crate::routes::node::{NodeState, node_router};
use crate::routes::proxy::{ProxyState, proxy_router};
use crate::routes::storage::{StorageState, storage_router};
use axum::body::Bytes;
use axum::extract::{FromRef, Path, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use dashmap::DashMap;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::Duration;
use tokio::sync::RwLock;
use tokio::task::JoinHandle;
use tower_service::Service;
use url::Url;

pub const CLUSTER_ID_HEADER: &str = "X-Cluster-Id";
const MAX_RUNTIME_CLUSTERS: usize = 64;
const MAX_CLUSTER_URLS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClusterSource {
    Config,
    Mock,
    Runtime,
}

impl ClusterSource {
    pub fn is_runtime(self) -> bool {
        matches!(self, Self::Runtime)
    }
}

#[derive(Clone)]
struct ScopedCollectorState {
    auth: Arc<AuthManager>,
    collector: Arc<ClusterCollector>,
}

impl FromRef<ScopedCollectorState> for Arc<AuthManager> {
    fn from_ref(state: &ScopedCollectorState) -> Self {
        Arc::clone(&state.auth)
    }
}

impl FromRef<ScopedCollectorState> for Arc<ClusterCollector> {
    fn from_ref(state: &ScopedCollectorState) -> Self {
        Arc::clone(&state.collector)
    }
}

async fn handle_scoped_not_found(method: Method, uri: Uri) -> Response {
    AppError::NotFound(format!("Endpoint not found: {method} {}", uri.path())).into_response()
}

pub struct ClusterRuntime {
    pub id: String,
    pub name: String,
    pub urls: Vec<Url>,
    pub insecure: bool,
    pub source: ClusterSource,
    token: Option<ApiTokenConfig>,
    pub pve: Arc<PveClient>,
    pub collector: Arc<ClusterCollector>,
    pub capabilities: Arc<RwLock<Option<PveCapabilities>>>,
    scoped_router: Router,
    collector_task: StdMutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for ClusterRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClusterRuntime")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("urls", &self.sanitized_urls())
            .field("insecure", &self.insecure)
            .field("source", &self.source)
            .field("token", &self.token)
            .finish()
    }
}

impl Drop for ClusterRuntime {
    fn drop(&mut self) {
        self.stop_collector();
    }
}

impl ClusterRuntime {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        name: String,
        urls: Vec<Url>,
        insecure: bool,
        source: ClusterSource,
        token: Option<ApiTokenConfig>,
        pve: Arc<PveClient>,
        collector: Arc<ClusterCollector>,
        capabilities: Arc<RwLock<Option<PveCapabilities>>>,
        auth: Arc<AuthManager>,
        blueprints: Arc<BlueprintStore>,
        journal: Arc<RevisionJournal>,
        panel_port: u16,
        ws_keepalive: Duration,
        trusted_proxies: Arc<Vec<crate::config::IpNet>>,
    ) -> Arc<Self> {
        collector.set_is_mock(source == ClusterSource::Mock);
        let scoped_router = build_cluster_scoped_router(
            &id,
            source,
            token.clone(),
            Arc::clone(&pve),
            Arc::clone(&auth),
            Arc::clone(&collector),
            Arc::clone(&capabilities),
            blueprints,
            journal,
            panel_port,
            ws_keepalive,
            trusted_proxies,
        );
        Arc::new(Self {
            id,
            name,
            urls,
            insecure,
            source,
            token,
            pve,
            collector,
            capabilities,
            scoped_router,
            collector_task: StdMutex::new(None),
        })
    }

    pub fn has_token(&self) -> bool {
        self.token.is_some()
    }

    pub fn token_ref(&self) -> Option<&ApiTokenConfig> {
        self.token.as_ref()
    }

    pub fn auth_context(&self) -> ResolvedClusterAuthContext {
        ResolvedClusterAuthContext {
            cluster_id: self.id.clone(),
            cluster_token: self.token.clone(),
            pve: Arc::clone(&self.pve),
            capabilities: Arc::clone(&self.capabilities),
        }
    }

    pub fn scoped_router(&self) -> Router {
        self.scoped_router.clone()
    }

    pub fn sanitized_urls(&self) -> Vec<String> {
        self.urls.iter().map(sanitize_url_for_display).collect()
    }

    pub fn start_collector(&self) {
        let mut slot = self.collector_task.lock().unwrap();
        if slot.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        *slot = Some(self.collector.spawn());
    }

    pub fn stop_collector(&self) {
        if let Ok(mut slot) = self.collector_task.lock()
            && let Some(handle) = slot.take()
        {
            handle.abort();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_cluster_scoped_router(
    cluster_id: &str,
    source: ClusterSource,
    cluster_token: Option<ApiTokenConfig>,
    pve: Arc<PveClient>,
    auth: Arc<AuthManager>,
    collector: Arc<ClusterCollector>,
    capabilities: Arc<RwLock<Option<PveCapabilities>>>,
    blueprints: Arc<BlueprintStore>,
    journal: Arc<RevisionJournal>,
    panel_port: u16,
    ws_keepalive: Duration,
    trusted_proxies: Arc<Vec<crate::config::IpNet>>,
) -> Router {
    let cluster_routes = cluster_router().with_state(ClusterState {
        cluster_id: cluster_id.to_string(),
        panel_port,
        trusted_proxies,
        journal: Arc::clone(&journal),
        pve: Arc::clone(&pve),
        auth: Arc::clone(&auth),
        collector: Arc::clone(&collector),
        capabilities: Arc::clone(&capabilities),
    });
    let blueprint_routes = blueprints_router().with_state(BlueprintRouteState {
        cluster_id: cluster_id.to_string(),
        blueprints,
        pve: Arc::clone(&pve),
        auth: Arc::clone(&auth),
        collector: Arc::clone(&collector),
        capabilities: Arc::clone(&capabilities),
    });
    let journal_routes = journal_router().with_state(JournalRouteState {
        cluster_id: cluster_id.to_string(),
        journal: Arc::clone(&journal),
        pve: Arc::clone(&pve),
        auth: Arc::clone(&auth),
        collector: Arc::clone(&collector),
    });
    let guest_routes = guest_router().with_state(GuestState {
        cluster_id: cluster_id.to_string(),
        journal: Arc::clone(&journal),
        pve: Arc::clone(&pve),
        auth: Arc::clone(&auth),
        collector: Arc::clone(&collector),
        capabilities: Arc::clone(&capabilities),
    });
    let storage_routes = storage_router().with_state(StorageState::new(
        Arc::clone(&pve),
        Arc::clone(&auth),
        Arc::clone(&collector),
        Arc::clone(&capabilities),
    ));
    let node_routes = node_router().with_state(NodeState {
        cluster_id: cluster_id.to_string(),
        is_mock: source == ClusterSource::Mock,
        journal: Arc::clone(&journal),
        pve: Arc::clone(&pve),
        auth: Arc::clone(&auth),
        collector: Arc::clone(&collector),
        capabilities: Arc::clone(&capabilities),
    });
    let proxy_routes = proxy_router().with_state(ProxyState {
        pve: Arc::clone(&pve),
        auth: Arc::clone(&auth),
        collector: Arc::clone(&collector),
        capabilities: Arc::clone(&capabilities),
    });
    let ws_routes = ws_router().with_state(WsProxyState::for_cluster(
        cluster_id.to_string(),
        cluster_token,
        Arc::clone(&pve),
        Arc::clone(&auth),
        ws_keepalive,
    ));
    let collector_routes = Router::new()
        .route("/api/events", get(handle_events))
        .route("/api/cluster/snapshot", get(handle_cluster_snapshot))
        .with_state(ScopedCollectorState { auth, collector });

    Router::new()
        .merge(collector_routes)
        .merge(cluster_routes)
        .merge(blueprint_routes)
        .merge(journal_routes)
        .merge(guest_routes)
        .merge(storage_routes)
        .merge(node_routes)
        .merge(proxy_routes)
        .merge(ws_routes)
        .fallback(handle_scoped_not_found)
}

pub async fn dispatch_router(mut router: Router, req: Request) -> Response {
    std::future::poll_fn(|cx| <Router as Service<Request>>::poll_ready(&mut router, cx))
        .await
        .expect("Axum Router poll_ready is infallible");
    <Router as Service<Request>>::call(&mut router, req)
        .await
        .expect("Axum Router call is infallible")
}

#[derive(Clone)]
pub struct FleetRouterState {
    pub fleet: Arc<FleetRegistry>,
}

impl FromRef<FleetRouterState> for Arc<AuthManager> {
    fn from_ref(state: &FleetRouterState) -> Self {
        Arc::clone(&state.fleet.auth)
    }
}

pub struct FleetRegistry {
    default_cluster_id: String,
    clusters: StdRwLock<Vec<Arc<ClusterRuntime>>>,
    session_active_cluster: DashMap<String, String>,
    use_system_proxy: bool,
    ca_cert: Option<PathBuf>,
    poll_interval: Duration,
    panel_port: u16,
    ws_keepalive: Duration,
    trusted_proxies: Arc<Vec<crate::config::IpNet>>,
    auth: Arc<AuthManager>,
    blueprints: Arc<BlueprintStore>,
    journal: Arc<RevisionJournal>,
}

impl FleetRegistry {
    /// Wraps an existing single-cluster runtime into a 1-cluster `FleetRegistry`
    /// so single-cluster tests and setups work identically through fleet routing.
    pub fn from_single_cluster(
        config: &AppConfig,
        pve: Arc<PveClient>,
        auth: Arc<AuthManager>,
        collector: Arc<ClusterCollector>,
        capabilities: Arc<RwLock<Option<PveCapabilities>>>,
        source: ClusterSource,
    ) -> Arc<Self> {
        let profile = config.clusters.first().cloned().unwrap_or_else(|| {
            let (id, name) = if config.mock_pve {
                ("prod-dc1".to_string(), "Production DC-1".to_string())
            } else {
                ("default".to_string(), "Default Cluster".to_string())
            };
            ClusterProfileConfig {
                id,
                name,
                pve_urls: config.pve_urls.clone(),
                token: config.token.clone(),
                insecure: config.insecure,
            }
        });
        let blueprints = BlueprintStore::from_optional_file(config.blueprints_file.clone());
        let default_id = profile.id.clone();
        let journal = if config.mock_pve {
            RevisionJournal::new_with_mock_seed(&default_id)
        } else {
            RevisionJournal::new()
        };
        let panel_port = config.listen.port();
        let ws_keepalive = Duration::from_secs(config.ws_keepalive_secs);
        let trusted_proxies = Arc::new(config.trusted_proxies.clone());
        let runtime = ClusterRuntime::new(
            profile.id,
            profile.name,
            profile.pve_urls,
            profile.insecure,
            source,
            profile.token,
            pve,
            collector,
            capabilities,
            Arc::clone(&auth),
            Arc::clone(&blueprints),
            Arc::clone(&journal),
            panel_port,
            ws_keepalive,
            Arc::clone(&trusted_proxies),
        );
        Arc::new(Self {
            default_cluster_id: default_id,
            clusters: StdRwLock::new(vec![runtime]),
            session_active_cluster: DashMap::new(),
            use_system_proxy: config.use_system_proxy,
            ca_cert: config.ca_cert.clone(),
            poll_interval: Duration::from_millis(config.poll_interval_ms),
            panel_port,
            ws_keepalive,
            trusted_proxies,
            auth,
            blueprints,
            journal,
        })
    }

    /// Initializes a `FleetRegistry` from a primary pre-built cluster runtime plus any
    /// additional configured/mock cluster profiles.
    #[allow(clippy::too_many_arguments)]
    pub fn from_profiles_with_primary(
        config: &AppConfig,
        auth: Arc<AuthManager>,
        primary_profile: ClusterProfileConfig,
        primary_source: ClusterSource,
        primary_pve: Arc<PveClient>,
        primary_collector: Arc<ClusterCollector>,
        primary_capabilities: Arc<RwLock<Option<PveCapabilities>>>,
        additional_profiles: Vec<(ClusterProfileConfig, ClusterSource)>,
    ) -> Result<Arc<Self>, AppError> {
        let blueprints = BlueprintStore::from_optional_file(config.blueprints_file.clone());
        let default_cluster_id = primary_profile.id.clone();
        let journal = if config.mock_pve {
            RevisionJournal::new_with_mock_seed(&default_cluster_id)
        } else {
            RevisionJournal::new()
        };
        let panel_port = config.listen.port();
        let ws_keepalive = Duration::from_secs(config.ws_keepalive_secs);
        let trusted_proxies = Arc::new(config.trusted_proxies.clone());
        let mut runtimes = Vec::with_capacity(1 + additional_profiles.len());
        let mut seen = HashSet::new();
        seen.insert(primary_profile.id.clone());

        runtimes.push(ClusterRuntime::new(
            primary_profile.id,
            primary_profile.name,
            primary_profile.pve_urls,
            primary_profile.insecure,
            primary_source,
            primary_profile.token,
            primary_pve,
            primary_collector,
            primary_capabilities,
            Arc::clone(&auth),
            Arc::clone(&blueprints),
            Arc::clone(&journal),
            panel_port,
            ws_keepalive,
            Arc::clone(&trusted_proxies),
        ));

        for (prof, src) in additional_profiles {
            if !seen.insert(prof.id.clone()) {
                return Err(AppError::Config(format!(
                    "duplicate cluster id '{}' in fleet registry",
                    prof.id
                )));
            }
            let pve = Arc::new(PveClient::new(PveClientOptions {
                urls: prof.pve_urls.clone(),
                insecure: prof.insecure,
                ca_cert: config.ca_cert.clone(),
                use_system_proxy: config.use_system_proxy,
                ..Default::default()
            })?);
            let capabilities = Arc::new(RwLock::new(None));
            let collector = ClusterCollector::new_for_cluster(
                prof.id.clone(),
                prof.token.clone(),
                Arc::clone(&pve),
                Arc::clone(&auth),
                Duration::from_millis(config.poll_interval_ms),
            );
            runtimes.push(ClusterRuntime::new(
                prof.id,
                prof.name,
                prof.pve_urls,
                prof.insecure,
                src,
                prof.token,
                pve,
                collector,
                capabilities,
                Arc::clone(&auth),
                Arc::clone(&blueprints),
                Arc::clone(&journal),
                panel_port,
                ws_keepalive,
                Arc::clone(&trusted_proxies),
            ));
        }

        Ok(Arc::new(Self {
            default_cluster_id,
            clusters: StdRwLock::new(runtimes),
            session_active_cluster: DashMap::new(),
            use_system_proxy: config.use_system_proxy,
            ca_cert: config.ca_cert.clone(),
            poll_interval: Duration::from_millis(config.poll_interval_ms),
            panel_port,
            ws_keepalive,
            trusted_proxies,
            auth,
            blueprints,
            journal,
        }))
    }

    pub fn blueprints(&self) -> Arc<BlueprintStore> {
        Arc::clone(&self.blueprints)
    }

    pub fn journal(&self) -> Arc<RevisionJournal> {
        Arc::clone(&self.journal)
    }

    pub fn default_cluster_id(&self) -> &str {
        &self.default_cluster_id
    }

    pub fn all_clusters(&self) -> Vec<Arc<ClusterRuntime>> {
        self.clusters.read().unwrap().clone()
    }

    pub fn cluster_count(&self) -> usize {
        self.clusters.read().unwrap().len()
    }

    pub fn get_cluster(&self, id: &str) -> Option<Arc<ClusterRuntime>> {
        self.clusters
            .read()
            .unwrap()
            .iter()
            .find(|c| c.id == id)
            .cloned()
    }

    pub fn default_cluster(&self) -> Arc<ClusterRuntime> {
        let guard = self.clusters.read().unwrap();
        guard
            .iter()
            .find(|c| c.id == self.default_cluster_id)
            .or_else(|| guard.first())
            .cloned()
            .expect("FleetRegistry always contains at least one default cluster")
    }

    pub fn start_all_collectors(&self) {
        for c in self.all_clusters() {
            c.start_collector();
        }
    }

    pub fn stop_all_collectors(&self) {
        for c in self.all_clusters() {
            c.stop_collector();
        }
    }

    /// Spawns a fleet-aware background task that renews expiring Proxmox tickets strictly
    /// against the specific cluster that issued each ticket (never crossing cluster boundaries).
    pub fn spawn_ticket_renewal_task(self: &Arc<Self>) -> JoinHandle<()> {
        let fleet = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                let _ = fleet
                    .auth
                    .renew_due_tickets_with(PVE_TICKET_RENEW_AFTER, |cid| {
                        fleet.get_cluster(cid).map(|rt| Arc::clone(&rt.pve))
                    })
                    .await;
            }
        })
    }

    pub fn clear_session(&self, session_id: &str) {
        self.session_active_cluster.remove(session_id);
    }

    pub fn active_cluster_id_for_session(&self, session_id: &str) -> String {
        if let Some(entry) = self.session_active_cluster.get(session_id) {
            let cid = entry.value().clone();
            drop(entry);
            if self.get_cluster(&cid).is_some() {
                return cid;
            }
            self.session_active_cluster.remove(session_id);
        }
        self.default_cluster_id.clone()
    }

    /// Resolves the target cluster for an HTTP/SSE/WS request:
    /// 1. Explicit `X-Cluster-Id` header (validated -> 400 malformed, 404 unknown)
    /// 2. Optional `?cluster=` query param when `allow_query_override` is true (SSE/WS)
    /// 3. Session-bound active cluster (`POST /api/clusters/:id/activate`)
    /// 4. Registry default cluster
    pub fn resolve_for_request(
        &self,
        headers: &HeaderMap,
        uri: &Uri,
        allow_query_override: bool,
    ) -> Result<Arc<ClusterRuntime>, AppError> {
        let explicit_raw = match headers
            .get(CLUSTER_ID_HEADER)
            .map(|v| {
                v.to_str()
                    .map(str::to_string)
                    .map_err(|_| AppError::BadRequest("invalid X-Cluster-Id header".to_string()))
            })
            .transpose()?
        {
            Some(id) => Some(id),
            None if allow_query_override => extract_query_param(uri, "cluster")?,
            None => None,
        };

        if let Some(raw_id) = explicit_raw {
            let valid_id = validate_cluster_id(&raw_id)?;
            return self
                .get_cluster(&valid_id)
                .ok_or_else(|| AppError::NotFound(format!("Unknown cluster '{valid_id}'")));
        }

        if let Some(sid) = extract_session_cookie(headers)
            && self.auth.sessions.get_valid(&sid).is_some()
        {
            let active_id = self.active_cluster_id_for_session(&sid);
            if let Some(rt) = self.get_cluster(&active_id) {
                return Ok(rt);
            }
        }

        Ok(self.default_cluster())
    }

    pub fn add_runtime_cluster(
        &self,
        profile: ClusterProfileConfig,
    ) -> Result<Arc<ClusterRuntime>, AppError> {
        let mut guard = self.clusters.write().unwrap();
        if guard.len() >= MAX_RUNTIME_CLUSTERS {
            return Err(AppError::BadRequest(format!(
                "maximum number of clusters ({MAX_RUNTIME_CLUSTERS}) reached"
            )));
        }
        if guard.iter().any(|c| c.id == profile.id) {
            return Err(AppError::Conflict(format!(
                "Cluster '{}' already exists",
                profile.id
            )));
        }
        let pve = Arc::new(PveClient::new(PveClientOptions {
            urls: profile.pve_urls.clone(),
            insecure: profile.insecure,
            ca_cert: self.ca_cert.clone(),
            use_system_proxy: self.use_system_proxy,
            ..Default::default()
        })?);
        let capabilities = Arc::new(RwLock::new(None));
        let collector = ClusterCollector::new_for_cluster(
            profile.id.clone(),
            profile.token.clone(),
            Arc::clone(&pve),
            Arc::clone(&self.auth),
            self.poll_interval,
        );
        let rt = ClusterRuntime::new(
            profile.id,
            profile.name,
            profile.pve_urls,
            profile.insecure,
            ClusterSource::Runtime,
            profile.token,
            pve,
            collector,
            capabilities,
            Arc::clone(&self.auth),
            Arc::clone(&self.blueprints),
            Arc::clone(&self.journal),
            self.panel_port,
            self.ws_keepalive,
            Arc::clone(&self.trusted_proxies),
        );
        rt.start_collector();
        guard.push(Arc::clone(&rt));
        Ok(rt)
    }

    pub fn remove_runtime_cluster(&self, id: &str) -> Result<Arc<ClusterRuntime>, AppError> {
        let valid_id = validate_cluster_id(id)?;
        let removed = {
            let mut guard = self.clusters.write().unwrap();
            let pos = guard
                .iter()
                .position(|c| c.id == valid_id)
                .ok_or_else(|| AppError::NotFound(format!("Cluster '{valid_id}' not found")))?;
            if !guard[pos].source.is_runtime() {
                return Err(AppError::BadRequest(format!(
                    "Cluster '{valid_id}' is a configured/built-in profile and cannot be deleted at runtime"
                )));
            }
            guard.remove(pos)
        };

        removed.stop_collector();
        self.auth.sessions.purge_cluster_tickets(&valid_id);
        let sessions_to_reset: Vec<String> = self
            .session_active_cluster
            .iter()
            .filter(|e| e.value().as_str() == valid_id)
            .map(|e| e.key().clone())
            .collect();
        for sid in sessions_to_reset {
            self.session_active_cluster
                .insert(sid, self.default_cluster_id.clone());
        }
        Ok(removed)
    }
}

pub fn fleet_router() -> Router<FleetRouterState> {
    Router::new()
        .route(
            "/api/clusters",
            get(handle_list_clusters).post(handle_create_cluster),
        )
        .route("/api/clusters/{id}/activate", post(handle_activate_cluster))
        .route("/api/clusters/{id}", delete(handle_delete_cluster))
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}/remote-migrate",
            post(handle_fleet_remote_migrate),
        )
}

#[derive(Debug, Clone, Serialize)]
pub struct ClusterHealthSummary {
    pub online: bool,
    pub quorate: bool,
    pub standalone: bool,
    pub cluster_name: String,
    pub total_nodes: usize,
    pub online_nodes: usize,
    pub total_guests: usize,
    pub running_guests: usize,
    pub total_vms: usize,
    pub running_vms: usize,
    pub total_cts: usize,
    pub running_cts: usize,
    pub cpu_ratio: f64,
    pub maxcpu: u64,
    pub mem_used: u64,
    pub mem_total: u64,
    pub mem_ratio: f64,
    pub disk_used: u64,
    pub disk_total: u64,
    pub disk_ratio: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pve_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub failover: FailoverState,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClusterSummaryDto {
    pub id: String,
    pub name: String,
    pub urls: Vec<String>,
    pub source: ClusterSource,
    pub runtime: bool,
    pub insecure: bool,
    pub has_token: bool,
    pub active: bool,
    pub health: ClusterHealthSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<PveCapabilities>,
}

#[derive(Deserialize)]
struct CreateClusterRequest {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    pve_urls: Vec<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    insecure: Option<bool>,
}

async fn ensure_cluster_warmed(
    fleet: &FleetRegistry,
    rt: &Arc<ClusterRuntime>,
    session: &crate::auth::session::PanelSession,
) {
    let snap = rt.collector.snapshot().await;
    if snap.seq > 0 && rt.capabilities.read().await.is_some() {
        return;
    }
    if let Ok(up_auth) = fleet
        .auth
        .upstream_auth_for_cluster(&rt.id, rt.token_ref(), session)
    {
        if snap.seq == 0 {
            let _ = tokio::time::timeout(
                Duration::from_millis(2500),
                rt.collector.ensure_initial_poll(&up_auth),
            )
            .await;
        }
        if rt.capabilities.read().await.is_none() {
            let _ = tokio::time::timeout(
                Duration::from_millis(2500),
                fleet
                    .auth
                    .ensure_capabilities_detected_for(&rt.pve, &rt.capabilities, &up_auth),
            )
            .await;
        }
    }
}

async fn build_cluster_summary_dto(
    rt: &ClusterRuntime,
    active_cluster_id: &str,
) -> ClusterSummaryDto {
    let snap = rt.collector.snapshot().await;
    let caps = rt.capabilities.read().await.clone();

    let mut total_nodes = 0usize;
    let mut online_nodes = 0usize;
    let mut maxcpu_total = 0u64;
    let mut cpu_weighted = 0.0f64;
    let mut mem_used = 0u64;
    let mut mem_total = 0u64;
    let mut total_vms = 0usize;
    let mut running_vms = 0usize;
    let mut total_cts = 0usize;
    let mut running_cts = 0usize;
    let mut seen_shared_storages = HashSet::new();
    let mut disk_used = 0u64;
    let mut disk_total = 0u64;

    for r in &snap.resources {
        match r.get("type").and_then(|v| v.as_str()).unwrap_or("") {
            "node" => {
                total_nodes += 1;
                if r.get("status").and_then(|v| v.as_str()) == Some("online") {
                    online_nodes += 1;
                }
                let mc = get_flex_u64(r, "maxcpu").unwrap_or(0);
                let c = get_flex_f64(r, "cpu").unwrap_or(0.0);
                maxcpu_total = maxcpu_total.saturating_add(mc);
                cpu_weighted += c * (mc as f64);
                mem_used = mem_used.saturating_add(get_flex_u64(r, "mem").unwrap_or(0));
                mem_total = mem_total.saturating_add(get_flex_u64(r, "maxmem").unwrap_or(0));
            }
            "qemu" => {
                total_vms += 1;
                if r.get("status").and_then(|v| v.as_str()) == Some("running") {
                    running_vms += 1;
                }
            }
            "lxc" => {
                total_cts += 1;
                if r.get("status").and_then(|v| v.as_str()) == Some("running") {
                    running_cts += 1;
                }
            }
            "storage" => {
                let shared = get_flex_bool(r, "shared").unwrap_or(false);
                if shared {
                    let sname = r
                        .get("storage")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if !seen_shared_storages.insert(sname) {
                        continue;
                    }
                }
                disk_used = disk_used.saturating_add(get_flex_u64(r, "disk").unwrap_or(0));
                disk_total = disk_total.saturating_add(get_flex_u64(r, "maxdisk").unwrap_or(0));
            }
            _ => {}
        }
    }

    let qstatus = derive_quorum_status(&snap.cluster_status, &snap.resources);
    let cluster_name = qstatus.cluster_name.unwrap_or_else(|| rt.id.clone());
    let quorate = snap.connected && qstatus.quorate;
    let standalone = qstatus.standalone;

    let cpu_ratio = if maxcpu_total > 0 {
        cpu_weighted / (maxcpu_total as f64)
    } else {
        0.0
    };
    let mem_ratio = if mem_total > 0 {
        (mem_used as f64) / (mem_total as f64)
    } else {
        0.0
    };
    let disk_ratio = if disk_total > 0 {
        (disk_used as f64) / (disk_total as f64)
    } else {
        0.0
    };

    let pve_version = caps.as_ref().map(|c| c.version.raw_version.clone());

    ClusterSummaryDto {
        id: rt.id.clone(),
        name: rt.name.clone(),
        urls: rt.sanitized_urls(),
        source: rt.source,
        runtime: rt.source.is_runtime(),
        insecure: rt.insecure,
        has_token: rt.has_token(),
        active: rt.id == active_cluster_id,
        health: ClusterHealthSummary {
            online: snap.connected,
            quorate,
            standalone,
            cluster_name,
            total_nodes,
            online_nodes,
            total_guests: total_vms + total_cts,
            running_guests: running_vms + running_cts,
            total_vms,
            running_vms,
            total_cts,
            running_cts,
            cpu_ratio,
            maxcpu: maxcpu_total,
            mem_used,
            mem_total,
            mem_ratio,
            disk_used,
            disk_total,
            disk_ratio,
            pve_version,
            last_error: snap.last_error.map(|e| sanitize_secrets(&e)),
            failover: snap.failover,
        },
        capabilities: caps,
    }
}

async fn handle_list_clusters(
    State(state): State<FleetRouterState>,
    req_session: RequirePanelSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let fleet = &state.fleet;
    let clusters = fleet.all_clusters();
    let warm_futs = clusters
        .iter()
        .map(|rt| ensure_cluster_warmed(fleet, rt, &req_session.session));
    futures_util::future::join_all(warm_futs).await;

    let active_id = fleet.active_cluster_id_for_session(&req_session.session.session_id);
    let mut items = Vec::with_capacity(clusters.len());
    for rt in &clusters {
        items.push(build_cluster_summary_dto(rt, &active_id).await);
    }

    let payload = sanitize_json_value(serde_json::json!({
        "active_cluster_id": active_id,
        "default_cluster_id": fleet.default_cluster_id(),
        "clusters": items,
    }));
    Ok(Json(payload))
}

async fn handle_create_cluster(
    State(state): State<FleetRouterState>,
    req_session: RequirePanelSession,
    body: Bytes,
) -> Result<(StatusCode, Json<serde_json::Value>), AppError> {
    let req: CreateClusterRequest = serde_json::from_slice(&body).map_err(|_| {
        AppError::BadRequest("invalid JSON payload for cluster profile".to_string())
    })?;
    let fleet = &state.fleet;
    let id = validate_cluster_id(&req.id)?;
    let name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| id.clone());
    if name.len() > 128 || name.chars().any(|c| c.is_control()) {
        return Err(AppError::BadRequest(
            "cluster name must be 1..=128 printable characters".to_string(),
        ));
    }

    let raw_urls: Vec<String> = req
        .pve_urls
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if raw_urls.is_empty() || raw_urls.len() > MAX_CLUSTER_URLS {
        return Err(AppError::BadRequest(format!(
            "pve_urls must contain between 1 and {MAX_CLUSTER_URLS} URLs"
        )));
    }
    let mut parsed_urls = Vec::with_capacity(raw_urls.len());
    for raw in &raw_urls {
        let u = Url::parse(raw).map_err(|_| {
            AppError::BadRequest(
                "invalid PVE URL: expected http:// or https:// with a valid host".to_string(),
            )
        })?;
        if (u.scheme() != "http" && u.scheme() != "https") || u.host_str().is_none() {
            return Err(AppError::BadRequest(
                "PVE URL must use http:// or https:// with a valid host".to_string(),
            ));
        }
        if !u.username().is_empty() || u.password().is_some() {
            return Err(AppError::BadRequest(
                "PVE URL must not embed username or password credentials; use the token field instead"
                    .to_string(),
            ));
        }
        parsed_urls.push(u);
    }

    let token = match req
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            if fleet.auth.require_tfa {
                return Err(AppError::BadRequest(
                    "API tokens cannot be configured while --require-tfa is enabled; use Pass-Through ticket authentication with 2FA"
                        .to_string(),
                ));
            }
            Some(
                ApiTokenConfig::parse(raw)
                    .map_err(|e| AppError::BadRequest(sanitize_secrets(&e.to_string())))?,
            )
        }
        None => None,
    };

    let profile = ClusterProfileConfig {
        id,
        name,
        pve_urls: parsed_urls,
        token,
        insecure: req.insecure.unwrap_or(true),
    };
    let rt = fleet.add_runtime_cluster(profile)?;
    ensure_cluster_warmed(fleet, &rt, &req_session.session).await;

    let active_id = fleet.active_cluster_id_for_session(&req_session.session.session_id);
    let dto = build_cluster_summary_dto(&rt, &active_id).await;
    let payload = sanitize_json_value(serde_json::json!({
        "cluster": dto,
        "active_cluster_id": active_id,
    }));
    Ok((StatusCode::CREATED, Json(payload)))
}

async fn handle_activate_cluster(
    State(state): State<FleetRouterState>,
    req_session: RequirePanelSession,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    let fleet = &state.fleet;
    let valid_id = validate_cluster_id(&id)?;
    let rt = fleet
        .get_cluster(&valid_id)
        .ok_or_else(|| AppError::NotFound(format!("Cluster '{valid_id}' not found")))?;

    fleet
        .session_active_cluster
        .insert(req_session.session.session_id.clone(), rt.id.clone());

    ensure_cluster_warmed(fleet, &rt, &req_session.session).await;
    let dto = build_cluster_summary_dto(&rt, &rt.id).await;
    let payload = sanitize_json_value(serde_json::json!({
        "active_cluster_id": rt.id,
        "cluster": dto,
    }));
    Ok(Json(payload))
}

async fn handle_delete_cluster(
    State(state): State<FleetRouterState>,
    req_session: RequirePanelSession,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    let fleet = &state.fleet;
    let removed = fleet.remove_runtime_cluster(&id)?;
    let active_id = fleet.active_cluster_id_for_session(&req_session.session.session_id);
    let payload = sanitize_json_value(serde_json::json!({
        "deleted": removed.id,
        "active_cluster_id": active_id,
    }));
    Ok(Json(payload))
}

fn sanitize_url_for_display(u: &Url) -> String {
    let mut cloned = u.clone();
    if !cloned.username().is_empty() || cloned.password().is_some() {
        let _ = cloned.set_username("");
        let _ = cloned.set_password(None);
    }
    cloned.set_query(None);
    cloned.set_fragment(None);
    sanitize_secrets(cloned.as_str())
}

fn extract_query_param(uri: &Uri, name: &str) -> Result<Option<String>, AppError> {
    let Some(query) = uri.query() else {
        return Ok(None);
    };
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == name {
            let decoded = percent_decode_str(v).decode_utf8().map_err(|_| {
                AppError::BadRequest(format!("invalid UTF-8 in '{name}' query parameter"))
            })?;
            return Ok(Some(decoded.into_owned()));
        }
    }
    Ok(None)
}

// =============================================================================
// Stage M2: Cross-Cluster Fleet Remote Migrate (Server-Side Credential Resolution)
// =============================================================================

#[derive(Deserialize)]
struct FleetRemoteMigrateRequest {
    target_cluster_id: String,
    target_node: String,
    target_storage: String,
    target_bridge: String,
    #[serde(default)]
    target_vmid: Option<u32>,
    #[serde(default = "default_true_bool")]
    online: bool,
    #[serde(default)]
    delete_source: bool,
    #[serde(default)]
    bwlimit: Option<u64>,
}

fn default_true_bool() -> bool {
    true
}

/// Resolves a server-side API token or upstream auth credential for a target cluster without
/// ever exposing it to browser clients or logs.
pub fn resolve_target_endpoint_token(
    target: &ClusterRuntime,
    target_auth: &crate::pve::client::UpstreamAuth,
) -> Result<String, AppError> {
    if let Some(tok) = target.token_ref() {
        return Ok(tok.header_value());
    }
    match target_auth {
        crate::pve::client::UpstreamAuth::ApiToken { header_value } => Ok(header_value.clone()),
        crate::pve::client::UpstreamAuth::Ticket { .. } if target.source == ClusterSource::Mock => {
            Ok(format!(
                "PVEAPIToken={}",
                crate::pve::mock::DEFAULT_MOCK_TOKEN
            ))
        }
        _ => Err(AppError::BadRequest(format!(
            "Target cluster '{}' requires a server-side API token configured in FleetRegistry for remote_migrate",
            target.id
        ))),
    }
}

pub struct RemoteMigrateExecParams<'a> {
    pub source_cluster: &'a Arc<ClusterRuntime>,
    pub source_auth: &'a crate::pve::client::UpstreamAuth,
    pub target_cluster: &'a Arc<ClusterRuntime>,
    pub target_auth: &'a crate::pve::client::UpstreamAuth,
    pub source_node: &'a str,
    pub guest_type: &'a str,
    pub vmid: u32,
    pub target_node: &'a str,
    pub target_storage: &'a str,
    pub target_bridge: &'a str,
    pub target_vmid: Option<u32>,
    pub online: bool,
    pub delete_source: bool,
    pub bwlimit: Option<u64>,
    pub actor: &'a str,
    pub journal: &'a RevisionJournal,
}

pub async fn execute_fleet_remote_migrate(
    params: RemoteMigrateExecParams<'_>,
) -> Result<serde_json::Value, AppError> {
    crate::security::validate_strict_identifier(params.source_node, "node")?;
    crate::security::validate_strict_identifier(params.target_node, "target_node")?;
    crate::security::validate_strict_identifier(params.target_storage, "target_storage")?;
    crate::security::validate_strict_identifier(params.target_bridge, "target_bridge")?;
    crate::security::validate_vmid(params.vmid)?;
    if let Some(tv) = params.target_vmid {
        crate::security::validate_vmid(tv)?;
    }
    if params.guest_type != "qemu" && params.guest_type != "lxc" {
        return Err(AppError::BadRequest(
            "guest_type must be 'qemu' or 'lxc'".to_string(),
        ));
    }
    if params.source_cluster.id == params.target_cluster.id {
        return Err(AppError::BadRequest(
            "target_cluster_id must differ from the source cluster; use same-cluster migrate instead"
                .to_string(),
        ));
    }

    let enc_src_node = percent_encoding::utf8_percent_encode(
        params.source_node,
        percent_encoding::NON_ALPHANUMERIC,
    )
    .to_string();
    let enc_dst_node = percent_encoding::utf8_percent_encode(
        params.target_node,
        percent_encoding::NON_ALPHANUMERIC,
    )
    .to_string();

    // 1. Inspect source guest config & enforce protection=1 guard when delete_source=true
    let src_cfg: serde_json::Value = params
        .source_cluster
        .pve
        .get_json(
            &format!(
                "/api2/json/nodes/{enc_src_node}/{}/{}/config",
                params.guest_type, params.vmid
            ),
            params.source_auth,
        )
        .await?;
    let protected = get_flex_bool(&src_cfg, "protection").unwrap_or(false);
    if params.delete_source && protected {
        return Err(AppError::BadRequest(format!(
            "Guest {}/{} has protection=1 enabled; disable protection before destructive remote migration (delete_source=true)",
            params.guest_type, params.vmid
        )));
    }

    // 2. Validate target node, storage, and bridge on the target cluster server-side
    let target_nodes: Vec<serde_json::Value> = params
        .target_cluster
        .pve
        .get_json("/api2/json/nodes", params.target_auth)
        .await?;
    if !target_nodes
        .iter()
        .any(|n| n.get("node").and_then(|v| v.as_str()) == Some(params.target_node))
    {
        return Err(AppError::BadRequest(format!(
            "target_node '{}' not found in cluster '{}'",
            params.target_node, params.target_cluster.id
        )));
    }
    let target_storages: Vec<serde_json::Value> = params
        .target_cluster
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc_dst_node}/storage"),
            params.target_auth,
        )
        .await?;
    if !target_storages
        .iter()
        .any(|s| s.get("storage").and_then(|v| v.as_str()) == Some(params.target_storage))
    {
        return Err(AppError::BadRequest(format!(
            "target_storage '{}' not found on node '{}' in cluster '{}'",
            params.target_storage, params.target_node, params.target_cluster.id
        )));
    }
    let target_nets: Vec<serde_json::Value> = params
        .target_cluster
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc_dst_node}/network"),
            params.target_auth,
        )
        .await?;
    if !target_nets
        .iter()
        .any(|b| b.get("iface").and_then(|v| v.as_str()) == Some(params.target_bridge))
    {
        return Err(AppError::BadRequest(format!(
            "target_bridge '{}' not found on node '{}' in cluster '{}'",
            params.target_bridge, params.target_node, params.target_cluster.id
        )));
    }

    // 3. Build server-side target-endpoint (credentials stay strictly server-side)
    let target_url = params.target_cluster.pve.active_url();
    let target_host = target_url
        .host_str()
        .ok_or_else(|| AppError::Internal("target cluster URL missing host".to_string()))?;
    let target_port = target_url
        .port_or_known_default()
        .unwrap_or(crate::config::DEFAULT_PVE_PORT);
    let target_scheme = target_url.scheme();
    let target_token_hdr =
        resolve_target_endpoint_token(params.target_cluster, params.target_auth)?;
    let target_endpoint = format!(
        "host={target_host},port={target_port},scheme={target_scheme},apitoken={target_token_hdr}"
    );

    let dest_vmid = params.target_vmid.unwrap_or(params.vmid);
    let mut form = vec![
        ("target-endpoint".to_string(), target_endpoint),
        ("target-node".to_string(), params.target_node.to_string()),
        (
            "target-storage".to_string(),
            params.target_storage.to_string(),
        ),
        (
            "target-bridge".to_string(),
            params.target_bridge.to_string(),
        ),
        ("target-vmid".to_string(), dest_vmid.to_string()),
        (
            "online".to_string(),
            if params.online { "1" } else { "0" }.to_string(),
        ),
        (
            "delete".to_string(),
            if params.delete_source { "1" } else { "0" }.to_string(),
        ),
    ];
    if let Some(bw) = params.bwlimit {
        form.push(("bwlimit".to_string(), bw.to_string()));
    }

    let upid_val: serde_json::Value = params
        .source_cluster
        .pve
        .post_form_json(
            &format!(
                "/api2/json/nodes/{enc_src_node}/{}/{}/remote_migrate",
                params.guest_type, params.vmid
            ),
            &form,
            params.source_auth,
        )
        .await?;
    let upid = upid_val.as_str().unwrap_or("").to_string();

    params.source_cluster.collector.notify_wake();
    params.target_cluster.collector.notify_wake();

    let mut after_map = std::collections::BTreeMap::new();
    after_map.insert(
        "target_cluster_id".to_string(),
        serde_json::json!(params.target_cluster.id),
    );
    after_map.insert(
        "target_node".to_string(),
        serde_json::json!(params.target_node),
    );
    after_map.insert(
        "target_storage".to_string(),
        serde_json::json!(params.target_storage),
    );
    after_map.insert(
        "target_bridge".to_string(),
        serde_json::json!(params.target_bridge),
    );
    after_map.insert("target_vmid".to_string(), serde_json::json!(dest_vmid));
    after_map.insert(
        "delete_source".to_string(),
        serde_json::json!(if params.delete_source { 1 } else { 0 }),
    );
    params.journal.record(RecordParams {
        cluster_id: params.source_cluster.id.clone(),
        target: guest_target(params.vmid),
        actor: params.actor.to_string(),
        operation: format!(
            "Cross-Cluster Remote Migrate -> {}:{} ({})",
            params.target_cluster.id, params.target_node, dest_vmid
        ),
        before_raw: std::collections::BTreeMap::new(),
        after_raw: after_map,
        forced_modified_keys: std::collections::BTreeSet::new(),
        digest: None,
        rollback_of: None,
        custom_rev_id: None,
        custom_timestamp_ms: None,
    });

    Ok(sanitize_json_value(serde_json::json!({
        "upid": upid,
        "source_cluster_id": params.source_cluster.id,
        "source_node": params.source_node,
        "guest_type": params.guest_type,
        "vmid": params.vmid,
        "target_cluster_id": params.target_cluster.id,
        "target_node": params.target_node,
        "target_storage": params.target_storage,
        "target_bridge": params.target_bridge,
        "target_vmid": dest_vmid,
        "online": params.online,
        "delete_source": params.delete_source
    })))
}

async fn handle_fleet_remote_migrate(
    State(state): State<FleetRouterState>,
    req_session: RequirePanelSession,
    headers: HeaderMap,
    uri: Uri,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
    Json(req): Json<FleetRemoteMigrateRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let fleet = &state.fleet;
    let source_rt = fleet.resolve_for_request(&headers, &uri, false)?;
    let target_id = validate_cluster_id(&req.target_cluster_id)?;
    let target_rt = fleet
        .get_cluster(&target_id)
        .ok_or_else(|| AppError::NotFound(format!("Unknown target cluster '{target_id}'")))?;

    let source_auth = fleet.auth.upstream_auth_for_cluster(
        &source_rt.id,
        source_rt.token_ref(),
        &req_session.session,
    )?;
    let target_auth = match fleet.auth.upstream_auth_for_cluster(
        &target_rt.id,
        target_rt.token_ref(),
        &req_session.session,
    ) {
        Ok(a) => a,
        Err(_) if target_rt.source == ClusterSource::Mock => {
            crate::pve::client::UpstreamAuth::ApiToken {
                header_value: format!("PVEAPIToken={}", crate::pve::mock::DEFAULT_MOCK_TOKEN),
            }
        }
        Err(e) => return Err(e),
    };

    let result = execute_fleet_remote_migrate(RemoteMigrateExecParams {
        source_cluster: &source_rt,
        source_auth: &source_auth,
        target_cluster: &target_rt,
        target_auth: &target_auth,
        source_node: &node,
        guest_type: &guest_type,
        vmid,
        target_node: req.target_node.trim(),
        target_storage: req.target_storage.trim(),
        target_bridge: req.target_bridge.trim(),
        target_vmid: req.target_vmid,
        online: req.online,
        delete_source: req.delete_source,
        bwlimit: req.bwlimit,
        actor: &req_session.session.username,
        journal: &fleet.journal,
    })
    .await?;

    let upid = result
        .get("upid")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    Ok(Json(serde_json::json!({
        "upid": upid,
        "data": result
    })))
}
