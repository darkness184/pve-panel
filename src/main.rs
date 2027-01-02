use clap::Parser;
use pve_panel::auth::AuthManager;
use pve_panel::auth::jail::run_cli_auth_unlock;
use pve_panel::config::{
    AppConfig, AuthCommand, CliArgs, CliCommand, ConfigCommand, DoctorArgs, McpCommand,
    McpStdioArgs, run_cli_config_migrate,
};
use pve_panel::doctor::{build_cli_diagnostics, build_live_diagnostics, print_doctor_report};
use pve_panel::error::sanitize_secrets;
use pve_panel::mcp::McpServer;
use pve_panel::mcp::setup::run_cli_setup;
use pve_panel::mcp::stdio::run_stdio_loop;
use pve_panel::mcp::tokens::{McpTokenStore, run_cli_token_command};
use pve_panel::pve::client::{
    PveClient, PveClientOptions, UpstreamAuth, install_ring_crypto_provider,
};
use pve_panel::pve::collector::ClusterCollector;
use pve_panel::pve::compat::{PveCapabilities, detect_capabilities};
use pve_panel::pve::fleet::{ClusterSource, FleetRegistry};
use pve_panel::pve::mock::{DEFAULT_MOCK_TOKEN, MockPveFleet};
use pve_panel::tls::{TlsMode, resolve_tls_material, serve_https};
use pve_panel::updater::{UpdateManager, run_cli_self_update, run_self_test};
use pve_panel::web_assets::WebAssetsConfig;
use pve_panel::{AppState, build_app_router};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use tracing_subscriber::EnvFilter;

struct BootstrappedFleet {
    config: Arc<AppConfig>,
    pve: Arc<PveClient>,
    auth: Arc<AuthManager>,
    collector: Arc<ClusterCollector>,
    capabilities: Arc<RwLock<Option<PveCapabilities>>>,
    fleet: Arc<FleetRegistry>,
    _mock_fleet: Option<MockPveFleet>,
}

async fn bootstrap_fleet(mut config: AppConfig) -> Result<BootstrappedFleet, String> {
    let (mock_fleet, cluster_source) = if config.mock_pve {
        let extra_token_owned = config
            .token
            .as_ref()
            .map(|t| (t.raw_value(), t.user.clone()));
        let extra_token_ref = extra_token_owned
            .as_ref()
            .map(|(raw, user)| (raw.as_str(), user.as_str()));
        match MockPveFleet::spawn(extra_token_ref).await {
            Ok(fleet) => {
                let profiles = fleet.cluster_profiles(config.token.clone());
                config.pve_urls = profiles[0].pve_urls.clone();
                config.clusters = profiles;
                tracing::info!(
                    clusters = ?config.clusters.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
                    "started built-in --mock-pve 3-cluster fleet simulator (prod-dc1, edge-vn, homelab-gpu)"
                );
                (Some(fleet), ClusterSource::Mock)
            }
            Err(err) => {
                return Err(format!(
                    "failed to start built-in --mock-pve fleet simulator: {err}"
                ));
            }
        }
    } else {
        (None, ClusterSource::Config)
    };

    let primary_profile = config.clusters[0].clone();
    let additional_profiles: Vec<_> = config
        .clusters
        .iter()
        .skip(1)
        .cloned()
        .map(|p| (p, cluster_source))
        .collect();

    let pve = PveClient::new(PveClientOptions {
        urls: primary_profile.pve_urls.clone(),
        insecure: primary_profile.insecure,
        ca_cert: config.ca_cert.clone(),
        use_system_proxy: config.use_system_proxy,
        ..Default::default()
    })
    .map(Arc::new)
    .map_err(|err| format!("failed to initialize Proxmox VE client: {err}"))?;

    let capabilities: Arc<RwLock<Option<PveCapabilities>>> = Arc::new(RwLock::new(None));
    let startup_probe_auth = if let Some(tok) = &primary_profile.token {
        Some(UpstreamAuth::ApiToken {
            header_value: tok.header_value(),
        })
    } else if config.mock_pve {
        Some(UpstreamAuth::ApiToken {
            header_value: format!("PVEAPIToken={DEFAULT_MOCK_TOKEN}"),
        })
    } else {
        None
    };

    if let Some(auth) = startup_probe_auth {
        match detect_capabilities(&pve, &auth).await {
            Ok(caps) => {
                tracing::info!(
                    cluster = %primary_profile.id,
                    pve_version = %caps.version.raw_version,
                    sdn = caps.has_sdn,
                    ceph = caps.has_ceph,
                    ha = caps.has_ha,
                    "startup Proxmox VE capability detection complete"
                );
                *capabilities.write().await = Some(caps);
            }
            Err(err) => {
                tracing::warn!(
                    cluster = %primary_profile.id,
                    error = %err,
                    "startup Proxmox VE capability probe failed; will retry on authentication"
                );
            }
        }
    }

    let config = Arc::new(config);
    let auth = AuthManager::new(&config, Arc::clone(&pve), Arc::clone(&capabilities));
    let collector = ClusterCollector::new_for_cluster(
        primary_profile.id.clone(),
        primary_profile.token.clone(),
        Arc::clone(&pve),
        Arc::clone(&auth),
        Duration::from_millis(config.poll_interval_ms),
    );

    let fleet = FleetRegistry::from_profiles_with_primary(
        &config,
        Arc::clone(&auth),
        primary_profile,
        cluster_source,
        Arc::clone(&pve),
        Arc::clone(&collector),
        Arc::clone(&capabilities),
        additional_profiles,
    )
    .map_err(|err| format!("failed to initialize multi-cluster fleet registry: {err}"))?;

    for rt in fleet.all_clusters().into_iter().skip(1) {
        if let Some(tok) = rt.token_ref() {
            let probe = UpstreamAuth::ApiToken {
                header_value: tok.header_value(),
            };
            match detect_capabilities(&rt.pve, &probe).await {
                Ok(caps) => {
                    tracing::info!(
                        cluster = %rt.id,
                        pve_version = %caps.version.raw_version,
                        sdn = caps.has_sdn,
                        ceph = caps.has_ceph,
                        ha = caps.has_ha,
                        "startup Proxmox VE capability detection complete"
                    );
                    *rt.capabilities.write().await = Some(caps);
                }
                Err(err) => {
                    tracing::warn!(
                        cluster = %rt.id,
                        error = %err,
                        "startup Proxmox VE capability probe failed for secondary cluster"
                    );
                }
            }
        }
    }

    Ok(BootstrappedFleet {
        config,
        pve,
        auth,
        collector,
        capabilities,
        fleet,
        _mock_fleet: mock_fleet,
    })
}

async fn run_mcp_stdio(config: AppConfig, args: McpStdioArgs) -> Result<(), String> {
    let boot = bootstrap_fleet(config).await?;
    let mcp_tokens = McpTokenStore::new(boot.config.data_dir.clone());
    let mcp = McpServer::new(
        Arc::clone(&boot.config),
        Arc::clone(&boot.auth),
        Arc::clone(&boot.fleet),
        mcp_tokens,
        TlsMode::Disabled,
    );
    let res = run_stdio_loop(mcp, args)
        .await
        .map_err(|err| err.to_string());
    drop(boot._mock_fleet);
    res
}

async fn run_doctor_cli(config: AppConfig, args: DoctorArgs) -> Result<(), String> {
    let tls_mode = if config.tls_cert.is_some() {
        TlsMode::Explicit
    } else if config.public_mode {
        if pve_panel::tls::DEFAULT_PVE_CERT_CANDIDATES
            .iter()
            .any(|p| std::path::Path::new(p).is_file())
        {
            TlsMode::PveReused
        } else {
            TlsMode::AutoGenerated
        }
    } else if config.auto_tls {
        TlsMode::AutoGenerated
    } else {
        TlsMode::Disabled
    };

    if config.mock_pve {
        let boot = bootstrap_fleet(config).await?;
        let mcp_tokens = McpTokenStore::new(boot.config.data_dir.clone());
        let updater = UpdateManager::from_config(Arc::clone(&boot.config));
        let report = build_live_diagnostics(
            &boot.config,
            &boot.fleet,
            &mcp_tokens,
            &updater,
            tls_mode,
            None,
        )
        .await;
        let res = print_doctor_report(&report, &args).map_err(|e| e.to_string());
        drop(boot._mock_fleet);
        return res;
    }

    let report = build_cli_diagnostics(&config, tls_mode).await;
    print_doctor_report(&report, &args).map_err(|e| e.to_string())
}

#[tokio::main]
async fn main() {
    pve_panel::telemetry::init_process_clock();
    install_ring_crypto_provider();

    let cli = CliArgs::parse();
    let env_map: HashMap<String, String> = std::env::vars().collect();
    let cwd = match std::env::current_dir() {
        Ok(d) => d,
        Err(err) => {
            eprintln!(
                "pve-panel startup error: {}",
                sanitize_secrets(&format!("failed to read current directory: {err}"))
            );
            std::process::exit(1);
        }
    };

    // Fast offline --self-test: zero network, zero port bind, zero disk writes (<2s)
    if cli.self_test {
        if let Err(err) = run_self_test(&cli, &env_map, &cwd) {
            eprintln!(
                "pve-panel self-test failed: {}",
                sanitize_secrets(&err.to_string())
            );
            std::process::exit(1);
        }
        println!("SELF_TEST_OK");
        return;
    }

    // Handle explicit `config migrate` BEFORE auto-migrating in AppConfig::load_from_sources
    if let Some(CliCommand::Config {
        action: ConfigCommand::Migrate(args),
    }) = &cli.command
    {
        init_tracing_stderr("warn");
        if let Err(err) = run_cli_config_migrate(&cli, args, &env_map, &cwd) {
            eprintln!(
                "pve-panel config migrate error: {}",
                sanitize_secrets(&err.to_string())
            );
            std::process::exit(1);
        }
        return;
    }

    let config = match AppConfig::load_from_sources(&cli, &env_map, &cwd) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!(
                "pve-panel startup error: {}",
                sanitize_secrets(&err.to_string())
            );
            std::process::exit(1);
        }
    };

    // Subcommands (especially `mcp stdio` and `doctor --json`) MUST emit logs strictly to stderr
    // so stdout remains 100% pure JSON-RPC / CLI output.
    if let Some(cmd) = cli.command {
        init_tracing_stderr(&config.log_level);
        match cmd {
            CliCommand::Mcp { action } => match action {
                McpCommand::Token { action } => {
                    if let Err(err) = run_cli_token_command(&action, &config.data_dir) {
                        eprintln!(
                            "pve-panel mcp token error: {}",
                            sanitize_secrets(&err.to_string())
                        );
                        std::process::exit(1);
                    }
                }
                McpCommand::Setup(args) => {
                    if let Err(err) = run_cli_setup(&args, &config) {
                        eprintln!(
                            "pve-panel mcp setup error: {}",
                            sanitize_secrets(&err.to_string())
                        );
                        std::process::exit(1);
                    }
                }
                McpCommand::Stdio(args) => {
                    if let Err(err) = run_mcp_stdio(config, args).await {
                        eprintln!("pve-panel mcp stdio error: {}", sanitize_secrets(&err));
                        std::process::exit(1);
                    }
                }
            },
            CliCommand::Auth { action } => match action {
                AuthCommand::Unlock(args) => {
                    if let Err(err) = run_cli_auth_unlock(
                        &config.data_dir,
                        args.ip.as_deref(),
                        args.all,
                        args.json,
                    ) {
                        eprintln!(
                            "pve-panel auth unlock error: {}",
                            sanitize_secrets(&err.to_string())
                        );
                        std::process::exit(1);
                    }
                }
            },
            CliCommand::SelfUpdate(args) => {
                if let Err(err) = run_cli_self_update(&config, &args).await {
                    eprintln!(
                        "pve-panel self-update error: {}",
                        sanitize_secrets(&err.to_string())
                    );
                    std::process::exit(1);
                }
            }
            CliCommand::Doctor(args) => {
                if let Err(err) = run_doctor_cli(config, args).await {
                    eprintln!("pve-panel doctor error: {}", sanitize_secrets(&err));
                    std::process::exit(1);
                }
            }
            CliCommand::Config { .. } => {}
        }
        return;
    }

    init_tracing(&config.log_level);
    config.emit_startup_warnings();

    // Resolve TLS certificate material early so invalid PEMs or PVE certs fail startup immediately
    let resolved_tls = match resolve_tls_material(&config) {
        Ok(tls) => tls,
        Err(err) => {
            tracing::error!(error = %err, "failed to initialize native TLS configuration");
            eprintln!("pve-panel TLS startup error: {err}");
            std::process::exit(1);
        }
    };
    let tls_mode = resolved_tls
        .as_ref()
        .map(|t| t.mode)
        .unwrap_or(TlsMode::Disabled);

    let boot = match bootstrap_fleet(config).await {
        Ok(b) => b,
        Err(err) => {
            tracing::error!(error = %err, "failed to initialize Proxmox VE fleet");
            eprintln!("pve-panel startup error: {err}");
            std::process::exit(1);
        }
    };

    let renewal_task = boot.fleet.spawn_ticket_renewal_task();
    boot.fleet.start_all_collectors();

    let mcp_tokens = McpTokenStore::new(boot.config.data_dir.clone());
    let mcp = McpServer::new(
        Arc::clone(&boot.config),
        Arc::clone(&boot.auth),
        Arc::clone(&boot.fleet),
        Arc::clone(&mcp_tokens),
        tls_mode,
    );

    let update_task = mcp.updater.spawn_background_task();

    let state = AppState {
        web_assets: WebAssetsConfig {
            dev_web_dir: boot.config.dev_web_dir.clone(),
        },
        config: Arc::clone(&boot.config),
        pve: boot.pve,
        auth: boot.auth,
        collector: boot.collector,
        capabilities: boot.capabilities,
        fleet: Arc::clone(&boot.fleet),
        mcp,
        mcp_tokens,
        tls_mode,
    };

    let app = build_app_router(state);
    let listener = match TcpListener::bind(boot.config.listen).await {
        Ok(l) => l,
        Err(err) => {
            tracing::error!(listen = %boot.config.listen, error = %err, "failed to bind listen address");
            std::process::exit(1);
        }
    };

    tracing::info!(
        listen = %boot.config.listen,
        profile = boot.config.profile_label(),
        public_mode = boot.config.public_mode,
        tls_enabled = tls_mode.is_enabled(),
        tls_mode = tls_mode.as_str(),
        tls_source = resolved_tls
            .as_ref()
            .map(|t| t.cert_description.as_str())
            .unwrap_or("plain-http"),
        require_tfa = boot.config.require_tfa,
        mode = if boot.config.is_appliance_mode() { "appliance" } else { "passthrough" },
        mock_pve = boot.config.mock_pve,
        clusters = boot.fleet.cluster_count(),
        dev_web_dir = ?boot.config.dev_web_dir,
        "pve-panel listening"
    );

    if let Some(tls) = resolved_tls {
        if let Err(err) = serve_https(listener, tls.server_config, app, shutdown_signal()).await {
            tracing::error!(error = %err, "HTTPS server exited with error");
        }
    } else if let Err(err) = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    {
        tracing::error!(error = %err, "axum server exited with error");
    }

    boot.fleet.stop_all_collectors();
    renewal_task.abort();
    if let Some(h) = update_task {
        h.abort();
    }
    drop(boot._mock_fleet);
}

fn init_tracing(log_level: &str) {
    let filter = EnvFilter::try_new(log_level).unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

fn init_tracing_stderr(log_level: &str) {
    let filter = EnvFilter::try_new(log_level).unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .try_init();
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received, stopping pve-panel");
}
