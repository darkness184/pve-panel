//! Stage M1: 1-Command MCP Agent Setup CLI (`pve-panel mcp setup <target>`).
//!
//! Supports all 6 AI coding clients:
//! - `claude-code`    (`~/.claude.json`, JSON `mcpServers["pve-panel"]`)
//! - `claude-desktop` (OS-aware Claude config, JSON `mcpServers["pve-panel"]`, default `stdio`)
//! - `cursor`         (`~/.cursor/mcp.json`, JSON `mcpServers["pve-panel"]`)
//! - `codex`          (`~/.codex/config.toml`, TOML `[mcp_servers.pve-panel]`)
//! - `antigravity`    (`~/.gemini/antigravity/mcp_config.json`, JSON `mcpServers["pve-panel"]`)
//! - `opencode`       (`~/.config/opencode/opencode.json`, JSON `mcp["pve-panel"]`)
//!
//! Default mode `--print` performs ZERO disk writes.
//! `--write` creates `<target>.bak` when updating an existing file, performs non-destructive
//! JSON/TOML merge updating ONLY the `pve-panel` entry, and saves atomically.
//! NEVER writes plaintext secrets (`pvep_*` or PVE tokens) to disk.

use crate::config::{
    AppConfig, McpSetupArgs, McpSetupTarget, McpTransportArg, validate_cluster_id,
};
use crate::error::AppError;
use std::io::Write;
use std::path::{Path, PathBuf};
use url::Url;

pub const MCP_SERVER_ENTRY_NAME: &str = "pve-panel";

#[derive(Debug, Clone)]
pub struct SetupRenderOutput {
    pub target: McpSetupTarget,
    pub transport: McpTransportArg,
    pub config_path: PathBuf,
    pub snippet: String,
    pub env_instructions: String,
    pub wrote_file: bool,
    pub backup_path: Option<PathBuf>,
}

pub fn default_transport_for(target: McpSetupTarget) -> McpTransportArg {
    match target {
        McpSetupTarget::ClaudeDesktop => McpTransportArg::Stdio,
        McpSetupTarget::ClaudeCode
        | McpSetupTarget::Cursor
        | McpSetupTarget::Codex
        | McpSetupTarget::Antigravity
        | McpSetupTarget::Opencode => McpTransportArg::Http,
    }
}

fn user_home_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home);
    }
    if let Ok(profile) = std::env::var("USERPROFILE")
        && !profile.trim().is_empty()
    {
        return PathBuf::from(profile);
    }
    PathBuf::from(".")
}

/// Resolves the OS-aware default config path for each supported AI client.
pub fn default_config_path_for(target: McpSetupTarget) -> PathBuf {
    let home = user_home_dir();
    match target {
        McpSetupTarget::ClaudeCode => home.join(".claude.json"),
        McpSetupTarget::ClaudeDesktop => {
            #[cfg(target_os = "windows")]
            {
                let appdata = std::env::var("APPDATA")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| home.join("AppData").join("Roaming"));
                appdata.join("Claude").join("claude_desktop_config.json")
            }
            #[cfg(target_os = "macos")]
            {
                home.join("Library")
                    .join("Application Support")
                    .join("Claude")
                    .join("claude_desktop_config.json")
            }
            #[cfg(not(any(target_os = "windows", target_os = "macos")))]
            {
                home.join(".config")
                    .join("Claude")
                    .join("claude_desktop_config.json")
            }
        }
        McpSetupTarget::Cursor => home.join(".cursor").join("mcp.json"),
        McpSetupTarget::Codex => home.join(".codex").join("config.toml"),
        McpSetupTarget::Antigravity => home
            .join(".gemini")
            .join("antigravity")
            .join("mcp_config.json"),
        McpSetupTarget::Opencode => home.join(".config").join("opencode").join("opencode.json"),
    }
}

fn validate_optional_url(raw: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let parsed =
        Url::parse(s).map_err(|e| AppError::BadRequest(format!("invalid --url '{s}': {e}")))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(AppError::BadRequest(
            "--url scheme must be http or https".to_string(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AppError::BadRequest(
            "--url must not embed credentials".to_string(),
        ));
    }
    let clean = s.trim_end_matches('/').trim_end_matches("/mcp").to_string();
    Ok(Some(clean))
}

fn build_stdio_args(args: &McpSetupArgs) -> Result<Vec<String>, AppError> {
    let mut out = vec!["mcp".to_string(), "stdio".to_string()];
    if args.read_only {
        out.push("--read-only".to_string());
    }
    if let Some(cid) = args
        .cluster
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let valid = validate_cluster_id(cid)?;
        out.push("--cluster".to_string());
        out.push(valid);
    }
    Ok(out)
}

fn build_json_entry(
    target: McpSetupTarget,
    transport: McpTransportArg,
    stdio_args: &[String],
) -> serde_json::Value {
    match (target, transport) {
        (McpSetupTarget::ClaudeCode, McpTransportArg::Http) => serde_json::json!({
            "type": "http",
            "url": "${PVE_PANEL_URL}/mcp",
            "headers": {
                "Authorization": "Bearer ${PVE_PANEL_MCP_TOKEN}"
            }
        }),
        (McpSetupTarget::ClaudeCode, McpTransportArg::Stdio) => serde_json::json!({
            "type": "stdio",
            "command": "pve-panel",
            "args": stdio_args
        }),
        (McpSetupTarget::ClaudeDesktop, McpTransportArg::Stdio) => serde_json::json!({
            "command": "pve-panel",
            "args": stdio_args
        }),
        (McpSetupTarget::ClaudeDesktop, McpTransportArg::Http) => serde_json::json!({
            "url": "${PVE_PANEL_URL}/mcp",
            "headers": {
                "Authorization": "Bearer ${PVE_PANEL_MCP_TOKEN}"
            }
        }),
        (McpSetupTarget::Cursor, McpTransportArg::Http) => serde_json::json!({
            "url": "${PVE_PANEL_URL}/mcp",
            "headers": {
                "Authorization": "Bearer ${PVE_PANEL_MCP_TOKEN}"
            }
        }),
        (McpSetupTarget::Cursor, McpTransportArg::Stdio) => serde_json::json!({
            "command": "pve-panel",
            "args": stdio_args
        }),
        (McpSetupTarget::Antigravity, McpTransportArg::Http) => serde_json::json!({
            "serverUrl": "${PVE_PANEL_URL}/mcp",
            "headers": {
                "Authorization": "Bearer ${PVE_PANEL_MCP_TOKEN}"
            }
        }),
        (McpSetupTarget::Antigravity, McpTransportArg::Stdio) => serde_json::json!({
            "command": "pve-panel",
            "args": stdio_args
        }),
        (McpSetupTarget::Opencode, McpTransportArg::Http) => serde_json::json!({
            "type": "remote",
            "url": "{env:PVE_PANEL_URL}/mcp",
            "headers": {
                "Authorization": "Bearer {env:PVE_PANEL_MCP_TOKEN}"
            },
            "enabled": true
        }),
        (McpSetupTarget::Opencode, McpTransportArg::Stdio) => {
            let mut cmd = vec!["pve-panel".to_string()];
            cmd.extend(stdio_args.iter().cloned());
            serde_json::json!({
                "type": "local",
                "command": cmd,
                "enabled": true
            })
        }
        (McpSetupTarget::Codex, _) => serde_json::Value::Null,
    }
}

fn json_root_key(target: McpSetupTarget) -> &'static str {
    match target {
        McpSetupTarget::Opencode => "mcp",
        _ => "mcpServers",
    }
}

fn build_codex_toml_entry(
    transport: McpTransportArg,
    clean_url: Option<&str>,
    stdio_args: &[String],
) -> toml::map::Map<String, toml::Value> {
    let mut entry = toml::map::Map::new();
    match transport {
        McpTransportArg::Http => {
            let url_val = match clean_url {
                Some(u) => format!("{u}/mcp"),
                None => "${PVE_PANEL_URL}/mcp".to_string(),
            };
            entry.insert("url".to_string(), toml::Value::String(url_val));
            entry.insert(
                "bearer_token_env_var".to_string(),
                toml::Value::String("PVE_PANEL_MCP_TOKEN".to_string()),
            );
        }
        McpTransportArg::Stdio => {
            entry.insert(
                "command".to_string(),
                toml::Value::String("pve-panel".to_string()),
            );
            entry.insert(
                "args".to_string(),
                toml::Value::Array(
                    stdio_args
                        .iter()
                        .map(|s| toml::Value::String(s.clone()))
                        .collect(),
                ),
            );
        }
    }
    entry
}

fn render_standalone_snippet(
    target: McpSetupTarget,
    transport: McpTransportArg,
    clean_url: Option<&str>,
    stdio_args: &[String],
) -> Result<String, AppError> {
    if target == McpSetupTarget::Codex {
        let mut servers = toml::map::Map::new();
        servers.insert(
            MCP_SERVER_ENTRY_NAME.to_string(),
            toml::Value::Table(build_codex_toml_entry(transport, clean_url, stdio_args)),
        );
        let mut root = toml::map::Map::new();
        root.insert("mcp_servers".to_string(), toml::Value::Table(servers));
        return toml::to_string_pretty(&toml::Value::Table(root))
            .map_err(|e| AppError::Internal(format!("failed to render Codex TOML: {e}")));
    }

    let root_key = json_root_key(target);
    let entry = build_json_entry(target, transport, stdio_args);
    let mut inner = serde_json::Map::new();
    inner.insert(MCP_SERVER_ENTRY_NAME.to_string(), entry);
    let mut root = serde_json::Map::new();
    root.insert(root_key.to_string(), serde_json::Value::Object(inner));
    serde_json::to_string_pretty(&serde_json::Value::Object(root))
        .map_err(|e| AppError::Internal(format!("failed to render JSON setup snippet: {e}")))
}

fn build_env_instructions(
    transport: McpTransportArg,
    clean_url: Option<&str>,
    config: &AppConfig,
) -> String {
    match transport {
        McpTransportArg::Http => {
            let scheme = if config.is_tls_enabled() {
                "https"
            } else {
                "http"
            };
            let example_url = clean_url
                .map(str::to_string)
                .unwrap_or_else(|| format!("{scheme}://{}", config.listen));
            format!(
                "# Set environment variables (never store plaintext tokens in client config files):\n\
                 # bash/zsh:\n\
                 export PVE_PANEL_URL=\"{example_url}\"\n\
                 export PVE_PANEL_MCP_TOKEN=\"<output of: pve-panel mcp token create --scope operator>\"\n\
                 # PowerShell:\n\
                 $env:PVE_PANEL_URL = \"{example_url}\"\n\
                 $env:PVE_PANEL_MCP_TOKEN = \"<output of: pve-panel mcp token create --scope operator>\""
            )
        }
        McpTransportArg::Stdio => {
            "# Local stdio transport runs pve-panel directly without HTTP Bearer tokens.\n\
             # Ensure `pve-panel` is on PATH and your config.toml / PVE_PANEL_* env vars are configured."
                .to_string()
        }
    }
}

fn write_atomic_file(target_path: &Path, content: &str) -> Result<Option<PathBuf>, AppError> {
    if let Some(parent) = target_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            AppError::Config(format!(
                "failed to create parent directory '{}': {e}",
                parent.display()
            ))
        })?;
    }

    let backup_path = if target_path.exists() {
        let mut bak = target_path.as_os_str().to_os_string();
        bak.push(".bak");
        let bak_path = PathBuf::from(bak);
        std::fs::copy(target_path, &bak_path).map_err(|e| {
            AppError::Config(format!(
                "failed to write backup '{}': {e}",
                bak_path.display()
            ))
        })?;
        Some(bak_path)
    } else {
        None
    };

    let parent = target_path.parent().unwrap_or_else(|| Path::new("."));
    let fname = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("mcp_config");
    let tmp_path = parent.join(format!(".{fname}.{}.tmp", std::process::id()));

    {
        let mut f = std::fs::File::create(&tmp_path).map_err(|e| {
            AppError::Config(format!(
                "failed to create temp file '{}': {e}",
                tmp_path.display()
            ))
        })?;
        f.write_all(content.as_bytes()).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            AppError::Config(format!("failed to write temp config: {e}"))
        })?;
        if !content.ends_with('\n') {
            f.write_all(b"\n").map_err(|e| {
                let _ = std::fs::remove_file(&tmp_path);
                AppError::Config(format!("failed to finalize temp config: {e}"))
            })?;
        }
        f.sync_all().map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            AppError::Config(format!("failed to sync temp config: {e}"))
        })?;
    }

    if let Err(err) = std::fs::rename(&tmp_path, target_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(AppError::Config(format!(
            "failed to atomically replace '{}': {err}",
            target_path.display()
        )));
    }

    Ok(backup_path)
}

fn merge_and_write_config(
    target: McpSetupTarget,
    transport: McpTransportArg,
    clean_url: Option<&str>,
    stdio_args: &[String],
    target_path: &Path,
) -> Result<(String, Option<PathBuf>), AppError> {
    let existing = if target_path.exists() {
        Some(std::fs::read_to_string(target_path).map_err(|e| {
            AppError::Config(format!(
                "failed to read existing config '{}': {e}",
                target_path.display()
            ))
        })?)
    } else {
        None
    };

    let merged_content = if target == McpSetupTarget::Codex {
        let mut root_table = match existing.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                let val: toml::Value = toml::from_str(raw).map_err(|e| {
                    AppError::Config(format!(
                        "refusing to overwrite invalid TOML in '{}': {e}",
                        target_path.display()
                    ))
                })?;
                match val {
                    toml::Value::Table(t) => t,
                    _ => {
                        return Err(AppError::Config(format!(
                            "expected top-level TOML table in '{}'",
                            target_path.display()
                        )));
                    }
                }
            }
            _ => toml::map::Map::new(),
        };

        let servers_val = root_table
            .entry("mcp_servers".to_string())
            .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
        let servers_table = servers_val.as_table_mut().ok_or_else(|| {
            AppError::Config(format!(
                "existing 'mcp_servers' key in '{}' is not a TOML table",
                target_path.display()
            ))
        })?;
        servers_table.insert(
            MCP_SERVER_ENTRY_NAME.to_string(),
            toml::Value::Table(build_codex_toml_entry(transport, clean_url, stdio_args)),
        );
        toml::to_string_pretty(&toml::Value::Table(root_table))
            .map_err(|e| AppError::Internal(format!("failed to serialize Codex TOML: {e}")))?
    } else {
        let mut root_obj = match existing.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                let val: serde_json::Value = serde_json::from_str(raw).map_err(|e| {
                    AppError::Config(format!(
                        "refusing to overwrite invalid JSON in '{}': {e}",
                        target_path.display()
                    ))
                })?;
                match val {
                    serde_json::Value::Object(m) => m,
                    _ => {
                        return Err(AppError::Config(format!(
                            "expected top-level JSON object in '{}'",
                            target_path.display()
                        )));
                    }
                }
            }
            _ => serde_json::Map::new(),
        };

        let root_key = json_root_key(target);
        let servers_val = root_obj
            .entry(root_key.to_string())
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
        let servers_obj = servers_val.as_object_mut().ok_or_else(|| {
            AppError::Config(format!(
                "existing '{root_key}' key in '{}' is not a JSON object",
                target_path.display()
            ))
        })?;
        servers_obj.insert(
            MCP_SERVER_ENTRY_NAME.to_string(),
            build_json_entry(target, transport, stdio_args),
        );
        serde_json::to_string_pretty(&serde_json::Value::Object(root_obj))
            .map_err(|e| AppError::Internal(format!("failed to serialize JSON config: {e}")))?
    };

    let backup_path = write_atomic_file(target_path, &merged_content)?;
    Ok((merged_content, backup_path))
}

/// Core setup execution used by both CLI and unit/integration tests.
pub fn execute_setup(
    args: &McpSetupArgs,
    config: &AppConfig,
) -> Result<SetupRenderOutput, AppError> {
    let transport = args
        .transport
        .unwrap_or_else(|| default_transport_for(args.target));
    let clean_url = validate_optional_url(args.url.as_deref())?;
    let stdio_args = build_stdio_args(args)?;
    let config_path = args
        .config_out
        .clone()
        .unwrap_or_else(|| default_config_path_for(args.target));
    let env_instructions = build_env_instructions(transport, clean_url.as_deref(), config);

    if args.write {
        let (merged, backup_path) = merge_and_write_config(
            args.target,
            transport,
            clean_url.as_deref(),
            &stdio_args,
            &config_path,
        )?;
        Ok(SetupRenderOutput {
            target: args.target,
            transport,
            config_path,
            snippet: merged,
            env_instructions,
            wrote_file: true,
            backup_path,
        })
    } else {
        // Default --print: zero disk writes
        let snippet =
            render_standalone_snippet(args.target, transport, clean_url.as_deref(), &stdio_args)?;
        Ok(SetupRenderOutput {
            target: args.target,
            transport,
            config_path,
            snippet,
            env_instructions,
            wrote_file: false,
            backup_path: None,
        })
    }
}

pub fn run_cli_setup(args: &McpSetupArgs, config: &AppConfig) -> Result<(), AppError> {
    let res = execute_setup(args, config)?;
    if res.wrote_file {
        println!(
            "Updated {} MCP config at {}",
            res.target.as_str(),
            res.config_path.display()
        );
        if let Some(bak) = &res.backup_path {
            println!("Backup saved to {}", bak.display());
        }
        println!();
        println!("{}", res.env_instructions);
    } else {
        println!(
            "# Target: {} ({})",
            res.target.as_str(),
            res.config_path.display()
        );
        println!("{}", res.snippet);
        println!();
        println!("{}", res.env_instructions);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CliArgs;
    use clap::Parser;
    use std::collections::HashMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_config() -> AppConfig {
        let cli = CliArgs::parse_from(["pve-panel", "--mock-pve"]);
        AppConfig::load_from_sources(&cli, &HashMap::new(), Path::new(".")).unwrap()
    }

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "pve_panel_mcp_setup_{label}_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn setup_print_all_6_targets_zero_disk_writes_and_env_refs_only() {
        let cfg = test_config();
        let dir = temp_dir("print");
        for target in [
            McpSetupTarget::ClaudeCode,
            McpSetupTarget::ClaudeDesktop,
            McpSetupTarget::Cursor,
            McpSetupTarget::Codex,
            McpSetupTarget::Antigravity,
            McpSetupTarget::Opencode,
        ] {
            let out_path = dir.join(format!("{}.cfg", target.as_str()));
            let args = McpSetupArgs {
                target,
                print: true,
                write: false,
                transport: None,
                url: None,
                config_out: Some(out_path.clone()),
                read_only: false,
                cluster: None,
            };
            let res = execute_setup(&args, &cfg).unwrap();
            assert!(!res.wrote_file);
            assert!(
                !out_path.exists(),
                "--print must never write disk for {}",
                target.as_str()
            );
            assert!(!res.snippet.contains("pvep_"));
            match target {
                McpSetupTarget::ClaudeDesktop => {
                    assert!(
                        res.snippet.contains("\"stdio\"") || res.snippet.contains("\"pve-panel\"")
                    );
                }
                McpSetupTarget::Codex => {
                    assert!(res.snippet.contains("[mcp_servers.pve-panel]"));
                    assert!(
                        res.snippet
                            .contains("bearer_token_env_var = \"PVE_PANEL_MCP_TOKEN\"")
                    );
                }
                McpSetupTarget::Opencode => {
                    assert!(res.snippet.contains("{env:PVE_PANEL_URL}/mcp"));
                    assert!(res.snippet.contains("{env:PVE_PANEL_MCP_TOKEN}"));
                }
                McpSetupTarget::Antigravity => {
                    assert!(res.snippet.contains("\"serverUrl\""));
                    assert!(res.snippet.contains("${PVE_PANEL_MCP_TOKEN}"));
                }
                _ => {
                    assert!(res.snippet.contains("${PVE_PANEL_URL}/mcp"));
                    assert!(res.snippet.contains("${PVE_PANEL_MCP_TOKEN}"));
                }
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn setup_write_creates_bak_and_preserves_unrelated_json_and_toml() {
        let cfg = test_config();
        let dir = temp_dir("write");

        // JSON non-destructive merge
        let json_path = dir.join("claude.json");
        std::fs::write(
            &json_path,
            r#"{
  "theme": "dark",
  "mcpServers": {
    "other-tool": { "command": "other", "args": ["serve"] }
  }
}"#,
        )
        .unwrap();
        let args_json = McpSetupArgs {
            target: McpSetupTarget::ClaudeCode,
            print: false,
            write: true,
            transport: Some(McpTransportArg::Http),
            url: None,
            config_out: Some(json_path.clone()),
            read_only: false,
            cluster: None,
        };
        let res_json = execute_setup(&args_json, &cfg).unwrap();
        assert!(res_json.wrote_file);
        assert!(res_json.backup_path.as_ref().unwrap().exists());
        let merged_json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&json_path).unwrap()).unwrap();
        assert_eq!(merged_json["theme"], "dark");
        assert_eq!(merged_json["mcpServers"]["other-tool"]["command"], "other");
        assert_eq!(
            merged_json["mcpServers"]["pve-panel"]["url"],
            "${PVE_PANEL_URL}/mcp"
        );

        // TOML non-destructive merge (Codex)
        let toml_path = dir.join("config.toml");
        std::fs::write(
            &toml_path,
            "model = \"gpt-5\"\n\n[mcp_servers.other]\ncommand = \"other-mcp\"\n",
        )
        .unwrap();
        let args_toml = McpSetupArgs {
            target: McpSetupTarget::Codex,
            print: false,
            write: true,
            transport: Some(McpTransportArg::Http),
            url: None,
            config_out: Some(toml_path.clone()),
            read_only: false,
            cluster: None,
        };
        let res_toml = execute_setup(&args_toml, &cfg).unwrap();
        assert!(res_toml.wrote_file);
        assert!(res_toml.backup_path.as_ref().unwrap().exists());
        let merged_toml: toml::Value =
            toml::from_str(&std::fs::read_to_string(&toml_path).unwrap()).unwrap();
        assert_eq!(merged_toml["model"].as_str(), Some("gpt-5"));
        assert_eq!(
            merged_toml["mcp_servers"]["other"]["command"].as_str(),
            Some("other-mcp")
        );
        assert_eq!(
            merged_toml["mcp_servers"]["pve-panel"]["bearer_token_env_var"].as_str(),
            Some("PVE_PANEL_MCP_TOKEN")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
