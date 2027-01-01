//! Stage M1: Native MCP `stdio` Transport (`pve-panel mcp stdio`).
//!
//! Reads newline-delimited JSON-RPC 2.0 frames from `stdin` using a strictly bounded
//! 1 MiB reader (so oversized frames drain cleanly without unbounded allocation), writes
//! compact single-line JSON-RPC responses strictly to `stdout`, and keeps all logs on `stderr`.

use crate::config::{McpStdioArgs, validate_cluster_id};
use crate::error::AppError;
use crate::mcp::tokens::McpScope;
use crate::mcp::{
    DispatchOutcome, JSONRPC_INVALID_REQUEST, JsonRpcResponse, MAX_MCP_FRAME_BYTES,
    McpCallerContext, McpServer,
};
use std::sync::Arc;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

#[derive(Debug, PartialEq, Eq)]
pub enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    Oversized,
}

/// Reads a single newline-delimited frame from `reader` without ever buffering more than
/// `max_bytes` in memory. If a line exceeds `max_bytes`, remaining bytes up to `\n` (or EOF)
/// are drained and `BoundedLine::Oversized` is returned.
pub async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<BoundedLine> {
    let mut out = Vec::new();
    let mut oversized = false;
    let mut read_any = false;

    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            if !read_any {
                return Ok(BoundedLine::Eof);
            }
            if oversized {
                return Ok(BoundedLine::Oversized);
            }
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            return Ok(BoundedLine::Line(out));
        }

        read_any = true;
        if let Some(nl_pos) = chunk.iter().position(|&b| b == b'\n') {
            if !oversized {
                let slice = &chunk[..nl_pos];
                if out.len().saturating_add(slice.len()) > max_bytes {
                    oversized = true;
                    out.clear();
                } else {
                    out.extend_from_slice(slice);
                }
            }
            reader.consume(nl_pos + 1);
            if oversized {
                return Ok(BoundedLine::Oversized);
            }
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            return Ok(BoundedLine::Line(out));
        } else {
            let len = chunk.len();
            if !oversized {
                if out.len().saturating_add(len) > max_bytes {
                    oversized = true;
                    out.clear();
                } else {
                    out.extend_from_slice(chunk);
                }
            }
            reader.consume(len);
        }
    }
}

/// Resolves the effective `McpCallerContext` for a local `pve-panel mcp stdio` session.
///
/// Scope rules:
/// - `--read-only` always caps scope to `read`.
/// - Default scope is `operator`.
/// - `admin` scope requires explicit `--allow-admin-stdio`.
pub fn resolve_stdio_caller(args: &McpStdioArgs) -> Result<McpCallerContext, AppError> {
    let scope = if args.read_only {
        McpScope::Read
    } else if let Some(requested) = args.scope {
        let mapped = McpScope::from(requested);
        if mapped == McpScope::Admin && !args.allow_admin_stdio {
            return Err(AppError::Config(
                "MCP stdio admin scope requires --allow-admin-stdio".to_string(),
            ));
        }
        mapped
    } else if args.allow_admin_stdio {
        McpScope::Admin
    } else {
        McpScope::Operator
    };

    let (pinned_cluster_id, allowed_clusters) = if let Some(raw_cluster) = args.cluster.as_deref() {
        let valid = validate_cluster_id(raw_cluster)?;
        (Some(valid.clone()), vec![valid])
    } else {
        (None, Vec::new())
    };

    Ok(McpCallerContext {
        caller_id: format!("stdio:{}", scope.as_str()),
        scope,
        allowed_clusters,
        pinned_cluster_id,
        transport: "stdio",
        client_ip: None,
    })
}

async fn write_json_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    value: &impl serde::Serialize,
) -> Result<(), AppError> {
    let mut bytes = serde_json::to_vec(value)
        .map_err(|e| AppError::Internal(format!("failed to serialize MCP response: {e}")))?;
    bytes.push(b'\n');
    writer
        .write_all(&bytes)
        .await
        .map_err(|e| AppError::Internal(format!("failed to write MCP stdio response: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| AppError::Internal(format!("failed to flush MCP stdio stdout: {e}")))?;
    Ok(())
}

/// Runs the JSON-RPC 2.0 stdio transport loop over arbitrary async streams.
pub async fn run_stdio_loop_with_io<R, W>(
    server: Arc<McpServer>,
    caller: McpCallerContext,
    mut reader: R,
    mut writer: W,
) -> Result<(), AppError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    tracing::info!(
        caller = %caller.caller_id,
        scope = %caller.scope.as_str(),
        pinned_cluster = ?caller.pinned_cluster_id,
        "pve-panel MCP stdio transport ready"
    );

    loop {
        match read_bounded_line(&mut reader, MAX_MCP_FRAME_BYTES).await {
            Ok(BoundedLine::Eof) => {
                tracing::debug!("MCP stdio received EOF; shutting down cleanly");
                break;
            }
            Ok(BoundedLine::Oversized) => {
                let err_resp = JsonRpcResponse::err(
                    serde_json::Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    format!(
                        "MCP JSON-RPC frame exceeds maximum size ({MAX_MCP_FRAME_BYTES} bytes)"
                    ),
                    None,
                );
                write_json_line(&mut writer, &err_resp).await?;
            }
            Ok(BoundedLine::Line(bytes)) => {
                if bytes.iter().all(|b| b.is_ascii_whitespace()) {
                    continue;
                }
                match server.dispatch_raw_json(&caller, &bytes).await {
                    DispatchOutcome::NotificationOnly => {}
                    DispatchOutcome::Single { response, .. } => {
                        write_json_line(&mut writer, &response).await?;
                    }
                    DispatchOutcome::Batch { responses, .. } => {
                        write_json_line(&mut writer, &responses).await?;
                    }
                }
            }
            Err(err) => {
                return Err(AppError::Internal(format!("MCP stdio read error: {err}")));
            }
        }
    }

    Ok(())
}

/// Entrypoint for `pve-panel mcp stdio`.
pub async fn run_stdio_loop(server: Arc<McpServer>, args: McpStdioArgs) -> Result<(), AppError> {
    let caller = resolve_stdio_caller(&args)?;
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    run_stdio_loop_with_io(server, caller, stdin, stdout).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::McpScopeArg;
    use std::io::Cursor;

    #[tokio::test]
    async fn bounded_line_reader_handles_crlf_eof_and_oversized_frames() {
        let input = b"{\"a\":1}\r\n12345678901234567890\n{\"b\":2}";
        let mut reader = BufReader::new(Cursor::new(input.as_slice()));

        assert_eq!(
            read_bounded_line(&mut reader, 12).await.unwrap(),
            BoundedLine::Line(b"{\"a\":1}".to_vec())
        );
        assert_eq!(
            read_bounded_line(&mut reader, 12).await.unwrap(),
            BoundedLine::Oversized
        );
        assert_eq!(
            read_bounded_line(&mut reader, 12).await.unwrap(),
            BoundedLine::Line(b"{\"b\":2}".to_vec())
        );
        assert_eq!(
            read_bounded_line(&mut reader, 12).await.unwrap(),
            BoundedLine::Eof
        );
    }

    #[test]
    fn resolve_stdio_caller_enforces_scope_caps_and_admin_guard() {
        let default_args = McpStdioArgs {
            read_only: false,
            cluster: None,
            scope: None,
            allow_admin_stdio: false,
        };
        assert_eq!(
            resolve_stdio_caller(&default_args).unwrap().scope,
            McpScope::Operator
        );

        let ro_args = McpStdioArgs {
            read_only: true,
            cluster: Some("prod-dc1".to_string()),
            scope: Some(McpScopeArg::Admin),
            allow_admin_stdio: true,
        };
        let ro_caller = resolve_stdio_caller(&ro_args).unwrap();
        assert_eq!(ro_caller.scope, McpScope::Read);
        assert_eq!(ro_caller.pinned_cluster_id.as_deref(), Some("prod-dc1"));
        assert_eq!(ro_caller.allowed_clusters, vec!["prod-dc1".to_string()]);

        let unguarded_admin = McpStdioArgs {
            read_only: false,
            cluster: None,
            scope: Some(McpScopeArg::Admin),
            allow_admin_stdio: false,
        };
        assert!(resolve_stdio_caller(&unguarded_admin).is_err());

        let guarded_admin = McpStdioArgs {
            read_only: false,
            cluster: None,
            scope: Some(McpScopeArg::Admin),
            allow_admin_stdio: true,
        };
        assert_eq!(
            resolve_stdio_caller(&guarded_admin).unwrap().scope,
            McpScope::Admin
        );
    }
}
