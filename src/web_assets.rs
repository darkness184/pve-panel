use crate::error::AppError;
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderName, X_CONTENT_TYPE_OPTIONS};
use axum::http::{HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use percent_encoding::percent_decode_str;
use rust_embed::RustEmbed;
use std::path::PathBuf;

#[derive(RustEmbed)]
#[folder = "web/"]
pub struct EmbeddedWebAssets;

#[derive(Clone, Debug)]
pub struct WebAssetsConfig {
    pub dev_web_dir: Option<PathBuf>,
}

pub async fn serve_web_asset(State(cfg): State<WebAssetsConfig>, uri: Uri) -> Response {
    let normalized = match normalize_asset_path(uri.path()) {
        Some(p) => p,
        None => return AppError::BadRequest("Invalid asset path".to_string()).into_response(),
    };

    if let Some(dir) = &cfg.dev_web_dir {
        let mut full_path = dir.clone();
        for segment in normalized.split('/') {
            full_path.push(segment);
        }
        let Ok(canon_dir) = tokio::fs::canonicalize(dir).await else {
            return (StatusCode::NOT_FOUND, "Not Found").into_response();
        };
        let Ok(canon_file) = tokio::fs::canonicalize(&full_path).await else {
            return (StatusCode::NOT_FOUND, "Not Found").into_response();
        };
        if !canon_file.starts_with(&canon_dir) || !canon_file.is_file() {
            return AppError::BadRequest("Invalid asset path".to_string()).into_response();
        }
        match tokio::fs::read(&canon_file).await {
            Ok(bytes) => return build_asset_response(&normalized, bytes, true),
            Err(_) => return (StatusCode::NOT_FOUND, "Not Found").into_response(),
        }
    }

    match EmbeddedWebAssets::get(&normalized) {
        Some(file) => build_asset_response(&normalized, file.data.into_owned(), false),
        None => (StatusCode::NOT_FOUND, "Not Found").into_response(),
    }
}

/// Normalizes a requested URI path into a safe forward-slash relative path for
/// both `--dev-web-dir` and `rust-embed`, rejecting traversal segments, Windows
/// drive prefixes, control characters, and encoded traversal attempts.
pub fn normalize_asset_path(raw_uri_path: &str) -> Option<String> {
    if raw_uri_path.contains('\0') || raw_uri_path.contains('\\') {
        return None;
    }
    let mut current = raw_uri_path.to_string();
    let mut stabilized = false;
    for _ in 0..6 {
        let decoded = percent_decode_str(&current)
            .decode_utf8()
            .ok()?
            .into_owned();
        if decoded.contains('\0')
            || decoded.contains('\\')
            || decoded.contains(':')
            || decoded.chars().any(|c| c.is_control())
        {
            return None;
        }
        for segment in decoded.trim_start_matches('/').split('/') {
            if segment == ".."
                || (!segment.is_empty() && segment.bytes().all(|b| b == b'.') && segment != ".")
            {
                return None;
            }
        }
        if decoded == current {
            stabilized = true;
            break;
        }
        current = decoded;
    }
    if !stabilized {
        return None;
    }
    let decoded = current;
    let trimmed = decoded.trim_start_matches('/');
    let rel = if trimmed.is_empty() {
        "index.html"
    } else {
        trimmed
    };

    let mut clean_parts = Vec::new();
    for segment in rel.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return None;
        }
        clean_parts.push(segment);
    }

    if clean_parts.is_empty() {
        Some("index.html".to_string())
    } else {
        Some(clean_parts.join("/"))
    }
}

fn build_asset_response(path: &str, bytes: Vec<u8>, is_dev: bool) -> Response {
    let mime = mime_for_path(path);
    let cache =
        if is_dev || path.ends_with(".html") || path == "sw.js" || path.ends_with(".webmanifest") {
            "no-cache"
        } else {
            "public, max-age=300"
        };
    let mut resp = (StatusCode::OK, bytes).into_response();
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(mime));
    resp.headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static(cache));
    if path == "sw.js" {
        resp.headers_mut().insert(
            HeaderName::from_static("service-worker-allowed"),
            HeaderValue::from_static("/"),
        );
    }
    resp
}

fn mime_for_path(path: &str) -> &'static str {
    let ext = path
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json; charset=utf-8",
        "webmanifest" => "application/manifest+json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "wasm" => "application/wasm",
        "txt" | "md" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_paths_and_blocks_traversal() {
        assert_eq!(normalize_asset_path("/").as_deref(), Some("index.html"));
        assert_eq!(
            normalize_asset_path("/js/main.js").as_deref(),
            Some("js/main.js")
        );
        assert_eq!(
            normalize_asset_path("/vendor/novnc/core/rfb.js").as_deref(),
            Some("vendor/novnc/core/rfb.js")
        );
        assert_eq!(normalize_asset_path("/../Cargo.toml"), None);
        assert_eq!(normalize_asset_path("/js/..\\secret"), None);
    }

    #[test]
    fn embedded_web_assets_contains_phase2_shell_primitives_and_vendor() {
        for asset in [
            "index.html",
            "manifest.webmanifest",
            "sw.js",
            "icons/icon.svg",
            "css/base.css",
            "vendor/xterm/xterm.css",
            "vendor/xterm/xterm.js",
            "vendor/xterm/addon-fit.js",
            "vendor/novnc/core/rfb.js",
            "js/main.js",
            "js/lib/advisor.js",
            "js/lib/cache.js",
            "js/lib/charts.js",
            "js/lib/dom.js",
            "js/lib/api.js",
            "js/lib/i18n.js",
            "js/lib/prefs.js",
            "js/lib/pve-propstring.js",
            "js/lib/store.js",
            "js/locales/en.js",
            "js/locales/vi.js",
            "js/ui/modal.js",
            "js/ui/mcp-tokens.js",
            "js/ui/console-dock.js",
            "js/ui/firewall-sim.js",
            "js/ui/fleet-switcher.js",
            "js/ui/palette.js",
            "js/ui/prism-3d.js",
            "js/ui/pveum-wizard.js",
            "js/ui/pwa-notify.js",
            "js/ui/settings-modal.js",
            "js/ui/charts.js",
            "js/ui/data-table.js",
            "js/ui/schema-form.js",
            "js/ui/snippets-drawer.js",
            "js/ui/snapshot-graph.js",
            "js/ui/time-machine.js",
            "js/ui/topology-map.js",
            "js/ui/treemap.js",
            "js/ui/tree.js",
            "js/ui/tasks-drawer.js",
            "js/ui/what-if.js",
            "js/ui/workspace.js",
            "js/views/blueprints.js",
            "js/views/console.js",
            "js/views/datacenter.js",
            "js/views/guest.js",
            "js/views/node.js",
            "js/views/storage.js",
            "js/views/tree.js",
            "js/views/wizards.js",
        ] {
            let file = EmbeddedWebAssets::get(asset)
                .unwrap_or_else(|| panic!("missing embedded web asset: {asset}"));
            assert!(
                !file.data.is_empty(),
                "embedded web asset must not be empty: {asset}"
            );
        }
    }

    fn resolve_module_specifier(importer_path: &str, specifier: &str) -> Option<String> {
        if specifier.starts_with('/') {
            return normalize_asset_path(specifier);
        }
        let mut parts: Vec<&str> = importer_path
            .rsplit_once('/')
            .map(|(dir, _)| dir.split('/').filter(|s| !s.is_empty()).collect())
            .unwrap_or_default();
        for seg in specifier.split('/') {
            match seg {
                "" | "." => continue,
                ".." => {
                    parts.pop()?;
                }
                other => parts.push(other),
            }
        }
        Some(parts.join("/"))
    }

    fn extract_quoted_specifiers(source: &str, marker: &str) -> Vec<String> {
        let mut out = Vec::new();
        let bytes = source.as_bytes();
        let mut idx = 0;
        while let Some(rel) = source[idx..].find(marker) {
            let after_marker = idx + rel + marker.len();
            let rest = &source[after_marker..];
            let trimmed = rest.trim_start_matches([' ', '\t']);
            let quote = match trimmed.as_bytes().first().copied() {
                Some(b'"') => '"',
                Some(b'\'') => '\'',
                _ => {
                    idx = after_marker;
                    continue;
                }
            };
            let inner = &trimmed[1..];
            if let Some(end) = inner.find(quote) {
                let spec = &inner[..end];
                if (spec.starts_with('/') || spec.starts_with("./") || spec.starts_with("../"))
                    && spec.ends_with(".js")
                {
                    out.push(spec.to_string());
                }
                idx = after_marker + (rest.len() - inner.len()) + end + 1;
            } else {
                idx = bytes.len();
            }
        }
        out
    }

    #[tokio::test]
    async fn embedded_web_assets_complete_module_graph_and_mime_audit() {
        // 1. Audit index.html stylesheet, manifest, icon, and script references
        let index_file = EmbeddedWebAssets::get("index.html").expect("index.html embedded");
        let index_html = std::str::from_utf8(index_file.data.as_ref()).expect("index.html utf-8");
        for attr in ["href=\"/", "src=\"/"] {
            let mut cursor = 0;
            while let Some(pos) = index_html[cursor..].find(attr) {
                let start = cursor + pos + attr.len() - 1; // keep leading '/'
                let rest = &index_html[start..];
                let end = rest.find('"').expect("closing quote in index.html");
                let raw_path = &rest[..end];
                let norm = normalize_asset_path(raw_path).expect("valid index.html asset path");
                let embedded = EmbeddedWebAssets::get(&norm)
                    .unwrap_or_else(|| panic!("index.html references missing asset: {norm}"));
                assert!(!embedded.data.is_empty(), "empty embedded asset: {norm}");
                let expected_mime = if attr == "src=\"/" {
                    "text/javascript; charset=utf-8"
                } else if norm.ends_with(".css") {
                    "text/css; charset=utf-8"
                } else if norm.ends_with(".webmanifest") {
                    "application/manifest+json; charset=utf-8"
                } else if norm.ends_with(".svg") {
                    "image/svg+xml"
                } else {
                    panic!("unexpected asset extension referenced in index.html: {norm}");
                };
                assert_eq!(mime_for_path(&norm), expected_mime, "MIME for {norm}");
                cursor = start + end + 1;
            }
        }

        // Validate embedded PWA manifest JSON and Service Worker UTF-8 source
        let manifest_file =
            EmbeddedWebAssets::get("manifest.webmanifest").expect("manifest.webmanifest embedded");
        let manifest_json: serde_json::Value =
            serde_json::from_slice(manifest_file.data.as_ref()).expect("valid manifest JSON");
        assert_eq!(manifest_json["display"], "standalone");
        assert_eq!(manifest_json["start_url"], "/");

        let sw_file = EmbeddedWebAssets::get("sw.js").expect("sw.js embedded");
        let sw_src = std::str::from_utf8(sw_file.data.as_ref()).expect("sw.js utf-8");
        assert!(!sw_src.trim().is_empty(), "sw.js must not be empty");

        // 2. Audit every static ES module import across web/js/** and web/vendor/novnc/**
        let mut audited_modules = 0usize;
        let mut audited_imports = 0usize;
        for path_cow in EmbeddedWebAssets::iter() {
            let path = path_cow.as_ref();
            assert!(
                !path.contains('\\'),
                "embedded path must use forward slashes: {path}"
            );
            if !path.ends_with(".js") {
                continue;
            }
            if !(path.starts_with("js/") || path.starts_with("vendor/novnc/")) {
                continue;
            }
            let file = EmbeddedWebAssets::get(path).expect("iterated asset exists");
            let src = std::str::from_utf8(file.data.as_ref())
                .unwrap_or_else(|_| panic!("non-UTF-8 JS asset: {path}"));
            audited_modules += 1;

            let mut specs = extract_quoted_specifiers(src, "from");
            specs.extend(extract_quoted_specifiers(src, "import"));
            for spec in specs {
                let target = resolve_module_specifier(path, &spec)
                    .unwrap_or_else(|| panic!("invalid relative import '{spec}' in '{path}'"));
                let imported = EmbeddedWebAssets::get(&target).unwrap_or_else(|| {
                    panic!("broken ES module import '{spec}' -> '{target}' in '{path}'")
                });
                assert!(
                    !imported.data.is_empty(),
                    "empty imported module '{target}' from '{path}'"
                );
                assert_eq!(
                    mime_for_path(&target),
                    "text/javascript; charset=utf-8",
                    "unexpected MIME for imported module {target}"
                );
                audited_imports += 1;
            }
        }
        assert!(
            audited_modules >= 50,
            "expected >= 50 ES modules (app + noVNC + pako), got {audited_modules}"
        );
        assert!(
            audited_imports >= 80,
            "expected >= 80 resolved ES module imports, got {audited_imports}"
        );

        // 3. Verify serve_web_asset headers in embedded mode (no dev_web_dir)
        let cfg = WebAssetsConfig { dev_web_dir: None };
        for (uri_str, expected_mime, expected_cache, expected_sw_allowed) in [
            ("/", "text/html; charset=utf-8", "no-cache", None),
            (
                "/manifest.webmanifest",
                "application/manifest+json; charset=utf-8",
                "no-cache",
                None,
            ),
            (
                "/sw.js",
                "text/javascript; charset=utf-8",
                "no-cache",
                Some("/"),
            ),
            (
                "/icons/icon.svg",
                "image/svg+xml",
                "public, max-age=300",
                None,
            ),
            (
                "/css/base.css",
                "text/css; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/js/main.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/js/lib/advisor.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/js/lib/prefs.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/js/ui/settings-modal.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/js/lib/charts.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/js/ui/charts.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/js/ui/treemap.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/js/ui/snapshot-graph.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/js/views/tree.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/js/ui/what-if.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/js/ui/palette.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/js/ui/fleet-switcher.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/js/ui/firewall-sim.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/js/ui/prism-3d.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/js/ui/pveum-wizard.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/js/ui/pwa-notify.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/js/ui/topology-map.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/js/ui/console-dock.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/js/ui/snippets-drawer.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/js/ui/time-machine.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/js/views/blueprints.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/vendor/xterm/xterm.css",
                "text/css; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/vendor/xterm/xterm.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/vendor/xterm/addon-fit.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
            (
                "/vendor/novnc/core/rfb.js",
                "text/javascript; charset=utf-8",
                "public, max-age=300",
                None,
            ),
        ] {
            let uri: Uri = uri_str.parse().unwrap();
            let resp = serve_web_asset(State(cfg.clone()), uri).await;
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "failed embedded serve for {uri_str}"
            );
            assert_eq!(
                resp.headers().get(CONTENT_TYPE).unwrap().to_str().unwrap(),
                expected_mime
            );
            assert_eq!(
                resp.headers()
                    .get(X_CONTENT_TYPE_OPTIONS)
                    .unwrap()
                    .to_str()
                    .unwrap(),
                "nosniff"
            );
            assert_eq!(
                resp.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
                expected_cache
            );
            if let Some(sw_scope) = expected_sw_allowed {
                assert_eq!(
                    resp.headers()
                        .get("service-worker-allowed")
                        .expect("Service-Worker-Allowed header missing")
                        .to_str()
                        .unwrap(),
                    sw_scope
                );
            }
        }
    }

    #[test]
    fn stage9_blocks_windows_drive_and_percent_encoded_traversal() {
        for bad in [
            "/C:/Windows/win.ini",
            "/%2e%2e/Cargo.toml",
            "/%2E%2E/Cargo.toml",
            "/js/%2e%2e/%2e%2e/Cargo.toml",
            "/%5c../Cargo.toml",
            "/js/main.js%00.png",
        ] {
            assert!(
                normalize_asset_path(bad).is_none(),
                "expected traversal path '{bad}' to be rejected"
            );
        }
    }
}
