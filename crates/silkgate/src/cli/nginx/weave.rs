//! Read-only AST configuration weaver for drop-in `silkgate-nginx` container integration.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub(super) use super::guard_templates::write_server_guard_conf;
use super::guard_templates::{
    FASTCGI_ORIGIN_GUARD_SNIPPET, NESTED_STATIC_FAST_BYPASS_SNIPPET, is_pure_static_regex_location,
    is_pure_static_root_location, quote_nginx_path, validate_admin_slug, validate_safe_path,
    write_http_guard_conf,
};
use super::lexer::{NginxParseError, NginxStatement, has_silkgate_off_comment, parse_nginx_config};
use super::origin_headers::{
    block_defines_own_add_header, block_defines_own_proxy_set_header,
    block_needs_fastcgi_origin_guard, collect_non_silkgate_proxy_headers,
};
use super::weave_includes::{
    TextEdit, apply_text_edits, block_already_includes_guard, block_has_silkgate_auth_request,
    location_disables_auth_request, location_overrides_error_page_without_401,
    resolve_against_base, rewrite_include_directive,
};

const MAX_INCLUDE_DEPTH: usize = 16;
const DEFAULT_NGINX_PID_FILE: &str = "/var/run/nginx.pid";

/// Errors produced while weaving an Nginx configuration tree into `/run/silkgate/nginx`.
#[derive(Debug, Error)]
pub(super) enum NginxWeaveError {
    /// Underlying filesystem read or write failure.
    #[error("Nginx weave I/O error at `{path}`: {source}")]
    Io {
        /// Filesystem path involved in the I/O operation.
        path: PathBuf,
        /// OS error detail.
        #[source]
        source: std::io::Error,
    },
    /// Malformed Nginx directive or unbalanced block syntax.
    #[error("Nginx syntax error in `{path}` ({detail})")]
    Syntax {
        /// File containing the syntax error.
        path: PathBuf,
        /// Line number and explanation.
        detail: NginxParseError,
    },
    /// Circular or excessively deep `include` chain (`> 16` levels).
    #[error("Nginx `include` cycle or depth limit exceeded at `{path}`")]
    IncludeCycle {
        /// File triggering the cycle/depth guard.
        path: PathBuf,
    },
    /// Path or slug contained unsafe control characters.
    #[error("invalid path or slug for Nginx configuration: {0}")]
    InvalidPath(String),
}

/// Parameters controlling read-only Nginx configuration weaving.
#[derive(Debug, Clone)]
pub(super) struct WeaveOptions {
    /// Entry `nginx.conf` path (typically `/etc/nginx/nginx.conf`, never modified).
    pub(super) nginx_conf_path: PathBuf,
    /// Ephemeral output directory (typically `/run/silkgate/nginx`).
    pub(super) output_dir: PathBuf,
    /// Local `SilkGate` Unix domain socket path (`/run/silkgate/silkgate.sock`).
    pub(super) unix_socket_path: PathBuf,
    /// Same-port secret Web Admin entry path (`Some("/<18-char-slug>")` when `admin.enabled = true`).
    pub(super) admin_entry_path: Option<String>,
    /// Automatically inject `server-guard.conf` into HTTP `server {}` blocks (`true` by default).
    pub(super) auto_inject: bool,
    /// Skips `auth_request` in Nginx on pure static-media subresources when no IP/ASN deny or custom route overrides exist.
    pub(super) enable_static_fast_bypass: bool,
    /// Weaves Nginx `sub_filter` HTML `<head>` `sdk.js` auto-injection when `security.auto_inject_sdk = true`.
    pub(super) enable_sdk_html_injection: bool,
}

/// Summary of a completed Nginx configuration weave pass, persisted to `<output_dir>/meta.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct WeaveSummary {
    /// Woven root `nginx.conf` passed to `nginx -c`.
    pub(super) woven_nginx_conf: PathBuf,
    /// Generated `http {}`-level `geo`/`map`/`upstream` guard snippet.
    pub(super) http_guard_conf: PathBuf,
    /// Generated `server {}`-level `auth_request`, `/__silkgate/`, and secret admin mount snippet.
    pub(super) server_guard_conf: PathBuf,
    /// Detected Nginx master `pid` file location.
    pub(super) pid_file: PathBuf,
    /// Count of HTTP `server {}` blocks wired with `server-guard.conf`.
    pub(super) injected_servers: usize,
    /// Count of HTTP `server {}` blocks skipped via `# silkgate: off` or manual mode.
    pub(super) skipped_servers: usize,
    /// Total number of configuration files written under `<output_dir>`.
    pub(super) woven_files_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BlockContext {
    Root,
    Http,
    Server { injected: bool },
    Other,
}

pub(super) struct WeaverState {
    pub(super) nginx_base_dir: PathBuf,
    pub(super) includes_out_dir: PathBuf,
    http_guard_conf: PathBuf,
    server_guard_conf: PathBuf,
    origin_proxy_guard_conf: PathBuf,
    response_guard_conf: PathBuf,
    http_proxy_headers: Vec<String>,
    auto_inject: bool,
    enable_static_fast_bypass: bool,
    pid_file: Option<PathBuf>,
    injected_servers: usize,
    skipped_servers: usize,
    pub(super) next_include_id: usize,
    pub(super) active_stack: BTreeSet<PathBuf>,
}

/// Weaves `options.nginx_conf_path` and its `include` tree into `options.output_dir` without
/// mutating any source files under `/etc/nginx`.
pub(super) fn weave_nginx_tree(options: &WeaveOptions) -> Result<WeaveSummary, NginxWeaveError> {
    validate_safe_path(&options.unix_socket_path)?;
    validate_safe_path(&options.output_dir)?;
    if let Some(slug) = options.admin_entry_path.as_deref() {
        validate_admin_slug(slug)?;
    }

    let includes_out_dir = options.output_dir.join("includes");
    if includes_out_dir.exists() {
        let _ = fs::remove_dir_all(&includes_out_dir);
    }
    fs::create_dir_all(&includes_out_dir).map_err(|source| NginxWeaveError::Io {
        path: includes_out_dir.clone(),
        source,
    })?;

    let http_guard_conf = write_http_guard_conf(&options.output_dir, &options.unix_socket_path)?;
    let server_guard_conf = write_server_guard_conf(
        &options.output_dir,
        options.admin_entry_path.as_deref(),
        options.enable_sdk_html_injection,
    )?;

    let nginx_base_dir = options
        .nginx_conf_path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("/etc/nginx"), Path::to_path_buf);

    let mut state = WeaverState {
        nginx_base_dir: nginx_base_dir.clone(),
        includes_out_dir,
        http_guard_conf: http_guard_conf.clone(),
        server_guard_conf: server_guard_conf.clone(),
        origin_proxy_guard_conf: options.output_dir.join("origin-proxy-guard.conf"),
        response_guard_conf: options.output_dir.join("response-guard.conf"),
        http_proxy_headers: Vec::new(),
        auto_inject: options.auto_inject,
        enable_static_fast_bypass: options.enable_static_fast_bypass,
        pid_file: None,
        injected_servers: 0,
        skipped_servers: 0,
        next_include_id: 0,
        active_stack: BTreeSet::new(),
    };

    let woven_root_text =
        weave_single_file(&mut state, &options.nginx_conf_path, BlockContext::Root, 0)?;
    let woven_nginx_conf = options.output_dir.join("nginx.conf");
    fs::write(&woven_nginx_conf, woven_root_text).map_err(|source| NginxWeaveError::Io {
        path: woven_nginx_conf.clone(),
        source,
    })?;

    let pid_file = state.pid_file.map_or_else(
        || PathBuf::from(DEFAULT_NGINX_PID_FILE),
        |raw_pid| resolve_against_base(&nginx_base_dir, &raw_pid),
    );

    let summary = WeaveSummary {
        woven_nginx_conf,
        http_guard_conf,
        server_guard_conf,
        pid_file,
        injected_servers: state.injected_servers,
        skipped_servers: state.skipped_servers,
        woven_files_count: state.next_include_id.saturating_add(5),
    };

    if let Ok(meta_json) = serde_json::to_string_pretty(&summary) {
        let _ = fs::write(options.output_dir.join("meta.json"), meta_json);
    }
    Ok(summary)
}

pub(super) fn weave_single_file(
    state: &mut WeaverState,
    file_path: &Path,
    context: BlockContext,
    depth: usize,
) -> Result<String, NginxWeaveError> {
    if depth > MAX_INCLUDE_DEPTH {
        return Err(NginxWeaveError::IncludeCycle {
            path: file_path.to_path_buf(),
        });
    }
    let canonical = fs::canonicalize(file_path).unwrap_or_else(|_| file_path.to_path_buf());
    if !state.active_stack.insert(canonical.clone()) {
        return Err(NginxWeaveError::IncludeCycle {
            path: file_path.to_path_buf(),
        });
    }

    let result = (|| {
        let source = fs::read_to_string(file_path).map_err(|source| NginxWeaveError::Io {
            path: file_path.to_path_buf(),
            source,
        })?;
        let parsed = parse_nginx_config(&source).map_err(|detail| NginxWeaveError::Syntax {
            path: file_path.to_path_buf(),
            detail,
        })?;

        let mut edits = Vec::new();
        collect_statement_edits(
            state,
            &source,
            &parsed.statements,
            context,
            depth,
            &mut edits,
        )?;
        Ok(apply_text_edits(&source, edits))
    })();

    state.active_stack.remove(&canonical);
    result
}

fn collect_statement_edits(
    state: &mut WeaverState,
    source: &str,
    statements: &[NginxStatement],
    context: BlockContext,
    depth: usize,
    edits: &mut Vec<TextEdit>,
) -> Result<(), NginxWeaveError> {
    for stmt in statements {
        match stmt {
            NginxStatement::Directive { words, .. } => {
                let Some(name) = stmt.name() else {
                    continue;
                };
                if context == BlockContext::Root
                    && name == "pid"
                    && let Some(pid_arg) = words.get(1)
                {
                    state.pid_file = Some(PathBuf::from(&pid_arg.value));
                } else if name == "include"
                    && let Some(pattern_arg) = words.get(1)
                {
                    let replacement =
                        rewrite_include_directive(state, &pattern_arg.value, context, depth)?;
                    edits.push(TextEdit {
                        start: stmt.span_start(),
                        end: stmt.span_end(),
                        replacement,
                    });
                }
            }
            NginxStatement::Block {
                words,
                open_brace_offset,
                close_brace_offset,
                children,
                direct_comments,
            } => {
                let Some(name) = words.first().map(|word| word.value.as_str()) else {
                    continue;
                };
                match (context, name) {
                    (BlockContext::Root, "http") => {
                        state.http_proxy_headers = collect_non_silkgate_proxy_headers(
                            children,
                            source,
                            &state.nginx_base_dir,
                        );
                        if !block_already_includes_guard(children, "http-guard.conf") {
                            let quoted = quote_nginx_path(&state.http_guard_conf)?;
                            edits.push(TextEdit {
                                start: open_brace_offset.saturating_add(1),
                                end: open_brace_offset.saturating_add(1),
                                replacement: format!("\n    include {quoted};"),
                            });
                        }
                        collect_statement_edits(
                            state,
                            source,
                            children,
                            BlockContext::Http,
                            depth,
                            edits,
                        )?;
                    }
                    (BlockContext::Http, "server") => {
                        weave_http_server_block(
                            state,
                            source,
                            *open_brace_offset,
                            children,
                            direct_comments,
                            depth,
                            edits,
                        )?;
                    }
                    (BlockContext::Server { injected: true }, "location") => {
                        weave_protected_location_block(
                            state,
                            source,
                            LocationBlockAst {
                                words,
                                open_brace_offset: *open_brace_offset,
                                close_brace_offset: *close_brace_offset,
                                children,
                                direct_comments,
                            },
                            depth,
                            edits,
                        )?;
                    }
                    (BlockContext::Server { injected: true }, "if") => {
                        if !block_already_includes_guard(children, "origin-proxy-guard.conf")
                            && block_defines_own_proxy_set_header(children, &state.nginx_base_dir)
                        {
                            let quoted = quote_nginx_path(&state.origin_proxy_guard_conf)?;
                            edits.push(TextEdit {
                                start: open_brace_offset.saturating_add(1),
                                end: open_brace_offset.saturating_add(1),
                                replacement: format!("\n                include {quoted};"),
                            });
                        }
                        collect_statement_edits(
                            state,
                            source,
                            children,
                            BlockContext::Server { injected: true },
                            depth,
                            edits,
                        )?;
                    }
                    _ => {
                        collect_statement_edits(
                            state,
                            source,
                            children,
                            BlockContext::Other,
                            depth,
                            edits,
                        )?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn weave_http_server_block(
    state: &mut WeaverState,
    source: &str,
    open_brace_offset: usize,
    children: &[NginxStatement],
    direct_comments: &[super::lexer::CommentSpan],
    depth: usize,
    edits: &mut Vec<TextEdit>,
) -> Result<(), NginxWeaveError> {
    let opted_out = has_silkgate_off_comment(source, direct_comments);
    let already_guarded = block_already_includes_guard(children, "server-guard.conf")
        || block_has_silkgate_auth_request(children);
    let should_inject = state.auto_inject && !opted_out && !already_guarded;
    if should_inject {
        let quoted = quote_nginx_path(&state.server_guard_conf)?;
        let mut server_prefix = format!("\n        include {quoted};");
        if !state.http_proxy_headers.is_empty()
            && !block_defines_own_proxy_set_header(children, &state.nginx_base_dir)
        {
            for inherited in &state.http_proxy_headers {
                server_prefix.push_str("\n        ");
                server_prefix.push_str(inherited);
            }
        }
        edits.push(TextEdit {
            start: open_brace_offset.saturating_add(1),
            end: open_brace_offset.saturating_add(1),
            replacement: server_prefix,
        });
        state.injected_servers = state.injected_servers.saturating_add(1);
    } else if !already_guarded {
        state.skipped_servers = state.skipped_servers.saturating_add(1);
    }
    let server_ctx = BlockContext::Server {
        injected: should_inject || already_guarded,
    };
    collect_statement_edits(state, source, children, server_ctx, depth, edits)
}

#[derive(Clone, Copy)]
struct LocationBlockAst<'a> {
    words: &'a [super::lexer::WordSpan],
    open_brace_offset: usize,
    close_brace_offset: usize,
    children: &'a [NginxStatement],
    direct_comments: &'a [super::lexer::CommentSpan],
}

fn weave_protected_location_block(
    state: &mut WeaverState,
    source: &str,
    location: LocationBlockAst<'_>,
    depth: usize,
    edits: &mut Vec<TextEdit>,
) -> Result<(), NginxWeaveError> {
    let is_silkgate_internal =
        location.words.iter().skip(1).any(|word| {
            word.value.starts_with("@__silkgate") || word.value.starts_with("/__silkgate")
        });
    let is_user_named = !is_silkgate_internal
        && location
            .words
            .iter()
            .skip(1)
            .any(|word| word.value.starts_with('@'));
    if !is_silkgate_internal {
        let has_explicit_auth = location
            .children
            .iter()
            .any(|child| child.name() == Some("auth_request"));
        let needs_origin_proxy_guard =
            !block_already_includes_guard(location.children, "origin-proxy-guard.conf")
                && block_defines_own_proxy_set_header(location.children, &state.nginx_base_dir);
        let mut prefix_snippet = String::new();
        if has_silkgate_off_comment(source, location.direct_comments)
            || (!is_user_named
                && state.enable_static_fast_bypass
                && is_pure_static_regex_location(location.words, location.children))
        {
            if !has_explicit_auth {
                prefix_snippet.push_str("\n            auth_request off;");
            }
        } else if !is_user_named {
            if !location_disables_auth_request(location.children)
                && location_overrides_error_page_without_401(location.children)
            {
                prefix_snippet.push_str("\n            error_page 401 = @__silkgate_unauthorized;");
            }
            if state.enable_static_fast_bypass
                && is_pure_static_root_location(location.words, location.children)
            {
                prefix_snippet.push_str(NESTED_STATIC_FAST_BYPASS_SNIPPET);
            }
        }
        if needs_origin_proxy_guard {
            let quoted = quote_nginx_path(&state.origin_proxy_guard_conf)?;
            let _ = write!(prefix_snippet, "\n            include {quoted};");
        }
        if !location_disables_auth_request(location.children)
            && !block_already_includes_guard(location.children, "response-guard.conf")
            && block_defines_own_add_header(location.children, &state.nginx_base_dir)
        {
            let quoted_resp = quote_nginx_path(&state.response_guard_conf)?;
            let _ = write!(prefix_snippet, "\n            include {quoted_resp};");
        }
        if !prefix_snippet.is_empty() {
            edits.push(TextEdit {
                start: location.open_brace_offset.saturating_add(1),
                end: location.open_brace_offset.saturating_add(1),
                replacement: prefix_snippet,
            });
        }
        if block_needs_fastcgi_origin_guard(location.children, &state.nginx_base_dir) {
            edits.push(TextEdit {
                start: location.close_brace_offset,
                end: location.close_brace_offset,
                replacement: format!("{FASTCGI_ORIGIN_GUARD_SNIPPET}\n        "),
            });
        }
    }

    collect_statement_edits(
        state,
        source,
        location.children,
        BlockContext::Server { injected: true },
        depth,
        edits,
    )
}
