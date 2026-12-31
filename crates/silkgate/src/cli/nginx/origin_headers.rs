//! AST inspection helpers for preserving Nginx `proxy_set_header` inheritance while enforcing
//! `X-Silkgate-*` origin header hygiene across `http {}`, `server {}`, `location {}`, and `fastcgi_pass`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use super::guard_templates::expand_glob_files;
use super::lexer::{NginxStatement, parse_nginx_config};

const MAX_HEADER_INCLUDE_DEPTH: usize = 16;

/// Collects raw `proxy_set_header <Name> <Value>;` directives defined directly at this block level
/// (including same-level `include` snippets, excluding `X-Silkgate-*` headers and child `{ ... }` blocks).
#[must_use]
pub(super) fn collect_non_silkgate_proxy_headers(
    statements: &[NginxStatement],
    source: &str,
    base_dir: &Path,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut visited = BTreeSet::new();
    collect_proxy_headers_inner(statements, source, base_dir, 0, &mut visited, &mut out);
    out
}

fn collect_proxy_headers_inner(
    statements: &[NginxStatement],
    source: &str,
    base_dir: &Path,
    depth: usize,
    visited: &mut BTreeSet<PathBuf>,
    out: &mut Vec<String>,
) {
    if depth > MAX_HEADER_INCLUDE_DEPTH {
        return;
    }
    for stmt in statements {
        let NginxStatement::Directive { words, .. } = stmt else {
            continue;
        };
        match stmt.name() {
            Some("proxy_set_header") => {
                let Some(header_name) = words.get(1).map(|word| word.value.as_str()) else {
                    continue;
                };
                if header_name
                    .get(..11)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("x-silkgate-"))
                {
                    continue;
                }
                if let Some(raw_slice) = source.get(stmt.span_start()..stmt.span_end()) {
                    out.push(raw_slice.trim().to_owned());
                }
            }
            Some("include") => {
                let Some(pattern) = words.get(1).map(|word| word.value.as_str()) else {
                    continue;
                };
                for file in resolve_included_files(base_dir, pattern) {
                    let canonical = fs::canonicalize(&file).unwrap_or_else(|_| file.clone());
                    if !visited.insert(canonical.clone()) {
                        continue;
                    }
                    if let Ok(child_source) = fs::read_to_string(&file)
                        && let Ok(parsed) = parse_nginx_config(&child_source)
                    {
                        collect_proxy_headers_inner(
                            &parsed.statements,
                            &child_source,
                            base_dir,
                            depth.saturating_add(1),
                            visited,
                            out,
                        );
                    }
                    visited.remove(&canonical);
                }
            }
            _ => {}
        }
    }
}

/// Returns `true` when `statements` (or any same-level `include` file such as `include proxy_params;`)
/// defines at least one `proxy_set_header` directive, which causes Nginx to stop inheriting outer
/// `server {}`-level `proxy_set_header` directives.
#[must_use]
pub(super) fn block_defines_own_proxy_set_header(
    statements: &[NginxStatement],
    base_dir: &Path,
) -> bool {
    let mut visited = BTreeSet::new();
    has_directive_at_block_level(statements, base_dir, "proxy_set_header", 0, &mut visited)
}

/// Returns `true` when `statements` (or any same-level `include` file) defines at least one
/// `add_header` directive, which causes Nginx to stop inheriting outer `server {}`-level `add_header` directives.
#[must_use]
pub(super) fn block_defines_own_add_header(statements: &[NginxStatement], base_dir: &Path) -> bool {
    let mut visited = BTreeSet::new();
    has_directive_at_block_level(statements, base_dir, "add_header", 0, &mut visited)
}

/// Returns `true` when `statements` (or any same-level `include` file) invokes `fastcgi_pass`
/// and has not yet injected `HTTP_X_SILKGATE_BYPASS` `FastCGI` parameter sanitization.
#[must_use]
pub(super) fn block_needs_fastcgi_origin_guard(
    statements: &[NginxStatement],
    base_dir: &Path,
) -> bool {
    let already_guarded = statements.iter().any(|stmt| match stmt {
        NginxStatement::Directive { words, .. } if stmt.name() == Some("fastcgi_param") => words
            .get(1)
            .is_some_and(|word| word.value.eq_ignore_ascii_case("HTTP_X_SILKGATE_BYPASS")),
        _ => false,
    });
    if already_guarded {
        return false;
    }
    let mut visited = BTreeSet::new();
    has_directive_at_block_level(statements, base_dir, "fastcgi_pass", 0, &mut visited)
}

fn has_directive_at_block_level(
    statements: &[NginxStatement],
    base_dir: &Path,
    target_directive: &str,
    depth: usize,
    visited: &mut BTreeSet<PathBuf>,
) -> bool {
    if depth > MAX_HEADER_INCLUDE_DEPTH {
        return false;
    }
    for stmt in statements {
        let NginxStatement::Directive { words, .. } = stmt else {
            continue;
        };
        if stmt.name() == Some(target_directive) {
            return true;
        }
        if stmt.name() == Some("include")
            && let Some(pattern) = words.get(1).map(|word| word.value.as_str())
        {
            for file in resolve_included_files(base_dir, pattern) {
                let canonical = fs::canonicalize(&file).unwrap_or_else(|_| file.clone());
                if !visited.insert(canonical.clone()) {
                    continue;
                }
                let found = fs::read_to_string(&file)
                    .ok()
                    .and_then(|raw| parse_nginx_config(&raw).ok())
                    .is_some_and(|parsed| {
                        has_directive_at_block_level(
                            &parsed.statements,
                            base_dir,
                            target_directive,
                            depth.saturating_add(1),
                            visited,
                        )
                    });
                visited.remove(&canonical);
                if found {
                    return true;
                }
            }
        }
    }
    false
}

fn resolve_included_files(base_dir: &Path, raw_pattern: &str) -> Vec<PathBuf> {
    let resolved = if Path::new(raw_pattern).is_absolute() {
        PathBuf::from(raw_pattern)
    } else {
        base_dir.join(raw_pattern)
    };
    if raw_pattern.contains('*') || raw_pattern.contains('?') {
        expand_glob_files(&resolved)
    } else if resolved.is_file() {
        vec![resolved]
    } else {
        Vec::new()
    }
}
