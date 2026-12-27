//! Nginx `include`-tree expansion, block inspection predicates, and sorted span text editor.

use std::fs;
use std::path::{Path, PathBuf};

use super::guard_templates::{expand_glob_files, quote_nginx_path, sanitize_filename};
use super::lexer::{NginxStatement, parse_nginx_config};
use super::weave::{BlockContext, NginxWeaveError, WeaverState, weave_single_file};

#[derive(Debug, Clone)]
pub(super) struct TextEdit {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) replacement: String,
}

pub(super) fn rewrite_include_directive(
    state: &mut WeaverState,
    raw_pattern: &str,
    context: BlockContext,
    depth: usize,
) -> Result<String, NginxWeaveError> {
    let resolved_pattern = resolve_against_base(&state.nginx_base_dir, Path::new(raw_pattern));
    let has_glob = raw_pattern.contains('*') || raw_pattern.contains('?');

    if matches!(
        context,
        BlockContext::Root | BlockContext::Http | BlockContext::Server { .. }
    ) {
        let matched_files = if has_glob {
            expand_glob_files(&resolved_pattern)
        } else if resolved_pattern.is_file() {
            vec![resolved_pattern.clone()]
        } else {
            Vec::new()
        };

        for matched in &matched_files {
            let canonical = fs::canonicalize(matched).unwrap_or_else(|_| matched.clone());
            if state.active_stack.contains(&canonical) {
                return Err(NginxWeaveError::IncludeCycle {
                    path: matched.clone(),
                });
            }
        }

        if has_glob {
            if matched_files.is_empty() {
                let quoted = quote_nginx_path(&resolved_pattern)?;
                return Ok(format!("include {quoted};"));
            }
            let mut lines = Vec::with_capacity(matched_files.len());
            for file in matched_files {
                let woven_path = weave_included_child_file(state, &file, context, depth)?;
                let quoted = quote_nginx_path(&woven_path)?;
                lines.push(format!("include {quoted};"));
            }
            return Ok(lines.join("\n    "));
        }

        if let Some(single_file) = matched_files.first()
            && file_needs_ast_weaving(single_file, context)
        {
            let woven_path = weave_included_child_file(state, single_file, context, depth)?;
            let quoted = quote_nginx_path(&woven_path)?;
            return Ok(format!("include {quoted};"));
        }
    }

    let quoted = quote_nginx_path(&resolved_pattern)?;
    Ok(format!("include {quoted};"))
}

fn weave_included_child_file(
    state: &mut WeaverState,
    child_file: &Path,
    context: BlockContext,
    depth: usize,
) -> Result<PathBuf, NginxWeaveError> {
    let file_id = state.next_include_id;
    state.next_include_id = state.next_include_id.saturating_add(1);
    let stem = child_file
        .file_name()
        .and_then(|os| os.to_str())
        .map_or_else(|| String::from("included.conf"), sanitize_filename);
    let dest_path = state.includes_out_dir.join(format!("{file_id:04}-{stem}"));
    let woven_text = weave_single_file(state, child_file, context, depth.saturating_add(1))?;
    fs::write(&dest_path, woven_text).map_err(|source| NginxWeaveError::Io {
        path: dest_path.clone(),
        source,
    })?;
    Ok(dest_path)
}

fn file_needs_ast_weaving(file_path: &Path, context: BlockContext) -> bool {
    let Ok(raw) = fs::read_to_string(file_path) else {
        return false;
    };
    let Ok(parsed) = parse_nginx_config(&raw) else {
        return false;
    };
    parsed.statements.iter().any(|stmt| {
        matches!(
            (context, stmt.name()),
            (BlockContext::Root, Some("http" | "include"))
                | (BlockContext::Http, Some("server" | "include"))
                | (BlockContext::Server { .. }, Some("location" | "include"))
        )
    })
}

pub(super) fn block_already_includes_guard(children: &[NginxStatement], needle: &str) -> bool {
    children.iter().any(|stmt| match stmt {
        NginxStatement::Directive { words, .. } if stmt.name() == Some("include") => {
            words.get(1).is_some_and(|arg| arg.value.contains(needle))
        }
        _ => false,
    })
}

pub(super) fn block_has_silkgate_auth_request(children: &[NginxStatement]) -> bool {
    children.iter().any(|stmt| match stmt {
        NginxStatement::Directive { words, .. } if stmt.name() == Some("auth_request") => words
            .get(1)
            .is_some_and(|arg| arg.value.contains("__silkgate")),
        _ => false,
    })
}

pub(super) fn location_disables_auth_request(children: &[NginxStatement]) -> bool {
    children.iter().any(|stmt| match stmt {
        NginxStatement::Directive { words, .. } if stmt.name() == Some("auth_request") => {
            words.get(1).is_some_and(|arg| arg.value == "off")
        }
        _ => false,
    })
}

pub(super) fn location_overrides_error_page_without_401(children: &[NginxStatement]) -> bool {
    let mut has_any_error_page = false;
    let mut has_401_error_page = false;
    for stmt in children {
        if let NginxStatement::Directive { words, .. } = stmt
            && stmt.name() == Some("error_page")
        {
            has_any_error_page = true;
            if words
                .iter()
                .skip(1)
                .any(|arg| arg.value == "401" || arg.value.starts_with("401="))
            {
                has_401_error_page = true;
            }
        }
    }
    has_any_error_page && !has_401_error_page
}

pub(super) fn apply_text_edits(source: &str, mut edits: Vec<TextEdit>) -> String {
    if edits.is_empty() {
        return source.to_owned();
    }
    edits.sort_by_key(|edit| (edit.start, edit.end));
    let mut out = String::with_capacity(source.len().saturating_add(edits.len() * 64));
    let mut cursor = 0_usize;
    for edit in edits {
        if edit.start < cursor {
            continue;
        }
        if let Some(unchanged) = source.get(cursor..edit.start) {
            out.push_str(unchanged);
        }
        out.push_str(&edit.replacement);
        cursor = edit.end;
    }
    if let Some(tail) = source.get(cursor..) {
        out.push_str(tail);
    }
    out
}

pub(super) fn resolve_against_base(base_dir: &Path, target: &Path) -> PathBuf {
    if target.is_absolute() {
        target.to_path_buf()
    } else {
        base_dir.join(target)
    }
}
