//! Pure bounded-window (`<= 16 KiB`) HTML `<head>` scanner and `Content-Security-Policy`
//! script-nonce extractor for opt-in `/__silkgate/sdk.js` auto-injection (`0` network/OS imports).

/// Maximum prefix window scanned in an HTML document before flushing (`16 KiB`).
pub const MAX_HTML_INJECT_SCAN_BYTES: usize = 16 * 1024;

const SDK_SCRIPT_PATH_MARKER: &[u8] = b"/__silkgate/sdk.js";

/// Deterministic streaming decision for the first `<= 16 KiB` of an HTML response body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HtmlSdkScanDecision {
    /// Buffer needs the next chunk (returned only when `!eof && buf.len() < MAX_HTML_INJECT_SCAN_BYTES`).
    NeedMoreBytes,
    /// Insert `<script ... src="/__silkgate/sdk.js"></script>` at this exact byte offset in `buf`.
    InjectAt(usize),
    /// Do not modify the HTML stream (`sdk.js` is already referenced or no valid `<head>` exists).
    SkipUnchanged,
}

/// Inspects `Content-Security-Policy` header values and builds a CSP-compatible `<script>` tag for
/// `/__silkgate/sdk.js`, or returns `None` when a restrictive hash-only / `'none'` CSP would reject it.
#[must_use]
pub fn build_csp_compatible_sdk_script_tag(csp_headers: &[&str]) -> Option<String> {
    let mut extracted_nonce: Option<&str> = None;

    for raw_header in csp_headers {
        for policy in raw_header.split(',') {
            let Some(script_directive) = select_effective_script_directive(policy) else {
                continue;
            };
            let mut policy_nonce: Option<&str> = None;
            let mut allows_same_origin_src = false;
            let mut has_strict_dynamic = false;
            let mut has_explicit_none = false;

            for token in script_directive.split_ascii_whitespace() {
                if let Some(nonce) = parse_safe_csp_nonce_token(token) {
                    policy_nonce = Some(nonce);
                } else if token.eq_ignore_ascii_case("'self'")
                    || token == "*"
                    || token.eq_ignore_ascii_case("https:")
                    || token.eq_ignore_ascii_case("http:")
                {
                    allows_same_origin_src = true;
                } else if token.eq_ignore_ascii_case("'strict-dynamic'") {
                    has_strict_dynamic = true;
                } else if token.eq_ignore_ascii_case("'none'") {
                    has_explicit_none = true;
                }
            }

            if let Some(nonce) = policy_nonce {
                if let Some(prev) = extracted_nonce
                    && prev != nonce
                {
                    // Conflicting nonces across multiple active CSP policies cannot both be satisfied.
                    return None;
                }
                extracted_nonce = Some(nonce);
            } else if has_explicit_none || has_strict_dynamic || !allows_same_origin_src {
                // Policy governs scripts without a nonce and does not permit `'self'` external scripts
                // (e.g. static `'sha256-...'` allowlist or `'none'`); skip cleanly to avoid CSP errors.
                return None;
            }
        }
    }

    match extracted_nonce {
        Some(nonce) => Some(format!(
            "<script nonce=\"{nonce}\" src=\"/__silkgate/sdk.js\"></script>"
        )),
        None => Some(String::from("<script src=\"/__silkgate/sdk.js\"></script>")),
    }
}

/// Scans `buf` (`<= 16 KiB` prefix of a `200 OK` `text/html` document) to find the safe `<head>`
/// insertion offset right before the first `<script` or `<base` tag in `<head>` (or right before `</head>`),
/// preserving leading `<meta charset>` bytes while never placing a root-relative SDK URL after a `<base>` tag.
#[must_use]
pub fn scan_html_head_for_sdk_injection(buf: &[u8], eof: bool) -> HtmlSdkScanDecision {
    let can_wait_for_more = !eof && buf.len() < MAX_HTML_INJECT_SCAN_BYTES;

    match check_existing_sdk_script_tag(buf) {
        Some(true) => return HtmlSdkScanDecision::SkipUnchanged,
        Some(false) if can_wait_for_more => return HtmlSdkScanDecision::NeedMoreBytes,
        Some(false) | None => {}
    }

    let Some((head_inner_start, head_incomplete)) = find_head_open_end(buf) else {
        return if can_wait_for_more {
            HtmlSdkScanDecision::NeedMoreBytes
        } else {
            HtmlSdkScanDecision::SkipUnchanged
        };
    };
    if head_incomplete {
        return if can_wait_for_more {
            HtmlSdkScanDecision::NeedMoreBytes
        } else {
            HtmlSdkScanDecision::SkipUnchanged
        };
    }

    let mut cursor = head_inner_start;
    let mut safe_after_leading_meta = head_inner_start;
    let mut still_in_leading_meta = true;

    while let Some(&byte) = buf.get(cursor) {
        if byte.is_ascii_whitespace() {
            cursor += 1;
            continue;
        }
        if byte != b'<' {
            still_in_leading_meta = false;
            cursor += 1;
            continue;
        }

        if starts_with_bytes(buf, cursor, b"<!--") {
            let Some(comment_end) = find_comment_end(buf, cursor + 4) else {
                return if can_wait_for_more {
                    HtmlSdkScanDecision::NeedMoreBytes
                } else {
                    HtmlSdkScanDecision::InjectAt(safe_after_leading_meta)
                };
            };
            cursor = comment_end;
            continue;
        }

        let Some((tag_name, tag_close_gt)) = parse_tag_at(buf, cursor) else {
            return if can_wait_for_more {
                HtmlSdkScanDecision::NeedMoreBytes
            } else {
                HtmlSdkScanDecision::InjectAt(safe_after_leading_meta)
            };
        };

        if tag_name.eq_ignore_ascii_case(b"script")
            || tag_name.eq_ignore_ascii_case(b"base")
            || tag_name.eq_ignore_ascii_case(b"/head")
            || tag_name.eq_ignore_ascii_case(b"body")
        {
            return HtmlSdkScanDecision::InjectAt(cursor);
        }

        if tag_name.eq_ignore_ascii_case(b"title") {
            let Some(title_end) = find_raw_text_element_end(buf, tag_close_gt + 1, b"</title")
            else {
                return if can_wait_for_more {
                    HtmlSdkScanDecision::NeedMoreBytes
                } else {
                    HtmlSdkScanDecision::InjectAt(safe_after_leading_meta)
                };
            };
            if still_in_leading_meta {
                safe_after_leading_meta = title_end;
            }
            cursor = title_end;
            continue;
        }

        if still_in_leading_meta && tag_name.eq_ignore_ascii_case(b"meta") {
            safe_after_leading_meta = tag_close_gt + 1;
        } else {
            still_in_leading_meta = false;
        }

        if tag_name.eq_ignore_ascii_case(b"style") {
            let Some(style_end) = find_raw_text_element_end(buf, tag_close_gt + 1, b"</style")
            else {
                return if can_wait_for_more {
                    HtmlSdkScanDecision::NeedMoreBytes
                } else {
                    HtmlSdkScanDecision::InjectAt(safe_after_leading_meta)
                };
            };
            cursor = style_end;
            continue;
        }

        cursor = tag_close_gt + 1;
    }

    if can_wait_for_more {
        HtmlSdkScanDecision::NeedMoreBytes
    } else {
        HtmlSdkScanDecision::InjectAt(safe_after_leading_meta)
    }
}

/// Checks `buf` (outside `<!-- ... -->` HTML comments) for an active `<script ...>` tag referencing
/// `/__silkgate/sdk.js`.
///
/// Returns:
/// - `Some(true)` if an active `<script .../__silkgate/sdk.js...>` tag is already present;
/// - `Some(false)` if `buf` ends mid-comment or mid-`<script ...` opening tag (caller should wait for more bytes if available);
/// - `None` if all `<script>` tags in `buf` were cleanly inspected and none matched `/__silkgate/sdk.js`.
fn check_existing_sdk_script_tag(buf: &[u8]) -> Option<bool> {
    let mut cursor = 0_usize;
    let mut passed_head = false;
    while let Some(&byte) = buf.get(cursor) {
        if byte != b'<' {
            cursor += 1;
            continue;
        }
        if starts_with_bytes(buf, cursor, b"<!--") {
            let Some(comment_end) = find_comment_end(buf, cursor + 4) else {
                return if passed_head { None } else { Some(false) };
            };
            cursor = comment_end;
            continue;
        }
        let Some((tag_name, close_gt)) = parse_tag_at(buf, cursor) else {
            return if passed_head { None } else { Some(false) };
        };
        if tag_name.is_empty() {
            cursor = close_gt + 1;
            continue;
        }
        if tag_name.eq_ignore_ascii_case(b"/head") || tag_name.eq_ignore_ascii_case(b"body") {
            passed_head = true;
            cursor = close_gt + 1;
            continue;
        }
        if tag_name.eq_ignore_ascii_case(b"style") {
            let Some(style_end) = find_raw_text_element_end(buf, close_gt + 1, b"</style") else {
                return if passed_head { None } else { Some(false) };
            };
            cursor = style_end;
            continue;
        }
        if tag_name.eq_ignore_ascii_case(b"title") {
            let Some(title_end) = find_raw_text_element_end(buf, close_gt + 1, b"</title") else {
                return if passed_head { None } else { Some(false) };
            };
            cursor = title_end;
            continue;
        }
        if tag_name.eq_ignore_ascii_case(b"script") {
            if let Some(tag_slice) = buf.get(cursor..=close_gt)
                && contains_ascii_case_insensitive(tag_slice, SDK_SCRIPT_PATH_MARKER)
            {
                return Some(true);
            }
            // HTML5 `<script>` enters raw script-data mode until `</script>`, so string literals
            // like `'<script src="/__silkgate/sdk.js">'` inside inline JS must not match as HTML tags.
            let Some(script_end) = find_raw_text_element_end(buf, close_gt + 1, b"</script") else {
                return if passed_head { None } else { Some(false) };
            };
            cursor = script_end;
            continue;
        }
        cursor = close_gt + 1;
    }
    None
}

fn find_head_open_end(buf: &[u8]) -> Option<(usize, bool)> {
    let mut cursor = 0_usize;
    while let Some(&byte) = buf.get(cursor) {
        if byte != b'<' {
            cursor += 1;
            continue;
        }
        if starts_with_bytes(buf, cursor, b"<!--") {
            let Some(comment_end) = find_comment_end(buf, cursor + 4) else {
                return Some((0, true));
            };
            cursor = comment_end;
            continue;
        }
        let Some((tag_name, tag_close_gt)) = parse_tag_at(buf, cursor) else {
            return Some((0, true));
        };
        if tag_name.eq_ignore_ascii_case(b"head") {
            return Some((tag_close_gt + 1, false));
        }
        if tag_name.eq_ignore_ascii_case(b"base")
            || tag_name.eq_ignore_ascii_case(b"body")
            || tag_name.eq_ignore_ascii_case(b"/html")
        {
            // Document placed `<base>` before `<head>` or entered `<body>` without `<head>`; skip injection.
            return None;
        }
        cursor = tag_close_gt + 1;
    }
    None
}

fn parse_tag_at(buf: &[u8], lt_pos: usize) -> Option<(&[u8], usize)> {
    let mut idx = lt_pos.checked_add(1)?;
    let first = *buf.get(idx)?;
    if first == b'!' || first == b'?' {
        // `<!DOCTYPE ...>` or `<?xml ...?>`: advance to unquoted `>`.
        let close_gt = find_tag_close_gt(buf, idx + 1)?;
        return Some((b"!", close_gt));
    }
    let name_start = idx;
    if first == b'/' {
        idx += 1;
    }
    let alpha_start = idx;
    while let Some(&ch) = buf.get(idx) {
        if ch.is_ascii_alphanumeric() || ch == b'-' {
            idx += 1;
        } else {
            break;
        }
    }
    if idx == alpha_start {
        // Bare `<` followed by non-tag character; advance past `<`.
        return Some((b"", lt_pos));
    }
    let next_byte = *buf.get(idx)?;
    if !next_byte.is_ascii_whitespace() && next_byte != b'>' && next_byte != b'/' {
        return Some((b"", idx));
    }
    let tag_name = buf.get(name_start..idx)?;
    let close_gt = find_tag_close_gt(buf, idx)?;
    Some((tag_name, close_gt))
}

fn find_tag_close_gt(buf: &[u8], start: usize) -> Option<usize> {
    let mut idx = start;
    let mut quote: Option<u8> = None;
    while let Some(&byte) = buf.get(idx) {
        match quote {
            Some(active_q) => {
                if byte == active_q {
                    quote = None;
                }
            }
            None => {
                if byte == b'"' || byte == b'\'' {
                    quote = Some(byte);
                } else if byte == b'>' {
                    return Some(idx);
                }
            }
        }
        idx += 1;
    }
    None
}

fn find_comment_end(buf: &[u8], start: usize) -> Option<usize> {
    let tail = buf.get(start..)?;
    let rel = tail.windows(3).position(|window| window == b"-->")?;
    Some(start + rel + 3)
}

fn find_raw_text_element_end(buf: &[u8], start: usize, closing_prefix: &[u8]) -> Option<usize> {
    let mut idx = start;
    while idx + closing_prefix.len() < buf.len() {
        if buf
            .get(idx..idx + closing_prefix.len())
            .is_some_and(|slice| slice.eq_ignore_ascii_case(closing_prefix))
            && let Some(&after) = buf.get(idx + closing_prefix.len())
            && (after.is_ascii_whitespace() || after == b'>' || after == b'/')
        {
            let close_gt = find_tag_close_gt(buf, idx + closing_prefix.len())?;
            return Some(close_gt + 1);
        }
        idx += 1;
    }
    None
}

fn starts_with_bytes(buf: &[u8], offset: usize, needle: &[u8]) -> bool {
    buf.get(offset..offset.saturating_add(needle.len())) == Some(needle)
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

fn select_effective_script_directive(policy: &str) -> Option<&str> {
    let mut script_src_elem: Option<&str> = None;
    let mut script_src: Option<&str> = None;
    let mut default_src: Option<&str> = None;

    for raw_dir in policy.split(';') {
        let trimmed = raw_dir.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_ascii_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let rest = trimmed.get(name.len()..).map_or("", str::trim);
        if name.eq_ignore_ascii_case("script-src-elem") && script_src_elem.is_none() {
            script_src_elem = Some(rest);
        } else if name.eq_ignore_ascii_case("script-src") && script_src.is_none() {
            script_src = Some(rest);
        } else if name.eq_ignore_ascii_case("default-src") && default_src.is_none() {
            default_src = Some(rest);
        }
    }

    script_src_elem.or(script_src).or(default_src)
}

fn parse_safe_csp_nonce_token(token: &str) -> Option<&str> {
    let trimmed = token.trim();
    if trimmed.len() < 9 || !trimmed.ends_with('\'') {
        return None;
    }
    let prefix = trimmed.get(..7)?;
    if !prefix.eq_ignore_ascii_case("'nonce-") {
        return None;
    }
    let value = trimmed.get(7..trimmed.len() - 1)?;
    let valid = !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'_' | b'-')
        });
    valid.then_some(value)
}
