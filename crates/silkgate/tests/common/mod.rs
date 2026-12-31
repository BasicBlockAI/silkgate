//! Shared RAII temporary directory, HTTP stream reader, and balanced block helpers for integration tests.

#![allow(dead_code)]

pub(crate) mod mmdb_country;

use std::fs;
use std::io;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncReadExt};

static NEXT_TEMP_DIR_SEQ: AtomicUsize = AtomicUsize::new(1);

const MAX_HTTP_HEAD_BYTES: usize = 16_384;
const HTTP_HEAD_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// RAII temporary directory that automatically cleans up on drop (even on assertion panic).
#[derive(Debug)]
pub(crate) struct TempTestDir(PathBuf);

impl TempTestDir {
    /// Allocates and creates a unique temporary directory labeled `sg-test-<label>-<pid>-<seq>-<nanos>`.
    pub(crate) fn new(label: &str) -> io::Result<Self> {
        let seq = NEXT_TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "sg-test-{label}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    /// Borrows the underlying directory path.
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Deref for TempTestDir {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<Path> for TempTestDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Reads an HTTP/1.1 response head (`status line + headers`) loopwise until `\r\n\r\n`,
/// returning `(head_utf8, any_already_buffered_body_bytes)` without short-read flakiness.
pub(crate) async fn read_http_response_head<R>(reader: &mut R) -> io::Result<(String, Vec<u8>)>
where
    R: AsyncRead + Unpin,
{
    let mut accumulated = Vec::with_capacity(512);
    let mut scratch = [0_u8; 512];

    tokio::time::timeout(HTTP_HEAD_READ_TIMEOUT, async {
        loop {
            if let Some(split_idx) = find_double_crlf(&accumulated) {
                let head_end = split_idx + 4;
                let head_bytes = accumulated.get(..head_end).unwrap_or(&[]);
                let head_text = std::str::from_utf8(head_bytes)
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?
                    .to_owned();
                let leftover = accumulated.get(head_end..).unwrap_or(&[]).to_vec();
                return Ok((head_text, leftover));
            }
            if accumulated.len() >= MAX_HTTP_HEAD_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP response header exceeded 16 KiB test cap",
                ));
            }
            let read_count = reader.read(&mut scratch).await?;
            if read_count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF before end of HTTP response headers",
                ));
            }
            if let Some(chunk) = scratch.get(..read_count) {
                accumulated.extend_from_slice(chunk);
            }
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timed out reading HTTP headers"))?
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

/// Scans `source` (skipping `#` comments and `'...'` / `"..."` string literals) and returns
/// every top-level and nested `(header_start, open_brace, close_brace)` span.
fn scan_brace_blocks(source: &str) -> Vec<(usize, usize, usize)> {
    let bytes = source.as_bytes();
    let mut index = 0_usize;
    let mut statement_start = 0_usize;
    let mut has_header_token = false;
    let mut open_stack: Vec<(usize, usize)> = Vec::new();
    let mut blocks = Vec::new();

    while let Some(&byte) = bytes.get(index) {
        match byte {
            b' ' | b'\t' | b'\r' | b'\n' => {
                index += 1;
                if !has_header_token {
                    statement_start = index;
                }
            }
            b'#' => {
                index += 1;
                while let Some(&ch) = bytes.get(index) {
                    index += 1;
                    if ch == b'\n' {
                        break;
                    }
                }
                if !has_header_token {
                    statement_start = index;
                }
            }
            b'\'' | b'"' => {
                if !has_header_token {
                    statement_start = index;
                    has_header_token = true;
                }
                let quote = byte;
                index += 1;
                while let Some(&ch) = bytes.get(index) {
                    if ch == b'\\' {
                        index = index.saturating_add(2);
                        continue;
                    }
                    index += 1;
                    if ch == quote {
                        break;
                    }
                }
            }
            b';' => {
                index += 1;
                statement_start = index;
                has_header_token = false;
            }
            b'{' => {
                let hdr_start = if has_header_token {
                    statement_start
                } else {
                    index
                };
                open_stack.push((hdr_start, index));
                index += 1;
                statement_start = index;
                has_header_token = false;
            }
            b'}' => {
                if let Some((hdr_start, open_idx)) = open_stack.pop() {
                    blocks.push((hdr_start, open_idx, index));
                }
                index += 1;
                statement_start = index;
                has_header_token = false;
            }
            _ => {
                if !has_header_token {
                    statement_start = index;
                    has_header_token = true;
                }
                index += 1;
            }
        }
    }
    blocks
}

/// Extracts the exact balanced `header { ... }` slice whose header begins with or contains `header_needle`.
pub(crate) fn extract_balanced_brace_block<'a>(
    source: &'a str,
    header_needle: &str,
) -> Option<&'a str> {
    let blocks = scan_brace_blocks(source);
    blocks
        .into_iter()
        .find(|&(hdr_start, open_idx, _)| {
            source
                .get(hdr_start..=open_idx)
                .is_some_and(|hdr| hdr.contains(header_needle))
        })
        .and_then(|(hdr_start, _, close_idx)| source.get(hdr_start..=close_idx))
}

/// Extracts the innermost balanced `{ ... }` block (including its header) enclosing `inner_needle`.
pub(crate) fn extract_enclosing_brace_block<'a>(
    source: &'a str,
    inner_needle: &str,
) -> Option<&'a str> {
    let needle_offset = source.find(inner_needle)?;
    let blocks = scan_brace_blocks(source);
    blocks
        .into_iter()
        .filter(|&(_, open_idx, close_idx)| needle_offset > open_idx && needle_offset < close_idx)
        .min_by_key(|&(hdr_start, _, close_idx)| close_idx.saturating_sub(hdr_start))
        .and_then(|(hdr_start, _, close_idx)| source.get(hdr_start..=close_idx))
}
