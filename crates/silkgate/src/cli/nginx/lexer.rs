//! Lexical scanner and block-statement AST parser for standard Nginx configuration files.

use std::fmt;

/// Parse failure encountered while scanning an Nginx configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NginxParseError {
    /// 1-based line number where the syntax error occurred.
    pub(super) line: usize,
    /// Human-readable description of the syntax error.
    pub(super) message: String,
}

impl fmt::Display for NginxParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

/// Byte span and unquoted value of a single directive word token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WordSpan {
    /// Inclusive starting byte offset in the source string.
    pub(super) start: usize,
    /// Exclusive ending byte offset in the source string.
    pub(super) end: usize,
    /// Unquoted and unescaped semantic token text.
    pub(super) value: String,
}

/// Byte span of a `# ...` line comment belonging directly to the enclosing block level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CommentSpan {
    /// Inclusive starting byte offset (`#`).
    pub(super) start: usize,
    /// Exclusive ending byte offset (before `\n` or at EOF).
    pub(super) end: usize,
}

/// Parsed Nginx configuration statement (`directive ...;` or `block ... { ... }`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum NginxStatement {
    /// Simple semicolon-terminated directive (`listen 80;`, `include conf.d/*.conf;`).
    Directive {
        /// Directive name followed by its arguments.
        words: Vec<WordSpan>,
        /// Byte offset of the terminating `;`.
        semicolon_offset: usize,
    },
    /// Brace-delimited block directive (`http { ... }`, `server { ... }`, `location / { ... }`).
    Block {
        /// Block directive name followed by its header arguments.
        words: Vec<WordSpan>,
        /// Byte offset of `{`.
        open_brace_offset: usize,
        /// Byte offset of matching `}`.
        close_brace_offset: usize,
        /// Nested statements inside `{ ... }`.
        children: Vec<Self>,
        /// `# ...` comments appearing directly inside this block (excluding nested child blocks).
        direct_comments: Vec<CommentSpan>,
    },
}

impl NginxStatement {
    /// Returns the directive or block name (first word), if present.
    #[must_use]
    pub(super) fn name(&self) -> Option<&str> {
        match self {
            Self::Directive { words, .. } | Self::Block { words, .. } => {
                words.first().map(|word| word.value.as_str())
            }
        }
    }

    /// Inclusive starting byte offset of this statement.
    #[must_use]
    pub(super) fn span_start(&self) -> usize {
        match self {
            Self::Directive {
                words,
                semicolon_offset,
            } => words.first().map_or(*semicolon_offset, |word| word.start),
            Self::Block {
                words,
                open_brace_offset,
                ..
            } => words.first().map_or(*open_brace_offset, |word| word.start),
        }
    }

    /// Exclusive ending byte offset of this statement (past `;` or `}`).
    #[must_use]
    pub(super) const fn span_end(&self) -> usize {
        match self {
            Self::Directive {
                semicolon_offset, ..
            } => semicolon_offset.saturating_add(1),
            Self::Block {
                close_brace_offset, ..
            } => close_brace_offset.saturating_add(1),
        }
    }
}

/// Complete parsed AST for a single Nginx configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedNginxFile {
    /// Top-level directives and blocks.
    pub(super) statements: Vec<NginxStatement>,
    /// Top-level `# ...` comments outside any block.
    pub(super) direct_comments: Vec<CommentSpan>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RawToken {
    Word(WordSpan),
    Semicolon(usize),
    OpenBrace(usize),
    CloseBrace(usize),
    Comment(CommentSpan),
}

/// Parses an Nginx configuration file into a structured statement tree while preserving exact byte offsets.
pub(super) fn parse_nginx_config(source: &str) -> Result<ParsedNginxFile, NginxParseError> {
    let tokens = tokenize_nginx(source)?;
    let mut cursor = 0_usize;
    let (statements, direct_comments, closing_brace) =
        parse_block_body(&tokens, &mut cursor, false, source)?;
    if let Some(unexpected_offset) = closing_brace {
        return Err(NginxParseError {
            line: line_number_at(source, unexpected_offset),
            message: String::from("unexpected closing `}` at top level"),
        });
    }
    Ok(ParsedNginxFile {
        statements,
        direct_comments,
    })
}

/// Returns `true` when any direct comment in `comments` contains a `# silkgate: off` opt-out marker.
#[must_use]
pub(super) fn has_silkgate_off_comment(source: &str, comments: &[CommentSpan]) -> bool {
    for span in comments {
        let Some(raw) = source.get(span.start..span.end) else {
            continue;
        };
        let normalized: String = raw
            .trim_start_matches('#')
            .chars()
            .filter(|ch| !ch.is_ascii_whitespace())
            .map(|ch| ch.to_ascii_lowercase())
            .collect();
        if normalized.starts_with("silkgate:off") || normalized.starts_with("silkgate=off") {
            return true;
        }
    }
    false
}

fn parse_block_body(
    tokens: &[RawToken],
    cursor: &mut usize,
    expect_closing_brace: bool,
    source: &str,
) -> Result<(Vec<NginxStatement>, Vec<CommentSpan>, Option<usize>), NginxParseError> {
    let mut statements = Vec::new();
    let mut direct_comments = Vec::new();
    let mut current_words: Vec<WordSpan> = Vec::new();

    while let Some(token) = tokens.get(*cursor) {
        *cursor = cursor.saturating_add(1);
        match token {
            RawToken::Comment(comment) => {
                direct_comments.push(*comment);
            }
            RawToken::Word(word) => {
                current_words.push(word.clone());
            }
            RawToken::Semicolon(semi_offset) => {
                if !current_words.is_empty() {
                    let words = std::mem::take(&mut current_words);
                    statements.push(NginxStatement::Directive {
                        words,
                        semicolon_offset: *semi_offset,
                    });
                }
            }
            RawToken::OpenBrace(open_offset) => {
                if current_words.is_empty() {
                    return Err(NginxParseError {
                        line: line_number_at(source, *open_offset),
                        message: String::from("unexpected `{` without block directive name"),
                    });
                }
                let words = std::mem::take(&mut current_words);
                let (children, block_comments, maybe_close) =
                    parse_block_body(tokens, cursor, true, source)?;
                let Some(close_offset) = maybe_close else {
                    return Err(NginxParseError {
                        line: line_number_at(source, *open_offset),
                        message: String::from("unclosed `{` block (reached end of file)"),
                    });
                };
                statements.push(NginxStatement::Block {
                    words,
                    open_brace_offset: *open_offset,
                    close_brace_offset: close_offset,
                    children,
                    direct_comments: block_comments,
                });
            }
            RawToken::CloseBrace(close_offset) => {
                if !current_words.is_empty() {
                    return Err(NginxParseError {
                        line: line_number_at(source, *close_offset),
                        message: String::from("missing `;` before closing `}`"),
                    });
                }
                if expect_closing_brace {
                    return Ok((statements, direct_comments, Some(*close_offset)));
                }
                return Ok((statements, direct_comments, Some(*close_offset)));
            }
        }
    }

    if let Some(first_dangling) = current_words.first() {
        return Err(NginxParseError {
            line: line_number_at(source, first_dangling.start),
            message: format!(
                "unterminated directive `{}` at end of file",
                first_dangling.value
            ),
        });
    }

    Ok((statements, direct_comments, None))
}

fn tokenize_nginx(source: &str) -> Result<Vec<RawToken>, NginxParseError> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut index = 0_usize;
    let mut tokens = Vec::new();

    while let Some(&byte) = bytes.get(index) {
        if byte.is_ascii_whitespace() {
            index = index.saturating_add(1);
            continue;
        }
        match byte {
            b'#' => {
                let start = index;
                while let Some(&ch) = bytes.get(index) {
                    if ch == b'\n' {
                        break;
                    }
                    index = index.saturating_add(1);
                }
                tokens.push(RawToken::Comment(CommentSpan { start, end: index }));
            }
            b';' => {
                tokens.push(RawToken::Semicolon(index));
                index = index.saturating_add(1);
            }
            b'{' => {
                tokens.push(RawToken::OpenBrace(index));
                index = index.saturating_add(1);
            }
            b'}' => {
                tokens.push(RawToken::CloseBrace(index));
                index = index.saturating_add(1);
            }
            b'\'' | b'"' => {
                let (word, next_index) = scan_quoted_word(source, bytes, index, byte)?;
                tokens.push(RawToken::Word(word));
                index = next_index;
            }
            _ => {
                let (word, next_index) = scan_unquoted_word(source, bytes, index, len)?;
                tokens.push(RawToken::Word(word));
                index = next_index;
            }
        }
    }

    Ok(tokens)
}

fn scan_quoted_word(
    source: &str,
    bytes: &[u8],
    quote_offset: usize,
    quote_char: u8,
) -> Result<(WordSpan, usize), NginxParseError> {
    let mut index = quote_offset.saturating_add(1);
    let mut unescaped = Vec::new();

    while let Some(&byte) = bytes.get(index) {
        if byte == b'\\' {
            if let Some(&escaped_next) = bytes.get(index.saturating_add(1)) {
                match escaped_next {
                    b'n' => unescaped.push(b'\n'),
                    b'r' => unescaped.push(b'\r'),
                    b't' => unescaped.push(b'\t'),
                    other => {
                        if other != quote_char && other != b'\\' {
                            unescaped.push(b'\\');
                        }
                        unescaped.push(other);
                    }
                }
                index = index.saturating_add(2);
                continue;
            }
            return Err(NginxParseError {
                line: line_number_at(source, quote_offset),
                message: String::from("trailing backslash inside quoted string"),
            });
        }
        if byte == quote_char {
            let end = index.saturating_add(1);
            let value = String::from_utf8_lossy(&unescaped).into_owned();
            return Ok((
                WordSpan {
                    start: quote_offset,
                    end,
                    value,
                },
                end,
            ));
        }
        unescaped.push(byte);
        index = index.saturating_add(1);
    }

    Err(NginxParseError {
        line: line_number_at(source, quote_offset),
        message: format!("unterminated quoted string ({})", char::from(quote_char)),
    })
}

fn scan_unquoted_word(
    source: &str,
    bytes: &[u8],
    start: usize,
    len: usize,
) -> Result<(WordSpan, usize), NginxParseError> {
    let mut index = start;
    let mut collected = Vec::new();

    while index < len {
        let Some(&byte) = bytes.get(index) else {
            break;
        };
        if byte == b'$' && bytes.get(index.saturating_add(1)) == Some(&b'{') {
            collected.push(b'$');
            collected.push(b'{');
            index = index.saturating_add(2);
            let mut closed_var = false;
            while let Some(&var_byte) = bytes.get(index) {
                if var_byte == b'}' {
                    collected.push(b'}');
                    index = index.saturating_add(1);
                    closed_var = true;
                    break;
                }
                if matches!(var_byte, b'\n' | b';' | b'{') || var_byte.is_ascii_whitespace() {
                    break;
                }
                collected.push(var_byte);
                index = index.saturating_add(1);
            }
            if !closed_var {
                return Err(NginxParseError {
                    line: line_number_at(source, start),
                    message: String::from("unclosed `${...}` variable reference"),
                });
            }
            continue;
        }
        if byte.is_ascii_whitespace() || matches!(byte, b';' | b'{') {
            break;
        }
        if byte == b'}' {
            // Allow unquoted regex quantifiers like `^/items/[0-9]{1,4}$` only when `{` was part of
            // a quoted token; in unquoted Nginx tokens, `{` and `}` delimit blocks unless escaped.
            break;
        }
        if byte == b'\\' {
            if let Some(&next_byte) = bytes.get(index.saturating_add(1)) {
                collected.push(b'\\');
                collected.push(next_byte);
                index = index.saturating_add(2);
                continue;
            }
            return Err(NginxParseError {
                line: line_number_at(source, start),
                message: String::from("trailing backslash at end of file"),
            });
        }
        collected.push(byte);
        index = index.saturating_add(1);
    }

    let value = String::from_utf8_lossy(&collected).into_owned();
    Ok((
        WordSpan {
            start,
            end: index,
            value,
        },
        index,
    ))
}

#[must_use]
fn line_number_at(source: &str, byte_offset: usize) -> usize {
    let prefix = source.get(..byte_offset).unwrap_or(source);
    prefix
        .bytes()
        .filter(|&byte| byte == b'\n')
        .count()
        .saturating_add(1)
}
