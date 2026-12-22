//! A reader for the small part of TOML that a policy file uses.
//!
//! Supported: comments, `key = value` pairs, `[table]` and `[[array]]`
//! headers with a bare name, and these values: basic strings (`"..."` with
//! the escapes `\"`, `\\`, `\n`, `\t` and `\r`), literal strings (`'...'`),
//! decimal integers, `true` and `false`, and arrays of strings, which may
//! span lines. A byte order mark at the start is skipped.
//!
//! Everything else in TOML (dotted keys, inline tables, multi-line strings,
//! floats, dates, arrays of other things) is an error with a line number.
//! A policy the reader does not fully understand is never used.

use std::fmt;

/// A value in a policy file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// A string.
    Str(String),
    /// A whole number.
    Int(i64),
    /// `true` or `false`.
    Bool(bool),
    /// An array of strings.
    StrArray(Vec<String>),
}

impl Value {
    /// The name of this value's type, for error messages.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Str(_) => "a string",
            Self::Int(_) => "an integer",
            Self::Bool(_) => "a boolean",
            Self::StrArray(_) => "an array of strings",
        }
    }
}

/// One `key = value` pair and the line it is on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The key.
    pub key: String,
    /// The value.
    pub value: Value,
    /// 1-based line number of the key.
    pub line: usize,
}

/// The pairs under one header, or before the first header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    /// The header name, empty for the pairs before the first header.
    pub name: String,
    /// Whether the header was written `[[name]]`.
    pub is_array: bool,
    /// 1-based line number of the header (0 for the top of the file).
    pub line: usize,
    /// The pairs, in file order.
    pub entries: Vec<Entry>,
}

/// A parsed file: the top-level pairs first, then one table per header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Document {
    /// The top-level table followed by every headed table, in file order.
    pub tables: Vec<Table>,
}

/// Why a file could not be read as a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    /// 1-based line number.
    pub line: usize,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

fn err<T>(line: usize, message: impl Into<String>) -> Result<T, ParseError> {
    Err(ParseError {
        line,
        message: message.into(),
    })
}

fn is_bare_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Spaces and tabs are the only blanks inside a line.
fn trim(text: &str) -> &str {
    text.trim_matches([' ', '\t'])
}

/// TOML allows no control character but the tab, not even in a comment.
fn refuse_control(text: &str) -> Result<(), ParseError> {
    for (idx, line) in text.split_inclusive('\n').enumerate() {
        let line = line
            .strip_suffix("\r\n")
            .or_else(|| line.strip_suffix('\n'))
            .unwrap_or(line);
        if let Some(ch) = line.chars().find(|c| c.is_ascii_control() && *c != '\t') {
            return err(
                idx.saturating_add(1),
                format!("control character {ch:?} is not allowed"),
            );
        }
    }
    Ok(())
}

/// Reads one string starting at the opening quote. Returns the string and the
/// text after the closing quote.
fn read_string(text: &str, line: usize) -> Result<(String, &str), ParseError> {
    let mut chars = text.char_indices();
    let Some((_, quote)) = chars.next() else {
        return err(line, "expected a string");
    };
    if text.starts_with("\"\"\"") || text.starts_with("'''") {
        return err(line, "multi-line strings are not supported");
    }
    let mut out = String::new();
    if quote == '\'' {
        for (idx, ch) in chars {
            if ch == '\'' {
                return Ok((out, text.get(idx.saturating_add(1)..).unwrap_or("")));
            }
            out.push(ch);
        }
        return err(line, "unterminated string");
    }
    if quote != '"' {
        return err(line, "expected a string in quotes");
    }
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => return Ok((out, text.get(idx.saturating_add(1)..).unwrap_or(""))),
            '\\' => match chars.next() {
                Some((_, '"')) => out.push('"'),
                Some((_, '\\')) => out.push('\\'),
                Some((_, 'n')) => out.push('\n'),
                Some((_, 't')) => out.push('\t'),
                Some((_, 'r')) => out.push('\r'),
                Some((_, other)) => {
                    return err(line, format!("unsupported escape `\\{other}` in string"));
                }
                None => return err(line, "unterminated string"),
            },
            _ => out.push(ch),
        }
    }
    err(line, "unterminated string")
}

/// Removes a trailing comment. Only called on text that is outside a string.
fn strip_comment(text: &str) -> &str {
    text.split_once('#').map_or(text, |(before, _)| before)
}

fn only_comment_left(text: &str, line: usize) -> Result<(), ParseError> {
    let rest = trim(strip_comment(text));
    if rest.is_empty() {
        Ok(())
    } else {
        err(line, format!("unexpected text after the value: `{rest}`"))
    }
}

fn parse_scalar(text: &str, line: usize) -> Result<Value, ParseError> {
    if text.starts_with('"') || text.starts_with('\'') {
        let (value, rest) = read_string(text, line)?;
        only_comment_left(rest, line)?;
        return Ok(Value::Str(value));
    }
    let bare = trim(strip_comment(text));
    match bare {
        "true" => return Ok(Value::Bool(true)),
        "false" => return Ok(Value::Bool(false)),
        "" => return err(line, "missing value"),
        _ => {}
    }
    let digits = bare.strip_prefix('+').unwrap_or(bare);
    let unsigned = bare.strip_prefix(['+', '-']).unwrap_or(bare);
    let plain = !unsigned.is_empty()
        && unsigned.bytes().all(|b| b.is_ascii_digit() || b == b'_')
        && !unsigned.starts_with('_')
        && !unsigned.ends_with('_')
        && !unsigned.contains("__")
        && (unsigned == "0" || !unsigned.starts_with('0'));
    if plain && let Ok(number) = digits.replace('_', "").parse::<i64>() {
        return Ok(Value::Int(number));
    }
    err(
        line,
        format!(
            "unsupported value `{bare}` (a policy value is a string, an integer, true, false or an array of strings)"
        ),
    )
}

/// Parses the text of a policy file.
///
/// # Errors
/// Returns the first construct the reader does not support, with its line.
pub fn parse(text: &str) -> Result<Document, ParseError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    refuse_control(text)?;
    let mut tables = vec![Table {
        name: String::new(),
        is_array: false,
        line: 0,
        entries: Vec::new(),
    }];
    let mut lines = text.lines().enumerate();
    while let Some((zero_idx, raw)) = lines.next() {
        let line_no = zero_idx.saturating_add(1);
        let line = trim(raw);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            tables.push(parse_header(line, line_no, &tables)?);
            continue;
        }
        let Some((key, value_text)) = line.split_once('=') else {
            return err(line_no, format!("expected `key = value`, found `{line}`"));
        };
        let key = trim(key);
        if !is_bare_key(key) {
            return err(
                line_no,
                format!(
                    "unsupported key `{key}` (keys are bare words; dotted and quoted keys are not supported)"
                ),
            );
        }
        let value_text = trim(value_text);
        let value = if let Some(after_bracket) = value_text.strip_prefix('[') {
            parse_array(after_bracket, line_no, &mut lines)?
        } else if value_text.starts_with('{') {
            return err(line_no, "inline tables are not supported");
        } else {
            parse_scalar(value_text, line_no)?
        };
        let Some(table) = tables.last_mut() else {
            return err(line_no, "internal error: no current table");
        };
        if table.entries.iter().any(|entry| entry.key == key) {
            return err(
                line_no,
                format!("key `{key}` is set twice in the same table"),
            );
        }
        table.entries.push(Entry {
            key: key.to_owned(),
            value,
            line: line_no,
        });
    }
    Ok(Document { tables })
}

fn parse_header(line: &str, line_no: usize, tables: &[Table]) -> Result<Table, ParseError> {
    let body = trim(strip_comment(line));
    let inner_of = |open: &str, close: &str| {
        body.strip_prefix(open)
            .and_then(|rest| rest.strip_suffix(close))
            .map(trim)
    };
    let (name, is_array) = if body.starts_with("[[") {
        match inner_of("[[", "]]") {
            Some(inner) => (inner, true),
            None => return err(line_no, format!("malformed table header `{body}`")),
        }
    } else {
        match inner_of("[", "]") {
            Some(inner) => (inner, false),
            None => return err(line_no, format!("malformed table header `{body}`")),
        }
    };
    if !is_bare_key(name) {
        return err(
            line_no,
            format!("unsupported table name `{name}` (dotted and quoted names are not supported)"),
        );
    }
    let is_key = tables
        .first()
        .is_some_and(|top| top.entries.iter().any(|entry| entry.key == name));
    if is_key
        || tables
            .iter()
            .any(|table| table.name == name && !(is_array && table.is_array))
    {
        return err(line_no, format!("table `{name}` is defined twice"));
    }
    Ok(Table {
        name: name.to_owned(),
        is_array,
        line: line_no,
        entries: Vec::new(),
    })
}

/// Parses an array of strings. `first` is the text after the opening bracket
/// on the line of the key; later lines come from `lines`.
fn parse_array<'a>(
    first: &'a str,
    start_line: usize,
    lines: &mut impl Iterator<Item = (usize, &'a str)>,
) -> Result<Value, ParseError> {
    let mut items = Vec::new();
    let mut need_comma = false;
    let mut line_no = start_line;
    let mut rest = first;
    loop {
        rest = trim(rest);
        if rest.is_empty() || rest.starts_with('#') {
            let Some((zero_idx, next)) = lines.next() else {
                return err(start_line, "unterminated array");
            };
            line_no = zero_idx.saturating_add(1);
            rest = next;
            continue;
        }
        if let Some(after) = rest.strip_prefix(']') {
            only_comment_left(after, line_no)?;
            return Ok(Value::StrArray(items));
        }
        if let Some(after) = rest.strip_prefix(',') {
            if !need_comma {
                return err(line_no, "unexpected `,` in array");
            }
            need_comma = false;
            rest = after;
            continue;
        }
        if need_comma {
            return err(line_no, "expected `,` or `]` in array");
        }
        if !(rest.starts_with('"') || rest.starts_with('\'')) {
            return err(line_no, "arrays may hold strings only");
        }
        let (item, after) = read_string(rest, line_no)?;
        items.push(item);
        need_comma = true;
        rest = after;
    }
}

#[cfg(test)]
mod tests {
    use super::{Value, parse};

    #[test]
    fn reads_the_supported_subset() {
        let doc = parse(
            "# policy\nversion = 1\n\n[[symbol]]\nname = \"a::b\" # trailing\nflag = true\n\
             calls = [\"memset\", 'x#y',\n  # inside\n  \"z\",\n]\n[[symbol]]\nname = 'lit\\x'\nn = -1_000\n",
        )
        .unwrap();
        assert_eq!(doc.tables.len(), 3);
        assert_eq!(doc.tables[0].entries[0].value, Value::Int(1));
        let first = &doc.tables[1];
        assert!(first.is_array);
        assert_eq!(first.line, 4);
        assert_eq!(first.entries[0].value, Value::Str("a::b".into()));
        assert_eq!(first.entries[1].value, Value::Bool(true));
        assert_eq!(
            first.entries[2].value,
            Value::StrArray(vec!["memset".into(), "x#y".into(), "z".into()])
        );
        assert_eq!(doc.tables[2].entries[0].value, Value::Str("lit\\x".into()));
        assert_eq!(doc.tables[2].entries[1].value, Value::Int(-1000));
        assert_eq!(doc.tables[2].entries[1].line, 13);
    }

    #[test]
    fn string_escapes() {
        let doc = parse("\u{feff}a = \"q\\\"b\\\\n\\n\\t\"\r\n").unwrap();
        assert_eq!(
            doc.tables[0].entries[0].value,
            Value::Str("q\"b\\n\n\t".into())
        );
    }

    #[test]
    fn rejects_what_it_does_not_support() {
        for (text, needle) in [
            ("a.b = 1\n", "unsupported key"),
            ("a = { b = 1 }\n", "inline tables"),
            ("a = 1.5\n", "unsupported value"),
            ("a = 2026-01-01\n", "unsupported value"),
            ("a = \"\"\"x\"\"\"\n", "multi-line"),
            ("a = [1, 2]\n", "strings only"),
            ("a = [\"x\" \"y\"]\n", "expected `,`"),
            ("a = [\"x\"\n", "unterminated array"),
            ("a = \"x\n", "unterminated string"),
            ("a = \"x\" y\n", "unexpected text"),
            ("a = \"\\u0041\"\n", "unsupported escape"),
            ("a = 1\na = 2\n", "set twice"),
            ("[t]\n[t]\n", "defined twice"),
            ("[[t]]\n[t]\n", "defined twice"),
            ("[a.b]\n", "unsupported table name"),
            ("[t\n", "malformed table header"),
            ("[[t]\n", "malformed table header"),
            ("just words\n", "expected `key = value`"),
            ("a = 01\n", "unsupported value"),
            ("a =\n", "missing value"),
            ("a = 99999999999999999999\n", "unsupported value"),
            ("a = +-5\n", "unsupported value"),
            ("a = 1\n[a]\n", "defined twice"),
            ("a = 1\n[[a]]\n", "defined twice"),
            ("a = 1 # \u{1}\n", "control character"),
            ("a = 'x\u{7f}'\n", "control character"),
            ("a = 1\rb = 2\n", "control character"),
            ("a\u{a0}= 1\n", "unsupported key"),
        ] {
            let error = parse(text).unwrap_err();
            assert!(
                error.message.contains(needle),
                "{text:?} gave {error}, wanted {needle}"
            );
        }
        assert_eq!(parse("x = 1\ny = ?\n").unwrap_err().line, 2);
    }
}
