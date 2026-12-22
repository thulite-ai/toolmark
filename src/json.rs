//! Zero-dependency JSON writer and parser used by reports, SARIF,
//! `thulite-evidence-v1`, and `toolmark compare`.

use std::fmt::Write as _;

const MAX_DEPTH: usize = 128;

/// A JSON value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A signed integer.
    Int(i64),
    /// An unsigned integer.
    Uint(u64),
    /// A non-integer numeric literal, kept as text.
    Float(String),
    /// A UTF-8 string.
    Str(String),
    /// An array of values.
    Arr(Vec<Self>),
    /// An object preserving field order.
    Obj(Vec<(String, Self)>),
}

impl Value {
    /// Constructs a JSON string.
    #[must_use]
    pub fn str(text: impl AsRef<str>) -> Self {
        Self::Str(text.as_ref().to_owned())
    }

    /// Looks up a field on an object by key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Self> {
        let Self::Obj(fields) = self else {
            return None;
        };
        fields
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }

    /// Returns this value as a string slice, if it is [`Self::Str`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(text) => Some(text),
            _ => None,
        }
    }

    /// Returns this value as a boolean, if it is [`Self::Bool`].
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(flag) => Some(*flag),
            _ => None,
        }
    }

    /// Returns this value as an unsigned 64-bit integer when representable.
    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(n) => Some(*n),
            Self::Int(n) => u64::try_from(*n).ok(),
            _ => None,
        }
    }

    /// Returns this value as a signed 64-bit integer when representable.
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            Self::Uint(n) => i64::try_from(*n).ok(),
            _ => None,
        }
    }

    /// Returns this value as an array slice, if it is [`Self::Arr`].
    #[must_use]
    pub fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Arr(items) => Some(items),
            _ => None,
        }
    }

    /// Renders this value as indented JSON with a trailing newline.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        write_value(&mut out, self, 0);
        out.push('\n');
        out
    }
}

/// Builds an object field pair.
#[must_use]
pub fn field(key: &str, value: Value) -> (String, Value) {
    (key.to_owned(), value)
}

/// Control characters, line separators, and characters that hide or reorder text.
pub(crate) fn unsafe_text(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{ad}'
                | '\u{61c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

/// True if `rest` starts a command that a CI runner obeys anywhere in a log
/// line, such as `##[error]` or `##vso[`. Characters that are not ASCII do not
/// count, since a runner may skip invisible ones.
pub(crate) fn starts_log_command(rest: &str) -> bool {
    rest.strip_prefix('#').is_some_and(|rest| {
        let mut chars = rest.chars().filter(char::is_ascii);
        chars.next() == Some('#') && chars.find(|c| !c.is_ascii_alphabetic()) == Some('[')
    })
}

/// Appends `ch` as JSON writes it, `\u202e` for example.
pub(crate) fn push_escape(out: &mut String, ch: char) {
    for unit in ch.encode_utf16(&mut [0; 2]) {
        let _ = write!(out, "\\u{unit:04x}");
    }
}

/// Appends a JSON-quoted string literal to `out`.
pub fn push_string(out: &mut String, text: &str) {
    out.push('"');
    for (at, ch) in text.char_indices() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if unsafe_text(other) => push_escape(out, other),
            '#' if text.get(at..).is_some_and(starts_log_command) => out.push_str("\\u0023"),
            other => out.push(other),
        }
    }
    out.push('"');
}

fn write_value(out: &mut String, value: &Value, indent: usize) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Int(number) => {
            let _ = write!(out, "{number}");
        }
        Value::Uint(number) => {
            let _ = write!(out, "{number}");
        }
        Value::Float(text) => out.push_str(text),
        Value::Str(text) => push_string(out, text),
        Value::Arr(items) => write_list(out, items, indent),
        Value::Obj(fields) => write_object(out, fields, indent),
    }
}

fn write_list(out: &mut String, items: &[Value], indent: usize) {
    if items.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (index, item) in items.iter().enumerate() {
        pad(out, indent.saturating_add(1));
        write_value(out, item, indent.saturating_add(1));
        if index.saturating_add(1) != items.len() {
            out.push(',');
        }
        out.push('\n');
    }
    pad(out, indent);
    out.push(']');
}

fn write_object(out: &mut String, fields: &[(String, Value)], indent: usize) {
    if fields.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    for (index, (key, value)) in fields.iter().enumerate() {
        pad(out, indent.saturating_add(1));
        push_string(out, key);
        out.push_str(": ");
        write_value(out, value, indent.saturating_add(1));
        if index.saturating_add(1) != fields.len() {
            out.push(',');
        }
        out.push('\n');
    }
    pad(out, indent);
    out.push('}');
}

fn pad(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push_str("  ");
    }
}

/// Parses a JSON document from UTF-8 text.
///
/// # Errors
/// Returns a message describing the syntax error and byte offset.
pub fn parse(text: &str) -> Result<Value, String> {
    let mut parser = Parser {
        text,
        at: 0,
        depth: 0,
    };
    let value = parser.value()?;
    parser.skip_ws();
    if parser.at != parser.text.len() {
        return Err(format!(
            "trailing bytes after JSON value at byte {}",
            parser.at
        ));
    }
    Ok(value)
}

struct Parser<'a> {
    text: &'a str,
    at: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn rest(&self) -> &'a str {
        self.text.get(self.at..).unwrap_or("")
    }

    fn peek_byte(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek_byte(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.at = self.at.saturating_add(1);
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        match self.peek_byte() {
            Some(byte) if byte == expected => {
                self.at = self.at.saturating_add(1);
                Ok(())
            }
            Some(other) => Err(format!(
                "expected `{}` at byte {}, found `{}`",
                char::from(expected),
                self.at,
                char::from(other)
            )),
            None => Err(format!(
                "unexpected end of JSON input at byte {}, expected `{}`",
                self.at,
                char::from(expected)
            )),
        }
    }

    fn value(&mut self) -> Result<Value, String> {
        self.skip_ws();
        let Some(byte) = self.peek_byte() else {
            return Err(format!("unexpected end of JSON input at byte {}", self.at));
        };
        match byte {
            b'n' => self.literal("null", Value::Null),
            b't' => self.literal("true", Value::Bool(true)),
            b'f' => self.literal("false", Value::Bool(false)),
            b'"' => self.string().map(Value::Str),
            b'[' => self.array(),
            b'{' => self.object(),
            b'-' | b'0'..=b'9' => self.number(),
            other => Err(format!(
                "unexpected byte 0x{other:02x} in JSON at byte {}",
                self.at
            )),
        }
    }

    fn literal(&mut self, token: &str, value: Value) -> Result<Value, String> {
        if self.rest().starts_with(token) {
            self.at = self.at.saturating_add(token.len());
            Ok(value)
        } else {
            Err(format!("expected `{token}` at byte {}", self.at))
        }
    }

    fn number(&mut self) -> Result<Value, String> {
        let start = self.at;
        let negative = self.peek_byte() == Some(b'-');
        if negative {
            self.at = self.at.saturating_add(1);
        }
        match self.peek_byte() {
            Some(b'0') => self.at = self.at.saturating_add(1),
            Some(b'1'..=b'9') => {
                while matches!(self.peek_byte(), Some(b'0'..=b'9')) {
                    self.at = self.at.saturating_add(1);
                }
            }
            _ => return Err(format!("invalid JSON number at byte {start}")),
        }
        let mut is_float = false;
        if self.peek_byte() == Some(b'.') {
            is_float = true;
            self.at = self.at.saturating_add(1);
            if !matches!(self.peek_byte(), Some(b'0'..=b'9')) {
                return Err(format!("invalid JSON fraction at byte {}", self.at));
            }
            while matches!(self.peek_byte(), Some(b'0'..=b'9')) {
                self.at = self.at.saturating_add(1);
            }
        }
        if matches!(self.peek_byte(), Some(b'e' | b'E')) {
            is_float = true;
            self.at = self.at.saturating_add(1);
            if matches!(self.peek_byte(), Some(b'+' | b'-')) {
                self.at = self.at.saturating_add(1);
            }
            if !matches!(self.peek_byte(), Some(b'0'..=b'9')) {
                return Err(format!("invalid JSON exponent at byte {}", self.at));
            }
            while matches!(self.peek_byte(), Some(b'0'..=b'9')) {
                self.at = self.at.saturating_add(1);
            }
        }
        let slice = self.text.get(start..self.at).unwrap_or("");
        if is_float {
            return Ok(Value::Float(slice.to_owned()));
        }
        if negative {
            slice
                .parse::<i64>()
                .map(Value::Int)
                .map_err(|_| format!("integer out of range `{slice}` at byte {start}"))
        } else {
            slice
                .parse::<u64>()
                .map(Value::Uint)
                .map_err(|_| format!("integer out of range `{slice}` at byte {start}"))
        }
    }

    fn hex4(&mut self) -> Result<u16, String> {
        let Some(slice) = self.text.get(self.at..self.at.saturating_add(4)) else {
            return Err(format!("truncated \\u escape at byte {}", self.at));
        };
        if !slice.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid \\u escape `{slice}` at byte {}", self.at));
        }
        self.at = self.at.saturating_add(4);
        u16::from_str_radix(slice, 16)
            .map_err(|_| format!("invalid \\u escape `{slice}` at byte {}", self.at))
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        loop {
            let Some(ch) = self.rest().chars().next() else {
                return Err(format!("unterminated JSON string at byte {}", self.at));
            };
            self.at = self.at.saturating_add(ch.len_utf8());
            match ch {
                '"' => return Ok(out),
                '\\' => {
                    let Some(esc) = self.rest().chars().next() else {
                        return Err(format!("unterminated escape at byte {}", self.at));
                    };
                    self.at = self.at.saturating_add(esc.len_utf8());
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let code = self.hex4()?;
                            let scalar = if (0xD800..=0xDBFF).contains(&code) {
                                if !self.rest().starts_with("\\u") {
                                    return Err(format!(
                                        "unpaired high surrogate at byte {}",
                                        self.at
                                    ));
                                }
                                self.at = self.at.saturating_add(2);
                                let low = self.hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(format!(
                                        "invalid low surrogate at byte {}",
                                        self.at
                                    ));
                                }
                                let combined = 0x1_0000_u32
                                    + (u32::from(code - 0xD800) << 10)
                                    + u32::from(low - 0xDC00);
                                char::from_u32(combined).ok_or_else(|| {
                                    format!("invalid Unicode scalar at byte {}", self.at)
                                })?
                            } else {
                                char::from_u32(u32::from(code)).ok_or_else(|| {
                                    format!("invalid Unicode scalar at byte {}", self.at)
                                })?
                            };
                            out.push(scalar);
                        }
                        other => {
                            return Err(format!("invalid escape `\\{other}` at byte {}", self.at));
                        }
                    }
                }
                c if u32::from(c) < 0x20 => {
                    return Err(format!(
                        "unescaped control character in JSON string at byte {}",
                        self.at
                    ));
                }
                other => out.push(other),
            }
        }
    }

    fn array(&mut self) -> Result<Value, String> {
        if self.depth >= MAX_DEPTH {
            return Err("JSON nesting depth exceeds limit".to_owned());
        }
        self.depth = self.depth.saturating_add(1);
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek_byte() != Some(b']') {
            loop {
                items.push(self.value()?);
                self.skip_ws();
                if self.peek_byte() == Some(b']') {
                    break;
                }
                self.expect_byte(b',')?;
            }
        }
        self.expect_byte(b']')?;
        self.depth = self.depth.saturating_sub(1);
        Ok(Value::Arr(items))
    }

    fn object(&mut self) -> Result<Value, String> {
        if self.depth >= MAX_DEPTH {
            return Err("JSON nesting depth exceeds limit".to_owned());
        }
        self.depth = self.depth.saturating_add(1);
        self.expect_byte(b'{')?;
        let mut fields = Vec::new();
        self.skip_ws();
        if self.peek_byte() != Some(b'}') {
            loop {
                self.skip_ws();
                let key = self.string()?;
                self.skip_ws();
                self.expect_byte(b':')?;
                let val = self.value()?;
                fields.push((key, val));
                self.skip_ws();
                if self.peek_byte() == Some(b'}') {
                    break;
                }
                self.expect_byte(b',')?;
            }
        }
        self.expect_byte(b'}')?;
        self.depth = self.depth.saturating_sub(1);
        let mut names: Vec<&str> = fields.iter().map(|(name, _)| name.as_str()).collect();
        names.sort_unstable();
        if names.windows(2).any(|pair| pair.first() == pair.last()) {
            return Err(format!(
                "a JSON object that ends at byte {} has the same name twice",
                self.at
            ));
        }
        Ok(Value::Obj(fields))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests assert on valid fixtures")]
mod tests {
    use super::{Value, field, parse};

    #[test]
    fn round_trips_unicode_escapes_and_numbers() {
        let doc = Value::Obj(vec![
            field("map", Value::str("████????")),
            field("neg", Value::Int(-32)),
            field("pos", Value::Uint(4096)),
            field("ok", Value::Bool(true)),
            field("none", Value::Null),
            field("esc", Value::str("a\"b\\c\n\t\r\u{0001}")),
            field("arr", Value::Arr(vec![Value::Int(-8), Value::Uint(16)])),
        ]);
        let text = doc.render();
        let parsed = parse(&text).unwrap();
        assert_eq!(parsed, doc);
    }

    #[test]
    fn parses_surrogate_pairs_and_rejects_malformed() {
        let parsed = parse(r#"{"emoji": "\uD83D\uDE00", "f": 1.25e-2}"#).unwrap();
        assert_eq!(parsed.get("emoji").and_then(Value::as_str), Some("😀"));
        assert_eq!(parsed.get("f"), Some(&Value::Float("1.25e-2".to_owned())));
        for bad in [
            "",
            "{",
            "[1,]",
            r#"{"a": 01}"#,
            r#""unterminated"#,
            r#"{"a": 1, "b": 2, "\u0061": 3}"#,
            "{} extra",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        let deep = "[".repeat(200) + &"]".repeat(200);
        assert!(parse(&deep).unwrap_err().contains("nesting depth"));
    }
}
