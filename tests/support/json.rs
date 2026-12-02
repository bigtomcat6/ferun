//! Dependency-free JSON parsing for the Ferun integration tests.
//!
//! The product is allowed to add fields between releases, so the tests mostly
//! search for semantic keys recursively rather than deserializing into a
//! fixed schema. This module intentionally implements only the JSON that a
//! CLI report needs: objects, arrays, strings, numbers, booleans, and null.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        self.as_object()?.get(key)
    }

    /// Resolve a dot-separated path. Numeric components index arrays.
    pub fn path(&self, path: &str) -> Option<&Json> {
        let mut current = self;
        for component in path.split('.') {
            if component.is_empty() {
                continue;
            }
            if let Some(object) = current.as_object() {
                current = object.get(component)?;
            } else if let Some(array) = current.as_array() {
                let index: usize = component.parse().ok()?;
                current = array.get(index)?;
            } else {
                return None;
            }
        }
        Some(current)
    }

    /// Depth-first search for the first value under any of the given keys.
    pub fn find_any<'a>(&'a self, keys: &[&str]) -> Option<&'a Json> {
        match self {
            Json::Object(map) => {
                for key in keys {
                    if let Some(value) = map.get(*key) {
                        return Some(value);
                    }
                }
                for value in map.values() {
                    if let Some(found) = value.find_any(keys) {
                        return Some(found);
                    }
                }
                None
            }
            Json::Array(values) => values.iter().find_map(|value| value.find_any(keys)),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, Json>> {
        match self {
            Json::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(values) => Some(values),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_number(&self) -> Option<f64> {
        match self {
            Json::Number(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        let number = self.as_number()?;
        if !number.is_finite() || number < 0.0 || number.fract() != 0.0 {
            return None;
        }
        // Report values are byte counts. f64 is exact below 2^53; reject
        // anything larger rather than silently rounding in an assertion.
        if number > 9_007_199_254_740_992.0 {
            return None;
        }
        Some(number as u64)
    }

    /// Recursively collect every string value. Object keys are not included.
    pub fn strings(&self) -> Vec<&str> {
        let mut out = Vec::new();
        self.collect_strings(&mut out);
        out
    }

    fn collect_strings<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self {
            Json::String(value) => out.push(value),
            Json::Array(values) => {
                for value in values {
                    value.collect_strings(out);
                }
            }
            Json::Object(map) => {
                for value in map.values() {
                    value.collect_strings(out);
                }
            }
            _ => {}
        }
    }

    /// Recursively collect every object key. Useful for diagnostic messages.
    pub fn all_keys(&self) -> Vec<&str> {
        let mut out = Vec::new();
        self.collect_keys(&mut out);
        out
    }

    fn collect_keys<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self {
            Json::Object(map) => {
                for (key, value) in map {
                    out.push(key);
                    value.collect_keys(out);
                }
            }
            Json::Array(values) => {
                for value in values {
                    value.collect_keys(out);
                }
            }
            _ => {}
        }
    }

    pub fn to_pretty_string(&self) -> String {
        match self {
            Json::Object(map) => {
                let body = map
                    .iter()
                    .map(|(key, value)| format!("{}: {}", quoted(key), value.to_pretty_string()))
                    .collect::<Vec<_>>()
                    .join(",\n  ");
                format!("{{\n  {body}\n}}")
            }
            Json::Array(values) => {
                let body = values
                    .iter()
                    .map(Json::to_pretty_string)
                    .collect::<Vec<_>>()
                    .join(",\n  ");
                format!("[\n  {body}\n]")
            }
            Json::String(value) => quoted(value),
            Json::Number(value) => {
                if value.fract() == 0.0 {
                    format!("{value:.0}")
                } else {
                    value.to_string()
                }
            }
            Json::Bool(value) => value.to_string(),
            Json::Null => "null".to_owned(),
        }
    }
}

fn quoted(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            character if character.is_control() => {
                use std::fmt::Write;
                write!(out, "\\u{:04x}", character as u32).expect("write to String");
            }
            character => out.push(character),
        }
    }
    out.push('"');
    out
}

pub fn parse(input: &str) -> Result<Json, String> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        position: 0,
    };
    parser.skip_whitespace();
    let value = parser.parse_value()?;
    parser.skip_whitespace();
    if parser.position != parser.bytes.len() {
        return Err(format!(
            "trailing bytes after JSON value at byte {} of {}: {:?}",
            parser.position,
            parser.bytes.len(),
            String::from_utf8_lossy(&parser.bytes[parser.position..])
        ));
    }
    Ok(value)
}

/// Extract one JSON value from CLI stdout. `--json` is expected to be clean,
/// but a wrapper may add a human line before it; in that case scan for the
/// first balanced `{` or `[` and parse from there. Log lines containing braces
/// are skipped rather than guessed at.
pub fn extract(input: &str) -> Result<Json, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("empty stdout; expected a JSON report".to_owned());
    }
    if let Ok(value) = parse(trimmed) {
        return Ok(value);
    }

    let bytes = trimmed.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'{' || bytes[index] == b'[' {
            let candidate = &trimmed[index..];
            if let Ok(value) = parse(candidate) {
                return Ok(value);
            }
        }
        index += 1;
    }

    Err(format!(
        "could not parse JSON from stdout ({} bytes): {}",
        trimmed.len(),
        truncate(trimmed, 4_000)
    ))
}

fn truncate(value: &str, limit: usize) -> String {
    if value.len() <= limit {
        return value.to_owned();
    }
    let mut end = limit;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}... <truncated>", &value[..end])
}

struct Parser<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl Parser<'_> {
    fn skip_whitespace(&mut self) {
        while matches!(
            self.bytes.get(self.position),
            Some(b' ' | b'\n' | b'\r' | b'\t')
        ) {
            self.position += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn consume(&mut self, byte: u8) -> Result<(), String> {
        if self.peek() == Some(byte) {
            self.position += 1;
            Ok(())
        } else {
            Err(format!(
                "expected {:?} at byte {}, found {:?}",
                byte as char,
                self.position,
                self.peek().map(char::from)
            ))
        }
    }

    fn parse_value(&mut self) -> Result<Json, String> {
        self.skip_whitespace();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(Json::String),
            Some(b't') => self.parse_literal("true", Json::Bool(true)),
            Some(b'f') => self.parse_literal("false", Json::Bool(false)),
            Some(b'n') => self.parse_literal("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(other) => Err(format!(
                "unexpected byte {:?} at byte {}",
                other as char, self.position
            )),
            None => Err("unexpected end of JSON input".to_owned()),
        }
    }

    fn parse_literal(&mut self, literal: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.position..].starts_with(literal.as_bytes()) {
            self.position += literal.len();
            Ok(value)
        } else {
            Err(format!(
                "expected literal {literal:?} at byte {}",
                self.position
            ))
        }
    }

    fn parse_object(&mut self) -> Result<Json, String> {
        self.consume(b'{')?;
        let mut map = BTreeMap::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.position += 1;
            return Ok(Json::Object(map));
        }
        loop {
            self.skip_whitespace();
            let key = self.parse_string()?;
            self.skip_whitespace();
            self.consume(b':')?;
            let value = self.parse_value()?;
            map.insert(key, value);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => {
                    self.position += 1;
                }
                Some(b'}') => {
                    self.position += 1;
                    return Ok(Json::Object(map));
                }
                other => {
                    return Err(format!(
                        "expected ',' or '}}' in object at byte {}, found {:?}",
                        self.position,
                        other.map(char::from)
                    ));
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<Json, String> {
        self.consume(b'[')?;
        let mut values = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.position += 1;
            return Ok(Json::Array(values));
        }
        loop {
            values.push(self.parse_value()?);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => {
                    self.position += 1;
                }
                Some(b']') => {
                    self.position += 1;
                    return Ok(Json::Array(values));
                }
                other => {
                    return Err(format!(
                        "expected ',' or ']' in array at byte {}, found {:?}",
                        self.position,
                        other.map(char::from)
                    ));
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.consume(b'"')?;
        let mut out = String::new();
        loop {
            let byte = self
                .peek()
                .ok_or_else(|| "unterminated string".to_owned())?;
            match byte {
                b'"' => {
                    self.position += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.position += 1;
                    let escape = self
                        .peek()
                        .ok_or_else(|| "unterminated escape in string".to_owned())?;
                    self.position += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex_quad()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                let next = self.parse_hex_quad_after_surrogate()?;
                                let scalar = 0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(next) - 0xDC00);
                                out.push(
                                    char::from_u32(scalar)
                                        .ok_or_else(|| "invalid surrogate pair".to_owned())?,
                                );
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err("unexpected low surrogate".to_owned());
                            } else {
                                out.push(
                                    char::from_u32(u32::from(code))
                                        .ok_or_else(|| "invalid unicode escape".to_owned())?,
                                );
                            }
                        }
                        other => {
                            return Err(format!(
                                "invalid escape \\{} at byte {}",
                                other as char, self.position
                            ));
                        }
                    }
                }
                byte if byte < 0x20 => {
                    return Err(format!(
                        "unescaped control character 0x{byte:02x} in string at byte {}",
                        self.position
                    ));
                }
                _ => {
                    let start = self.position;
                    while let Some(byte) = self.peek() {
                        if byte == b'"' || byte == b'\\' || byte < 0x20 {
                            break;
                        }
                        self.position += 1;
                    }
                    let text = std::str::from_utf8(&self.bytes[start..self.position])
                        .map_err(|error| format!("invalid UTF-8 in string: {error}"))?;
                    out.push_str(text);
                }
            }
        }
    }

    fn parse_hex_quad(&mut self) -> Result<u16, String> {
        if self.position + 4 > self.bytes.len() {
            return Err("truncated \\u escape".to_owned());
        }
        let digits = std::str::from_utf8(&self.bytes[self.position..self.position + 4])
            .map_err(|error| format!("invalid \\u escape: {error}"))?;
        self.position += 4;
        u16::from_str_radix(digits, 16).map_err(|error| format!("invalid \\u escape: {error}"))
    }

    fn parse_hex_quad_after_surrogate(&mut self) -> Result<u16, String> {
        if !self.bytes[self.position..].starts_with(b"\\u") {
            return Err("high surrogate not followed by low surrogate".to_owned());
        }
        self.position += 2;
        self.parse_hex_quad()
    }

    fn parse_number(&mut self) -> Result<Json, String> {
        let start = self.position;
        if self.peek() == Some(b'-') {
            self.position += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.position += 1;
            }
            Some(b'1'..=b'9') => {
                self.position += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.position += 1;
                }
            }
            _ => return Err(format!("invalid number at byte {start}")),
        }
        if self.peek() == Some(b'.') {
            self.position += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("invalid fraction at byte {}", self.position));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.position += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.position += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.position += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("invalid exponent at byte {}", self.position));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.position += 1;
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.position])
            .map_err(|error| format!("invalid UTF-8 in number: {error}"))?;
        let number: f64 = text
            .parse()
            .map_err(|error| format!("invalid JSON number {text:?}: {error}"))?;
        Ok(Json::Number(number))
    }
}

#[cfg(test)]
mod tests {
    use super::{Json, extract, parse};

    #[test]
    fn parses_nested_report() {
        let value = parse(
            r#"{"schema":1,"totals":{"logical":12,"physical":3},"items":[{"path":"a","ok":true},null]}"#,
        )
        .expect("valid JSON");
        assert_eq!(
            value.path("totals.logical").and_then(Json::as_u64),
            Some(12)
        );
        assert_eq!(value.path("items.0.path").and_then(Json::as_str), Some("a"));
    }

    #[test]
    fn extracts_json_after_log_prefix() {
        let value = extract("notice: scanning\ndone\n{\"changed\":2}\n").expect("JSON");
        assert_eq!(value.get("changed").and_then(Json::as_u64), Some(2));
    }

    #[test]
    fn rejects_trailing_garbage_but_extract_scans() {
        assert!(parse("{\"a\":1} trailing").is_err());
        assert_eq!(
            extract("log {\"a\":1}").expect("JSON").get("a"),
            Some(&Json::Number(1.0))
        );
    }
}
