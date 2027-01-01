//! Hardened zero-dependency LSP server (`hs7 lsp`) over stdio JSON-RPC 2.0.
//!
//! Includes a proper recursive-descent JSON parser (supporting nested objects,
//! arrays, escaped quotes, multi-line strings, and `\uXXXX` surrogate pairs).
//!
//! Supports:
//! - `initialize` / `initialized` / `shutdown` / `exit`
//! - `textDocument/didOpen` & `textDocument/didChange` -> live `publishDiagnostics` (`E###`/`S###`)
//! - `textDocument/completion` -> HS7 keywords, security types, and builtins

use crate::compile_pipeline;
use crate::diag::Diagnostic;
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(map) => map.get(key),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    pub fn to_id_json(&self) -> Option<String> {
        match self {
            JsonValue::Number(n) => Some(n.clone()),
            JsonValue::Str(s) => Some(format!("\"{}\"", json_escape(s))),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsonValue::Str),
            Some(b't') => self.parse_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JsonValue::Bool(false)),
            Some(b'n') => self.parse_literal(b"null", JsonValue::Null),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            Some(other) => Err(format!("unexpected byte `{other}` at offset {}", self.pos)),
            None => Err("unexpected end of JSON input".to_string()),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid JSON literal at offset {}", self.pos))
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\uXXXX escape".to_string());
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid UTF-8 in \\uXXXX escape".to_string())?;
        let val = u16::from_str_radix(s, 16)
            .map_err(|_| format!("invalid hex escape `\\u{s}`"))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected `\"`".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self
                    .peek()
                    .ok_or_else(|| "unterminated escape in JSON string".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code)
                            && self.bytes[self.pos..].starts_with(b"\\u")
                        {
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if (0xDC00..=0xDFFF).contains(&low) {
                                let cp = 0x10000u32
                                    + (((code - 0xD800) as u32) << 10)
                                    + ((low - 0xDC00) as u32);
                                if let Some(ch) = char::from_u32(cp) {
                                    out.push(ch);
                                }
                            } else {
                                out.push('\u{FFFD}');
                            }
                        } else if let Some(ch) = char::from_u32(code as u32) {
                            out.push(ch);
                        } else {
                            out.push('\u{FFFD}');
                        }
                    }
                    other => return Err(format!("invalid JSON escape `\\{}`", other as char)),
                }
            } else {
                // Consume valid UTF-8 codepoint starting at `self.pos`.
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| "unterminated JSON string".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid number".to_string())?;
        Ok(JsonValue::Number(s.to_string()))
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err("expected `,` or `]` in JSON array".to_string()),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected `:` after JSON object key".to_string());
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err("expected `,` or `}` in JSON object".to_string()),
            }
        }
    }
}

pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut parser = JsonParser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing bytes in JSON at offset {}", parser.pos));
    }
    Ok(val)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn read_lsp_message(reader: &mut impl BufRead) -> Option<String> {
    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).ok()?;
        if n == 0 {
            return None;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some(rest) = trimmed.strip_prefix("Content-Length:") {
            content_length = rest.trim().parse().ok()?;
        }
    }
    if content_length == 0 {
        return None;
    }
    let mut buf = vec![0u8; content_length];
    reader.read_exact(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

fn write_lsp_message(writer: &mut impl Write, payload: &str) {
    let header = format!("Content-Length: {}\r\n\r\n", payload.len());
    let _ = writer.write_all(header.as_bytes());
    let _ = writer.write_all(payload.as_bytes());
    let _ = writer.flush();
}

pub fn build_publish_diagnostics_json(uri: &str, diags: &[Diagnostic]) -> String {
    let mut items = Vec::new();
    for d in diags {
        let line0 = d.span.line.saturating_sub(1);
        let col0 = d.span.col.saturating_sub(1);
        let end_col = col0 + d.span.len.max(1);
        items.push(format!(
            "{{\"range\":{{\"start\":{{\"line\":{line0},\"character\":{col0}}},\"end\":{{\"line\":{line0},\"character\":{end_col}}}}},\"severity\":1,\"code\":\"{}\",\"source\":\"hs7\",\"message\":\"{}\"}}",
            d.code,
            json_escape(&d.message)
        ));
    }
    format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/publishDiagnostics\",\"params\":{{\"uri\":\"{}\",\"diagnostics\":[{}]}}}}",
        json_escape(uri),
        items.join(",")
    )
}

pub fn completion_items_json() -> String {
    let items = [
        ("fn", "Function declaration"),
        ("ct fn", "Constant-time function"),
        ("Secret", "Auto-zeroized secret wrapper Secret<T>"),
        ("Untrusted", "Tainted external input wrapper Untrusted<T>"),
        ("Sanitized", "Validated safe string wrapper Sanitized<T>"),
        ("CryptoRngCap", "Cryptographic RNG capability token"),
        ("DbCap", "Database access capability token"),
        ("FsReadCap", "Filesystem read capability token"),
        ("NetListenCap", "Network listen capability token"),
        ("ct_eq_i64", "Branchless constant-time i64 comparison"),
        ("ct_eq_str", "Branchless constant-time string comparison"),
        ("ct_select_i64", "Branchless constant-time select"),
        ("sanitize_sql", "Validate Untrusted<str> into Sanitized<str>"),
        ("db_query_params", "Injection-proof parameterized SQL query"),
        ("sandbox", "Compile-time + Landlock/seccomp-bpf sandbox"),
        ("extern \"C\"", "Audited capability-gated C FFI declaration"),
        ("@audit", "Audit metadata attribute"),
        ("@forbid", "Module security policy attribute"),
        ("@test", "Unit test function attribute"),
    ];
    let body = items
        .iter()
        .map(|(label, detail)| {
            format!(
                "{{\"label\":\"{}\",\"detail\":\"{}\"}}",
                json_escape(label),
                json_escape(detail)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!("[{body}]")
}

/// Processes a single parsed JSON-RPC LSP request/notification and returns an
/// optional response/notification payload (extracted for direct unit testing).
pub fn handle_lsp_payload(raw_json: &str) -> Option<String> {
    let root = parse_json(raw_json).ok()?;
    let method = root.get("method").and_then(JsonValue::as_str)?;
    let id_json = root
        .get("id")
        .and_then(JsonValue::to_id_json)
        .unwrap_or_else(|| "1".to_string());

    match method {
        "initialize" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"result\":{{\"capabilities\":{{\"textDocumentSync\":1,\"completionProvider\":{{\"triggerCharacters\":[\".\",\"@\",\":\"]}}}},\"serverInfo\":{{\"name\":\"hs7-lsp\",\"version\":\"0.7.0\"}}}}}}"
        )),
        "shutdown" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"result\":null}}"
        )),
        "textDocument/didOpen" => {
            let td = root.get("params")?.get("textDocument")?;
            let uri = td.get("uri")?.as_str()?;
            let text = td.get("text")?.as_str()?;
            let diags = match compile_pipeline(text, None) {
                Ok(_) => Vec::new(),
                Err(d) => d,
            };
            Some(build_publish_diagnostics_json(uri, &diags))
        }
        "textDocument/didChange" => {
            let params = root.get("params")?;
            let uri = params.get("textDocument")?.get("uri")?.as_str()?;
            let changes = params.get("contentChanges")?.as_array()?;
            let text = changes.last()?.get("text")?.as_str()?;
            let diags = match compile_pipeline(text, None) {
                Ok(_) => Vec::new(),
                Err(d) => d,
            };
            Some(build_publish_diagnostics_json(uri, &diags))
        }
        "textDocument/completion" => {
            let items = completion_items_json();
            Some(format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"result\":{{\"isIncomplete\":false,\"items\":{items}}}}}"
            ))
        }
        _ => None,
    }
}

pub fn run_stdio_server() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();

    while let Some(msg) = read_lsp_message(&mut reader) {
        if let Ok(root) = parse_json(&msg) {
            if root.get("method").and_then(JsonValue::as_str) == Some("exit") {
                break;
            }
        }
        if let Some(resp) = handle_lsp_payload(&msg) {
            write_lsp_message(&mut writer, &resp);
        }
    }
}
