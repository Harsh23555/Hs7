//! Tokenizer for the HS7 programming language.

use crate::diag::{Diagnostic, Span};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    // Literals
    Int(i64),
    Str(String),
    Ident(String),

    // Keywords
    Fn,
    Pub,
    Ct,
    Let,
    Const,
    Mut,
    Return,
    If,
    Else,
    While,
    Break,
    Continue,
    For,
    In,
    Match,
    Unsafe,
    Requires,
    Ensures,
    Struct,
    Enum,
    Class,
    Interface,
    Trait,
    Impl,
    Sandbox,
    Extern,
    True,
    False,
    Gc,
    As,
    Comptime,
    Use,
    Mod,
    Module,
    Import,

    // Symbols
    At,         // @
    LParen,     // (
    RParen,     // )
    LBrace,     // {
    RBrace,     // }
    LBracket,   // [
    RBracket,   // ]
    Comma,      // ,
    Colon,      // :
    ColonColon, // ::
    Semi,       // ;
    Dot,        // .
    DotDot,     // ..
    DotDotEq,   // ..=
    Question,   // ?
    Arrow,      // ->
    FatArrow,   // =>
    Eq,         // =
    EqEq,       // ==
    BangEq,     // !=
    Lt,         // <
    LtEq,       // <=
    Gt,         // >
    GtEq,       // >=
    Plus,       // +
    Minus,      // -
    Star,       // *
    Slash,      // /
    Percent,    // %
    Bang,       // !
    Amp,        // &
    AmpAmp,     // &&
    Pipe,       // |
    PipePipe,   // ||
    Caret,      // ^
    Shl,        // <<
    Shr,        // >>

    Eof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

pub struct Lexer<'a> {
    chars: Vec<char>,
    pos: usize,
    line: usize,
    col: usize,
    _src: &'a str,
}

impl<'a> Lexer<'a> {
    pub fn new(src: &'a str) -> Self {
        Self {
            chars: src.chars().collect(),
            pos: 0,
            line: 1,
            col: 1,
            _src: src,
        }
    }

    pub fn tokenize(mut self) -> Result<Vec<Token>, Vec<Diagnostic>> {
        let mut tokens = Vec::new();
        let mut diags = Vec::new();

        loop {
            self.skip_ws_and_comments(&mut diags);
            if self.pos >= self.chars.len() {
                tokens.push(Token {
                    kind: TokenKind::Eof,
                    span: Span::new(self.line, self.col, 1),
                });
                break;
            }

            let line = self.line;
            let col = self.col;
            let ch = self.chars[self.pos];

            if ch.is_ascii_alphabetic() || ch == '_' {
                let ident = self.read_ident();
                let len = ident.len();
                let kind = keyword_or_ident(&ident);
                tokens.push(Token { kind, span: Span::new(line, col, len) });
                continue;
            }

            if ch.is_ascii_digit() {
                match self.read_int() {
                    Ok((val, len)) => tokens.push(Token {
                        kind: TokenKind::Int(val),
                        span: Span::new(line, col, len),
                    }),
                    Err(d) => diags.push(d),
                }
                continue;
            }

            if ch == '"' {
                match self.read_string() {
                    Ok((s, len)) => tokens.push(Token {
                        kind: TokenKind::Str(s),
                        span: Span::new(line, col, len),
                    }),
                    Err(d) => diags.push(d),
                }
                continue;
            }

            let kind_and_len = match ch {
                '@' => Some((TokenKind::At, 1)),
                '(' => Some((TokenKind::LParen, 1)),
                ')' => Some((TokenKind::RParen, 1)),
                '{' => Some((TokenKind::LBrace, 1)),
                '}' => Some((TokenKind::RBrace, 1)),
                '[' => Some((TokenKind::LBracket, 1)),
                ']' => Some((TokenKind::RBracket, 1)),
                ',' => Some((TokenKind::Comma, 1)),
                ';' => Some((TokenKind::Semi, 1)),
                '.' => {
                    if self.peek(1) == Some('.') {
                        if self.peek(2) == Some('=') {
                            Some((TokenKind::DotDotEq, 3))
                        } else {
                            Some((TokenKind::DotDot, 2))
                        }
                    } else {
                        Some((TokenKind::Dot, 1))
                    }
                }
                '?' => Some((TokenKind::Question, 1)),
                '+' => Some((TokenKind::Plus, 1)),
                '*' => Some((TokenKind::Star, 1)),
                '/' => Some((TokenKind::Slash, 1)),
                '%' => Some((TokenKind::Percent, 1)),
                '^' => Some((TokenKind::Caret, 1)),
                ':' => {
                    if self.peek(1) == Some(':') {
                        Some((TokenKind::ColonColon, 2))
                    } else {
                        Some((TokenKind::Colon, 1))
                    }
                }
                '-' => {
                    if self.peek(1) == Some('>') {
                        Some((TokenKind::Arrow, 2))
                    } else {
                        Some((TokenKind::Minus, 1))
                    }
                }
                '=' => {
                    if self.peek(1) == Some('=') {
                        Some((TokenKind::EqEq, 2))
                    } else if self.peek(1) == Some('>') {
                        Some((TokenKind::FatArrow, 2))
                    } else {
                        Some((TokenKind::Eq, 1))
                    }
                }
                '!' => {
                    if self.peek(1) == Some('=') {
                        Some((TokenKind::BangEq, 2))
                    } else {
                        Some((TokenKind::Bang, 1))
                    }
                }
                '<' => {
                    if self.peek(1) == Some('=') {
                        Some((TokenKind::LtEq, 2))
                    } else if self.peek(1) == Some('<') {
                        Some((TokenKind::Shl, 2))
                    } else {
                        Some((TokenKind::Lt, 1))
                    }
                }
                '>' => {
                    if self.peek(1) == Some('=') {
                        Some((TokenKind::GtEq, 2))
                    } else if self.peek(1) == Some('>') {
                        Some((TokenKind::Shr, 2))
                    } else {
                        Some((TokenKind::Gt, 1))
                    }
                }
                '&' => {
                    if self.peek(1) == Some('&') {
                        Some((TokenKind::AmpAmp, 2))
                    } else {
                        Some((TokenKind::Amp, 1))
                    }
                }
                '|' => {
                    if self.peek(1) == Some('|') {
                        Some((TokenKind::PipePipe, 2))
                    } else {
                        Some((TokenKind::Pipe, 1))
                    }
                }
                _ => None,
            };

            if let Some((kind, len)) = kind_and_len {
                for _ in 0..len {
                    self.advance();
                }
                tokens.push(Token {
                    kind,
                    span: Span::new(line, col, len),
                });
            } else {
                diags.push(Diagnostic::error(
                    "E001",
                    format!("unexpected character `{ch}`"),
                    Span::new(line, col, 1),
                ));
                self.advance();
            }
        }

        if diags.is_empty() {
            Ok(tokens)
        } else {
            Err(diags)
        }
    }

    fn peek(&self, offset: usize) -> Option<char> {
        self.chars.get(self.pos + offset).copied()
    }

    fn advance(&mut self) -> Option<char> {
        let ch = self.chars.get(self.pos).copied()?;
        self.pos += 1;
        if ch == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(ch)
    }

    fn skip_ws_and_comments(&mut self, diags: &mut Vec<Diagnostic>) {
        loop {
            while let Some(ch) = self.peek(0) {
                if ch.is_whitespace() {
                    self.advance();
                } else {
                    break;
                }
            }
            if self.peek(0) == Some('/') && self.peek(1) == Some('/') {
                while let Some(ch) = self.advance() {
                    if ch == '\n' {
                        break;
                    }
                }
                continue;
            }
            if self.peek(0) == Some('/') && self.peek(1) == Some('*') {
                let start_line = self.line;
                let start_col = self.col;
                self.advance();
                self.advance();
                let mut depth = 1usize;
                while depth > 0 {
                    match (self.peek(0), self.peek(1)) {
                        (Some('/'), Some('*')) => {
                            self.advance();
                            self.advance();
                            depth += 1;
                        }
                        (Some('*'), Some('/')) => {
                            self.advance();
                            self.advance();
                            depth -= 1;
                        }
                        (Some(_), _) => {
                            self.advance();
                        }
                        (None, _) => {
                            diags.push(Diagnostic::error(
                                "E001",
                                "unterminated block comment",
                                Span::new(start_line, start_col, 2),
                            ));
                            break;
                        }
                    }
                }
                continue;
            }
            break;
        }
    }

    fn read_ident(&mut self) -> String {
        let mut s = String::new();
        while let Some(ch) = self.peek(0) {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                s.push(ch);
                self.advance();
            } else {
                break;
            }
        }
        s
    }

    fn read_int(&mut self) -> Result<(i64, usize), Diagnostic> {
        let line = self.line;
        let col = self.col;
        let mut raw = String::new();
        let is_hex = self.peek(0) == Some('0')
            && matches!(self.peek(1), Some('x') | Some('X'));

        if is_hex {
            raw.push(self.advance().unwrap());
            raw.push(self.advance().unwrap());
            let mut digits = String::new();
            while let Some(ch) = self.peek(0) {
                if ch.is_ascii_hexdigit() {
                    digits.push(ch);
                    raw.push(self.advance().unwrap());
                } else if ch == '_' {
                    raw.push(self.advance().unwrap());
                } else {
                    break;
                }
            }
            if digits.is_empty() {
                return Err(Diagnostic::error(
                    "E001",
                    "invalid hexadecimal integer literal",
                    Span::new(line, col, raw.len()),
                ));
            }
            let val = i64::from_str_radix(&digits, 16)
                .or_else(|_| u64::from_str_radix(&digits, 16).map(|v| v as i64))
                .map_err(|_| {
                    Diagnostic::error(
                        "E001",
                        format!("hex integer literal `{raw}` overflows 64 bits"),
                        Span::new(line, col, raw.len()),
                    )
                })?;
            Ok((val, raw.len()))
        } else {
            let mut digits = String::new();
            while let Some(ch) = self.peek(0) {
                if ch.is_ascii_digit() {
                    digits.push(ch);
                    raw.push(self.advance().unwrap());
                } else if ch == '_' {
                    raw.push(self.advance().unwrap());
                } else {
                    break;
                }
            }
            let val = digits.parse::<i64>().map_err(|_| {
                Diagnostic::error(
                    "E001",
                    format!("integer literal `{raw}` overflows signed 64-bit integer"),
                    Span::new(line, col, raw.len()),
                )
            })?;
            Ok((val, raw.len()))
        }
    }

    fn read_string(&mut self) -> Result<(String, usize), Diagnostic> {
        let line = self.line;
        let col = self.col;
        self.advance(); // opening quote
        let mut s = String::new();
        let mut len = 1usize;

        while let Some(ch) = self.advance() {
            len += 1;
            match ch {
                '"' => return Ok((s, len)),
                '\\' => {
                    let esc = self.advance().ok_or_else(|| {
                        Diagnostic::error(
                            "E001",
                            "unterminated escape sequence in string literal",
                            Span::new(line, col, len),
                        )
                    })?;
                    len += 1;
                    match esc {
                        'n' => s.push('\n'),
                        'r' => s.push('\r'),
                        't' => s.push('\t'),
                        '\\' => s.push('\\'),
                        '"' => s.push('"'),
                        '0' => s.push('\0'),
                        'u' => {
                            let mut hex = String::new();
                            if self.peek(0) == Some('{') {
                                self.advance();
                                len += 1;
                                while let Some(hc) = self.peek(0) {
                                    if hc == '}' {
                                        self.advance();
                                        len += 1;
                                        break;
                                    }
                                    hex.push(self.advance().unwrap());
                                    len += 1;
                                }
                            } else {
                                for _ in 0..4 {
                                    match self.advance() {
                                        Some(hc) => {
                                            hex.push(hc);
                                            len += 1;
                                        }
                                        None => {
                                            return Err(Diagnostic::error(
                                                "E001",
                                                "unterminated \\uXXXX escape in string literal",
                                                Span::new(line, col, len),
                                            ));
                                        }
                                    }
                                }
                            }
                            let code = u32::from_str_radix(&hex, 16).map_err(|_| {
                                Diagnostic::error(
                                    "E001",
                                    format!("invalid unicode escape `\\u{hex}`"),
                                    Span::new(line, col, len),
                                )
                            })?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                Diagnostic::error(
                                    "E001",
                                    format!("invalid unicode scalar value `\\u{hex}`"),
                                    Span::new(line, col, len),
                                )
                            })?;
                            s.push(ch);
                        }
                        other => {
                            return Err(Diagnostic::error(
                                "E001",
                                format!("unknown escape sequence `\\{other}`"),
                                Span::new(line, col, len),
                            ));
                        }
                    }
                }
                '\n' => {
                    return Err(Diagnostic::error(
                        "E001",
                        "unterminated string literal",
                        Span::new(line, col, len),
                    ));
                }
                c => s.push(c),
            }
        }

        Err(Diagnostic::error(
            "E001",
            "unterminated string literal",
            Span::new(line, col, len),
        ))
    }
}

fn keyword_or_ident(ident: &str) -> TokenKind {
    match ident {
        "fn" => TokenKind::Fn,
        "pub" => TokenKind::Pub,
        "ct" => TokenKind::Ct,
        "let" => TokenKind::Let,
        "const" => TokenKind::Const,
        "mut" => TokenKind::Mut,
        "return" => TokenKind::Return,
        "if" => TokenKind::If,
        "else" => TokenKind::Else,
        "while" => TokenKind::While,
        "break" => TokenKind::Break,
        "continue" => TokenKind::Continue,
        "for" => TokenKind::For,
        "in" => TokenKind::In,
        "match" => TokenKind::Match,
        "unsafe" => TokenKind::Unsafe,
        "requires" => TokenKind::Requires,
        "ensures" => TokenKind::Ensures,
        "struct" => TokenKind::Struct,
        "enum" => TokenKind::Enum,
        "class" => TokenKind::Class,
        "interface" => TokenKind::Interface,
        "trait" => TokenKind::Trait,
        "impl" => TokenKind::Impl,
        "sandbox" => TokenKind::Sandbox,
        "extern" => TokenKind::Extern,
        "true" => TokenKind::True,
        "false" => TokenKind::False,
        "gc" => TokenKind::Gc,
        "as" => TokenKind::As,
        "comptime" => TokenKind::Comptime,
        "use" => TokenKind::Use,
        "mod" => TokenKind::Mod,
        "module" => TokenKind::Module,
        "import" => TokenKind::Import,
        _ => TokenKind::Ident(ident.to_string()),
    }
}
