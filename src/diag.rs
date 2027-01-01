//! Source spans and formatted diagnostics for HS7.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span {
    pub line: usize,
    pub col: usize,
    pub len: usize,
}

impl Span {
    pub fn new(line: usize, col: usize, len: usize) -> Self {
        Self { line, col, len: len.max(1) }
    }

    pub fn dummy() -> Self {
        Self { line: 1, col: 1, len: 1 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: &'static str,
    pub message: String,
    pub span: Span,
    pub hint: Option<String>,
}

impl Diagnostic {
    pub fn error(code: &'static str, message: impl Into<String>, span: Span) -> Self {
        Self {
            severity: Severity::Error,
            code,
            message: message.into(),
            span,
            hint: None,
        }
    }

    pub fn warning(code: &'static str, message: impl Into<String>, span: Span) -> Self {
        Self {
            severity: Severity::Warning,
            code,
            message: message.into(),
            span,
            hint: None,
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn format(&self, filename: &str, source: &str) -> String {
        let sev = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        let mut out = String::new();
        out.push_str(&format!("{sev}[{}]: {}\n", self.code, self.message));
        out.push_str(&format!("  --> {filename}:{}:{}\n", self.span.line, self.span.col));

        if let Some(src_line) = source.lines().nth(self.span.line.saturating_sub(1)) {
            let line_no = self.span.line.to_string();
            let pad = " ".repeat(line_no.len());
            out.push_str(&format!("{pad} |\n"));
            out.push_str(&format!("{line_no} | {src_line}\n"));
            let caret_pad = " ".repeat(self.span.col.saturating_sub(1));
            let carets = "^".repeat(self.span.len.max(1));
            out.push_str(&format!("{pad} | {caret_pad}{carets}\n"));
        }

        if let Some(hint) = &self.hint {
            out.push_str(&format!("  = help: {hint}\n"));
        }
        out
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sev = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        write!(
            f,
            "{sev}[{}] ({}:{}): {}",
            self.code, self.span.line, self.span.col, self.message
        )?;
        if let Some(hint) = &self.hint {
            write!(f, " (help: {hint})")?;
        }
        Ok(())
    }
}

pub fn format_diagnostics(diags: &[Diagnostic], filename: &str, source: &str) -> String {
    diags
        .iter()
        .map(|d| d.format(filename, source))
        .collect::<Vec<_>>()
        .join("\n")
}
