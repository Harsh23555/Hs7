//! Canonical HS7 source formatter (`hs7 fmt`).
//!
//! Normalizes brace indentation to 4 spaces, strips trailing whitespace,
//! collapses consecutive blank lines, and guarantees a single trailing newline.

pub fn format_source(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    let mut indent: usize = 0;
    let mut prev_blank = false;

    for raw in input.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            if !prev_blank && !out.is_empty() {
                out.push('\n');
                prev_blank = true;
            }
            continue;
        }
        prev_blank = false;

        // Dedent lines beginning with closing brace.
        let leading_closes = trimmed.chars().take_while(|&c| c == '}').count();
        let line_indent = indent.saturating_sub(leading_closes);
        for _ in 0..line_indent {
            out.push_str("    ");
        }
        out.push_str(trimmed);
        out.push('\n');

        // Count non-string, non-comment braces to update nesting level.
        let (opens, closes) = count_code_braces(trimmed);
        indent = indent.saturating_add(opens).saturating_sub(closes);
    }

    while out.ends_with("\n\n") {
        out.pop();
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn count_code_braces(line: &str) -> (usize, usize) {
    let mut opens = 0usize;
    let mut closes = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        if !in_str && c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            break;
        }
        if in_str {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
        } else {
            match c {
                '"' => in_str = true,
                '{' => opens += 1,
                '}' => closes += 1,
                _ => {}
            }
        }
        i += 1;
    }

    (opens, closes)
}
