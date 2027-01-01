//! Structured JSON and SARIF v2.1.0 security report emitters for CI
//! (GitHub Code Scanning / GitLab Security tabs). Zero external dependencies.

use crate::checker::AuditReport;
use crate::diag::{Diagnostic, Severity};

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

pub fn render_json(
    report: Option<&AuditReport>,
    diags: &[Diagnostic],
    filename: &str,
) -> String {
    let status = if diags.is_empty() { "pass" } else { "fail" };
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!("  \"tool\": \"hs7\",\n"));
    out.push_str(&format!("  \"version\": \"0.7.0\",\n"));
    out.push_str(&format!("  \"file\": \"{}\",\n", json_escape(filename)));
    out.push_str(&format!("  \"status\": \"{status}\",\n"));

    if let Some(r) = report {
        out.push_str(&format!("  \"forbid_unsafe\": {},\n", r.forbid_unsafe));
        out.push_str(&format!("  \"forbid_gc\": {},\n", r.forbid_gc));
        let caps = r
            .required_caps
            .iter()
            .map(|c| format!("\"{}\"", c.type_name()))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!("  \"required_capabilities\": [{caps}],\n"));
        let cts = r
            .ct_functions
            .iter()
            .map(|f| format!("\"{}\"", json_escape(f)))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!("  \"ct_functions\": [{cts}],\n"));
        out.push_str(&format!("  \"secret_count\": {},\n", r.secret_locals.len()));
        out.push_str(&format!("  \"unsafe_audit_count\": {},\n", r.unsafe_audits.len()));
        out.push_str(&format!("  \"ffi_extern_count\": {},\n", r.ffi_externs.len()));
        out.push_str(&format!("  \"sandbox_count\": {},\n", r.sandboxes.len()));
    }

    out.push_str("  \"diagnostics\": [");
    if !diags.is_empty() {
        out.push('\n');
        for (i, d) in diags.iter().enumerate() {
            let sev = match d.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
            };
            let hint_json = match &d.hint {
                Some(h) => format!("\"{}\"", json_escape(h)),
                None => "null".to_string(),
            };
            let comma = if i + 1 < diags.len() { "," } else { "" };
            out.push_str(&format!(
                "    {{\"code\": \"{}\", \"severity\": \"{sev}\", \"message\": \"{}\", \"line\": {}, \"col\": {}, \"hint\": {hint_json}}}{comma}\n",
                d.code,
                json_escape(&d.message),
                d.span.line.max(1),
                d.span.col.max(1)
            ));
        }
        out.push_str("  ");
    }
    out.push_str("]\n}\n");
    out
}

pub fn render_sarif(diags: &[Diagnostic], filename: &str) -> String {
    let rules = [
        ("S101", "Tainted input passed to sensitive sink without validation"),
        ("S201", "Secret value leaked to external sink, heap, GC, or FFI"),
        ("S202", "Timing-unsafe direct comparison on Secret<T>"),
        ("S203", "Secret-dependent branch or index inside constant-time function"),
        ("S204", "Variable-latency division or modulo inside constant-time function"),
        ("S301", "Missing or mismatched explicit capability token"),
        ("S302", "Capability denied by hs7.toml or tampered hs7.lock entry"),
        ("S401", "Unsafe block or extern \"C\" FFI missing @audit metadata"),
        ("S402", "Unsafe or FFI forbidden by @forbid(unsafe) or allow_unsafe=false"),
        ("S403", "GC allocation forbidden by @forbid(gc) or allow_gc=false"),
        ("S501", "Sandbox capability escape or disallowed unsafe inside sandbox"),
    ];

    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n");
    out.push_str("  \"version\": \"2.1.0\",\n");
    out.push_str("  \"runs\": [\n");
    out.push_str("    {\n");
    out.push_str("      \"tool\": {\n");
    out.push_str("        \"driver\": {\n");
    out.push_str("          \"name\": \"hs7\",\n");
    out.push_str("          \"version\": \"0.7.0\",\n");
    out.push_str("          \"rules\": [\n");
    for (i, (id, desc)) in rules.iter().enumerate() {
        let comma = if i + 1 < rules.len() { "," } else { "" };
        out.push_str(&format!(
            "            {{\"id\": \"{id}\", \"shortDescription\": {{\"text\": \"{}\"}}}}{comma}\n",
            json_escape(desc)
        ));
    }
    out.push_str("          ]\n");
    out.push_str("        }\n");
    out.push_str("      },\n");
    out.push_str("      \"results\": [");
    if !diags.is_empty() {
        out.push('\n');
        for (i, d) in diags.iter().enumerate() {
            let level = match d.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
            };
            let comma = if i + 1 < diags.len() { "," } else { "" };
            out.push_str(&format!(
                "        {{\n          \"ruleId\": \"{}\",\n          \"level\": \"{level}\",\n          \"message\": {{\"text\": \"{}\"}},\n          \"locations\": [{{\"physicalLocation\": {{\"artifactLocation\": {{\"uri\": \"{}\"}}, \"region\": {{\"startLine\": {}, \"startColumn\": {}}}}}}}]\n        }}{comma}\n",
                d.code,
                json_escape(&d.message),
                json_escape(filename),
                d.span.line.max(1),
                d.span.col.max(1)
            ));
        }
        out.push_str("      ");
    }
    out.push_str("]\n");
    out.push_str("    }\n");
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}
