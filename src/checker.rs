//! Static type checker, security verifier (S101-S403), exhaustiveness checker,
//! slice/for/? checker, multi-file visibility checker, and AuditReport collector.

use crate::ast::*;
use crate::diag::{Diagnostic, Span};
use crate::resolver::ResolvedWorkspace;
use std::collections::{BTreeSet, HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub fn_name: String,
    pub id: String,
    pub reason: String,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct TaintEvent {
    pub kind: &'static str, // "source" | "sanitizer" | "sink" | "source+sink"
    pub api: String,
    pub fn_name: String,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct ContractEntry {
    pub fn_name: String,
    pub expr_text: String,
    pub span: Span,
}

#[derive(Debug, Clone, Default)]
pub struct DependencyPolicy {
    pub path: Option<String>,
    pub allowed_caps: BTreeSet<CapKind>,
    pub has_cap_list: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ManifestPolicy {
    pub allowed_caps: BTreeSet<CapKind>,
    pub has_manifest: bool,
    pub manifest_path: Option<String>,
    pub manifest_dir: Option<String>,
    pub forbid_unsafe: bool,
    pub forbid_gc: bool,
    pub dependencies: HashMap<String, DependencyPolicy>,
}

impl ManifestPolicy {
    /// Minimal zero-dependency parser for `[security]`, `[policies]`,
    /// `[capabilities]`, and `[dependencies]` in `hs7.toml`.
    pub fn parse_toml(content: &str, path: Option<String>) -> Self {
        let manifest_dir = path.as_ref().and_then(|p| {
            std::path::Path::new(p)
                .parent()
                .map(|d| d.display().to_string())
        });
        let mut policy = Self {
            has_manifest: true,
            manifest_path: path,
            manifest_dir,
            ..Default::default()
        };
        let mut section = String::new();
        for raw_line in content.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_string();
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                match (section.as_str(), key) {
                    ("capabilities", "allow") => {
                        for cap in parse_cap_array(val) {
                            policy.allowed_caps.insert(cap);
                        }
                    }
                    ("policies", "forbid_unsafe") => {
                        policy.forbid_unsafe = val == "true";
                    }
                    ("policies", "forbid_gc") => {
                        policy.forbid_gc = val == "true";
                    }
                    ("security", "allow_unsafe") => {
                        if val == "false" {
                            policy.forbid_unsafe = true;
                        } else if val == "true" {
                            policy.forbid_unsafe = false;
                        }
                    }
                    ("security", "allow_gc") => {
                        if val == "false" {
                            policy.forbid_gc = true;
                        } else if val == "true" {
                            policy.forbid_gc = false;
                        }
                    }
                    ("dependencies", dep_name) => {
                        if val.starts_with('{') && val.ends_with('}') {
                            let dep_policy = parse_inline_dep(&val[1..val.len() - 1]);
                            policy.dependencies.insert(dep_name.to_string(), dep_policy);
                        } else if val.starts_with('"') || val.starts_with('\'') {
                            let p = val.trim_matches('"').trim_matches('\'').to_string();
                            policy.dependencies.insert(
                                dep_name.to_string(),
                                DependencyPolicy {
                                    path: Some(p),
                                    allowed_caps: BTreeSet::new(),
                                    has_cap_list: false,
                                },
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
        policy
    }
}

fn parse_cap_array(raw: &str) -> Vec<CapKind> {
    let mut caps = Vec::new();
    let inner = raw.trim().trim_start_matches('[').trim_end_matches(']');
    for item in inner.split(',') {
        let name = item.trim().trim_matches('"').trim_matches('\'');
        if let Some(cap) = CapKind::from_name(name) {
            caps.push(cap);
        }
    }
    caps
}

fn parse_inline_dep(inner: &str) -> DependencyPolicy {
    let mut dep = DependencyPolicy::default();
    // Split on commas outside `[...]` brackets.
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut bracket_depth = 0usize;
    for ch in inner.chars() {
        match ch {
            '[' => {
                bracket_depth += 1;
                current.push(ch);
            }
            ']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if bracket_depth == 0 => {
                parts.push(current.trim().to_string());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        parts.push(current.trim().to_string());
    }
    for part in parts {
        if let Some((k, v)) = part.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "path" => {
                    dep.path = Some(val.trim_matches('"').trim_matches('\'').to_string());
                }
                "capabilities" => {
                    dep.has_cap_list = true;
                    for cap in parse_cap_array(val) {
                        dep.allowed_caps.insert(cap);
                    }
                }
                _ => {}
            }
        }
    }
    dep
}

#[derive(Debug, Clone)]
pub struct SandboxEntry {
    pub fn_name: String,
    pub mem_limit: i64,
    pub timeout_ms: i64,
    pub allowed_caps: Vec<CapKind>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct MonoInstance {
    pub fn_name: String,
    pub type_args: Vec<Type>,
    pub subst: HashMap<String, Type>,
}

#[derive(Debug, Clone, Default)]
pub struct AuditReport {
    pub forbid_unsafe: bool,
    pub forbid_gc: bool,
    pub manifest_path: Option<String>,
    pub manifest_allowed_caps: Vec<CapKind>,
    pub loaded_modules: Vec<String>,
    pub required_caps: Vec<CapKind>,
    pub ct_functions: Vec<String>,
    pub secret_locals: Vec<(String, String, Type)>,
    pub unsafe_audits: Vec<AuditEntry>,
    pub ffi_externs: Vec<AuditEntry>,
    pub sandboxes: Vec<SandboxEntry>,
    pub monomorphized: Vec<MonoInstance>,
    pub taint_events: Vec<TaintEvent>,
    pub contracts: Vec<ContractEntry>,
}

impl AuditReport {
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("=== HS7 Security Audit Report ===\n");
        out.push_str(&format!(
            "Module policies: forbid(unsafe)={}, forbid(gc)={}\n",
            self.forbid_unsafe, self.forbid_gc
        ));
        if !self.loaded_modules.is_empty() {
            out.push_str(&format!(
                "Resolved modules ({}): {}\n",
                self.loaded_modules.len(),
                self.loaded_modules.join(", ")
            ));
        }
        if let Some(path) = &self.manifest_path {
            let caps = if self.manifest_allowed_caps.is_empty() {
                "none".to_string()
            } else {
                self.manifest_allowed_caps
                    .iter()
                    .map(|c| c.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            out.push_str(&format!("Manifest policy: {path} (allowed caps: {caps})\n"));
        }
        let req_caps = if self.required_caps.is_empty() {
            "none (zero ambient authority)".to_string()
        } else {
            self.required_caps
                .iter()
                .map(|c| c.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        out.push_str(&format!("Required capabilities: {req_caps}\n"));

        out.push_str(&format!(
            "Constant-time functions ({}): {}\n",
            self.ct_functions.len(),
            if self.ct_functions.is_empty() {
                "none".to_string()
            } else {
                self.ct_functions.join(", ")
            }
        ));

        out.push_str(&format!(
            "Auto-zeroized secrets ({}):\n",
            self.secret_locals.len()
        ));
        if self.secret_locals.is_empty() {
            out.push_str("  - none\n");
        } else {
            for (fn_name, var, ty) in &self.secret_locals {
                out.push_str(&format!(
                    "  - {fn_name}::{var} ({ty}) -> hs7_secure_zero on all exits\n"
                ));
            }
        }

        out.push_str(&format!(
            "Audited unsafe blocks ({}):\n",
            self.unsafe_audits.len()
        ));
        if self.unsafe_audits.is_empty() {
            out.push_str("  - none\n");
        } else {
            for entry in &self.unsafe_audits {
                out.push_str(&format!(
                    "  - [{}] {} (line {}): {}\n",
                    entry.id, entry.fn_name, entry.span.line, entry.reason
                ));
            }
        }

        out.push_str(&format!(
            "Audited extern \"C\" FFI declarations ({}):\n",
            self.ffi_externs.len()
        ));
        if self.ffi_externs.is_empty() {
            out.push_str("  - none\n");
        } else {
            for entry in &self.ffi_externs {
                out.push_str(&format!(
                    "  - [{}] {} (line {}): {}\n",
                    entry.id, entry.fn_name, entry.span.line, entry.reason
                ));
            }
        }

        out.push_str(&format!(
            "Contracts / requires ({}):\n",
            self.contracts.len()
        ));
        if self.contracts.is_empty() {
            out.push_str("  - none\n");
        } else {
            for c in &self.contracts {
                out.push_str(&format!(
                    "  - {} (line {}): requires({})\n",
                    c.fn_name, c.span.line, c.expr_text
                ));
            }
        }

        out.push_str(&format!("Taint flow events ({}):\n", self.taint_events.len()));
        if self.taint_events.is_empty() {
            out.push_str("  - none\n");
        } else {
            for ev in &self.taint_events {
                out.push_str(&format!(
                    "  - {:11} {:16} in {} (line {})\n",
                    ev.kind, ev.api, ev.fn_name, ev.span.line
                ));
            }
        }

        out.push_str(&format!(
            "Sandboxed regions ({}):\n",
            self.sandboxes.len()
        ));
        if self.sandboxes.is_empty() {
            out.push_str("  - none\n");
        } else {
            for sb in &self.sandboxes {
                let caps = if sb.allowed_caps.is_empty() {
                    "none".to_string()
                } else {
                    sb.allowed_caps
                        .iter()
                        .map(|c| c.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                out.push_str(&format!(
                    "  - {} (line {}): mem={}B, timeout={}ms, caps=[{}]\n",
                    sb.fn_name, sb.span.line, sb.mem_limit, sb.timeout_ms, caps
                ));
            }
        }

        out.push_str(&format!(
            "Monomorphized generics ({}): {}\n",
            self.monomorphized.len(),
            if self.monomorphized.is_empty() {
                "none".to_string()
            } else {
                self.monomorphized
                    .iter()
                    .map(|m| {
                        let ts = m
                            .type_args
                            .iter()
                            .map(|t| t.to_string())
                            .collect::<Vec<_>>()
                            .join(", ");
                        format!("{}<{ts}>", m.fn_name)
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        ));

        out.push_str("Status: PASS (no security policy violations)\n");
        out
    }
}

#[derive(Debug, Clone)]
struct FnSig {
    generics: Vec<GenericParam>,
    params: Vec<Type>,
    ret: Type,
    is_pub: bool,
    module: Option<String>,
    _is_ct: bool,
}

#[derive(Debug, Clone)]
struct VarInfo {
    ty: Type,
    is_mut: bool,
}

#[derive(Debug, Clone)]
struct EnumInfo {
    variants: HashMap<String, Vec<Type>>,
    variant_order: Vec<String>,
}

pub struct Checker {
    fn_sigs: HashMap<String, FnSig>,
    qualified_fn_sigs: HashMap<(String, String), FnSig>,
    structs: HashMap<String, HashMap<String, Type>>,
    enums: HashMap<String, EnumInfo>,
    traits: HashMap<String, Vec<TraitMethodSig>>,
    /// Set of `(trait_name, target_type_name)` implementations.
    trait_impls: HashSet<(String, String)>,
    /// Method signatures keyed by `(target_type_name, method_name)`.
    method_sigs: HashMap<(String, String), FnSig>,
    scopes: Vec<HashMap<String, VarInfo>>,
    policy: ModulePolicy,
    module_policies: HashMap<String, ModulePolicy>,
    manifest: Option<ManifestPolicy>,
    root_module: String,
    current_module: Option<String>,
    current_fn: String,
    current_is_ct: bool,
    current_ret: Type,
    current_audit: Option<AuditMeta>,
    current_generic_bounds: HashMap<String, Vec<String>>,
    sandbox_caps_stack: Vec<BTreeSet<CapKind>>,
    loop_depth: usize,
    mono_seen: HashSet<(String, Vec<String>)>,
    required_caps: BTreeSet<CapKind>,
    pub report: AuditReport,
    pub diags: Vec<Diagnostic>,
}

impl Checker {
    pub fn new(manifest: Option<ManifestPolicy>) -> Self {
        Self {
            fn_sigs: HashMap::new(),
            qualified_fn_sigs: HashMap::new(),
            structs: HashMap::new(),
            enums: HashMap::new(),
            traits: HashMap::new(),
            trait_impls: HashSet::new(),
            method_sigs: HashMap::new(),
            scopes: Vec::new(),
            policy: ModulePolicy::default(),
            module_policies: HashMap::new(),
            manifest,
            root_module: "root".to_string(),
            current_module: None,
            current_fn: String::new(),
            current_is_ct: false,
            current_ret: Type::Unit,
            current_audit: None,
            current_generic_bounds: HashMap::new(),
            sandbox_caps_stack: Vec::new(),
            loop_depth: 0,
            mono_seen: HashSet::new(),
            required_caps: BTreeSet::new(),
            report: AuditReport::default(),
            diags: Vec::new(),
        }
    }

    pub fn check_workspace(mut self, ws: &ResolvedWorkspace) -> Result<AuditReport, Vec<Diagnostic>> {
        self.module_policies = ws.module_policies.clone();
        self.root_module = ws.root_module.clone();
        self.report.loaded_modules = ws.load_order.clone();
        self.check_program_inner(&ws.program)
    }

    pub fn check_program(self, program: &Program) -> Result<AuditReport, Vec<Diagnostic>> {
        self.check_program_inner(program)
    }

    fn check_program_inner(mut self, program: &Program) -> Result<AuditReport, Vec<Diagnostic>> {
        self.policy = program.policy.clone();
        if let Some(m) = &self.manifest {
            if m.forbid_unsafe {
                self.policy.forbid_unsafe = true;
            }
            if m.forbid_gc {
                self.policy.forbid_gc = true;
            }
            self.report.manifest_path = m.manifest_path.clone();
            self.report.manifest_allowed_caps = m.allowed_caps.iter().copied().collect();
        }
        self.report.forbid_unsafe = self.policy.forbid_unsafe;
        self.report.forbid_gc = self.policy.forbid_gc;

        // Collect enums first (so struct fields / fn signatures can reference them).
        for e in &program.enums {
            if self.enums.contains_key(&e.name) {
                self.diags.push(Diagnostic::error(
                    "E105",
                    format!("duplicate enum definition `{}`", e.name),
                    e.span,
                ));
                continue;
            }
            let mut variants = HashMap::new();
            let mut variant_order = Vec::new();
            for v in &e.variants {
                for fty in &v.fields {
                    self.check_type_policies(fty, v.span);
                }
                variants.insert(v.name.clone(), v.fields.clone());
                variant_order.push(v.name.clone());
            }
            self.enums.insert(
                e.name.clone(),
                EnumInfo {
                    variants,
                    variant_order,
                },
            );
        }

        // Collect structs.
        for s in &program.structs {
            if self.structs.contains_key(&s.name) {
                self.diags.push(Diagnostic::error(
                    "E105",
                    format!("duplicate struct definition `{}`", s.name),
                    s.span,
                ));
                continue;
            }
            let mut fields = HashMap::new();
            for f in &s.fields {
                self.check_type_policies(&f.ty, f.span);
                fields.insert(f.name.clone(), f.ty.clone());
            }
            self.structs.insert(s.name.clone(), fields);
        }

        // Collect traits / interfaces.
        for t in &program.traits {
            self.traits.insert(t.name.clone(), t.methods.clone());
        }

        // Collect impl blocks and verify trait conformance.
        for im in &program.impls {
            if let Some(tname) = &im.trait_name {
                self.trait_impls.insert((tname.clone(), im.target_type.clone()));
                if let Some(req_methods) = self.traits.get(tname).cloned() {
                    for rm in req_methods {
                        if !im.methods.iter().any(|m| m.name == rm.name) {
                            self.diags.push(Diagnostic::error(
                                "E501",
                                format!(
                                    "impl `{tname}` for `{}` is missing required method `{}`",
                                    im.target_type, rm.name
                                ),
                                im.span,
                            ));
                        }
                    }
                }
            }
            for m in &im.methods {
                let sig = FnSig {
                    generics: m.generics.clone(),
                    params: m.params.iter().map(|p| p.ty.clone()).collect(),
                    ret: m.ret_type.clone(),
                    is_pub: m.is_pub,
                    module: m.module.clone(),
                    _is_ct: m.is_ct,
                };
                self.method_sigs
                    .insert((im.target_type.clone(), m.name.clone()), sig);
            }
        }

        // Check and register `extern "C"` FFI declarations (require @audit + capability token, forbid Secret<T>).
        for ef in &program.extern_fns {
            let eff_policy = self.effective_policy(&program.policy, &ef.module);
            if eff_policy.forbid_unsafe {
                self.diags.push(Diagnostic::error(
                    "S402",
                    format!("`extern \"{}\"` FFI declaration `{}` is forbidden under `@forbid(unsafe)` / `allow_unsafe = false`", ef.abi, ef.name),
                    ef.span,
                ));
            }
            match &ef.audit {
                Some(meta) if !meta.id.trim().is_empty() && !meta.reason.trim().is_empty() => {
                    self.report.ffi_externs.push(AuditEntry {
                        fn_name: format!("extern \"{}\" {}", ef.abi, ef.name),
                        id: meta.id.clone(),
                        reason: meta.reason.clone(),
                        span: ef.span,
                    });
                }
                _ => {
                    self.diags.push(
                        Diagnostic::error(
                            "S401",
                            format!("`extern \"{}\"` FFI declaration `{}` requires `@audit(id = \"...\", reason = \"...\")`", ef.abi, ef.name),
                            ef.span,
                        )
                        .with_hint("add `@audit(id = \"FFI-001\", reason = \"why this C ABI call is safe\")`"),
                    );
                }
            }
            let has_cap = ef.params.iter().any(|p| matches!(p.ty, Type::Cap(_)));
            if !has_cap {
                self.diags.push(
                    Diagnostic::error(
                        "S301",
                        format!("`extern \"{}\"` FFI declaration `{}` must require at least one explicit capability token parameter", ef.abi, ef.name),
                        ef.span,
                    )
                    .with_hint("add a capability parameter such as `cap: FsReadCap` or `cap: DbCap`"),
                );
            }
            for p in &ef.params {
                if p.ty.contains_secret() {
                    self.diags.push(Diagnostic::error(
                        "S201",
                        format!("`Secret<T>` parameter `{}` cannot cross `extern \"{}\"` FFI boundary in `{}`", p.name, ef.abi, ef.name),
                        p.span,
                    ));
                }
            }
            if ef.ret_type.contains_secret() {
                self.diags.push(Diagnostic::error(
                    "S201",
                    format!("`Secret<T>` return type cannot cross `extern \"{}\"` FFI boundary in `{}`", ef.abi, ef.name),
                    ef.span,
                ));
            }
            let sig = FnSig {
                generics: Vec::new(),
                params: ef.params.iter().map(|p| p.ty.clone()).collect(),
                ret: ef.ret_type.clone(),
                is_pub: true,
                module: ef.module.clone(),
                _is_ct: false,
            };
            self.fn_sigs.insert(ef.name.clone(), sig);
        }

        // Collect function signatures (unqualified + module-qualified).
        for func in &program.functions {
            let sig = FnSig {
                generics: func.generics.clone(),
                params: func.params.iter().map(|p| p.ty.clone()).collect(),
                ret: func.ret_type.clone(),
                is_pub: func.is_pub,
                module: func.module.clone(),
                _is_ct: func.is_ct,
            };
            if let Some(m) = &func.module {
                self.qualified_fn_sigs
                    .insert((m.clone(), func.name.clone()), sig.clone());
            }
            if !self.fn_sigs.contains_key(&func.name) {
                self.fn_sigs.insert(func.name.clone(), sig);
            } else if func.module.is_none() || func.module.as_deref() == Some(self.root_module.as_str()) {
                self.diags.push(Diagnostic::error(
                    "E105",
                    format!("duplicate function definition `{}`", func.name),
                    func.span,
                ));
            }
        }

        // Type- and security-check module-level constants into a root immutable scope.
        self.push_scope();
        for c in &program.consts {
            if c.ty.contains_secret() {
                self.diags.push(
                    Diagnostic::error(
                        "S201",
                        format!("module-level `const {}` cannot have `Secret<T>` type", c.name),
                        c.span,
                    )
                    .with_hint("store secrets in local variables so `hs7_secure_zero` wipes them on every exit"),
                );
            }
            self.check_type_policies(&c.ty, c.span);
            let val_ty = self.check_expr(&c.value, Some(&c.ty));
            self.check_assignable(&c.ty, &val_ty, c.span, "constant declaration");
            if self.scopes.last().is_some_and(|s| s.contains_key(&c.name)) {
                self.diags.push(Diagnostic::error(
                    "E105",
                    format!("duplicate constant definition `{}`", c.name),
                    c.span,
                ));
            } else {
                self.insert_var(c.name.clone(), c.ty.clone(), false);
            }
        }

        // Type- and security-check every function using its owning module's policy.
        for func in &program.functions {
            self.check_function(func, &program.policy);
        }

        // Type- and security-check all impl methods.
        for im in &program.impls {
            for m in &im.methods {
                self.check_function(m, &program.policy);
            }
        }
        self.pop_scope();

        self.report.required_caps = self.required_caps.iter().copied().collect();

        if self.diags.is_empty() {
            Ok(self.report)
        } else {
            Err(self.diags)
        }
    }

    fn effective_policy(&self, root_policy: &ModulePolicy, mod_name: &Option<String>) -> ModulePolicy {
        let mut p = if let Some(m) = mod_name {
            self.module_policies
                .get(m)
                .cloned()
                .unwrap_or_else(|| root_policy.clone())
        } else {
            root_policy.clone()
        };
        if let Some(manifest) = &self.manifest {
            if manifest.forbid_unsafe {
                p.forbid_unsafe = true;
            }
            if manifest.forbid_gc {
                p.forbid_gc = true;
            }
        }
        p
    }

    fn check_type_policies(&mut self, ty: &Type, span: Span) {
        if ty.contains_gc() && self.policy.forbid_gc {
            self.diags.push(
                Diagnostic::error(
                    "S403",
                    format!("`gc<T>` type `{ty}` is forbidden under `@forbid(gc)` / `allow_gc = false`"),
                    span,
                )
                .with_hint("remove `gc<...>` or enable `allow_gc = true` in hs7.toml"),
            );
        }
        if let Type::Gc(inner) = ty {
            if inner.contains_secret() {
                self.diags.push(
                    Diagnostic::error(
                        "S201",
                        format!("`Secret<T>` cannot enter garbage-collected storage `{ty}`"),
                        span,
                    )
                    .with_hint("keep secrets on the stack as `Secret<T>` so they are deterministically zeroized"),
                );
            }
        }
    }

    fn check_cap_manifest(&mut self, cap: CapKind, span: Span) {
        self.required_caps.insert(cap);

        // Compile-time sandbox capability enforcement (S501).
        if let Some(active_sandbox) = self.sandbox_caps_stack.last() {
            if !active_sandbox.contains(&cap) {
                self.diags.push(
                    Diagnostic::error(
                        "S501",
                        format!(
                            "sandbox capability escape: `{cap}` is not allowed inside this `sandbox(...)` block"
                        ),
                        span,
                    )
                    .with_hint(format!(
                        "add `{cap}` to the sandbox capability list or remove the call"
                    )),
                );
                return;
            }
        }

        if let Some(m) = &self.manifest {
            // Check per-dependency capability allowlist if inside an imported dependency.
            if let Some(mod_name) = &self.current_module {
                if mod_name != &self.root_module {
                    if let Some(dep) = m.dependencies.get(mod_name) {
                        if dep.has_cap_list && !dep.allowed_caps.contains(&cap) {
                            self.diags.push(
                                Diagnostic::error(
                                    "S302",
                                    format!(
                                        "dependency `{mod_name}` requested capability `{cap}`, which is not in its hs7.toml allowlist"
                                    ),
                                    span,
                                )
                                .with_hint(format!(
                                    "grant `\"{cap}\"` to `{mod_name}` under `[dependencies]` in hs7.toml or remove the capability use"
                                )),
                            );
                            return;
                        }
                    }
                }
            }
            // Check crate-level `[capabilities] allow = [...]`.
            if m.has_manifest && !m.allowed_caps.contains(&cap) {
                self.diags.push(
                    Diagnostic::error(
                        "S302",
                        format!(
                            "capability `{cap}` is not granted in manifest `{}`",
                            m.manifest_path.as_deref().unwrap_or("hs7.toml")
                        ),
                        span,
                    )
                    .with_hint(format!(
                        "add `\"{cap}\"` to `[capabilities] allow = [...]` in hs7.toml"
                    )),
                );
            }
        }
    }

    fn check_function(&mut self, func: &Function, root_policy: &ModulePolicy) {
        self.policy = self.effective_policy(root_policy, &func.module);
        self.current_module = func.module.clone();
        self.current_fn = func.name.clone();
        self.current_is_ct = func.is_ct;
        self.current_ret = func.ret_type.clone();
        self.current_audit = func.audit.clone();
        self.current_generic_bounds.clear();
        for gp in &func.generics {
            self.current_generic_bounds
                .insert(gp.name.clone(), gp.bounds.clone());
        }

        if func.is_ct {
            self.report.ct_functions.push(func.name.clone());
        }

        // Preserve root scope (scopes[0]) holding module-level `const` declarations.
        if self.scopes.is_empty() {
            self.scopes.push(HashMap::new());
        } else {
            self.scopes.truncate(1);
        }
        self.scopes.push(HashMap::new());

        for p in &func.params {
            self.check_type_policies(&p.ty, p.span);
            if let Type::Cap(cap) = p.ty {
                self.check_cap_manifest(cap, p.span);
            }
            if p.ty.is_secret() {
                self.report
                    .secret_locals
                    .push((func.name.clone(), p.name.clone(), p.ty.clone()));
            }
            self.insert_var(p.name.clone(), p.ty.clone(), false);
        }
        self.check_type_policies(&func.ret_type, func.span);

        for req in &func.requires {
            let cond_ty = self.check_expr(&req.expr, None);
            if !matches!(cond_ty, Type::Bool | Type::Unknown) {
                self.diags.push(Diagnostic::error(
                    "E102",
                    format!("`requires(...)` precondition must be `bool`, found `{cond_ty}`"),
                    req.span,
                ));
            }
            self.report.contracts.push(ContractEntry {
                fn_name: func.name.clone(),
                expr_text: req.text.clone(),
                span: req.span,
            });
        }

        for stmt in &func.body {
            self.check_stmt(stmt);
        }
        self.scopes.pop();
    }

    fn check_stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Let {
                name,
                is_mut,
                ty,
                value,
                span,
            } => {
                if let Some(ann) = ty {
                    self.check_type_policies(ann, *span);
                }
                let val_ty = self.check_expr(value, ty.as_ref());
                let final_ty = if let Some(ann) = ty {
                    self.check_assignable(ann, &val_ty, *span, "variable binding");
                    ann.clone()
                } else {
                    val_ty
                };
                if final_ty.is_secret() {
                    self.report
                        .secret_locals
                        .push((self.current_fn.clone(), name.clone(), final_ty.clone()));
                }
                self.insert_var(name.clone(), final_ty, *is_mut);
            }
            Stmt::Assign { name, value, span } => {
                let existing = self.lookup_var(name).cloned();
                let val_ty = self.check_expr(value, existing.as_ref().map(|e| &e.ty));
                match existing {
                    Some(info) => {
                        if !info.is_mut {
                            self.diags.push(
                                Diagnostic::error(
                                    "E102",
                                    format!("cannot assign to immutable variable `{name}`"),
                                    *span,
                                )
                                .with_hint(format!("declare `{name}` with `let mut {name} = ...`")),
                            );
                        }
                        self.check_assignable(&info.ty, &val_ty, *span, "assignment");
                    }
                    None => {
                        self.diags.push(Diagnostic::error(
                            "E101",
                            format!("undefined variable `{name}`"),
                            *span,
                        ));
                    }
                }
            }
            Stmt::Return { value, span } => {
                let expected = self.current_ret.clone();
                match value {
                    Some(expr) => {
                        let actual = self.check_expr(expr, Some(&expected));
                        self.check_assignable(&expected, &actual, *span, "return value");
                    }
                    None => {
                        if !matches!(expected, Type::Unit) {
                            self.diags.push(Diagnostic::error(
                                "E102",
                                format!("missing return value; expected `{expected}`"),
                                *span,
                            ));
                        }
                    }
                }
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                span,
            } => {
                let cond_ty = self.check_expr(cond, Some(&Type::Bool));
                if self.current_is_ct && (cond_ty.contains_secret() || self.expr_uses_secret(cond)) {
                    self.diags.push(
                        Diagnostic::error(
                            "S203",
                            "secret-dependent `if` branch is forbidden inside `ct fn`",
                            *span,
                        )
                        .with_hint("use branchless `ct_select_i64` / `ct_eq_i64` instead"),
                    );
                }
                if !matches!(cond_ty.inner_type(), Type::Bool | Type::Unknown) {
                    self.diags.push(Diagnostic::error(
                        "E102",
                        format!("`if` condition must be `bool`, found `{cond_ty}`"),
                        cond.span,
                    ));
                }
                self.push_scope();
                for s in then_body {
                    self.check_stmt(s);
                }
                self.pop_scope();
                if let Some(eb) = else_body {
                    self.push_scope();
                    for s in eb {
                        self.check_stmt(s);
                    }
                    self.pop_scope();
                }
            }
            Stmt::While { cond, body, span } => {
                let cond_ty = self.check_expr(cond, Some(&Type::Bool));
                if self.current_is_ct && (cond_ty.contains_secret() || self.expr_uses_secret(cond)) {
                    self.diags.push(
                        Diagnostic::error(
                            "S203",
                            "secret-dependent `while` loop is forbidden inside `ct fn`",
                            *span,
                        )
                        .with_hint("use a fixed-bound loop independent of secret data"),
                    );
                }
                if !matches!(cond_ty.inner_type(), Type::Bool | Type::Unknown) {
                    self.diags.push(Diagnostic::error(
                        "E102",
                        format!("`while` condition must be `bool`, found `{cond_ty}`"),
                        cond.span,
                    ));
                }
                self.push_scope();
                self.loop_depth += 1;
                for s in body {
                    self.check_stmt(s);
                }
                self.loop_depth -= 1;
                self.pop_scope();
            }
            Stmt::Break { span } => {
                if self.loop_depth == 0 {
                    self.diags.push(Diagnostic::error(
                        "E204",
                        "`break` cannot be used outside of a loop",
                        *span,
                    ));
                }
            }
            Stmt::Continue { span } => {
                if self.loop_depth == 0 {
                    self.diags.push(Diagnostic::error(
                        "E204",
                        "`continue` cannot be used outside of a loop",
                        *span,
                    ));
                }
            }
            Stmt::For {
                var,
                iter,
                body,
                span,
            } => {
                let iter_ty = self.check_expr(iter, None);
                let elem_ty = match &iter.kind {
                    ExprKind::Range { start, end, .. } => {
                        if self.current_is_ct
                            && (self.expr_uses_secret(start) || self.expr_uses_secret(end))
                        {
                            self.diags.push(
                                Diagnostic::error(
                                    "S203",
                                    "secret-dependent `for` range bound is forbidden inside `ct fn`",
                                    *span,
                                )
                                .with_hint("use a public constant loop bound in constant-time code"),
                            );
                        }
                        Type::I64
                    }
                    _ => match iter_ty {
                        Type::Array(elem, _) | Type::Slice(elem) => *elem,
                        Type::Unknown => Type::Unknown,
                        other => {
                            self.diags.push(
                                Diagnostic::error(
                                    "E203",
                                    format!("cannot iterate over non-iterable type `{other}` in `for` loop"),
                                    iter.span,
                                )
                                .with_hint("iterate over a range `start..end`, fixed array `[T; N]`, or slice `[T]`"),
                            );
                            Type::Unknown
                        }
                    },
                };
                self.push_scope();
                self.insert_var(var.clone(), elem_ty, false);
                self.loop_depth += 1;
                for s in body {
                    self.check_stmt(s);
                }
                self.loop_depth -= 1;
                self.pop_scope();
            }
            Stmt::Match {
                scrutinee,
                arms,
                span,
            } => {
                let scr_ty = self.check_expr(scrutinee, None);
                if self.current_is_ct
                    && (scr_ty.contains_secret() || self.expr_uses_secret(scrutinee))
                {
                    self.diags.push(
                        Diagnostic::error(
                            "S203",
                            "secret-dependent `match` branch is forbidden inside `ct fn`",
                            *span,
                        )
                        .with_hint("use branchless `ct_select_i64` / `ct_eq_i64` instead"),
                    );
                }
                // Guarded arms do NOT count toward exhaustiveness!
                let patterns: Vec<&Pattern> = arms
                    .iter()
                    .filter(|a| a.guard.is_none())
                    .map(|a| &a.pattern)
                    .collect();
                self.check_match_exhaustiveness(&scr_ty, &patterns, *span);

                for arm in arms {
                    self.push_scope();
                    self.bind_pattern(&arm.pattern, &scr_ty, arm.span);
                    if let Some(g) = &arm.guard {
                        let gt = self.check_expr(g, Some(&Type::Bool));
                        if !matches!(gt.inner_type(), Type::Bool | Type::Unknown) {
                            self.diags.push(Diagnostic::error(
                                "E102",
                                format!("match guard must be `bool`, found `{gt}`"),
                                g.span,
                            ));
                        }
                    }
                    for s in &arm.body {
                        self.check_stmt(s);
                    }
                    self.pop_scope();
                }
            }
            Stmt::UnsafeBlock { body, span } => {
                if !self.sandbox_caps_stack.is_empty() {
                    self.diags.push(
                        Diagnostic::error(
                            "S501",
                            "`unsafe` block is forbidden inside `sandbox(...)`",
                            *span,
                        )
                        .with_hint("move audited `unsafe` code outside the sandbox boundary"),
                    );
                } else if self.policy.forbid_unsafe {
                    self.diags.push(
                        Diagnostic::error(
                            "S402",
                            "`unsafe` block is forbidden under `@forbid(unsafe)` / `allow_unsafe = false`",
                            *span,
                        )
                        .with_hint("remove the `unsafe` block or enable `allow_unsafe = true` in hs7.toml"),
                    );
                } else {
                    match &self.current_audit {
                        Some(meta)
                            if !meta.id.trim().is_empty() && !meta.reason.trim().is_empty() =>
                        {
                            self.report.unsafe_audits.push(AuditEntry {
                                fn_name: self.current_fn.clone(),
                                id: meta.id.clone(),
                                reason: meta.reason.clone(),
                                span: *span,
                            });
                        }
                        _ => {
                            self.diags.push(
                                Diagnostic::error(
                                    "S401",
                                    format!(
                                        "`unsafe` block in function `{}` requires `@audit(id = \"...\", reason = \"...\")`",
                                        self.current_fn
                                    ),
                                    *span,
                                )
                                .with_hint(
                                    "annotate the enclosing function with `@audit(id = \"SEC-001\", reason = \"why this unsafe block is sound\")`",
                                ),
                            );
                        }
                    }
                }
                self.push_scope();
                for s in body {
                    self.check_stmt(s);
                }
                self.pop_scope();
            }
            Stmt::Sandbox { spec, body, span } => {
                let mut effective: BTreeSet<CapKind> = spec.allowed_caps.iter().copied().collect();
                // Sandbox cannot escalate beyond manifest grants.
                if let Some(m) = &self.manifest {
                    if m.has_manifest {
                        for &cap in &spec.allowed_caps {
                            if !m.allowed_caps.contains(&cap) {
                                self.diags.push(Diagnostic::error(
                                    "S501",
                                    format!(
                                        "sandbox requests capability `{cap}` denied by hs7.toml"
                                    ),
                                    *span,
                                ));
                            }
                        }
                    }
                }
                // Nested sandbox intersects with parent sandbox capabilities.
                if let Some(parent) = self.sandbox_caps_stack.last() {
                    effective = effective.intersection(parent).copied().collect();
                }
                self.report.sandboxes.push(SandboxEntry {
                    fn_name: self.current_fn.clone(),
                    mem_limit: spec.mem_limit,
                    timeout_ms: spec.timeout_ms,
                    allowed_caps: spec.allowed_caps.clone(),
                    span: *span,
                });
                self.sandbox_caps_stack.push(effective);
                self.push_scope();
                for s in body {
                    self.check_stmt(s);
                }
                self.pop_scope();
                self.sandbox_caps_stack.pop();
            }
            Stmt::Expr { expr, .. } => {
                self.check_expr(expr, None);
            }
        }
    }

    fn bind_pattern(&mut self, pattern: &Pattern, scr_ty: &Type, span: Span) {
        match pattern {
            Pattern::Ident(binding) => {
                self.insert_var(binding.clone(), scr_ty.clone(), false);
            }
            Pattern::Some(binding) => {
                let inner = match scr_ty {
                    Type::Option(t) => (**t).clone(),
                    _ => Type::Unknown,
                };
                if binding != "_" {
                    self.insert_var(binding.clone(), inner, false);
                }
            }
            Pattern::Ok(binding) => {
                let inner = match scr_ty {
                    Type::Result(ok, _) => (**ok).clone(),
                    _ => Type::Unknown,
                };
                if binding != "_" {
                    self.insert_var(binding.clone(), inner, false);
                }
            }
            Pattern::Err(binding) => {
                let inner = match scr_ty {
                    Type::Result(_, err) => (**err).clone(),
                    _ => Type::Unknown,
                };
                if binding != "_" {
                    self.insert_var(binding.clone(), inner, false);
                }
            }
            Pattern::SomePat(inner_pat) => {
                let inner = match scr_ty {
                    Type::Option(t) => (**t).clone(),
                    _ => Type::Unknown,
                };
                self.bind_pattern(inner_pat, &inner, span);
            }
            Pattern::OkPat(inner_pat) => {
                let inner = match scr_ty {
                    Type::Result(ok, _) => (**ok).clone(),
                    _ => Type::Unknown,
                };
                self.bind_pattern(inner_pat, &inner, span);
            }
            Pattern::ErrPat(inner_pat) => {
                let inner = match scr_ty {
                    Type::Result(_, err) => (**err).clone(),
                    _ => Type::Unknown,
                };
                self.bind_pattern(inner_pat, &inner, span);
            }
            Pattern::EnumVariant {
                enum_name,
                variant,
                bindings,
                subpatterns,
            } => {
                let target_enum = enum_name.clone().or_else(|| {
                    if let Type::Named(n) = scr_ty {
                        Some(n.clone())
                    } else {
                        None
                    }
                });
                if let Some(ename) = target_enum {
                    if let Some(einfo) = self.enums.get(&ename).cloned() {
                        match einfo.variants.get(variant) {
                            Some(fields) => {
                                let pat_count = if !subpatterns.is_empty() {
                                    subpatterns.len()
                                } else {
                                    bindings.len()
                                };
                                if pat_count != fields.len() {
                                    self.diags.push(Diagnostic::error(
                                        "E201",
                                        format!(
                                            "variant `{ename}::{variant}` expects {} binding(s), got {pat_count}",
                                            fields.len()
                                        ),
                                        span,
                                    ));
                                }
                                if !subpatterns.is_empty() {
                                    for (sp, fty) in subpatterns.iter().zip(fields.iter()) {
                                        self.bind_pattern(sp, fty, span);
                                    }
                                } else {
                                    for (b, fty) in bindings.iter().zip(fields.iter()) {
                                        if b != "_" {
                                            self.insert_var(b.clone(), fty.clone(), false);
                                        }
                                    }
                                }
                            }
                            None => {
                                self.diags.push(Diagnostic::error(
                                    "E201",
                                    format!("enum `{ename}` has no variant `{variant}`"),
                                    span,
                                ));
                            }
                        }
                    } else {
                        self.diags.push(Diagnostic::error(
                            "E101",
                            format!("undefined enum `{ename}`"),
                            span,
                        ));
                    }
                }
            }
            Pattern::Int(_) | Pattern::Bool(_) | Pattern::Wildcard | Pattern::None => {}
        }
    }

    fn check_match_exhaustiveness(&mut self, scr_ty: &Type, patterns: &[&Pattern], span: Span) {
        let has_wildcard = patterns
            .iter()
            .any(|p| matches!(p, Pattern::Wildcard | Pattern::Ident(_)));
        if has_wildcard {
            return;
        }

        match scr_ty {
            Type::Named(ename) => {
                if let Some(einfo) = self.enums.get(ename) {
                    let mut covered = HashSet::new();
                    for p in patterns {
                        if let Pattern::EnumVariant { variant, .. } = p {
                            covered.insert(variant.as_str());
                        }
                    }
                    let missing: Vec<&str> = einfo
                        .variant_order
                        .iter()
                        .map(String::as_str)
                        .filter(|v| !covered.contains(v))
                        .collect();
                    if !missing.is_empty() {
                        self.diags.push(
                            Diagnostic::error(
                                "E201",
                                format!(
                                    "non-exhaustive `match` on enum `{ename}`; missing variant(s): {}",
                                    missing.join(", ")
                                ),
                                span,
                            )
                            .with_hint("add arms for every missing variant or a wildcard `_ => ...` arm"),
                        );
                    }
                }
            }
            Type::Bool => {
                let has_true = patterns.iter().any(|p| matches!(p, Pattern::Bool(true)));
                let has_false = patterns.iter().any(|p| matches!(p, Pattern::Bool(false)));
                if !has_true || !has_false {
                    self.diags.push(
                        Diagnostic::error(
                            "E201",
                            "non-exhaustive `match` on `bool`; both `true` and `false` must be covered",
                            span,
                        )
                        .with_hint("cover both `true` and `false` or add `_ => ...`"),
                    );
                }
            }
            Type::Option(_) => {
                let has_some = patterns
                    .iter()
                    .any(|p| matches!(p, Pattern::Some(_) | Pattern::SomePat(_)));
                let has_none = patterns.iter().any(|p| matches!(p, Pattern::None));
                if !has_some || !has_none {
                    let mut missing = Vec::new();
                    if !has_some {
                        missing.push("Some(...)");
                    }
                    if !has_none {
                        missing.push("None");
                    }
                    self.diags.push(
                        Diagnostic::error(
                            "E201",
                            format!(
                                "non-exhaustive `match` on `{scr_ty}`; missing: {}",
                                missing.join(", ")
                            ),
                            span,
                        )
                        .with_hint("cover both `Some(x)` and `None` or add `_ => ...`"),
                    );
                }
            }
            Type::Result(_, _) => {
                let has_ok = patterns
                    .iter()
                    .any(|p| matches!(p, Pattern::Ok(_) | Pattern::OkPat(_)));
                let has_err = patterns
                    .iter()
                    .any(|p| matches!(p, Pattern::Err(_) | Pattern::ErrPat(_)));
                if !has_ok || !has_err {
                    let mut missing = Vec::new();
                    if !has_ok {
                        missing.push("Ok(...)");
                    }
                    if !has_err {
                        missing.push("Err(...)");
                    }
                    self.diags.push(
                        Diagnostic::error(
                            "E201",
                            format!(
                                "non-exhaustive `match` on `{scr_ty}`; missing: {}",
                                missing.join(", ")
                            ),
                            span,
                        )
                        .with_hint("cover both `Ok(v)` and `Err(e)` or add `_ => ...`"),
                    );
                }
            }
            ty if ty.is_int() => {
                self.diags.push(
                    Diagnostic::error(
                        "E201",
                        format!("non-exhaustive `match` on integer type `{ty}`"),
                        span,
                    )
                    .with_hint("add a wildcard `_ => ...` arm to cover all remaining integer values"),
                );
            }
            _ => {}
        }
    }

    fn check_assignable(&mut self, expected: &Type, actual: &Type, span: Span, context: &str) {
        if matches!(expected, Type::Unknown) || matches!(actual, Type::Unknown) {
            return;
        }
        if expected == actual {
            return;
        }
        // Taint violation: Untrusted<T> cannot flow into Sanitized<T> or plain T.
        if actual.is_untrusted() && !expected.is_untrusted() {
            self.diags.push(
                Diagnostic::error(
                    "S101",
                    format!("tainted value `{actual}` cannot flow into `{expected}` ({context})"),
                    span,
                )
                .with_hint("validate the input with `sanitize(...)`, `sanitize_sql(...)`, `sanitize_path(...)`, or `sanitize_shell(...)`"),
            );
            return;
        }
        // Secret leakage: Secret<T> cannot flow into non-Secret type.
        if actual.is_secret() && !expected.is_secret() {
            self.diags.push(
                Diagnostic::error(
                    "S201",
                    format!("secret value `{actual}` cannot be downgraded to non-secret `{expected}` ({context})"),
                    span,
                )
                .with_hint("keep secrets wrapped in `Secret<T>` and compare with `ct_eq_i64` / `ct_eq_str`"),
            );
            return;
        }
        // Allow Sanitized<str> to coerce to str where plain str is expected.
        if expected == &Type::Str && actual == &Type::Sanitized(Box::new(Type::Str)) {
            return;
        }
        // Allow plain value to be stored in Secret<T> explicitly when expected is Secret<T>.
        if let Type::Secret(inner) = expected {
            if inner.as_ref() == actual {
                return;
            }
        }
        // Coerce fixed array `[T; N]` to bounds-checked slice `[T]`.
        if let (Type::Slice(es), Type::Array(ea, _)) = (expected, actual) {
            if es == ea || matches!(**ea, Type::Unknown) {
                return;
            }
        }
        // Allow array literal of any length to match fixed array of same element type.
        if let (Type::Array(e1, _), Type::Array(e2, _)) = (expected, actual) {
            if e1 == e2 || matches!(**e2, Type::Unknown) {
                return;
            }
        }
        // Allow Option<Unknown> (from `None`) to match Option<T>.
        if let (Type::Option(t1), Type::Option(t2)) = (expected, actual) {
            if matches!(**t2, Type::Unknown) || t1 == t2 {
                return;
            }
        }
        // Allow `&mut T` to coerce to `&T`.
        if let (Type::Ref(t1, false), Type::Ref(t2, true)) = (expected, actual) {
            if t1 == t2 {
                return;
            }
        }
        // Allow generic type parameter inside its own function body.
        if let Type::Named(n) = expected {
            if self.current_generic_bounds.contains_key(n) {
                return;
            }
        }
        if let Type::Named(n) = actual {
            if self.current_generic_bounds.contains_key(n) {
                return;
            }
        }
        // Allow Result<T, Unknown> (from `Ok(v)`) or Result<Unknown, E> (from `Err(e)`) to match Result<T, E>.
        if let (Type::Result(ok1, err1), Type::Result(ok2, err2)) = (expected, actual) {
            let ok_ok = ok1 == ok2 || matches!(**ok2, Type::Unknown) || matches!(**ok1, Type::Unknown);
            let err_ok = err1 == err2 || matches!(**err2, Type::Unknown) || matches!(**err1, Type::Unknown);
            if ok_ok && err_ok {
                return;
            }
        }
        self.diags.push(Diagnostic::error(
            "E102",
            format!("type mismatch in {context}: expected `{expected}`, found `{actual}`"),
            span,
        ));
    }

    fn check_expr(&mut self, expr: &Expr, expected: Option<&Type>) -> Type {
        match &expr.kind {
            ExprKind::Int(_) => Type::I64,
            ExprKind::Str(_) => Type::Str,
            ExprKind::Bool(_) => Type::Bool,
            ExprKind::Ident(name) => match self.lookup_var(name) {
                Some(info) => info.ty.clone(),
                None => {
                    self.diags.push(Diagnostic::error(
                        "E101",
                        format!("undefined identifier `{name}`"),
                        expr.span,
                    ));
                    Type::Unknown
                }
            },
            ExprKind::ArrayLit(items) => {
                if items.is_empty() {
                    Type::Array(Box::new(Type::Unknown), Some(0))
                } else {
                    let first_ty = self.check_expr(&items[0], None);
                    for item in &items[1..] {
                        let t = self.check_expr(item, Some(&first_ty));
                        if t != first_ty && t != Type::Unknown && first_ty != Type::Unknown {
                            self.diags.push(Diagnostic::error(
                                "E102",
                                format!("inconsistent array element types: `{first_ty}` vs `{t}`"),
                                item.span,
                            ));
                        }
                    }
                    Type::Array(Box::new(first_ty), Some(items.len()))
                }
            }
            ExprKind::StructLit { name, fields } => {
                let Some(def) = self.structs.get(name).cloned() else {
                    self.diags.push(Diagnostic::error(
                        "E101",
                        format!("undefined struct `{name}`"),
                        expr.span,
                    ));
                    return Type::Unknown;
                };
                for (fname, fexpr) in fields {
                    let fexpected = def.get(fname).cloned();
                    let actual = self.check_expr(fexpr, fexpected.as_ref());
                    match fexpected {
                        Some(exp) => {
                            self.check_assignable(&exp, &actual, fexpr.span, "struct field");
                        }
                        None => {
                            self.diags.push(Diagnostic::error(
                                "E101",
                                format!("struct `{name}` has no field `{fname}`"),
                                fexpr.span,
                            ));
                        }
                    }
                }
                Type::Named(name.clone())
            }
            ExprKind::EnumCtor {
                enum_name,
                variant,
                args,
            } => {
                let Some(ename) = enum_name else {
                    self.diags.push(Diagnostic::error(
                        "E101",
                        format!("unqualified enum variant `{variant}`; write `EnumName::{variant}`"),
                        expr.span,
                    ));
                    return Type::Unknown;
                };
                let Some(einfo) = self.enums.get(ename).cloned() else {
                    self.diags.push(Diagnostic::error(
                        "E101",
                        format!("undefined enum `{ename}`"),
                        expr.span,
                    ));
                    return Type::Unknown;
                };
                match einfo.variants.get(variant) {
                    Some(fields) => {
                        if args.len() != fields.len() {
                            self.diags.push(Diagnostic::error(
                                "E103",
                                format!(
                                    "enum variant `{ename}::{variant}` expects {} argument(s), got {}",
                                    fields.len(),
                                    args.len()
                                ),
                                expr.span,
                            ));
                        }
                        for (a, exp) in args.iter().zip(fields.iter()) {
                            let act = self.check_expr(a, Some(exp));
                            self.check_assignable(exp, &act, a.span, "enum payload");
                        }
                    }
                    None => {
                        self.diags.push(Diagnostic::error(
                            "E101",
                            format!("enum `{ename}` has no variant `{variant}`"),
                            expr.span,
                        ));
                    }
                }
                Type::Named(ename.clone())
            }
            ExprKind::SomeVal(inner) => {
                let inner_exp = match expected {
                    Some(Type::Option(t)) => Some(t.as_ref()),
                    _ => None,
                };
                let t = self.check_expr(inner, inner_exp);
                Type::Option(Box::new(t))
            }
            ExprKind::NoneVal => match expected {
                Some(Type::Option(t)) => Type::Option(t.clone()),
                _ => Type::Option(Box::new(Type::Unknown)),
            },
            ExprKind::OkVal(inner) => {
                let (ok_exp, err_ty) = match expected {
                    Some(Type::Result(ok, err)) => (Some(ok.as_ref()), (**err).clone()),
                    _ => (None, Type::Unknown),
                };
                let t = self.check_expr(inner, ok_exp);
                Type::Result(Box::new(t), Box::new(err_ty))
            }
            ExprKind::ErrVal(inner) => {
                let (err_exp, ok_ty) = match expected {
                    Some(Type::Result(ok, err)) => (Some(err.as_ref()), (**ok).clone()),
                    _ => (None, Type::Unknown),
                };
                let e = self.check_expr(inner, err_exp);
                Type::Result(Box::new(ok_ty), Box::new(e))
            }
            ExprKind::Try { expr: inner } => {
                let ty = self.check_expr(inner, None);
                if self.current_is_ct && (ty.contains_secret() || self.expr_uses_secret(inner)) {
                    self.diags.push(
                        Diagnostic::error(
                            "S203",
                            "postfix `?` propagation on a secret value causes a secret-dependent branch inside `ct fn`",
                            expr.span,
                        )
                        .with_hint("handle the Option/Result without early-return branching on secrets"),
                    );
                }
                match ty {
                    Type::Option(ok_ty) => {
                        if !matches!(self.current_ret, Type::Option(_)) {
                            self.diags.push(
                                Diagnostic::error(
                                    "E202",
                                    format!(
                                        "cannot use `?` on `Option<{ok_ty}>` in function `{}` returning `{}`",
                                        self.current_fn, self.current_ret
                                    ),
                                    expr.span,
                                )
                                .with_hint("change the function return type to `Option<...>` (`T?`) or use `match`"),
                            );
                        }
                        *ok_ty
                    }
                    Type::Result(ok_ty, err_ty) => {
                        match self.current_ret.clone() {
                            Type::Result(_, ret_err) => {
                                if !matches!(*err_ty, Type::Unknown)
                                    && !matches!(*ret_err, Type::Unknown)
                                    && *err_ty != *ret_err
                                {
                                    self.diags.push(Diagnostic::error(
                                        "E202",
                                        format!(
                                            "`?` error type mismatch: expression yields `Err({err_ty})`, but `{}` returns `Result<_, {ret_err}>`",
                                            self.current_fn
                                        ),
                                        expr.span,
                                    ));
                                }
                            }
                            other => {
                                self.diags.push(
                                    Diagnostic::error(
                                        "E202",
                                        format!(
                                            "cannot use `?` on `Result<{ok_ty}, {err_ty}>` in function `{}` returning `{other}`",
                                            self.current_fn
                                        ),
                                        expr.span,
                                    )
                                    .with_hint("change the function return type to `Result<_, E>` or handle with `match`"),
                                );
                            }
                        }
                        *ok_ty
                    }
                    Type::Unknown => Type::Unknown,
                    other => {
                        self.diags.push(
                            Diagnostic::error(
                                "E202",
                                format!("postfix `?` requires `Option<T>` or `Result<T, E>`, found `{other}`"),
                                expr.span,
                            ),
                        );
                        Type::Unknown
                    }
                }
            }
            ExprKind::Range { start, end, .. } => {
                let st = self.check_expr(start, Some(&Type::I64));
                let et = self.check_expr(end, Some(&Type::I64));
                if !st.is_int() && st != Type::Unknown {
                    self.diags.push(Diagnostic::error(
                        "E102",
                        format!("range start must be an integer, found `{st}`"),
                        start.span,
                    ));
                }
                if !et.is_int() && et != Type::Unknown {
                    self.diags.push(Diagnostic::error(
                        "E102",
                        format!("range end must be an integer, found `{et}`"),
                        end.span,
                    ));
                }
                Type::I64
            }
            ExprKind::Match { scrutinee, arms } => {
                let scr_ty = self.check_expr(scrutinee, None);
                if self.current_is_ct
                    && (scr_ty.contains_secret() || self.expr_uses_secret(scrutinee))
                {
                    self.diags.push(
                        Diagnostic::error(
                            "S203",
                            "secret-dependent `match` expression is forbidden inside `ct fn`",
                            expr.span,
                        )
                        .with_hint("use branchless `ct_select_i64` / `ct_eq_i64` instead"),
                    );
                }
                let patterns: Vec<&Pattern> = arms
                    .iter()
                    .filter(|a| a.guard.is_none())
                    .map(|a| &a.pattern)
                    .collect();
                self.check_match_exhaustiveness(&scr_ty, &patterns, expr.span);

                let mut result_ty = expected.cloned().unwrap_or(Type::Unknown);
                for (i, arm) in arms.iter().enumerate() {
                    self.push_scope();
                    self.bind_pattern(&arm.pattern, &scr_ty, arm.span);
                    if let Some(g) = &arm.guard {
                        let gt = self.check_expr(g, Some(&Type::Bool));
                        if !matches!(gt.inner_type(), Type::Bool | Type::Unknown) {
                            self.diags.push(Diagnostic::error(
                                "E102",
                                format!("match guard must be `bool`, found `{gt}`"),
                                g.span,
                            ));
                        }
                    }
                    let arm_ty = self.check_expr(&arm.expr, expected);
                    self.pop_scope();
                    if i == 0 && matches!(result_ty, Type::Unknown) {
                        result_ty = arm_ty;
                    } else if !matches!(arm_ty, Type::Unknown)
                        && !matches!(result_ty, Type::Unknown)
                    {
                        self.check_assignable(&result_ty.clone(), &arm_ty, arm.span, "match arm");
                    }
                }
                result_ty
            }
            ExprKind::Field { object, field } => {
                let obj_ty = self.check_expr(object, None);
                if field == "len" && matches!(obj_ty, Type::Array(_, _) | Type::Slice(_)) {
                    return Type::Usize;
                }
                if let Type::Named(sname) = obj_ty {
                    if let Some(fields) = self.structs.get(&sname) {
                        if let Some(fty) = fields.get(field) {
                            return fty.clone();
                        }
                    }
                    self.diags.push(Diagnostic::error(
                        "E101",
                        format!("struct `{sname}` has no field `{field}`"),
                        expr.span,
                    ));
                }
                Type::Unknown
            }
            ExprKind::Index { object, index } => {
                let obj_ty = self.check_expr(object, None);
                let idx_ty = self.check_expr(index, Some(&Type::I64));
                if self.current_is_ct && (idx_ty.contains_secret() || self.expr_uses_secret(index)) {
                    self.diags.push(
                        Diagnostic::error(
                            "S203",
                            "secret-dependent array/slice indexing is forbidden inside `ct fn`",
                            expr.span,
                        )
                        .with_hint("avoid indexing arrays or slices with `Secret<T>` inside constant-time functions"),
                    );
                }
                if !idx_ty.is_int() && idx_ty != Type::Unknown {
                    self.diags.push(Diagnostic::error(
                        "E102",
                        format!("array/slice index must be an integer, found `{idx_ty}`"),
                        index.span,
                    ));
                }
                match obj_ty {
                    Type::Array(elem, _) | Type::Slice(elem) => *elem,
                    Type::Unknown => Type::Unknown,
                    other => {
                        self.diags.push(Diagnostic::error(
                            "E102",
                            format!("cannot index into non-array/non-slice type `{other}`"),
                            expr.span,
                        ));
                        Type::Unknown
                    }
                }
            }
            ExprKind::Closure {
                params,
                ret_type,
                body,
            } => {
                let prev_ret = std::mem::replace(&mut self.current_ret, ret_type.clone());
                self.push_scope();
                let ptypes: Vec<Type> = params.iter().map(|p| p.ty.clone()).collect();
                for p in params {
                    self.insert_var(p.name.clone(), p.ty.clone(), false);
                }
                for s in body {
                    self.check_stmt(s);
                }
                self.pop_scope();
                self.current_ret = prev_ret;
                Type::Closure {
                    params: ptypes,
                    ret: Box::new(ret_type.clone()),
                }
            }
            ExprKind::GcWrap { expr: inner } => {
                if self.policy.forbid_gc {
                    self.diags.push(
                        Diagnostic::error(
                            "S403",
                            "`gc(...)` allocation is forbidden under `@forbid(gc)` / `allow_gc = false`",
                            expr.span,
                        )
                        .with_hint("use stack/value semantics or enable `allow_gc = true` in hs7.toml"),
                    );
                }
                let inner_ty = self.check_expr(inner, None);
                if inner_ty.contains_secret() {
                    self.diags.push(
                        Diagnostic::error(
                            "S201",
                            format!("`Secret<T>` value `{inner_ty}` cannot enter `gc<T>`"),
                            expr.span,
                        )
                        .with_hint("secrets must remain on deterministic stack storage for auto-zeroization"),
                    );
                }
                Type::Gc(Box::new(inner_ty))
            }
            ExprKind::Unary { op, expr: inner } => {
                let ty = self.check_expr(inner, None);
                match op {
                    UnaryOp::Neg => {
                        if !ty.is_int() && ty != Type::Unknown {
                            self.diags.push(Diagnostic::error(
                                "E102",
                                format!("cannot negate non-integer type `{ty}`"),
                                expr.span,
                            ));
                        }
                        ty
                    }
                    UnaryOp::Not => {
                        if ty.inner_type() != &Type::Bool && ty != Type::Unknown {
                            self.diags.push(Diagnostic::error(
                                "E102",
                                format!("logical `!` expects `bool`, found `{ty}`"),
                                expr.span,
                            ));
                        }
                        if ty.is_secret() {
                            Type::Secret(Box::new(Type::Bool))
                        } else {
                            Type::Bool
                        }
                    }
                }
            }
            ExprKind::Binary { op, left, right } => {
                let lt = self.check_expr(left, None);
                let rt = self.check_expr(right, None);
                let any_secret = lt.contains_secret() || rt.contains_secret();
                let any_untrusted = lt.is_untrusted() || rt.is_untrusted();

                if op.is_comparison() {
                    if any_secret {
                        self.diags.push(
                            Diagnostic::error(
                                "S202",
                                format!(
                                    "timing-unsafe comparison `{}` on `Secret<T>` is forbidden",
                                    op.symbol()
                                ),
                                expr.span,
                            )
                            .with_hint("use constant-time `ct_eq_i64(a, b)` or `ct_eq_str(a, b)` instead"),
                        );
                    }
                    return Type::Bool;
                }

                if op.is_div_or_rem() && self.current_is_ct {
                    self.diags.push(
                        Diagnostic::error(
                            "S204",
                            format!(
                                "variable-latency operator `{}` is forbidden inside `ct fn`",
                                op.symbol()
                            ),
                            expr.span,
                        )
                        .with_hint("replace division/modulo with constant-time bit shifts, masks, or Barrett reduction"),
                    );
                }

                if matches!(op, BinOp::And | BinOp::Or) {
                    return Type::Bool;
                }

                let base = if lt.is_str() || rt.is_str() {
                    Type::Str
                } else {
                    lt.inner_type().clone()
                };
                if any_secret {
                    Type::Secret(Box::new(base))
                } else if any_untrusted {
                    Type::Untrusted(Box::new(base))
                } else {
                    base
                }
            }
            ExprKind::Borrow {
                expr: inner,
                is_mut: _,
            } => {
                let t = self.check_expr(inner, None);
                let is_mut = matches!(&expr.kind, ExprKind::Borrow { is_mut: true, .. });
                Type::Ref(Box::new(t), is_mut)
            }
            ExprKind::Deref { expr: inner } => {
                let t = self.check_expr(inner, None);
                match t {
                    Type::Ref(inner_t, _) => *inner_t,
                    Type::Unknown => Type::Unknown,
                    other => {
                        self.diags.push(Diagnostic::error(
                            "E102",
                            format!("cannot dereference non-reference type `{other}`"),
                            expr.span,
                        ));
                        Type::Unknown
                    }
                }
            }
            ExprKind::MethodCall {
                object,
                method,
                args,
            } => {
                let obj_ty = self.check_expr(object, None);
                let base_name = match obj_ty.inner_type() {
                    Type::Named(n) => Some(n.clone()),
                    Type::I64 => Some("i64".to_string()),
                    Type::Str => Some("str".to_string()),
                    Type::Bool => Some("bool".to_string()),
                    _ => None,
                };
                if let Some(tname) = base_name {
                    // Check if object is a generic type parameter with a trait bound providing this method.
                    if let Some(bounds) = self.current_generic_bounds.get(&tname).cloned() {
                        for b in bounds {
                            if let Some(tmethods) = self.traits.get(&b).cloned() {
                                if let Some(msig) = tmethods.iter().find(|m| &m.name == method) {
                                    for a in args {
                                        self.check_expr(a, None);
                                    }
                                    return msig.ret_type.clone();
                                }
                            }
                        }
                    }
                    if let Some(sig) = self.method_sigs.get(&(tname.clone(), method.clone())).cloned() {
                        // Drop `self` param when checking explicit method arguments.
                        let rest_params = if !sig.params.is_empty() {
                            sig.params[1..].to_vec()
                        } else {
                            Vec::new()
                        };
                        let arg_types: Vec<Type> = args
                            .iter()
                            .enumerate()
                            .map(|(i, a)| self.check_expr(a, rest_params.get(i)))
                            .collect();
                        for (i, (exp, act)) in rest_params.iter().zip(arg_types.iter()).enumerate() {
                            self.check_assignable(exp, act, args[i].span, method);
                        }
                        return sig.ret;
                    }
                    self.diags.push(Diagnostic::error(
                        "E502",
                        format!("no method named `{method}` found for type `{obj_ty}`"),
                        expr.span,
                    ));
                }
                for a in args {
                    self.check_expr(a, None);
                }
                Type::Unknown
            }
            ExprKind::Call {
                callee,
                type_args: _,
                args,
            } => self.check_call(callee, args, expr.span),
            ExprKind::QualifiedCall { module, name, args } => {
                self.check_qualified_call(module, name, args, expr.span)
            }
        }
    }

    fn check_qualified_call(
        &mut self,
        module: &str,
        name: &str,
        args: &[Expr],
        span: Span,
    ) -> Type {
        let Some(sig) = self
            .qualified_fn_sigs
            .get(&(module.to_string(), name.to_string()))
            .cloned()
        else {
            self.diags.push(Diagnostic::error(
                "E101",
                format!("undefined function `{module}::{name}`"),
                span,
            ));
            return Type::Unknown;
        };
        if !sig.is_pub && self.current_module.as_deref() != Some(module) {
            self.diags.push(
                Diagnostic::error(
                    "E303",
                    format!("function `{module}::{name}` is private"),
                    span,
                )
                .with_hint(format!("mark `{name}` as `pub fn {name}(...)` in module `{module}`")),
            );
        }
        self.check_user_sig_call(&format!("{module}::{name}"), &sig, args, span)
    }

    fn check_user_sig_call(
        &mut self,
        display_name: &str,
        sig: &FnSig,
        args: &[Expr],
        span: Span,
    ) -> Type {
        let arg_types: Vec<Type> = args
            .iter()
            .enumerate()
            .map(|(i, a)| self.check_expr(a, if sig.generics.is_empty() { sig.params.get(i) } else { None }))
            .collect();

        if args.len() != sig.params.len() {
            if args.len() < sig.params.len() && matches!(sig.params[args.len()], Type::Cap(_)) {
                self.diags.push(
                    Diagnostic::error(
                        "S301",
                        format!(
                            "missing required capability `{}` when calling `{display_name}`",
                            sig.params[args.len()]
                        ),
                        span,
                    )
                    .with_hint("pass the required capability token explicitly"),
                );
            } else {
                self.diags.push(Diagnostic::error(
                    "E103",
                    format!(
                        "function `{display_name}` expects {} argument(s), got {}",
                        sig.params.len(),
                        args.len()
                    ),
                    span,
                ));
            }
            return sig.ret.clone();
        }

        // Generic type inference + trait bound verification (`E501`) + monomorphization queue.
        if !sig.generics.is_empty() {
            let mut subst: HashMap<String, Type> = HashMap::new();
            let gnames: HashSet<&str> = sig.generics.iter().map(|g| g.name.as_str()).collect();
            for (expected, actual) in sig.params.iter().zip(arg_types.iter()) {
                infer_generic_subst(expected, actual, &gnames, &mut subst);
            }
            let mut type_args = Vec::new();
            for gp in &sig.generics {
                let concrete = subst.get(&gp.name).cloned().unwrap_or(Type::Unknown);
                let concrete_name = match concrete.inner_type() {
                    Type::Named(n) => n.clone(),
                    other => other.to_string(),
                };
                for bound in &gp.bounds {
                    if !matches!(concrete, Type::Unknown)
                        && !self.trait_impls.contains(&(bound.clone(), concrete_name.clone()))
                    {
                        self.diags.push(
                            Diagnostic::error(
                                "E501",
                                format!(
                                    "type `{concrete}` does not implement required trait bound `{bound}` for `{display_name}`"
                                ),
                                span,
                            )
                            .with_hint(format!(
                                "add `impl {bound} for {concrete_name} {{ ... }}`"
                            )),
                        );
                    }
                }
                type_args.push(concrete);
            }
            let key = (
                display_name.to_string(),
                type_args.iter().map(|t| t.c_mangle()).collect::<Vec<_>>(),
            );
            if self.mono_seen.insert(key) {
                self.report.monomorphized.push(MonoInstance {
                    fn_name: display_name.to_string(),
                    type_args,
                    subst: subst.clone(),
                });
            }
            return sig.ret.substitute(&subst);
        }

        for (i, (expected, actual)) in sig.params.iter().zip(arg_types.iter()).enumerate() {
            if let Type::Cap(cap) = expected {
                self.require_cap(*cap, actual, args[i].span, display_name);
            } else {
                self.check_assignable(expected, actual, args[i].span, display_name);
            }
        }
        sig.ret.clone()
    }

    fn check_call(&mut self, callee: &str, args: &[Expr], span: Span) -> Type {
        // User function lookup first when checking expected arg types for Option/Result.
        if let Some(sig) = self.fn_sigs.get(callee).cloned() {
            // Check visibility if calling across modules without qualification.
            if let Some(target_mod) = &sig.module {
                if !sig.is_pub && self.current_module.as_deref() != Some(target_mod.as_str()) {
                    self.diags.push(
                        Diagnostic::error(
                            "E303",
                            format!("function `{callee}` in module `{target_mod}` is private"),
                            span,
                        )
                        .with_hint(format!(
                            "mark `{callee}` as `pub fn {callee}(...)` in module `{target_mod}`"
                        )),
                    );
                }
            }
            return self.check_user_sig_call(callee, &sig, args, span);
        }

        if callee == "spawn" {
            self.expect_arity(callee, args.len(), 1, span);
            if let Some(arg) = args.first() {
                if let ExprKind::Closure { params, body, .. } = &arg.kind {
                    let bound: HashSet<&str> = params.iter().map(|p| p.name.as_str()).collect();
                    let mut captured = Vec::new();
                    collect_free_vars_stmts(body, &bound, &mut captured);
                    for cname in captured {
                        if let Some(ty) = self.lookup_var(&cname).map(|v| v.ty.clone()) {
                            if !ty.is_send() {
                                self.diags.push(
                                    Diagnostic::error(
                                        "E601",
                                        format!(
                                            "captured variable `{cname}: {ty}` is not `Send`/`Sync` and cannot cross `spawn` boundary"
                                        ),
                                        arg.span,
                                    )
                                    .with_hint("avoid capturing `Secret<T>`, `gc<T>`, or `&mut` / non-`Sync` references in `spawn`"),
                                );
                            }
                        }
                    }
                    let _ = self.check_expr(arg, None);
                } else if let ExprKind::Ident(fn_name) = &arg.kind {
                    if !self.fn_sigs.contains_key(fn_name) {
                        let t = self.check_expr(arg, None);
                        if !t.is_send() {
                            self.diags.push(Diagnostic::error(
                                "E601",
                                format!("argument of type `{t}` is not `Send` and cannot cross `spawn` boundary"),
                                arg.span,
                            ));
                        }
                    }
                } else {
                    let t = self.check_expr(arg, None);
                    if !t.is_send() {
                        self.diags.push(Diagnostic::error(
                            "E601",
                            format!("argument of type `{t}` is not `Send` and cannot cross `spawn` boundary"),
                            arg.span,
                        ));
                    }
                }
            }
            return Type::I64;
        }

        let arg_types: Vec<Type> = args.iter().map(|a| self.check_expr(a, None)).collect();

        match callee {
            // === Taint Sources ===
            "read_user_input" => {
                self.expect_arity(callee, args.len(), 0, span);
                self.report.taint_events.push(TaintEvent {
                    kind: "source",
                    api: callee.to_string(),
                    fn_name: self.current_fn.clone(),
                    span,
                });
                Type::Untrusted(Box::new(Type::Str))
            }
            "net_recv" => {
                if args.len() != 1 {
                    self.diags.push(
                        Diagnostic::error(
                            "S301",
                            "`net_recv` requires a `NetListenCap` capability token",
                            span,
                        )
                        .with_hint("call as `net_recv(net_cap)` where `net_cap: NetListenCap`"),
                    );
                } else {
                    self.require_cap(CapKind::NetListen, &arg_types[0], args[0].span, callee);
                }
                self.report.taint_events.push(TaintEvent {
                    kind: "source",
                    api: callee.to_string(),
                    fn_name: self.current_fn.clone(),
                    span,
                });
                Type::Untrusted(Box::new(Type::Str))
            }
            "net_listen" => {
                if args.len() != 2 {
                    self.diags.push(
                        Diagnostic::error(
                            "S301",
                            "`net_listen` requires `(cap: NetListenCap, port: i64)`",
                            span,
                        )
                        .with_hint("pass a `NetListenCap` token as the first argument"),
                    );
                } else {
                    self.require_cap(CapKind::NetListen, &arg_types[0], args[0].span, callee);
                }
                Type::I64
            }

            // === Sanitizers ===
            "sanitize" | "sanitize_sql" | "sanitize_path" | "sanitize_shell" => {
                self.expect_arity(callee, args.len(), 1, span);
                if let Some(t) = arg_types.first() {
                    if t.contains_secret() {
                        self.diags.push(Diagnostic::error(
                            "S201",
                            format!("cannot pass secret `{t}` to sanitizer `{callee}`"),
                            args[0].span,
                        ));
                    }
                }
                self.report.taint_events.push(TaintEvent {
                    kind: "sanitizer",
                    api: callee.to_string(),
                    fn_name: self.current_fn.clone(),
                    span,
                });
                Type::Sanitized(Box::new(Type::Str))
            }

            // === Sensitive Sinks ===
            "db_query" => {
                if args.len() != 2 {
                    self.diags.push(
                        Diagnostic::error(
                            "S301",
                            "`db_query` requires `(cap: DbCap, query: Sanitized<str>)`",
                            span,
                        )
                        .with_hint("pass a `DbCap` token and a sanitized query string"),
                    );
                } else {
                    self.require_cap(CapKind::Db, &arg_types[0], args[0].span, callee);
                    self.check_sink_arg(callee, &arg_types[1], args[1].span);
                }
                self.report.taint_events.push(TaintEvent {
                    kind: "sink",
                    api: callee.to_string(),
                    fn_name: self.current_fn.clone(),
                    span,
                });
                Type::I64
            }
            "db_query_params" => {
                if args.len() != 3 {
                    self.diags.push(
                        Diagnostic::error(
                            "S301",
                            "`db_query_params` requires `(cap: DbCap, sql_template: str, param: str | Untrusted<str>)`",
                            span,
                        )
                        .with_hint("use a static SQL template with `?` placeholder and pass untrusted data as the 3rd argument"),
                    );
                } else {
                    self.require_cap(CapKind::Db, &arg_types[0], args[0].span, callee);
                    // SQL template MUST NOT be tainted (S101) or secret (S201)!
                    self.check_sink_arg(callee, &arg_types[1], args[1].span);
                    // Bound parameter MAY be Untrusted<str> safely (parameterized binding), but NEVER Secret<T>!
                    if arg_types[2].contains_secret() {
                        self.diags.push(Diagnostic::error(
                            "S201",
                            format!("secret value `{}` cannot be bound to SQL parameter in `db_query_params`", arg_types[2]),
                            args[2].span,
                        ));
                    }
                }
                self.report.taint_events.push(TaintEvent {
                    kind: "param-sink",
                    api: callee.to_string(),
                    fn_name: self.current_fn.clone(),
                    span,
                });
                Type::I64
            }

            // === Dynamic RAII Containers (`String`, `Vec<T>`, `Box<T>`) ===
            "string_from" => {
                self.expect_arity(callee, args.len(), 1, span);
                if let Some(t) = arg_types.first() {
                    if t.contains_secret() {
                        self.diags.push(Diagnostic::error(
                            "S201",
                            "`Secret<T>` cannot be copied into heap-allocated `String`",
                            args[0].span,
                        ));
                    }
                }
                Type::OwnedString
            }
            "string_push" => {
                self.expect_arity(callee, args.len(), 2, span);
                if let Some(t) = arg_types.get(1) {
                    if t.contains_secret() {
                        self.diags.push(Diagnostic::error(
                            "S201",
                            "`Secret<T>` cannot be appended to heap-allocated `String`",
                            args[1].span,
                        ));
                    }
                }
                Type::Unit
            }
            "string_len" => {
                self.expect_arity(callee, args.len(), 1, span);
                Type::Usize
            }
            "string_as_str" => {
                self.expect_arity(callee, args.len(), 1, span);
                Type::Str
            }
            "vec_i64_new" => {
                self.expect_arity(callee, args.len(), 0, span);
                Type::Vec(Box::new(Type::I64))
            }
            "vec_push" => {
                self.expect_arity(callee, args.len(), 2, span);
                if let Some(t) = arg_types.get(1) {
                    if t.contains_secret() {
                        self.diags.push(Diagnostic::error(
                            "S201",
                            "`Secret<T>` cannot be pushed into heap-allocated `Vec<i64>`",
                            args[1].span,
                        ));
                    }
                }
                Type::Unit
            }
            "vec_get" => {
                self.expect_arity(callee, args.len(), 2, span);
                Type::I64
            }
            "vec_len" => {
                self.expect_arity(callee, args.len(), 1, span);
                Type::Usize
            }
            "box_i64" => {
                self.expect_arity(callee, args.len(), 1, span);
                if let Some(t) = arg_types.first() {
                    if t.contains_secret() {
                        self.diags.push(Diagnostic::error(
                            "S201",
                            "`Secret<T>` cannot be stored inside heap-allocated `Box<T>`",
                            args[0].span,
                        ));
                    }
                }
                Type::Box(Box::new(Type::I64))
            }
            "box_get" => {
                self.expect_arity(callee, args.len(), 1, span);
                Type::I64
            }
            "secret_assert_zero_leaks" => {
                self.expect_arity(callee, args.len(), 0, span);
                Type::Unit
            }

            // === Phase 5 Concurrency & `Send`/`Sync` Verification (`E601`) ===
            "chan_new" => {
                self.expect_arity(callee, args.len(), 0, span);
                Type::Channel(Box::new(Type::I64))
            }
            "chan_send" => {
                self.expect_arity(callee, args.len(), 2, span);
                if let Some(vt) = arg_types.get(1) {
                    if !vt.is_send() {
                        self.diags.push(
                            Diagnostic::error(
                                "E601",
                                format!("value of type `{vt}` is not `Send` and cannot be sent across channels"),
                                args[1].span,
                            )
                            .with_hint("only `Send` types (scalars, owned `String`/`Vec`/`Box`, capabilities) may cross threads"),
                        );
                    }
                }
                Type::Unit
            }
            "chan_recv" => {
                self.expect_arity(callee, args.len(), 1, span);
                Type::I64
            }
            "task_join" => {
                self.expect_arity(callee, args.len(), 1, span);
                Type::I64
            }
            "fs_read" => {
                if args.len() != 2 {
                    self.diags.push(
                        Diagnostic::error(
                            "S301",
                            "`fs_read` requires `(cap: FsReadCap, path: Sanitized<str>)`",
                            span,
                        )
                        .with_hint("pass a `FsReadCap` token and a sanitized path string"),
                    );
                } else {
                    self.require_cap(CapKind::FsRead, &arg_types[0], args[0].span, callee);
                    self.check_sink_arg(callee, &arg_types[1], args[1].span);
                }
                self.report.taint_events.push(TaintEvent {
                    kind: "source+sink",
                    api: callee.to_string(),
                    fn_name: self.current_fn.clone(),
                    span,
                });
                Type::Untrusted(Box::new(Type::Str))
            }
            "exec_shell" => {
                if self.expect_arity(callee, args.len(), 1, span) {
                    self.check_sink_arg(callee, &arg_types[0], args[0].span);
                }
                self.report.taint_events.push(TaintEvent {
                    kind: "sink",
                    api: callee.to_string(),
                    fn_name: self.current_fn.clone(),
                    span,
                });
                Type::I64
            }

            // === Output / External Sinks ===
            "println" | "print" | "log" | "net_send" => {
                for (i, t) in arg_types.iter().enumerate() {
                    if t.contains_secret() {
                        self.diags.push(
                            Diagnostic::error(
                                "S201",
                                format!("secret value `{t}` cannot be passed to output/external sink `{callee}`"),
                                args[i].span,
                            )
                            .with_hint("never print, log, or transmit `Secret<T>` values"),
                        );
                    }
                }
                Type::Unit
            }

            // === Secret Constructors & RNG ===
            "secret_i64" => {
                self.expect_arity(callee, args.len(), 1, span);
                Type::Secret(Box::new(Type::I64))
            }
            "secret_str" => {
                self.expect_arity(callee, args.len(), 1, span);
                Type::Secret(Box::new(Type::Str))
            }
            "rng_secret_i64" | "crypto_rng" => {
                if args.len() != 1 {
                    self.diags.push(
                        Diagnostic::error(
                            "S301",
                            format!("`{callee}` requires a `CryptoRngCap` capability token"),
                            span,
                        )
                        .with_hint("inject `rng: CryptoRngCap` into `main(...)` and pass it here"),
                    );
                } else {
                    self.require_cap(CapKind::CryptoRng, &arg_types[0], args[0].span, callee);
                }
                Type::Secret(Box::new(Type::I64))
            }

            // === Constant-Time & Cryptographic Helpers ===
            "ct_eq_i64" | "ct_eq_str" | "ct_eq_hex" => {
                self.expect_arity(callee, args.len(), 2, span);
                Type::Bool
            }
            "sha256_hex" => {
                if self.expect_arity(callee, args.len(), 1, span) {
                    if arg_types[0].contains_secret() {
                        self.diags.push(
                            Diagnostic::error(
                                "S201",
                                format!("secret value `{}` cannot be passed directly to unkeyed `sha256_hex`", arg_types[0]),
                                args[0].span,
                            )
                            .with_hint("use `hmac_sha256_hex(secret_key, message)` for keyed authentication"),
                        );
                    }
                }
                Type::Str
            }
            "hmac_sha256_hex" => {
                self.expect_arity(callee, args.len(), 2, span);
                Type::Str
            }
            "time_unix_secs" | "clock_monotonic_ns" => {
                self.expect_arity(callee, args.len(), 0, span);
                Type::I64
            }
            "ct_select_i64" => {
                self.expect_arity(callee, args.len(), 3, span);
                if arg_types.len() == 3
                    && (arg_types[1].contains_secret() || arg_types[2].contains_secret())
                {
                    Type::Secret(Box::new(Type::I64))
                } else {
                    Type::I64
                }
            }

            other => {
                self.diags.push(Diagnostic::error(
                    "E101",
                    format!("undefined function `{other}`"),
                    span,
                ));
                Type::Unknown
            }
        }
    }

    fn require_cap(&mut self, expected: CapKind, actual: &Type, span: Span, api: &str) {
        self.check_cap_manifest(expected, span);
        if actual != &Type::Cap(expected) {
            self.diags.push(
                Diagnostic::error(
                    "S301",
                    format!("`{api}` requires capability token `{expected}`, found `{actual}`"),
                    span,
                )
                .with_hint(format!(
                    "add a `{expected}` parameter to `{}` and pass it to `{api}`",
                    self.current_fn
                )),
            );
        }
    }

    fn check_sink_arg(&mut self, sink: &str, actual: &Type, span: Span) {
        if actual.contains_secret() {
            self.diags.push(
                Diagnostic::error(
                    "S201",
                    format!("secret value `{actual}` cannot be sent to sensitive sink `{sink}`"),
                    span,
                )
                .with_hint("secrets must never be passed to database, filesystem, or shell sinks"),
            );
        } else if actual.is_untrusted() {
            self.diags.push(
                Diagnostic::error(
                    "S101",
                    format!("tainted input `{actual}` passed to sensitive sink `{sink}` without validation"),
                    span,
                )
                .with_hint("validate input into `Sanitized<str>` using `sanitize_sql`, `sanitize_path`, or `sanitize_shell`"),
            );
        } else if !matches!(actual, Type::Str | Type::Sanitized(_) | Type::Unknown) {
            self.diags.push(Diagnostic::error(
                "E102",
                format!("sink `{sink}` expects `Sanitized<str>` or `str`, found `{actual}`"),
                span,
            ));
        }
    }

    fn expect_arity(&mut self, callee: &str, got: usize, want: usize, span: Span) -> bool {
        if got != want {
            self.diags.push(Diagnostic::error(
                "E103",
                format!("`{callee}` expects {want} argument(s), got {got}"),
                span,
            ));
            false
        } else {
            true
        }
    }

    fn expr_uses_secret(&self, expr: &Expr) -> bool {
        match &expr.kind {
            ExprKind::Ident(name) => self
                .lookup_var(name)
                .is_some_and(|v| v.ty.contains_secret()),
            ExprKind::Unary { expr: e, .. }
            | ExprKind::GcWrap { expr: e }
            | ExprKind::SomeVal(e)
            | ExprKind::OkVal(e)
            | ExprKind::ErrVal(e)
            | ExprKind::Try { expr: e }
            | ExprKind::Borrow { expr: e, .. }
            | ExprKind::Deref { expr: e } => self.expr_uses_secret(e),
            ExprKind::MethodCall { object, args, .. } => {
                self.expr_uses_secret(object) || args.iter().any(|a| self.expr_uses_secret(a))
            }
            ExprKind::Binary { left, right, .. }
            | ExprKind::Range {
                start: left,
                end: right,
                ..
            } => self.expr_uses_secret(left) || self.expr_uses_secret(right),
            ExprKind::Call { args, .. }
            | ExprKind::QualifiedCall { args, .. }
            | ExprKind::EnumCtor { args, .. } => args.iter().any(|a| self.expr_uses_secret(a)),
            ExprKind::Index { object, index } => {
                self.expr_uses_secret(object) || self.expr_uses_secret(index)
            }
            ExprKind::Field { object, .. } => self.expr_uses_secret(object),
            ExprKind::ArrayLit(items) => items.iter().any(|i| self.expr_uses_secret(i)),
            ExprKind::StructLit { fields, .. } => {
                fields.iter().any(|(_, v)| self.expr_uses_secret(v))
            }
            ExprKind::Match { scrutinee, arms } => {
                self.expr_uses_secret(scrutinee) || arms.iter().any(|a| self.expr_uses_secret(&a.expr))
            }
            _ => false,
        }
    }

    fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
    }

    fn pop_scope(&mut self) {
        self.scopes.pop();
    }

    fn insert_var(&mut self, name: String, ty: Type, is_mut: bool) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name, VarInfo { ty, is_mut });
        }
    }

    fn lookup_var(&self, name: &str) -> Option<&VarInfo> {
        for scope in self.scopes.iter().rev() {
            if let Some(info) = scope.get(name) {
                return Some(info);
            }
        }
        None
    }
}

fn infer_generic_subst(
    expected: &Type,
    actual: &Type,
    gnames: &HashSet<&str>,
    subst: &mut HashMap<String, Type>,
) {
    match (expected, actual) {
        (Type::Named(n), act) if gnames.contains(n.as_str()) => {
            subst.entry(n.clone()).or_insert_with(|| act.clone());
        }
        (Type::TypeParam(n), act) if gnames.contains(n.as_str()) => {
            subst.entry(n.clone()).or_insert_with(|| act.clone());
        }
        (Type::Ref(e, _), Type::Ref(a, _))
        | (Type::Option(e), Type::Option(a))
        | (Type::Slice(e), Type::Slice(a))
        | (Type::Array(e, _), Type::Array(a, _))
        | (Type::Secret(e), Type::Secret(a))
        | (Type::Untrusted(e), Type::Untrusted(a))
        | (Type::Sanitized(e), Type::Sanitized(a)) => {
            infer_generic_subst(e, a, gnames, subst);
        }
        (Type::Result(eo, ee), Type::Result(ao, ae)) => {
            infer_generic_subst(eo, ao, gnames, subst);
            infer_generic_subst(ee, ae, gnames, subst);
        }
        _ => {}
    }
}

fn collect_free_vars_stmts(stmts: &[Stmt], bound: &HashSet<&str>, out: &mut Vec<String>) {
    for s in stmts {
        match s {
            Stmt::Let { value, .. } | Stmt::Assign { value, .. } => {
                collect_free_vars_expr(value, bound, out);
            }
            Stmt::Return { value: Some(v), .. } | Stmt::Expr { expr: v, .. } => {
                collect_free_vars_expr(v, bound, out);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                collect_free_vars_expr(cond, bound, out);
                collect_free_vars_stmts(then_body, bound, out);
                if let Some(eb) = else_body {
                    collect_free_vars_stmts(eb, bound, out);
                }
            }
            Stmt::While { cond, body, .. } => {
                collect_free_vars_expr(cond, bound, out);
                collect_free_vars_stmts(body, bound, out);
            }
            Stmt::For { iter, body, .. } => {
                collect_free_vars_expr(iter, bound, out);
                collect_free_vars_stmts(body, bound, out);
            }
            Stmt::Match {
                scrutinee, arms, ..
            } => {
                collect_free_vars_expr(scrutinee, bound, out);
                for a in arms {
                    if let Some(g) = &a.guard {
                        collect_free_vars_expr(g, bound, out);
                    }
                    collect_free_vars_stmts(&a.body, bound, out);
                }
            }
            Stmt::UnsafeBlock { body, .. } | Stmt::Sandbox { body, .. } => {
                collect_free_vars_stmts(body, bound, out);
            }
            Stmt::Return { value: None, .. } | Stmt::Break { .. } | Stmt::Continue { .. } => {}
        }
    }
}

fn collect_free_vars_expr(expr: &Expr, bound: &HashSet<&str>, out: &mut Vec<String>) {
    match &expr.kind {
        ExprKind::Ident(name) => {
            if !bound.contains(name.as_str()) && !out.contains(name) {
                out.push(name.clone());
            }
        }
        ExprKind::Unary { expr: e, .. }
        | ExprKind::Borrow { expr: e, .. }
        | ExprKind::Deref { expr: e }
        | ExprKind::SomeVal(e)
        | ExprKind::OkVal(e)
        | ExprKind::ErrVal(e)
        | ExprKind::Try { expr: e }
        | ExprKind::GcWrap { expr: e }
        | ExprKind::Field { object: e, .. } => collect_free_vars_expr(e, bound, out),
        ExprKind::Binary { left, right, .. }
        | ExprKind::Range {
            start: left,
            end: right,
            ..
        }
        | ExprKind::Index {
            object: left,
            index: right,
        } => {
            collect_free_vars_expr(left, bound, out);
            collect_free_vars_expr(right, bound, out);
        }
        ExprKind::Call { args, .. }
        | ExprKind::QualifiedCall { args, .. }
        | ExprKind::EnumCtor { args, .. }
        | ExprKind::ArrayLit(args) => {
            for a in args {
                collect_free_vars_expr(a, bound, out);
            }
        }
        ExprKind::MethodCall { object, args, .. } => {
            collect_free_vars_expr(object, bound, out);
            for a in args {
                collect_free_vars_expr(a, bound, out);
            }
        }
        ExprKind::StructLit { fields, .. } => {
            for (_, v) in fields {
                collect_free_vars_expr(v, bound, out);
            }
        }
        ExprKind::Match { scrutinee, arms } => {
            collect_free_vars_expr(scrutinee, bound, out);
            for a in arms {
                if let Some(g) = &a.guard {
                    collect_free_vars_expr(g, bound, out);
                }
                collect_free_vars_expr(&a.expr, bound, out);
            }
        }
        ExprKind::Closure { body, .. } => collect_free_vars_stmts(body, bound, out),
        ExprKind::Int(_) | ExprKind::Str(_) | ExprKind::Bool(_) | ExprKind::NoneVal => {}
    }
}
