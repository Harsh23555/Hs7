//! Zero-header multi-file `module` / `import` resolver for HS7 (Phase 2).
//!
//! Resolves `import foo;` and `import net::http;` directly to `.hs7` source
//! files (or manifest dependency paths) without header files, detects circular
//! imports (`E302`) and missing modules (`E301`), and preserves per-module
//! security policies (`@forbid(unsafe)`, `@forbid(gc)`) and visibility metadata.

use crate::ast::*;
use crate::checker::ManifestPolicy;
use crate::diag::{Diagnostic, Span};
use crate::lexer::Lexer;
use crate::parser::Parser;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct ResolvedWorkspace {
    /// Merged program ready for checking and C99 codegen.
    pub program: Program,
    /// Per-module policies keyed by module name (empty string for root if unnamed).
    pub module_policies: HashMap<String, ModulePolicy>,
    /// Root module name.
    pub root_module: String,
    /// Ordered list of all loaded module names (dependencies before root).
    pub load_order: Vec<String>,
    /// Original source text of each loaded module (for incremental `.o` caching).
    pub module_sources: Vec<(String, String)>,
    /// Imports declared by each module (`module_key -> list of ImportDecl`).
    pub module_imports: HashMap<String, Vec<ImportDecl>>,
}

/// Resolves a root source file and all transitive imports from disk.
pub fn resolve_from_file(
    root_path: &Path,
    root_source: &str,
    manifest: Option<&ManifestPolicy>,
) -> Result<ResolvedWorkspace, Vec<Diagnostic>> {
    let base_dir = root_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| Path::new(".").to_path_buf());

    resolve_with_loader(root_source, manifest, |mod_key, path_segs| {
        // 1. Check explicit manifest dependency path first.
        if let Some(m) = manifest {
            if let Some(dep) = m.dependencies.get(mod_key) {
                if let Some(dep_path) = &dep.path {
                    let full = if let Some(mdir) = &m.manifest_dir {
                        Path::new(mdir).join(dep_path)
                    } else {
                        base_dir.join(dep_path)
                    };
                    if full.is_file() {
                        return fs::read_to_string(&full).ok();
                    }
                }
            }
        }
        // 2. Try `<base_dir>/a/b.hs7`
        let mut file_candidate = base_dir.clone();
        for seg in path_segs {
            file_candidate.push(seg);
        }
        file_candidate.set_extension("hs7");
        if file_candidate.is_file() {
            return fs::read_to_string(&file_candidate).ok();
        }
        // 3. Try `<base_dir>/a/b/mod.hs7`
        let mut mod_candidate = base_dir.clone();
        for seg in path_segs {
            mod_candidate.push(seg);
        }
        mod_candidate.push("mod.hs7");
        if mod_candidate.is_file() {
            return fs::read_to_string(&mod_candidate).ok();
        }
        // 4. Built-in `std::*` module resolution (`HS7_STD_PATH`, manifest, cwd, exe-relative, ancestors).
        if path_segs.first().map(String::as_str) == Some("std") && path_segs.len() >= 2 {
            let sub_segs = &path_segs[1..];
            let mut std_roots: Vec<std::path::PathBuf> = Vec::new();
            if let Ok(env_std) = std::env::var("HS7_STD_PATH") {
                if !env_std.trim().is_empty() {
                    std_roots.push(std::path::PathBuf::from(env_std));
                }
            }
            if let Some(m) = manifest {
                if let Some(mdir) = &m.manifest_dir {
                    std_roots.push(Path::new(mdir).join("std"));
                }
            }
            if let Ok(cwd) = std::env::current_dir() {
                std_roots.push(cwd.join("std"));
            }
            if let Ok(exe) = std::env::current_exe() {
                if let Some(exe_dir) = exe.parent() {
                    std_roots.push(exe_dir.join("std"));
                    std_roots.push(exe_dir.join("..").join("std"));
                    std_roots.push(exe_dir.join("..").join("share").join("hs7").join("std"));
                }
            }
            let mut anc = Some(base_dir.as_path());
            while let Some(dir) = anc {
                std_roots.push(dir.join("std"));
                anc = dir.parent();
            }
            for root in std_roots {
                let mut fpath = root.clone();
                for seg in sub_segs {
                    fpath.push(seg);
                }
                fpath.set_extension("hs7");
                if fpath.is_file() {
                    return fs::read_to_string(&fpath).ok();
                }
                let mut mpath = root;
                for seg in sub_segs {
                    mpath.push(seg);
                }
                mpath.push("mod.hs7");
                if mpath.is_file() {
                    return fs::read_to_string(&mpath).ok();
                }
            }
        }
        None
    })
}

/// Resolves a root source and all imports from an in-memory map (ideal for unit tests).
#[cfg(test)]
pub fn resolve_with_map(
    root_source: &str,
    modules: &HashMap<&str, &str>,
    manifest: Option<&ManifestPolicy>,
) -> Result<ResolvedWorkspace, Vec<Diagnostic>> {
    resolve_with_loader(root_source, manifest, |mod_key, _| {
        modules.get(mod_key).map(|s| (*s).to_string())
    })
}

fn resolve_with_loader<F>(
    root_source: &str,
    _manifest: Option<&ManifestPolicy>,
    loader: F,
) -> Result<ResolvedWorkspace, Vec<Diagnostic>>
where
    F: Fn(&str, &[String]) -> Option<String>,
{
    let root_prog = parse_source(root_source)?;
    let root_name = root_prog
        .module_name
        .clone()
        .unwrap_or_else(|| "root".to_string());

    let mut visited = HashSet::new();
    let mut visiting = HashSet::new();
    let mut order: Vec<(String, String, Program)> = Vec::new();
    let mut diags = Vec::new();

    visit_module(
        root_name.clone(),
        root_source.to_string(),
        root_prog,
        &loader,
        &mut visiting,
        &mut visited,
        &mut order,
        &mut diags,
    );

    if !diags.is_empty() {
        return Err(diags);
    }

    let mut merged = Program {
        module_name: Some(root_name.clone()),
        imports: Vec::new(),
        module_attrs: Vec::new(),
        policy: ModulePolicy::default(),
        structs: Vec::new(),
        enums: Vec::new(),
        traits: Vec::new(),
        impls: Vec::new(),
        extern_fns: Vec::new(),
        functions: Vec::new(),
        consts: Vec::new(),
    };
    let mut module_policies = HashMap::new();
    let mut module_imports = HashMap::new();
    let mut module_sources = Vec::new();
    let mut load_order = Vec::new();

    for (mname, msrc, mut prog) in order {
        let is_root = mname == root_name;
        if is_root {
            merged.module_attrs = prog.module_attrs;
            merged.policy = prog.policy.clone();
            merged.imports = prog.imports.clone();
        }
        module_policies.insert(mname.clone(), prog.policy);
        module_imports.insert(mname.clone(), prog.imports);
        module_sources.push((mname.clone(), msrc));
        load_order.push(mname.clone());

        let item_mod = if mname.starts_with("std::") {
            prog.module_name
                .clone()
                .unwrap_or_else(|| mname.rsplit("::").next().unwrap_or(&mname).to_string())
        } else {
            mname.clone()
        };

        for s in &mut prog.structs {
            s.module = Some(item_mod.clone());
        }
        for e in &mut prog.enums {
            e.module = Some(item_mod.clone());
        }
        for t in &mut prog.traits {
            t.module = Some(item_mod.clone());
        }
        for im in &mut prog.impls {
            im.module = Some(item_mod.clone());
            for m in &mut im.methods {
                m.module = Some(item_mod.clone());
            }
        }
        for ef in &mut prog.extern_fns {
            ef.module = Some(item_mod.clone());
        }
        for c in &mut prog.consts {
            c.module = Some(item_mod.clone());
        }
        for f in &mut prog.functions {
            f.module = Some(item_mod.clone());
        }

        merged.consts.extend(prog.consts);
        merged.structs.extend(prog.structs);
        merged.enums.extend(prog.enums);
        merged.traits.extend(prog.traits);
        merged.impls.extend(prog.impls);
        merged.extern_fns.extend(prog.extern_fns);
        merged.functions.extend(prog.functions);
    }

    Ok(ResolvedWorkspace {
        program: merged,
        module_policies,
        root_module: root_name,
        load_order,
        module_sources,
        module_imports,
    })
}

fn visit_module<F>(
    mod_key: String,
    mod_src: String,
    prog: Program,
    loader: &F,
    visiting: &mut HashSet<String>,
    visited: &mut HashSet<String>,
    order: &mut Vec<(String, String, Program)>,
    diags: &mut Vec<Diagnostic>,
) where
    F: Fn(&str, &[String]) -> Option<String>,
{
    if visited.contains(&mod_key) {
        return;
    }
    visiting.insert(mod_key.clone());

    for imp in &prog.imports {
        let dep_key = imp.module_key();
        if visiting.contains(&dep_key) {
            diags.push(
                Diagnostic::error(
                    "E302",
                    format!("circular module import detected involving `{dep_key}`"),
                    imp.span,
                )
                .with_hint("break the import cycle by extracting shared types into a third module"),
            );
            continue;
        }
        if visited.contains(&dep_key) {
            continue;
        }
        match loader(&dep_key, &imp.path) {
            Some(dep_src) => match parse_source(&dep_src) {
                Ok(dep_prog) => {
                    visit_module(dep_key, dep_src, dep_prog, loader, visiting, visited, order, diags);
                }
                Err(mut sub_diags) => {
                    diags.append(&mut sub_diags);
                }
            },
            None => {
                diags.push(
                    Diagnostic::error(
                        "E301",
                        format!("imported module `{dep_key}` not found"),
                        imp.span,
                    )
                    .with_hint(format!(
                        "create `{}.hs7` or `{}/mod.hs7` (or configure `[dependencies]` in hs7.toml)",
                        imp.path.join("/"),
                        imp.path.join("/")
                    )),
                );
            }
        }
    }

    visiting.remove(&mod_key);
    visited.insert(mod_key.clone());
    order.push((mod_key, mod_src, prog));
}

fn parse_source(source: &str) -> Result<Program, Vec<Diagnostic>> {
    let tokens = Lexer::new(source).tokenize()?;
    Parser::new(tokens).parse_program()
}

/// Helper to detect whether a module name in a qualified call matches an import.
#[allow(dead_code)]
pub fn is_imported(imports: &[ImportDecl], mod_name: &str, _span: Span) -> bool {
    imports.iter().any(|i| {
        i.path.last().map(String::as_str) == Some(mod_name) || i.module_key() == mod_name
    })
}
