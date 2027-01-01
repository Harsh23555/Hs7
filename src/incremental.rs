//! Hardened incremental per-module `.o` object compilation cache for HS7.
//!
//! Uses FIPS 180-4 SHA-256 from `crate::lockfile::sha256_hex` (replacing FNV-1a)
//! and performs transitive reverse-dependency invalidation so changing an
//! imported module automatically invalidates all downstream dependents.

use crate::ast::ImportDecl;
use crate::lockfile::sha256_hex;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ModuleBuildUnit {
    pub module_name: String,
    pub content_hash: String,
    pub obj_path: PathBuf,
    pub needs_rebuild: bool,
    pub invalidated_by: Option<String>,
}

#[derive(Debug, Clone)]
pub struct IncrementalPlan {
    pub cache_dir: PathBuf,
    pub units: Vec<ModuleBuildUnit>,
}

impl IncrementalPlan {
    pub fn dirty_count(&self) -> usize {
        self.units.iter().filter(|u| u.needs_rebuild).count()
    }

    pub fn cached_count(&self) -> usize {
        self.units.iter().filter(|u| !u.needs_rebuild).count()
    }

    /// Saves updated SHA-256 module hashes to `<cache_dir>/hashes.idx`.
    pub fn save_index(&self) -> Result<(), String> {
        fs::create_dir_all(&self.cache_dir).map_err(|e| {
            format!(
                "failed to create cache dir `{}`: {e}",
                self.cache_dir.display()
            )
        })?;
        let mut lines = Vec::new();
        for u in &self.units {
            lines.push(format!("{}={}", u.module_name, u.content_hash));
        }
        let idx_path = self.cache_dir.join("hashes.idx");
        fs::write(&idx_path, lines.join("\n"))
            .map_err(|e| format!("failed to write cache index `{}`: {e}", idx_path.display()))
    }
}

fn load_index(cache_dir: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let idx_path = cache_dir.join("hashes.idx");
    if let Ok(text) = fs::read_to_string(&idx_path) {
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                let hash = v.trim();
                if hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
                    map.insert(k.trim().to_string(), hash.to_ascii_lowercase());
                }
            }
        }
    }
    map
}

/// Computes which modules need `.o` recompilation using SHA-256 content hashes
/// plus transitive reverse-dependency invalidation over `module_imports`.
pub fn plan_incremental_build(
    module_sources: &[(String, String)],
    module_imports: &HashMap<String, Vec<ImportDecl>>,
    cache_dir: &Path,
) -> IncrementalPlan {
    let prev = load_index(cache_dir);
    let mut units = Vec::with_capacity(module_sources.len());
    let mut directly_dirty: HashSet<String> = HashSet::new();

    // Build reverse dependency graph: `dep -> [modules that import dep]`.
    let mut dependents: HashMap<String, Vec<String>> = HashMap::new();
    for (importer, imps) in module_imports {
        for imp in imps {
            let dep_key = imp.module_key();
            dependents
                .entry(dep_key)
                .or_default()
                .push(importer.clone());
        }
    }

    for (name, src) in module_sources {
        let hash = sha256_hex(src.as_bytes());
        let safe_name = name.replace("::", "_");
        let obj_path = cache_dir.join(format!("{safe_name}.o"));
        let unchanged = prev.get(name).map(String::as_str) == Some(hash.as_str())
            && obj_path.is_file();
        if !unchanged {
            directly_dirty.insert(name.clone());
        }
        units.push(ModuleBuildUnit {
            module_name: name.clone(),
            content_hash: hash,
            obj_path,
            needs_rebuild: !unchanged,
            invalidated_by: None,
        });
    }

    // BFS over reverse dependencies to invalidate every downstream module.
    let mut invalidated_by: HashMap<String, String> = HashMap::new();
    let mut queue: VecDeque<String> = directly_dirty.iter().cloned().collect();
    let mut seen: HashSet<String> = directly_dirty;

    while let Some(changed) = queue.pop_front() {
        if let Some(downstream) = dependents.get(&changed) {
            for dep in downstream {
                if seen.insert(dep.clone()) {
                    invalidated_by.insert(dep.clone(), changed.clone());
                    queue.push_back(dep.clone());
                }
            }
        }
    }

    for u in &mut units {
        if let Some(cause) = invalidated_by.get(&u.module_name) {
            u.needs_rebuild = true;
            u.invalidated_by = Some(cause.clone());
        }
    }

    IncrementalPlan {
        cache_dir: cache_dir.to_path_buf(),
        units,
    }
}
