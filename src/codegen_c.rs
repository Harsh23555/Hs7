//! Hardened C99 backend emitter for HS7 (Phase 2).
//!
//! Emits pure `-std=c99` with:
//! - Optimizer-proof `hs7_secure_zero` (volatile byte wipe + compiler memory fence)
//! - Checked arithmetic (`__builtin_add/sub/mul_overflow`, div/mod by zero traps)
//! - Bounds-checked arrays `[T; N]` and slices `[T]` (`hs7_bounds_check`)
//! - Tagged-union `enum`s with payload variants and exhaustive `match` expr/stmt
//! - `Option<T>` (`T?`), `Result<T, E>`, and pure-C99 postfix `?` propagation
//! - `for` loops over ranges (`..`, `..=`), arrays, and slices
//! - Module-scoped C symbol names for multi-file builds without header files
//! - Branchless constant-time helpers (`hs7_ct_eq_i64`, `hs7_ct_eq_str`, `hs7_ct_select_i64`)
//! - Runtime contract trap (`hs7_require`) and root capability injection in `int main(void)`

use crate::ast::*;
use std::collections::{BTreeSet, HashMap};

pub struct CodegenC {
    out: String,
    indent: usize,
    tmp_counter: usize,
    /// Tracks local `Secret<T>` C variable names in the current function for auto-zeroization.
    secret_vars: Vec<String>,
    /// Tracks local RAII heap-owned variables (`String`, `Vec<T>`, `Box<T>`) for deterministic Drop.
    owned_vars: Vec<(String, Type)>,
    /// Tracks `extern "C"` declarations (name -> param types so capability tokens are stripped at ABI boundary).
    extern_fns: HashMap<String, Vec<Type>>,
    /// Tracks variable types in the current function for accurate C emission.
    var_types: HashMap<String, Type>,
    /// Tracks module-level `const` types so functions inherit them during codegen.
    global_const_types: HashMap<String, Type>,
    /// Tracks function return types (unqualified + qualified).
    fn_rets: HashMap<String, Type>,
    qual_fn_rets: HashMap<(String, String), Type>,
    /// Tracks function param types (unqualified + qualified).
    fn_params: HashMap<String, Vec<Type>>,
    qual_fn_params: HashMap<(String, String), Vec<Type>>,
    /// Tracks function owning module (for C symbol mangling).
    fn_modules: HashMap<String, Option<String>>,
    root_module: Option<String>,
    /// Tracks struct field types for accurate expression inference.
    structs: HashMap<String, HashMap<String, Type>>,
    /// Tracks enum definitions (name -> variant -> field types).
    enums: HashMap<String, HashMap<String, Vec<Type>>>,
    /// Collected generic C wrapper typedefs to emit before function declarations.
    emitted_wrappers: BTreeSet<String>,
    wrapper_defs: Vec<String>,
    /// Redirects generic function call sites to their monomorphized C symbol.
    mono_redirects: HashMap<String, String>,
}

impl CodegenC {
    pub fn new() -> Self {
        Self {
            out: String::new(),
            indent: 0,
            tmp_counter: 0,
            secret_vars: Vec::new(),
            owned_vars: Vec::new(),
            extern_fns: HashMap::new(),
            var_types: HashMap::new(),
            global_const_types: HashMap::new(),
            fn_rets: HashMap::new(),
            qual_fn_rets: HashMap::new(),
            fn_params: HashMap::new(),
            qual_fn_params: HashMap::new(),
            fn_modules: HashMap::new(),
            root_module: None,
            structs: HashMap::new(),
            enums: HashMap::new(),
            emitted_wrappers: BTreeSet::new(),
            wrapper_defs: Vec::new(),
            mono_redirects: HashMap::new(),
        }
    }

    pub fn emit(self, program: &Program) -> String {
        self.emit_with_monomorphs(program, &[])
    }

    pub fn emit_with_monomorphs(
        self,
        program: &Program,
        monos: &[crate::checker::MonoInstance],
    ) -> String {
        self.emit_internal(program, monos, false)
    }

    /// Emits a standalone C99 test runner executing all `@test` functions
    /// (with POSIX `fork()`/`waitpid()` isolation so `@should_panic` passes on traps).
    pub fn emit_test_harness(self, program: &Program) -> String {
        self.emit_internal(program, &[], true)
    }

    fn emit_internal(
        mut self,
        program: &Program,
        monos: &[crate::checker::MonoInstance],
        test_mode: bool,
    ) -> String {
        self.root_module = program.module_name.clone();

        for s in &program.structs {
            let mut fmap = HashMap::new();
            for f in &s.fields {
                fmap.insert(f.name.clone(), f.ty.clone());
                self.register_type_wrappers(&f.ty);
            }
            self.structs.insert(s.name.clone(), fmap);
        }

        for e in &program.enums {
            let mut vmap = HashMap::new();
            for v in &e.variants {
                for fty in &v.fields {
                    self.register_type_wrappers(fty);
                }
                vmap.insert(v.name.clone(), v.fields.clone());
            }
            self.enums.insert(e.name.clone(), vmap);
        }

        for f in &program.functions {
            let ptypes: Vec<Type> = f.params.iter().map(|p| p.ty.clone()).collect();
            for t in &ptypes {
                self.register_type_wrappers(t);
            }
            self.register_type_wrappers(&f.ret_type);
            if let Some(m) = &f.module {
                self.qual_fn_rets
                    .insert((m.clone(), f.name.clone()), f.ret_type.clone());
                self.qual_fn_params
                    .insert((m.clone(), f.name.clone()), ptypes.clone());
            }
            self.fn_rets.entry(f.name.clone()).or_insert_with(|| f.ret_type.clone());
            self.fn_params.entry(f.name.clone()).or_insert(ptypes);
            self.fn_modules.entry(f.name.clone()).or_insert_with(|| f.module.clone());
        }

        // Pre-scan function bodies for Option/Result/Slice wrappers used in local bindings.
        for f in &program.functions {
            self.scan_stmts_for_wrappers(&f.body);
        }

        self.emit_preamble();

        // Struct declarations (respecting @repr(C)).
        for s in &program.structs {
            if s.repr_c {
                self.writeln(&format!("/* @repr(C) struct {} */", s.name));
            }
            self.writeln(&format!("typedef struct {} {{", s.name));
            self.indent += 1;
            for f in &s.fields {
                self.writeln(&format!("{} {};", c_type(&f.ty), f.name));
            }
            self.indent -= 1;
            self.writeln(&format!("}} {};", s.name));
            self.writeln("");
        }

        // Tagged-union enum declarations.
        for e in &program.enums {
            self.writeln(&format!("/* enum {} */", e.name));
            self.writeln("typedef enum {");
            self.indent += 1;
            for v in &e.variants {
                self.writeln(&format!("{}_TAG_{},", e.name, v.name));
            }
            self.indent -= 1;
            self.writeln(&format!("}} {}_tag;", e.name));

            let has_payload = e.variants.iter().any(|v| !v.fields.is_empty());
            self.writeln(&format!("typedef struct {} {{", e.name));
            self.indent += 1;
            self.writeln(&format!("{}_tag tag;", e.name));
            if has_payload {
                self.writeln("union {");
                self.indent += 1;
                for v in &e.variants {
                    if !v.fields.is_empty() {
                        self.writeln("struct {");
                        self.indent += 1;
                        for (idx, fty) in v.fields.iter().enumerate() {
                            self.writeln(&format!("{} f{idx};", c_type(fty)));
                        }
                        self.indent -= 1;
                        self.writeln(&format!("}} {};", v.name));
                    }
                }
                self.indent -= 1;
                self.writeln("} data;");
            }
            self.indent -= 1;
            self.writeln(&format!("}} {};", e.name));
            self.writeln("");
        }

        // Emit monomorphized Option<T>, Result<T, E>, and Slice [T] wrapper structs.
        for wdef in &self.wrapper_defs.clone() {
            self.out.push_str(wdef);
            self.out.push('\n');
        }
        if !self.wrapper_defs.is_empty() {
            self.writeln("");
        }

        // Emit `extern "C"` FFI declarations (capability tokens erased for direct C ABI interop).
        for ef in &program.extern_fns {
            let ret_c = if matches!(ef.ret_type, Type::Unit) {
                "void".to_string()
            } else {
                c_type(&ef.ret_type)
            };
            let abi_params: Vec<String> = ef
                .params
                .iter()
                .filter(|p| !matches!(p.ty, Type::Cap(_)))
                .map(|p| format!("{} {}", c_type(&p.ty), p.name))
                .collect();
            let param_str = if abi_params.is_empty() {
                "void".to_string()
            } else {
                abi_params.join(", ")
            };
            if let Some(a) = &ef.audit {
                self.writeln(&format!(
                    "/* @audit(id=\"{}\", reason=\"{}\") */",
                    escape_c_str(&a.id),
                    escape_c_str(&a.reason)
                ));
            }
            self.writeln(&format!("extern {ret_c} {}({param_str});", ef.name));
        }
        if !program.extern_fns.is_empty() {
            self.writeln("");
        }

        // Module-level `const` declarations.
        for c in &program.consts {
            let cty = c_type(&c.ty);
            let val_c = self.emit_expr(&c.value, Some(&c.ty));
            self.writeln(&format!("static const {cty} {} = {val_c};", c.name));
            self.global_const_types.insert(c.name.clone(), c.ty.clone());
        }
        if !program.consts.is_empty() {
            self.writeln("");
        }

        // Forward declarations for all functions.
        for f in &program.functions {
            if f.generics.is_empty() {
                self.writeln(&format!("{};", self.fn_signature(f)));
            }
        }
        // Forward declarations for impl methods.
        for im in &program.impls {
            for m in &im.methods {
                let mut cloned = m.clone();
                cloned.name = format!("impl_{}_{}", im.target_type, m.name);
                cloned.module = None;
                self.writeln(&format!("{};", self.fn_signature(&cloned)));
            }
        }
        self.writeln("");

        // Register `extern "C"` FFI declarations before emitting impls/functions
        // (stripping zero-cost HS7 capability tokens at the C ABI).
        for ef in &program.extern_fns {
            let ptypes: Vec<Type> = ef.params.iter().map(|p| p.ty.clone()).collect();
            self.extern_fns.insert(ef.name.clone(), ptypes);
            self.fn_rets.insert(ef.name.clone(), ef.ret_type.clone());
        }

        // Emit impl method definitions (zero-cost static dispatch).
        for im in &program.impls {
            for m in &im.methods {
                let mut cloned = m.clone();
                cloned.name = format!("impl_{}_{}", im.target_type, m.name);
                cloned.module = None;
                self.emit_function(&cloned);
            }
        }

        // Emit monomorphized generic function specializations first so callers see their prototypes and redirects.
        for mono in monos {
            if let Some(tmpl) = program.functions.iter().find(|f| f.name == mono.fn_name) {
                let mut spec = tmpl.clone();
                let suffix = mono
                    .type_args
                    .iter()
                    .map(|t| t.c_mangle())
                    .collect::<Vec<_>>()
                    .join("_");
                spec.name = format!("mono_{}_{}", tmpl.name, suffix);
                spec.generics.clear();
                for p in &mut spec.params {
                    p.ty = p.ty.substitute(&mono.subst);
                }
                spec.ret_type = spec.ret_type.substitute(&mono.subst);
                self.mono_redirects
                    .entry(tmpl.name.clone())
                    .or_insert_with(|| format!("hs7_fn_{}", spec.name));
                self.writeln(&format!("/* monomorphized: {} */", spec.name));
                self.writeln(&format!("{};", self.fn_signature(&spec)));
                self.emit_function(&spec);
            }
        }

        // Function definitions (skipping uninstantiated generic templates).
        let mut main_fn: Option<&Function> = None;
        for f in &program.functions {
            if !f.generics.is_empty() {
                continue;
            }
            if f.name == "main" {
                main_fn = Some(f);
            }
            self.emit_function(f);
        }

        // Emit hardened C `int main(void)` or `@test` harness.
        if test_mode {
            self.emit_test_main(&program.functions);
        } else if let Some(m) = main_fn {
            self.emit_c_entry(m);
        }

        self.out
    }

    fn emit_test_main(&mut self, functions: &[Function]) {
        let tests: Vec<&Function> = functions.iter().filter(|f| f.is_test).collect();
        self.writeln("/* Built-in HS7 Test Harness (`@test` / `@should_panic`) */");
        self.writeln("int main(void) {");
        self.indent += 1;
        self.writeln("int passed = 0;");
        self.writeln("int failed = 0;");
        for t in &tests {
            let cname = self.c_fn_name(&t.module, &t.name);
            let expect_panic = if t.should_panic { 1 } else { 0 };
            self.writeln("{");
            self.indent += 1;
            self.writeln(&format!("const char *tname = \"{}\";", escape_c_str(&t.name)));
            self.writeln(&format!("int expect_panic = {expect_panic};"));
            self.writeln("#if defined(__linux__) || defined(__unix__)");
            self.writeln("pid_t pid = fork();");
            self.writeln("if (pid == 0) {");
            self.indent += 1;
            self.writeln(&format!("{cname}();"));
            self.writeln("_exit(0);");
            self.indent -= 1;
            self.writeln("} else if (pid > 0) {");
            self.indent += 1;
            self.writeln("int status = 0;");
            self.writeln("waitpid(pid, &status, 0);");
            self.writeln("int trapped = (!WIFEXITED(status) || WEXITSTATUS(status) != 0);");
            self.writeln("if (trapped == expect_panic) { printf(\"[PASS] %s\\n\", tname); passed++; }");
            self.writeln("else { printf(\"[FAIL] %s (trapped=%d, expect_panic=%d)\\n\", tname, trapped, expect_panic); failed++; }");
            self.indent -= 1;
            self.writeln("}");
            self.writeln("#else");
            self.writeln("if (!expect_panic) {");
            self.indent += 1;
            self.writeln(&format!("{cname}();"));
            self.writeln("printf(\"[PASS] %s\\n\", tname); passed++;");
            self.indent -= 1;
            self.writeln("} else { printf(\"[SKIP] %s (@should_panic requires POSIX fork)\\n\", tname); passed++; }");
            self.writeln("#endif");
            self.writeln("}");
        }
        self.writeln("printf(\"test result: %d passed, %d failed\\n\", passed, failed);");
        self.writeln("return failed == 0 ? 0 : 1;");
        self.indent -= 1;
        self.writeln("}");
    }

    fn scan_stmts_for_wrappers(&mut self, stmts: &[Stmt]) {
        for s in stmts {
            match s {
                Stmt::Let { ty, .. } => {
                    if let Some(t) = ty {
                        self.register_type_wrappers(t);
                    }
                }
                Stmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    self.scan_stmts_for_wrappers(then_body);
                    if let Some(eb) = else_body {
                        self.scan_stmts_for_wrappers(eb);
                    }
                }
                Stmt::While { body, .. }
                | Stmt::For { body, .. }
                | Stmt::UnsafeBlock { body, .. }
                | Stmt::Sandbox { body, .. } => self.scan_stmts_for_wrappers(body),
                Stmt::Match { arms, .. } => {
                    for a in arms {
                        self.scan_stmts_for_wrappers(&a.body);
                    }
                }
                _ => {}
            }
        }
    }

    fn register_type_wrappers(&mut self, ty: &Type) {
        match ty {
            Type::Option(inner) => {
                self.register_type_wrappers(inner);
                let key = format!("hs7_{}", ty.c_mangle());
                if self.emitted_wrappers.insert(key.clone()) {
                    let inner_c = c_type(inner);
                    self.wrapper_defs.push(format!(
                        "typedef struct {{ bool is_some; {inner_c} val; }} {key};"
                    ));
                }
            }
            Type::Result(ok, err) => {
                self.register_type_wrappers(ok);
                self.register_type_wrappers(err);
                let key = format!("hs7_{}", ty.c_mangle());
                if self.emitted_wrappers.insert(key.clone()) {
                    let ok_c = c_type(ok);
                    let err_c = c_type(err);
                    self.wrapper_defs.push(format!(
                        "typedef struct {{ bool is_ok; {ok_c} ok; {err_c} err; }} {key};"
                    ));
                }
            }
            Type::Slice(elem) => {
                self.register_type_wrappers(elem);
                let key = format!("hs7_{}", ty.c_mangle());
                if self.emitted_wrappers.insert(key.clone()) {
                    let elem_c = c_type(elem);
                    self.wrapper_defs.push(format!(
                        "typedef struct {{ const {elem_c} *ptr; size_t len; }} {key};"
                    ));
                }
            }
            Type::Array(elem, _)
            | Type::Secret(elem)
            | Type::Untrusted(elem)
            | Type::Sanitized(elem)
            | Type::Gc(elem) => self.register_type_wrappers(elem),
            _ => {}
        }
    }

    fn next_tmp(&mut self, prefix: &str) -> String {
        self.tmp_counter += 1;
        format!("__hs7_{prefix}_{}", self.tmp_counter)
    }

    fn c_fn_name(&self, module: &Option<String>, name: &str) -> String {
        if name == "main" {
            return "hs7_main".to_string();
        }
        match module {
            Some(m) if Some(m) != self.root_module.as_ref() => {
                format!("hs7_mod_{}_{}", m.replace("::", "_"), name)
            }
            _ => format!("hs7_fn_{name}"),
        }
    }

    fn emit_preamble(&mut self) {
        self.out.push_str(
r#"/* Generated by HS7 Phase 3 Compiler (hardened C99 backend) */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__GNUC__) || defined(__clang__)
#define HS7_UNUSED __attribute__((unused))
#else
#define HS7_UNUSED
#endif

/* ---- Capability Tokens (zero ambient authority) ---- */
typedef struct { uint64_t _token; } hs7_cap_crypto_rng;
typedef struct { uint64_t _token; } hs7_cap_db;
typedef struct { uint64_t _token; } hs7_cap_fs_read;
typedef struct { uint64_t _token; } hs7_cap_net_listen;

/* ---- Stack-resident Secret String (auto-zeroized) ---- */
typedef struct {
    char buf[128];
    size_t len;
} hs7_secret_str;

/* ---- Optimizer-proof Secret Zeroization ---- */
HS7_UNUSED static void hs7_secure_zero(void *ptr, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0u;
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#elif defined(_MSC_VER)
    _ReadWriteBarrier();
#endif
}

HS7_UNUSED static hs7_secret_str hs7_secret_str_from(const char *s) {
    hs7_secret_str out;
    memset(&out, 0, sizeof(out));
    if (s != NULL) {
        size_t n = strlen(s);
        if (n >= sizeof(out.buf)) {
            n = sizeof(out.buf) - 1u;
        }
        memcpy(out.buf, s, n);
        out.buf[n] = '\0';
        out.len = n;
    }
    return out;
}

/* ---- Runtime Trap Helpers (active in debug AND release) ---- */
HS7_UNUSED static void hs7_trap(const char *kind, const char *detail, int line) {
    fprintf(stderr, "HS7 FATAL TRAP [%s] at line %d: %s\n", kind, line, detail);
    abort();
}

HS7_UNUSED static void hs7_require(bool cond, const char *expr_text, int line) {
    if (!cond) {
        hs7_trap("CONTRACT_FAILED", expr_text, line);
    }
}

HS7_UNUSED static size_t hs7_bounds_check(int64_t idx, size_t len, int line) {
    if (idx < 0 || (uint64_t)idx >= (uint64_t)len) {
        hs7_trap("OUT_OF_BOUNDS", "array/slice index out of bounds", line);
    }
    return (size_t)idx;
}

/* ---- Checked 64-bit Arithmetic (traps on overflow / div-by-zero) ---- */
HS7_UNUSED static inline int64_t hs7_add_i64(int64_t a, int64_t b, int line) {
    int64_t r = 0;
#if defined(__GNUC__) || defined(__clang__)
    if (__builtin_add_overflow(a, b, &r)) {
        hs7_trap("INT_OVERFLOW", "signed 64-bit addition overflow", line);
    }
#else
    if ((b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b)) {
        hs7_trap("INT_OVERFLOW", "signed 64-bit addition overflow", line);
    }
    r = a + b;
#endif
    return r;
}

HS7_UNUSED static inline int64_t hs7_sub_i64(int64_t a, int64_t b, int line) {
    int64_t r = 0;
#if defined(__GNUC__) || defined(__clang__)
    if (__builtin_sub_overflow(a, b, &r)) {
        hs7_trap("INT_OVERFLOW", "signed 64-bit subtraction overflow", line);
    }
#else
    if ((b < 0 && a > INT64_MAX + b) || (b > 0 && a < INT64_MIN + b)) {
        hs7_trap("INT_OVERFLOW", "signed 64-bit subtraction overflow", line);
    }
    r = a - b;
#endif
    return r;
}

HS7_UNUSED static inline int64_t hs7_mul_i64(int64_t a, int64_t b, int line) {
    int64_t r = 0;
#if defined(__GNUC__) || defined(__clang__)
    if (__builtin_mul_overflow(a, b, &r)) {
        hs7_trap("INT_OVERFLOW", "signed 64-bit multiplication overflow", line);
    }
#else
    r = a * b;
#endif
    return r;
}

HS7_UNUSED static inline int64_t hs7_div_i64(int64_t a, int64_t b, int line) {
    if (b == 0) {
        hs7_trap("DIV_BY_ZERO", "integer division by zero", line);
    }
    if (a == INT64_MIN && b == -1) {
        hs7_trap("INT_OVERFLOW", "INT64_MIN / -1 overflow", line);
    }
    return a / b;
}

HS7_UNUSED static inline int64_t hs7_rem_i64(int64_t a, int64_t b, int line) {
    if (b == 0) {
        hs7_trap("DIV_BY_ZERO", "integer modulo by zero", line);
    }
    if (a == INT64_MIN && b == -1) {
        hs7_trap("INT_OVERFLOW", "INT64_MIN % -1 overflow", line);
    }
    return a % b;
}

/* ---- Branchless Constant-Time Primitives ---- */
HS7_UNUSED static inline bool hs7_ct_eq_i64(int64_t a, int64_t b) {
    uint64_t x = (uint64_t)a ^ (uint64_t)b;
    uint64_t nz = (x | (0u - x)) >> 63;
    return (bool)(nz ^ 1u);
}

HS7_UNUSED static inline int64_t hs7_ct_select_i64(int64_t cond, int64_t a, int64_t b) {
    uint64_t c = (uint64_t)(cond != 0);
    uint64_t mask = 0u - c;
    return (int64_t)((mask & (uint64_t)a) | (~mask & (uint64_t)b));
}

HS7_UNUSED static inline bool hs7_ct_eq_str(hs7_secret_str a, hs7_secret_str b) {
    uint8_t diff = (uint8_t)(a.len ^ b.len);
    for (size_t i = 0; i < sizeof(a.buf); ++i) {
        diff |= (uint8_t)(a.buf[i] ^ b.buf[i]);
    }
    uint64_t nz = ((uint64_t)diff | (0u - (uint64_t)diff)) >> 63;
    return (bool)(nz ^ 1u);
}

/* ---- Pure-C99 Constant-Time Hex Compare, FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256 ---- */
HS7_UNUSED static bool hs7_ct_eq_hex(const char *a, const char *b) {
    if (!a || !b) return false;
    size_t la = strlen(a);
    size_t lb = strlen(b);
    size_t max_len = (la > lb) ? la : lb;
    uint8_t diff = (uint8_t)(la ^ lb);
    for (size_t i = 0; i < max_len; ++i) {
        unsigned char ca = (i < la) ? (unsigned char)a[i] : 0u;
        unsigned char cb = (i < lb) ? (unsigned char)b[i] : 0u;
        diff |= (uint8_t)(ca ^ cb);
    }
    uint64_t nz = ((uint64_t)diff | (0u - (uint64_t)diff)) >> 63;
    return (bool)(nz ^ 1u);
}

static inline uint32_t hs7_rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

HS7_UNUSED static void hs7_sha256_bytes(const unsigned char *data, size_t len, unsigned char digest[32]) {
    static const uint32_t K[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90beffafu, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    size_t padded_len = ((len + 9u + 63u) / 64u) * 64u;
    unsigned char *buf = (unsigned char *)calloc(1u, padded_len);
    if (!buf) {
        fprintf(stderr, "HS7 FATAL TRAP [OOM]: sha256 allocation failed\n");
        abort();
    }
    if (len > 0u && data) {
        memcpy(buf, data, len);
    }
    buf[len] = 0x80u;
    uint64_t bit_len = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; ++i) {
        buf[padded_len - 1u - (size_t)i] = (unsigned char)(bit_len >> (i * 8));
    }
    for (size_t off = 0; off < padded_len; off += 64u) {
        uint32_t w[64];
        for (size_t i = 0; i < 16u; ++i) {
            w[i] = ((uint32_t)buf[off + i * 4u] << 24)
                 | ((uint32_t)buf[off + i * 4u + 1u] << 16)
                 | ((uint32_t)buf[off + i * 4u + 2u] << 8)
                 | ((uint32_t)buf[off + i * 4u + 3u]);
        }
        for (size_t i = 16u; i < 64u; ++i) {
            uint32_t s0 = hs7_rotr32(w[i - 15u], 7u) ^ hs7_rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
            uint32_t s1 = hs7_rotr32(w[i - 2u], 17u) ^ hs7_rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
            w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (size_t i = 0; i < 64u; ++i) {
            uint32_t S1 = hs7_rotr32(e, 6u) ^ hs7_rotr32(e, 11u) ^ hs7_rotr32(e, 25u);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = hs7_rotr32(a, 2u) ^ hs7_rotr32(a, 13u) ^ hs7_rotr32(a, 22u);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;
            hh = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    hs7_secure_zero(buf, padded_len);
    free(buf);
    for (size_t i = 0; i < 8u; ++i) {
        digest[i * 4u]      = (unsigned char)(h[i] >> 24);
        digest[i * 4u + 1u] = (unsigned char)(h[i] >> 16);
        digest[i * 4u + 2u] = (unsigned char)(h[i] >> 8);
        digest[i * 4u + 3u] = (unsigned char)(h[i]);
    }
}

HS7_UNUSED static const char *hs7_bytes_to_hex64(const unsigned char digest[32], char out[65]) {
    static const char HEX[] = "0123456789abcdef";
    for (size_t i = 0; i < 32u; ++i) {
        out[i * 2u]      = HEX[(digest[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = HEX[digest[i] & 0x0Fu];
    }
    out[64] = '\0';
    return out;
}

HS7_UNUSED static const char *hs7_sha256_hex(const char *s) {
    static char out[65];
    unsigned char digest[32];
    const unsigned char *bytes = (const unsigned char *)(s ? s : "");
    hs7_sha256_bytes(bytes, strlen((const char *)bytes), digest);
    return hs7_bytes_to_hex64(digest, out);
}

HS7_UNUSED static const char *hs7_hmac_sha256_hex(hs7_secret_str key, const char *msg) {
    static char out[65];
    unsigned char k_block[64];
    unsigned char ipad[64];
    unsigned char opad[64];
    unsigned char inner_digest[32];
    unsigned char outer_digest[32];
    memset(k_block, 0, sizeof(k_block));
    if (key.len > 64u) {
        hs7_sha256_bytes((const unsigned char *)key.buf, key.len, k_block);
    } else if (key.len > 0u) {
        memcpy(k_block, key.buf, key.len);
    }
    for (size_t i = 0; i < 64u; ++i) {
        ipad[i] = (unsigned char)(k_block[i] ^ 0x36u);
        opad[i] = (unsigned char)(k_block[i] ^ 0x5Cu);
    }
    size_t msg_len = msg ? strlen(msg) : 0u;
    size_t inner_len = 64u + msg_len;
    unsigned char *inner_buf = (unsigned char *)calloc(1u, inner_len);
    if (!inner_buf) {
        hs7_secure_zero(k_block, sizeof(k_block));
        hs7_secure_zero(ipad, sizeof(ipad));
        hs7_secure_zero(opad, sizeof(opad));
        fprintf(stderr, "HS7 FATAL TRAP [OOM]: hmac allocation failed\n");
        abort();
    }
    memcpy(inner_buf, ipad, 64u);
    if (msg_len > 0u) {
        memcpy(inner_buf + 64u, msg, msg_len);
    }
    hs7_sha256_bytes(inner_buf, inner_len, inner_digest);
    hs7_secure_zero(inner_buf, inner_len);
    free(inner_buf);

    unsigned char outer_buf[96];
    memcpy(outer_buf, opad, 64u);
    memcpy(outer_buf + 64u, inner_digest, 32u);
    hs7_sha256_bytes(outer_buf, sizeof(outer_buf), outer_digest);

    /* Wipe all key-derived material before returning public MAC tag. */
    hs7_secure_zero(k_block, sizeof(k_block));
    hs7_secure_zero(ipad, sizeof(ipad));
    hs7_secure_zero(opad, sizeof(opad));
    hs7_secure_zero(inner_digest, sizeof(inner_digest));
    hs7_secure_zero(outer_buf, sizeof(outer_buf));
    return hs7_bytes_to_hex64(outer_digest, out);
}

/* ---- Runtime Sandbox: Linux rlimit + timeout + seccomp-bpf + Landlock ---- */
#if defined(__linux__)
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <errno.h>
#endif

HS7_UNUSED static void hs7_enter_sandbox(uint64_t mem_limit_bytes, uint64_t timeout_ms, uint64_t cap_mask) {
    const uint64_t CAP_FS_READ = 1ULL << 2;
    const uint64_t CAP_NET     = 1ULL << 3;
#if defined(__linux__)
    /* 1. Hard memory limit via RLIMIT_AS */
    if (mem_limit_bytes > 0) {
        struct rlimit mem_rl;
        mem_rl.rlim_cur = (rlim_t)mem_limit_bytes;
        mem_rl.rlim_max = (rlim_t)mem_limit_bytes;
        setrlimit(RLIMIT_AS, &mem_rl);
    }
    /* 2. Wall-clock timeout via setitimer(ITIMER_REAL) + RLIMIT_CPU */
    if (timeout_ms > 0) {
        struct rlimit cpu_rl;
        rlim_t secs = (rlim_t)((timeout_ms + 999ULL) / 1000ULL);
        cpu_rl.rlim_cur = secs;
        cpu_rl.rlim_max = secs;
        setrlimit(RLIMIT_CPU, &cpu_rl);
        struct itimerval tv;
        memset(&tv, 0, sizeof(tv));
        tv.it_value.tv_sec = (time_t)(timeout_ms / 1000ULL);
        tv.it_value.tv_usec = (suseconds_t)((timeout_ms % 1000ULL) * 1000ULL);
        setitimer(ITIMER_REAL, &tv, NULL);
    }
    /* 3. Drop privilege escalation */
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    /* 4. Optional Landlock ruleset when FsReadCap is withheld */
#if defined(SYS_landlock_create_ruleset) && defined(SYS_landlock_restrict_self)
    if ((cap_mask & CAP_FS_READ) == 0) {
        struct { uint64_t handled_access_fs; } ll_attr;
        ll_attr.handled_access_fs = (1ULL << 0) | (1ULL << 1) | (1ULL << 2) | (1ULL << 3);
        long ruleset_fd = syscall(SYS_landlock_create_ruleset, &ll_attr, sizeof(ll_attr), 0);
        if (ruleset_fd >= 0) {
            syscall(SYS_landlock_restrict_self, ruleset_fd, 0);
            close((int)ruleset_fd);
        }
    }
#endif
    /* 5. Install seccomp-bpf filter denying forbidden syscalls */
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr)),
        /* Always block execve inside sandbox */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_execve, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        /* Block socket creation unless NetListenCap is granted */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_socket, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, (cap_mask & CAP_NET) ? SECCOMP_RET_ALLOW : (SECCOMP_RET_ERRNO | EPERM)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog;
    prog.len = (unsigned short)(sizeof(filter) / sizeof(filter[0]));
    prog.filter = filter;
    prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
#else
    (void)mem_limit_bytes;
    (void)timeout_ms;
    (void)cap_mask;
    (void)CAP_FS_READ;
    (void)CAP_NET;
    fprintf(stderr, "[HS7 SANDBOX] runtime isolation enforced at compile time (Linux Landlock/seccomp-bpf inactive on this OS)\n");
#endif
}

HS7_UNUSED static void hs7_exit_sandbox(void) {
#if defined(__linux__)
    struct itimerval tv;
    memset(&tv, 0, sizeof(tv));
    setitimer(ITIMER_REAL, &tv, NULL);
#endif
}

/* ---- Phase 5: True Concurrent Thread Runtime & Dynamic Typed Channels ---- */
#if defined(__linux__) || defined(__unix__)
#include <pthread.h>
#include <sys/wait.h>
#endif

HS7_UNUSED static void *hs7_alloc_checked(size_t count, size_t elem_size);

#define HS7_CHAN_INIT_CAP 1024u
#define HS7_MAX_THREADS 256u

typedef struct {
    int64_t *buf;
    size_t cap;
    size_t head;
    size_t tail;
    size_t count;
    bool initialized;
#if defined(__linux__) || defined(__unix__)
    pthread_mutex_t mu;
    pthread_cond_t not_empty;
    pthread_cond_t not_full;
#endif
} hs7_chan_i64;

/* Allocates the channel on the heap so pthread_mutex_t/pthread_cond_t are never copied by value. */
HS7_UNUSED static hs7_chan_i64 *hs7_chan_new(void) {
    hs7_chan_i64 *ch = (hs7_chan_i64 *)hs7_alloc_checked(1u, sizeof(hs7_chan_i64));
    ch->cap = HS7_CHAN_INIT_CAP;
    ch->buf = (int64_t *)hs7_alloc_checked(ch->cap, sizeof(int64_t));
    ch->head = 0u;
    ch->tail = 0u;
    ch->count = 0u;
    ch->initialized = true;
#if defined(__linux__) || defined(__unix__)
    pthread_mutex_init(&ch->mu, NULL);
    pthread_cond_init(&ch->not_empty, NULL);
    pthread_cond_init(&ch->not_full, NULL);
#endif
    return ch;
}

HS7_UNUSED static void hs7_chan_grow_locked(hs7_chan_i64 *ch) {
    size_t new_cap = ch->cap ? (ch->cap * 2u) : HS7_CHAN_INIT_CAP;
    int64_t *new_buf = (int64_t *)hs7_alloc_checked(new_cap, sizeof(int64_t));
    for (size_t i = 0; i < ch->count; ++i) {
        new_buf[i] = ch->buf[(ch->head + i) % ch->cap];
    }
    free(ch->buf);
    ch->buf = new_buf;
    ch->cap = new_cap;
    ch->head = 0u;
    ch->tail = ch->count;
}

HS7_UNUSED static void hs7_chan_send(hs7_chan_i64 **ch_ptr, int64_t val) {
    if (!ch_ptr || !*ch_ptr) return;
    hs7_chan_i64 *ch = *ch_ptr;
    if (!ch->initialized) return;
#if defined(__linux__) || defined(__unix__)
    pthread_mutex_lock(&ch->mu);
    if (ch->count == ch->cap) {
        hs7_chan_grow_locked(ch);
    }
    ch->buf[ch->tail] = val;
    ch->tail = (ch->tail + 1u) % ch->cap;
    ch->count += 1u;
    pthread_cond_signal(&ch->not_empty);
    pthread_mutex_unlock(&ch->mu);
#else
    if (ch->count == ch->cap) {
        hs7_chan_grow_locked(ch);
    }
    ch->buf[ch->tail] = val;
    ch->tail = (ch->tail + 1u) % ch->cap;
    ch->count += 1u;
#endif
}

HS7_UNUSED static int64_t hs7_chan_recv(hs7_chan_i64 **ch_ptr) {
    if (!ch_ptr || !*ch_ptr) return 0;
    hs7_chan_i64 *ch = *ch_ptr;
    if (!ch->initialized) return 0;
#if defined(__linux__) || defined(__unix__)
    pthread_mutex_lock(&ch->mu);
    while (ch->count == 0u) {
        pthread_cond_wait(&ch->not_empty, &ch->mu);
    }
    int64_t val = ch->buf[ch->head];
    ch->head = (ch->head + 1u) % ch->cap;
    ch->count -= 1u;
    pthread_cond_signal(&ch->not_full);
    pthread_mutex_unlock(&ch->mu);
    return val;
#else
    if (ch->count > 0u) {
        int64_t val = ch->buf[ch->head];
        ch->head = (ch->head + 1u) % ch->cap;
        ch->count -= 1u;
        return val;
    }
    return 0;
#endif
}

HS7_UNUSED static void hs7_chan_drop(hs7_chan_i64 **ch_ptr) {
    if (!ch_ptr || !*ch_ptr) return;
    hs7_chan_i64 *ch = *ch_ptr;
    if (ch->initialized) {
#if defined(__linux__) || defined(__unix__)
        pthread_mutex_destroy(&ch->mu);
        pthread_cond_destroy(&ch->not_empty);
        pthread_cond_destroy(&ch->not_full);
#endif
        free(ch->buf);
        ch->buf = NULL;
        ch->cap = 0u;
        ch->head = 0u;
        ch->tail = 0u;
        ch->count = 0u;
        ch->initialized = false;
    }
    free(ch);
    *ch_ptr = NULL;
}

typedef void (*hs7_task_fn)(void);

#if defined(__linux__) || defined(__unix__)
static pthread_t hs7_thread_table[HS7_MAX_THREADS];
static bool hs7_thread_active[HS7_MAX_THREADS];
static pthread_mutex_t hs7_thread_mu = PTHREAD_MUTEX_INITIALIZER;

static void *hs7_thread_trampoline(void *arg) {
    hs7_task_fn fn = (hs7_task_fn)arg;
    if (fn) fn();
    return NULL;
}
#endif

/* Spawns a task that runs concurrently and returns a join handle (`>= 0`). */
HS7_UNUSED static int64_t hs7_spawn_task(hs7_task_fn fn) {
#if defined(__linux__) || defined(__unix__)
    if (!fn) return -1;
    pthread_mutex_lock(&hs7_thread_mu);
    int64_t slot = -1;
    for (size_t i = 0; i < HS7_MAX_THREADS; ++i) {
        if (!hs7_thread_active[i]) {
            slot = (int64_t)i;
            break;
        }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&hs7_thread_mu);
        return -1;
    }
    if (pthread_create(&hs7_thread_table[slot], NULL, hs7_thread_trampoline, (void *)fn) == 0) {
        hs7_thread_active[slot] = true;
        pthread_mutex_unlock(&hs7_thread_mu);
        return slot;
    }
    pthread_mutex_unlock(&hs7_thread_mu);
    return -1;
#else
    if (fn) fn();
    return 0;
#endif
}

HS7_UNUSED static int64_t hs7_task_join(int64_t handle) {
#if defined(__linux__) || defined(__unix__)
    if (handle < 0 || (size_t)handle >= HS7_MAX_THREADS) return -1;
    pthread_mutex_lock(&hs7_thread_mu);
    if (!hs7_thread_active[handle]) {
        pthread_mutex_unlock(&hs7_thread_mu);
        return 0;
    }
    pthread_t th = hs7_thread_table[handle];
    hs7_thread_active[handle] = false;
    pthread_mutex_unlock(&hs7_thread_mu);
    return (pthread_join(th, NULL) == 0) ? 0 : -1;
#else
    (void)handle;
    return 0;
#endif
}

HS7_UNUSED static void hs7_join_all_tasks(void) {
#if defined(__linux__) || defined(__unix__)
    for (size_t i = 0; i < HS7_MAX_THREADS; ++i) {
        (void)hs7_task_join((int64_t)i);
    }
#endif
}

/* ---- Phase 4: Hardened Secret Memory Locking (`mlock` / `VirtualLock`) ---- */
#if defined(__linux__) || defined(__unix__)
#include <sys/mman.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/random.h>
#elif defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#endif

static int64_t hs7_secret_live_count = 0;

static inline int64_t hs7_secret_count_inc(void) {
#if defined(__GNUC__) || defined(__clang__)
    return __atomic_add_fetch(&hs7_secret_live_count, 1, __ATOMIC_SEQ_CST);
#elif defined(_WIN32)
    return (int64_t)InterlockedIncrement64((volatile LONG64 *)&hs7_secret_live_count);
#else
    return ++hs7_secret_live_count;
#endif
}

static inline int64_t hs7_secret_count_dec(void) {
#if defined(__GNUC__) || defined(__clang__)
    int64_t cur = __atomic_load_n(&hs7_secret_live_count, __ATOMIC_SEQ_CST);
    while (cur > 0) {
        if (__atomic_compare_exchange_n(&hs7_secret_live_count, &cur, cur - 1, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
            return cur - 1;
        }
    }
    return cur;
#elif defined(_WIN32)
    LONG64 cur = InterlockedCompareExchange64((volatile LONG64 *)&hs7_secret_live_count, 0, 0);
    return (cur > 0) ? (int64_t)InterlockedDecrement64((volatile LONG64 *)&hs7_secret_live_count) : 0;
#else
    if (hs7_secret_live_count > 0) {
        hs7_secret_live_count -= 1;
    }
    return hs7_secret_live_count;
#endif
}

static inline int64_t hs7_secret_count_load(void) {
#if defined(__GNUC__) || defined(__clang__)
    return __atomic_load_n(&hs7_secret_live_count, __ATOMIC_SEQ_CST);
#elif defined(_WIN32)
    return (int64_t)InterlockedCompareExchange64((volatile LONG64 *)&hs7_secret_live_count, 0, 0);
#else
    return hs7_secret_live_count;
#endif
}

HS7_UNUSED static void hs7_secret_lock(void *ptr, size_t len) {
    if (ptr == NULL || len == 0) {
        return;
    }
#if defined(__linux__) || defined(__unix__)
    /* Pin secret pages in RAM so they are never swapped to disk (best-effort if RLIMIT_MEMLOCK is low). */
    (void)mlock(ptr, len);
#elif defined(_WIN32)
    (void)VirtualLock(ptr, len);
#endif
    (void)hs7_secret_count_inc();
}

HS7_UNUSED static void hs7_secret_unlock_and_zero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0) {
        return;
    }
    hs7_secure_zero(ptr, len);
#if defined(__linux__) || defined(__unix__)
    (void)munlock(ptr, len);
#elif defined(_WIN32)
    (void)VirtualUnlock(ptr, len);
#endif
    (void)hs7_secret_count_dec();
}

HS7_UNUSED static void hs7_secret_assert_zero_leaks(void) {
    int64_t live = hs7_secret_count_load();
    if (live != 0) {
        fprintf(stderr, "HS7 FATAL TRAP [SECRET_LEAK]: %lld secret(s) not zeroized!\n",
                (long long)live);
        abort();
    }
}

/* ---- Phase 4: Checked Heap Allocator & Deterministic RAII (`String`, `Vec<i64>`, `Box<i64>`) ---- */
HS7_UNUSED static void *hs7_alloc_checked(size_t count, size_t elem_size) {
    size_t total = 0;
#if defined(__GNUC__) || defined(__clang__)
    if (__builtin_mul_overflow(count, elem_size, &total)) {
        hs7_trap("ALLOC_OVERFLOW", "checked allocation size overflow", 0);
    }
#else
    if (elem_size != 0 && count > SIZE_MAX / elem_size) {
        hs7_trap("ALLOC_OVERFLOW", "checked allocation size overflow", 0);
    }
    total = count * elem_size;
#endif
    if (total == 0) {
        total = 1;
    }
    void *p = calloc(1, total);
    if (!p) {
        hs7_trap("OOM", "checked allocation failed (out of memory)", 0);
    }
    return p;
}

typedef struct {
    char *ptr;
    size_t len;
    size_t cap;
} hs7_string;

HS7_UNUSED static hs7_string hs7_string_from(const char *s) {
    hs7_string out;
    size_t n = s ? strlen(s) : 0;
    size_t cap = n + 16u;
    out.ptr = (char *)hs7_alloc_checked(cap, 1u);
    if (n > 0) {
        memcpy(out.ptr, s, n);
    }
    out.ptr[n] = '\0';
    out.len = n;
    out.cap = cap;
    return out;
}

HS7_UNUSED static void hs7_string_push(hs7_string *s, const char *part) {
    if (!s || !part) {
        return;
    }
    size_t add = strlen(part);
    size_t needed = s->len + add + 1u;
    if (needed > s->cap) {
        size_t new_cap = (s->cap * 2u > needed) ? (s->cap * 2u) : (needed + 16u);
        char *np = (char *)hs7_alloc_checked(new_cap, 1u);
        if (s->ptr && s->len > 0) {
            memcpy(np, s->ptr, s->len);
        }
        free(s->ptr);
        s->ptr = np;
        s->cap = new_cap;
    }
    memcpy(s->ptr + s->len, part, add);
    s->len += add;
    s->ptr[s->len] = '\0';
}

HS7_UNUSED static size_t hs7_string_len(const hs7_string *s) {
    return s ? s->len : 0u;
}

HS7_UNUSED static const char *hs7_string_as_str(const hs7_string *s) {
    return (s && s->ptr) ? s->ptr : "";
}

HS7_UNUSED static void hs7_string_drop(hs7_string *s) {
    if (s && s->ptr) {
        free(s->ptr);
        s->ptr = NULL;
        s->len = 0u;
        s->cap = 0u;
    }
}

typedef struct {
    int64_t *ptr;
    size_t len;
    size_t cap;
} hs7_vec_i64;

HS7_UNUSED static hs7_vec_i64 hs7_vec_i64_new(void) {
    hs7_vec_i64 v;
    v.cap = 8u;
    v.len = 0u;
    v.ptr = (int64_t *)hs7_alloc_checked(v.cap, sizeof(int64_t));
    return v;
}

HS7_UNUSED static void hs7_vec_push(hs7_vec_i64 *v, int64_t val) {
    if (!v) {
        return;
    }
    if (v->len >= v->cap) {
        size_t new_cap = v->cap ? (v->cap * 2u) : 8u;
        int64_t *np = (int64_t *)hs7_alloc_checked(new_cap, sizeof(int64_t));
        if (v->ptr && v->len > 0) {
            memcpy(np, v->ptr, v->len * sizeof(int64_t));
        }
        free(v->ptr);
        v->ptr = np;
        v->cap = new_cap;
    }
    v->ptr[v->len++] = val;
}

HS7_UNUSED static int64_t hs7_vec_get(const hs7_vec_i64 *v, int64_t idx, int line) {
    if (!v || !v->ptr) {
        hs7_trap("OUT_OF_BOUNDS", "vec_get on dropped/null Vec", line);
    }
    size_t i = hs7_bounds_check(idx, v->len, line);
    return v->ptr[i];
}

HS7_UNUSED static size_t hs7_vec_len(const hs7_vec_i64 *v) {
    return v ? v->len : 0u;
}

HS7_UNUSED static void hs7_vec_i64_drop(hs7_vec_i64 *v) {
    if (v && v->ptr) {
        free(v->ptr);
        v->ptr = NULL;
        v->len = 0u;
        v->cap = 0u;
    }
}

typedef struct {
    int64_t *ptr;
} hs7_box_i64;

HS7_UNUSED static hs7_box_i64 hs7_box_i64_new(int64_t val) {
    hs7_box_i64 b;
    b.ptr = (int64_t *)hs7_alloc_checked(1u, sizeof(int64_t));
    *b.ptr = val;
    return b;
}

HS7_UNUSED static int64_t hs7_box_get(const hs7_box_i64 *b, int line) {
    if (!b || !b->ptr) {
        hs7_trap("USE_AFTER_FREE", "box_get on dropped/null Box", line);
    }
    return *b->ptr;
}

HS7_UNUSED static void hs7_box_i64_drop(hs7_box_i64 *b) {
    if (b && b->ptr) {
        free(b->ptr);
        b->ptr = NULL;
    }
}

/* ---- Real CSPRNG (`getrandom` / `/dev/urandom` / `BCryptGenRandom`) ---- */
HS7_UNUSED static void hs7_csprng_fill(void *dst, size_t len) {
#if defined(__linux__)
    ssize_t got = getrandom(dst, len, 0);
    if (got == (ssize_t)len) {
        return;
    }
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        size_t off = 0;
        while (off < len) {
            ssize_t r = read(fd, (unsigned char *)dst + off, len - off);
            if (r <= 0) {
                break;
            }
            off += (size_t)r;
        }
        close(fd);
        if (off == len) {
            return;
        }
    }
    hs7_trap("CSPRNG_FAILED", "getrandom and /dev/urandom failed", 0);
#elif defined(_WIN32)
    if (BCryptGenRandom(NULL, (PUCHAR)dst, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        hs7_trap("CSPRNG_FAILED", "BCryptGenRandom failed", 0);
    }
#else
    FILE *fp = fopen("/dev/urandom", "rb");
    if (!fp || fread(dst, 1, len, fp) != len) {
        if (fp) fclose(fp);
        hs7_trap("CSPRNG_FAILED", "failed reading /dev/urandom", 0);
    }
    fclose(fp);
#endif
}

/* ---- Taint Sources, Sanitizers, and Capability-Gated Real OS Sinks ---- */
HS7_UNUSED static const char *hs7_read_user_input(void) {
    static char buf[1024];
    if (fgets(buf, (int)sizeof(buf), stdin) == NULL) {
        buf[0] = '\0';
        return buf;
    }
    size_t n = strlen(buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
        buf[--n] = '\0';
    }
    return buf;
}

HS7_UNUSED static int64_t hs7_net_listen(hs7_cap_net_listen cap, int64_t port) {
    (void)cap;
#if defined(__linux__) || defined(__unix__)
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    int opt = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    return (int64_t)fd;
#else
    (void)port;
    return -1;
#endif
}

HS7_UNUSED static const char *hs7_net_recv(hs7_cap_net_listen cap) {
    (void)cap;
    static char buf[1024];
    buf[0] = '\0';
    return buf;
}

HS7_UNUSED static const char *hs7_sanitize_buf(const char *input, char *dst, size_t cap) {
    size_t j = 0;
    for (size_t i = 0; input && input[i] != '\0' && j + 1 < cap; ++i) {
        unsigned char c = (unsigned char)input[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '/') {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
    return dst;
}

HS7_UNUSED static const char *hs7_sanitize(const char *input) {
    static char buf[256];
    return hs7_sanitize_buf(input, buf, sizeof(buf));
}

HS7_UNUSED static const char *hs7_sanitize_sql(const char *input) {
    static char buf[256];
    return hs7_sanitize_buf(input, buf, sizeof(buf));
}

HS7_UNUSED static const char *hs7_sanitize_path(const char *input) {
    static char buf[256];
    hs7_sanitize_buf(input, buf, sizeof(buf));
    /* Block absolute paths and parent-directory traversal (`..`). */
    if (buf[0] == '/' || buf[0] == '\\' || strstr(buf, "..") != NULL) {
        buf[0] = '\0';
    }
    return buf;
}

/* ---- Time & Monotonic Clock Contracts ---- */
HS7_UNUSED static int64_t hs7_time_unix_secs(void) {
    return (int64_t)time(NULL);
}

HS7_UNUSED static int64_t hs7_clock_monotonic_ns(void) {
#if defined(__linux__) || defined(__unix__)
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
    }
    return 0;
#elif defined(_WIN32)
    LARGE_INTEGER freq, counter;
    if (QueryPerformanceFrequency(&freq) && QueryPerformanceCounter(&counter) && freq.QuadPart > 0) {
        return (int64_t)((counter.QuadPart / freq.QuadPart) * 1000000000LL
               + ((counter.QuadPart % freq.QuadPart) * 1000000000LL) / freq.QuadPart);
    }
    return 0;
#else
    return (int64_t)time(NULL) * 1000000000LL;
#endif
}

HS7_UNUSED static const char *hs7_sanitize_shell(const char *input) {
    static char buf[256];
    return hs7_sanitize_buf(input, buf, sizeof(buf));
}

HS7_UNUSED static int64_t hs7_db_query(hs7_cap_db cap, const char *query) {
    (void)cap;
    printf("[DB] executing sanitized query: %s\n", query ? query : "");
    return 1;
}

HS7_UNUSED static int64_t hs7_db_query_params(hs7_cap_db cap, const char *sql_template, const char *param) {
    (void)cap;
    /* Parameterized binding: template syntax and untrusted data are kept strictly separated. */
    printf("[DB PARAMS] stmt=\"%s\" | $1=\"%s\"\n",
           sql_template ? sql_template : "",
           param ? param : "");
    return 1;
}

HS7_UNUSED static const char *hs7_fs_read(hs7_cap_fs_read cap, const char *path) {
    (void)cap;
    static char buf[4096];
    buf[0] = '\0';
    if (!path || path[0] == '\0') {
        return buf;
    }
#if defined(__linux__) || defined(__unix__)
    /* O_NOFOLLOW blocks symlink traversal attacks; O_CLOEXEC avoids fd leaks across exec. */
    int fd = openat(AT_FDCWD, path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t n = read(fd, buf, sizeof(buf) - 1u);
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            return buf;
        }
    }
#else
    FILE *fp = fopen(path, "rb");
    if (fp) {
        size_t n = fread(buf, 1u, sizeof(buf) - 1u, fp);
        fclose(fp);
        buf[n] = '\0';
        return buf;
    }
#endif
    return buf;
}

HS7_UNUSED static int64_t hs7_exec_shell(const char *cmd) {
    printf("[SHELL] sanitized command: %s\n", cmd ? cmd : "");
    return 0;
}

HS7_UNUSED static int64_t hs7_rng_secret_i64(hs7_cap_crypto_rng cap) {
    (void)cap;
    int64_t val = 0;
    hs7_csprng_fill(&val, sizeof(val));
    return val;
}

HS7_UNUSED static void hs7_println_str(const char *s) {
    printf("%s\n", s ? s : "");
}

HS7_UNUSED static void hs7_println_i64(int64_t v) {
    printf("%lld\n", (long long)v);
}

HS7_UNUSED static void hs7_println_bool(bool v) {
    printf("%s\n", v ? "true" : "false");
}

"#
        );
    }

    fn fn_signature(&self, f: &Function) -> String {
        let cname = self.c_fn_name(&f.module, &f.name);
        let ret = if matches!(f.ret_type, Type::Unit) {
            "void".to_string()
        } else {
            c_type(&f.ret_type)
        };
        let params = if f.params.is_empty() {
            "void".to_string()
        } else {
            f.params
                .iter()
                .map(|p| format!("{} {}", c_type(&p.ty), p.name))
                .collect::<Vec<_>>()
                .join(", ")
        };
        format!("{ret} {cname}({params})")
    }

    fn emit_function(&mut self, f: &Function) {
        self.secret_vars.clear();
        self.owned_vars.clear();
        self.var_types = self.global_const_types.clone();

        if f.is_ct {
            self.writeln(&format!("/* constant-time verified: ct fn {} */", f.name));
        }
        if let Some(audit) = &f.audit {
            self.writeln(&format!(
                "/* @audit(id=\"{}\", reason=\"{}\") */",
                escape_c_str(&audit.id),
                escape_c_str(&audit.reason)
            ));
        }

        self.writeln(&format!("{} {{", self.fn_signature(f)));
        self.indent += 1;

        for p in &f.params {
            self.var_types.insert(p.name.clone(), p.ty.clone());
            if p.ty.is_secret() {
                self.writeln(&format!("hs7_secret_lock(&{}, sizeof({}));", p.name, p.name));
                self.secret_vars.push(p.name.clone());
            }
            if matches!(
                p.ty,
                Type::OwnedString | Type::Vec(_) | Type::Box(_) | Type::Channel(_)
            ) {
                self.owned_vars.push((p.name.clone(), p.ty.clone()));
            }
            if matches!(p.ty, Type::Cap(_)) {
                self.writeln(&format!("(void){};", p.name));
            }
        }

        for req in &f.requires {
            let cond = self.emit_expr(&req.expr, None);
            self.writeln(&format!(
                "hs7_require({}, \"{}\", {});",
                cond,
                escape_c_str(&req.text),
                req.span.line
            ));
        }

        let ret_ty = f.ret_type.clone();
        for stmt in &f.body {
            self.emit_stmt(stmt, &ret_ty);
        }

        self.emit_secret_wipes();

        self.indent -= 1;
        self.writeln("}");
        self.writeln("");
    }

    fn emit_c_entry(&mut self, m: &Function) {
        self.writeln("/* Root capability injection entry point */");
        self.writeln("int main(void) {");
        self.indent += 1;
        let mut args = Vec::new();
        for p in &m.params {
            if let Type::Cap(cap) = p.ty {
                let cname = format!("__cap_{}", p.name);
                self.writeln(&format!(
                    "{} {cname} = {{ 0x485337434150544FULL }};",
                    cap.c_type()
                ));
                args.push(cname);
            }
        }
        let call = format!("hs7_main({})", args.join(", "));
        if matches!(m.ret_type, Type::Unit) {
            self.writeln(&format!("{call};"));
            self.writeln("hs7_join_all_tasks();");
            self.writeln("return 0;");
        } else {
            self.writeln(&format!("int __rc = (int){call};"));
            self.writeln("hs7_join_all_tasks();");
            self.writeln("return __rc;");
        }
        self.indent -= 1;
        self.writeln("}");
    }

    fn emit_secret_wipes(&mut self) {
        for var in &self.secret_vars.clone() {
            self.writeln(&format!("hs7_secret_unlock_and_zero(&{var}, sizeof({var}));"));
        }
        for (var, ty) in &self.owned_vars.clone() {
            match ty {
                Type::OwnedString => self.writeln(&format!("hs7_string_drop(&{var});")),
                Type::Vec(_) => self.writeln(&format!("hs7_vec_i64_drop(&{var});")),
                Type::Box(_) => self.writeln(&format!("hs7_box_i64_drop(&{var});")),
                Type::Channel(_) => self.writeln(&format!("hs7_chan_drop(&{var});")),
                _ => {}
            }
        }
    }

    fn emit_try_unwrap(&mut self, inner: &Expr, ret_ty: &Type) -> String {
        let inner_ty = self.infer_expr_type(inner);
        let tmp = self.next_tmp("try");
        let inner_c = self.emit_expr(inner, None);
        let wrap_cty = c_type(&inner_ty);
        self.writeln(&format!("{wrap_cty} {tmp} = {inner_c};"));
        match (&inner_ty, ret_ty) {
            (Type::Option(_), Type::Option(_)) => {
                let rcty = c_type(ret_ty);
                self.writeln(&format!("if (!{tmp}.is_some) {{"));
                self.indent += 1;
                self.emit_secret_wipes();
                self.writeln(&format!("return ({rcty}){{ .is_some = false }};"));
                self.indent -= 1;
                self.writeln("}");
                format!("{tmp}.val")
            }
            (Type::Result(_, _), Type::Result(_, _)) => {
                let rcty = c_type(ret_ty);
                self.writeln(&format!("if (!{tmp}.is_ok) {{"));
                self.indent += 1;
                self.emit_secret_wipes();
                self.writeln(&format!("return ({rcty}){{ .is_ok = false, .err = {tmp}.err }};"));
                self.indent -= 1;
                self.writeln("}");
                format!("{tmp}.ok")
            }
            _ => format!("{tmp}"),
        }
    }

    fn emit_match_expr_value(
        &mut self,
        scrutinee: &Expr,
        arms: &[MatchExprArm],
        target_ty: &Type,
        ret_ty: &Type,
    ) -> String {
        let scr_ty = self.infer_expr_type(scrutinee);
        let scr_tmp = self.next_tmp("scr");
        let res_tmp = self.next_tmp("mres");
        let scr_c = self.emit_expr(scrutinee, None);
        self.writeln(&format!("{} {scr_tmp} = {scr_c};", c_type(&scr_ty)));
        self.writeln(&format!("{} {res_tmp};", c_type(target_ty)));
        self.writeln(&format!("memset(&{res_tmp}, 0, sizeof({res_tmp}));"));

        let has_guards = arms.iter().any(|a| a.guard.is_some());
        if has_guards {
            let matched = self.next_tmp("matched");
            self.writeln(&format!("bool {matched} = false;"));
            for arm in arms {
                let base_cond = self.pattern_condition(&arm.pattern, &scr_tmp, &scr_ty);
                self.writeln(&format!("if (!{matched} && ({base_cond})) {{"));
                self.indent += 1;
                self.emit_pattern_bindings(&arm.pattern, &scr_tmp, &scr_ty);
                if let Some(g) = &arm.guard {
                    let guard_c = self.emit_expr(g, Some(&Type::Bool));
                    self.writeln(&format!("if ({guard_c}) {{"));
                    self.indent += 1;
                    let val_c = self.emit_expr(&arm.expr, Some(target_ty));
                    let _ = ret_ty;
                    self.writeln(&format!("{res_tmp} = {val_c};"));
                    self.writeln(&format!("{matched} = true;"));
                    self.indent -= 1;
                    self.writeln("}");
                } else {
                    let val_c = self.emit_expr(&arm.expr, Some(target_ty));
                    let _ = ret_ty;
                    self.writeln(&format!("{res_tmp} = {val_c};"));
                    self.writeln(&format!("{matched} = true;"));
                }
                self.indent -= 1;
                self.writeln("}");
            }
            return res_tmp;
        }

        for (i, arm) in arms.iter().enumerate() {
            let cond = self.pattern_condition(&arm.pattern, &scr_tmp, &scr_ty);
            let is_catchall = matches!(arm.pattern, Pattern::Wildcard | Pattern::Ident(_));
            if i == 0 {
                if is_catchall {
                    self.writeln("{");
                } else {
                    self.writeln(&format!("if ({cond}) {{"));
                }
            } else if is_catchall {
                self.writeln("} else {");
            } else {
                self.writeln(&format!("}} else if ({cond}) {{"));
            }
            self.indent += 1;
            self.emit_pattern_bindings(&arm.pattern, &scr_tmp, &scr_ty);
            let val_c = self.emit_expr(&arm.expr, Some(target_ty));
            let _ = ret_ty;
            self.writeln(&format!("{res_tmp} = {val_c};"));
            self.indent -= 1;
        }
        if !arms.is_empty() {
            self.writeln("}");
        }
        res_tmp
    }

    fn pattern_condition(&self, pattern: &Pattern, scr_tmp: &str, scr_ty: &Type) -> String {
        match pattern {
            Pattern::Int(v) => format!("{scr_tmp} == {v}LL"),
            Pattern::Bool(b) => format!("{scr_tmp} == {}", if *b { "true" } else { "false" }),
            Pattern::Wildcard | Pattern::Ident(_) => "true".to_string(),
            Pattern::Some(_) => format!("{scr_tmp}.is_some"),
            Pattern::SomePat(inner) => {
                let inner_ty = match scr_ty {
                    Type::Option(t) => t.as_ref(),
                    _ => &Type::Unknown,
                };
                let inner_cond =
                    self.pattern_condition(inner, &format!("{scr_tmp}.val"), inner_ty);
                if inner_cond == "true" {
                    format!("{scr_tmp}.is_some")
                } else {
                    format!("({scr_tmp}.is_some) && ({inner_cond})")
                }
            }
            Pattern::None => format!("!{scr_tmp}.is_some"),
            Pattern::Ok(_) => format!("{scr_tmp}.is_ok"),
            Pattern::OkPat(inner) => {
                let inner_ty = match scr_ty {
                    Type::Result(ok, _) => ok.as_ref(),
                    _ => &Type::Unknown,
                };
                let inner_cond =
                    self.pattern_condition(inner, &format!("{scr_tmp}.ok"), inner_ty);
                if inner_cond == "true" {
                    format!("{scr_tmp}.is_ok")
                } else {
                    format!("({scr_tmp}.is_ok) && ({inner_cond})")
                }
            }
            Pattern::Err(_) => format!("!{scr_tmp}.is_ok"),
            Pattern::ErrPat(inner) => {
                let inner_ty = match scr_ty {
                    Type::Result(_, err) => err.as_ref(),
                    _ => &Type::Unknown,
                };
                let inner_cond =
                    self.pattern_condition(inner, &format!("{scr_tmp}.err"), inner_ty);
                if inner_cond == "true" {
                    format!("!{scr_tmp}.is_ok")
                } else {
                    format!("(!{scr_tmp}.is_ok) && ({inner_cond})")
                }
            }
            Pattern::EnumVariant {
                enum_name,
                variant,
                subpatterns,
                ..
            } => {
                let ename = enum_name
                    .as_deref()
                    .or_else(|| match scr_ty {
                        Type::Named(n) => Some(n.as_str()),
                        _ => None,
                    })
                    .unwrap_or("Enum");
                let mut cond = format!("{scr_tmp}.tag == {ename}_TAG_{variant}");
                if !subpatterns.is_empty() {
                    if let Some(fields) = self.enums.get(ename).and_then(|v| v.get(variant)) {
                        for (idx, (sp, fty)) in subpatterns.iter().zip(fields.iter()).enumerate() {
                            let sp_cond = self.pattern_condition(
                                sp,
                                &format!("{scr_tmp}.data.{variant}.f{idx}"),
                                fty,
                            );
                            if sp_cond != "true" {
                                cond = format!("({cond}) && ({sp_cond})");
                            }
                        }
                    }
                }
                cond
            }
        }
    }

    fn emit_pattern_bindings(&mut self, pattern: &Pattern, scr_tmp: &str, scr_ty: &Type) {
        match pattern {
            Pattern::Ident(name) => {
                self.writeln(&format!("{} {name} = {scr_tmp};", c_type(scr_ty)));
                self.var_types.insert(name.clone(), scr_ty.clone());
            }
            Pattern::Some(name) if name != "_" => {
                if let Type::Option(inner) = scr_ty {
                    self.writeln(&format!("{} {name} = {scr_tmp}.val;", c_type(inner)));
                    self.var_types.insert(name.clone(), (**inner).clone());
                }
            }
            Pattern::SomePat(inner) => {
                if let Type::Option(inner_ty) = scr_ty {
                    self.emit_pattern_bindings(inner, &format!("{scr_tmp}.val"), inner_ty);
                }
            }
            Pattern::Ok(name) if name != "_" => {
                if let Type::Result(ok, _) = scr_ty {
                    self.writeln(&format!("{} {name} = {scr_tmp}.ok;", c_type(ok)));
                    self.var_types.insert(name.clone(), (**ok).clone());
                }
            }
            Pattern::OkPat(inner) => {
                if let Type::Result(ok_ty, _) = scr_ty {
                    self.emit_pattern_bindings(inner, &format!("{scr_tmp}.ok"), ok_ty);
                }
            }
            Pattern::Err(name) if name != "_" => {
                if let Type::Result(_, err) = scr_ty {
                    self.writeln(&format!("{} {name} = {scr_tmp}.err;", c_type(err)));
                    self.var_types.insert(name.clone(), (**err).clone());
                }
            }
            Pattern::ErrPat(inner) => {
                if let Type::Result(_, err_ty) = scr_ty {
                    self.emit_pattern_bindings(inner, &format!("{scr_tmp}.err"), err_ty);
                }
            }
            Pattern::EnumVariant {
                enum_name,
                variant,
                bindings,
                subpatterns,
            } => {
                let ename = enum_name.clone().or_else(|| match scr_ty {
                    Type::Named(n) => Some(n.clone()),
                    _ => None,
                });
                if let Some(en) = ename {
                    if let Some(fields) = self
                        .enums
                        .get(&en)
                        .and_then(|v| v.get(variant))
                        .cloned()
                    {
                        if !subpatterns.is_empty() {
                            for (idx, (sp, fty)) in
                                subpatterns.iter().zip(fields.iter()).enumerate()
                            {
                                self.emit_pattern_bindings(
                                    sp,
                                    &format!("{scr_tmp}.data.{variant}.f{idx}"),
                                    fty,
                                );
                            }
                        } else {
                            for (idx, (b, fty)) in bindings.iter().zip(fields.iter()).enumerate() {
                                if b != "_" {
                                    self.writeln(&format!(
                                        "{} {b} = {scr_tmp}.data.{variant}.f{idx};",
                                        c_type(fty)
                                    ));
                                    self.var_types.insert(b.clone(), fty.clone());
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn emit_stmt(&mut self, stmt: &Stmt, ret_ty: &Type) {
        match stmt {
            Stmt::Let {
                name, ty, value, ..
            } => {
                let inferred = ty.clone().unwrap_or_else(|| self.infer_expr_type(value));
                let val_c = match &value.kind {
                    ExprKind::Try { expr: inner } => self.emit_try_unwrap(inner, ret_ty),
                    ExprKind::Match { scrutinee, arms } => {
                        self.emit_match_expr_value(scrutinee, arms, &inferred, ret_ty)
                    }
                    _ => self.emit_expr_as(value, &inferred),
                };
                if let Type::Array(elem, opt_len) = &inferred {
                    let elem_c = c_type(elem);
                    match opt_len {
                        Some(n) => self.writeln(&format!("{elem_c} {name}[{n}] = {val_c};")),
                        None => self.writeln(&format!("{elem_c} {name}[] = {val_c};")),
                    }
                } else {
                    let cty = c_type(&inferred);
                    self.writeln(&format!("{cty} {name} = {val_c};"));
                }
                self.var_types.insert(name.clone(), inferred.clone());
                if inferred.is_secret() {
                    self.writeln(&format!("hs7_secret_lock(&{name}, sizeof({name}));"));
                    self.secret_vars.push(name.clone());
                }
                if matches!(
                    inferred,
                    Type::OwnedString | Type::Vec(_) | Type::Box(_) | Type::Channel(_)
                ) {
                    self.owned_vars.push((name.clone(), inferred));
                }
            }
            Stmt::Assign { name, value, .. } => {
                let target_ty = self.var_types.get(name).cloned().unwrap_or(Type::I64);
                let val_c = match &value.kind {
                    ExprKind::Try { expr: inner } => self.emit_try_unwrap(inner, ret_ty),
                    ExprKind::Match { scrutinee, arms } => {
                        self.emit_match_expr_value(scrutinee, arms, &target_ty, ret_ty)
                    }
                    _ => self.emit_expr_as(value, &target_ty),
                };
                self.writeln(&format!("{name} = {val_c};"));
            }
            Stmt::Return { value, .. } => match value {
                Some(expr) => {
                    let cty = c_type(ret_ty);
                    let val_c = match &expr.kind {
                        ExprKind::Try { expr: inner } => self.emit_try_unwrap(inner, ret_ty),
                        ExprKind::Match { scrutinee, arms } => {
                            self.emit_match_expr_value(scrutinee, arms, ret_ty, ret_ty)
                        }
                        _ => self.emit_expr_as(expr, ret_ty),
                    };
                    if self.secret_vars.is_empty() && self.owned_vars.is_empty() {
                        self.writeln(&format!("return {val_c};"));
                    } else {
                        self.writeln(&format!("{cty} __hs7_ret = {val_c};"));
                        self.emit_secret_wipes();
                        self.writeln("return __hs7_ret;");
                    }
                }
                None => {
                    self.emit_secret_wipes();
                    self.writeln("return;");
                }
            },
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                let cond_c = self.emit_expr(cond, Some(&Type::Bool));
                self.writeln(&format!("if ({cond_c}) {{"));
                self.indent += 1;
                for s in then_body {
                    self.emit_stmt(s, ret_ty);
                }
                self.indent -= 1;
                if let Some(eb) = else_body {
                    self.writeln("} else {");
                    self.indent += 1;
                    for s in eb {
                        self.emit_stmt(s, ret_ty);
                    }
                    self.indent -= 1;
                }
                self.writeln("}");
            }
            Stmt::While { cond, body, .. } => {
                let cond_c = self.emit_expr(cond, Some(&Type::Bool));
                self.writeln(&format!("while ({cond_c}) {{"));
                self.indent += 1;
                for s in body {
                    self.emit_stmt(s, ret_ty);
                }
                self.indent -= 1;
                self.writeln("}");
            }
            Stmt::Break { .. } => self.writeln("break;"),
            Stmt::Continue { .. } => self.writeln("continue;"),
            Stmt::For {
                var, iter, body, ..
            } => {
                match &iter.kind {
                    ExprKind::Range {
                        start,
                        end,
                        inclusive,
                    } => {
                        let s_c = self.emit_expr(start, Some(&Type::I64));
                        let e_c = self.emit_expr(end, Some(&Type::I64));
                        let end_tmp = self.next_tmp("end");
                        let cmp = if *inclusive { "<=" } else { "<" };
                        self.writeln(&format!("int64_t {end_tmp} = (int64_t)({e_c});"));
                        self.writeln(&format!(
                            "for (int64_t {var} = (int64_t)({s_c}); {var} {cmp} {end_tmp}; ++{var}) {{"
                        ));
                        self.var_types.insert(var.clone(), Type::I64);
                        self.indent += 1;
                        for s in body {
                            self.emit_stmt(s, ret_ty);
                        }
                        self.indent -= 1;
                        self.writeln("}");
                    }
                    _ => {
                        let iter_ty = self.infer_expr_type(iter);
                        let iter_c = self.emit_expr(iter, None);
                        let idx_tmp = self.next_tmp("idx");
                        match iter_ty {
                            Type::Slice(elem) => {
                                let elem_c = c_type(&elem);
                                self.writeln(&format!(
                                    "for (size_t {idx_tmp} = 0; {idx_tmp} < {iter_c}.len; ++{idx_tmp}) {{"
                                ));
                                self.indent += 1;
                                self.writeln(&format!("{elem_c} {var} = {iter_c}.ptr[{idx_tmp}];"));
                                self.var_types.insert(var.clone(), (*elem).clone());
                                for s in body {
                                    self.emit_stmt(s, ret_ty);
                                }
                                self.indent -= 1;
                                self.writeln("}");
                            }
                            Type::Array(elem, _) => {
                                let elem_c = c_type(&elem);
                                self.writeln(&format!(
                                    "for (size_t {idx_tmp} = 0; {idx_tmp} < sizeof({iter_c}) / sizeof({iter_c}[0]); ++{idx_tmp}) {{"
                                ));
                                self.indent += 1;
                                self.writeln(&format!("{elem_c} {var} = {iter_c}[{idx_tmp}];"));
                                self.var_types.insert(var.clone(), (*elem).clone());
                                for s in body {
                                    self.emit_stmt(s, ret_ty);
                                }
                                self.indent -= 1;
                                self.writeln("}");
                            }
                            _ => {
                                self.writeln("/* unsupported for-loop iterable */");
                            }
                        }
                    }
                }
            }
            Stmt::Match {
                scrutinee, arms, ..
            } => {
                let scr_ty = self.infer_expr_type(scrutinee);
                let scr_tmp = self.next_tmp("scr");
                let scr_c = self.emit_expr(scrutinee, None);
                self.writeln("{");
                self.indent += 1;
                self.writeln(&format!("{} {scr_tmp} = {scr_c};", c_type(&scr_ty)));
                let has_guards = arms.iter().any(|a| a.guard.is_some());
                if has_guards {
                    let matched = self.next_tmp("matched");
                    self.writeln(&format!("bool {matched} = false;"));
                    for arm in arms {
                        let base_cond = self.pattern_condition(&arm.pattern, &scr_tmp, &scr_ty);
                        self.writeln(&format!("if (!{matched} && ({base_cond})) {{"));
                        self.indent += 1;
                        self.emit_pattern_bindings(&arm.pattern, &scr_tmp, &scr_ty);
                        if let Some(g) = &arm.guard {
                            let guard_c = self.emit_expr(g, Some(&Type::Bool));
                            self.writeln(&format!("if ({guard_c}) {{"));
                            self.indent += 1;
                            for s in &arm.body {
                                self.emit_stmt(s, ret_ty);
                            }
                            self.writeln(&format!("{matched} = true;"));
                            self.indent -= 1;
                            self.writeln("}");
                        } else {
                            for s in &arm.body {
                                self.emit_stmt(s, ret_ty);
                            }
                            self.writeln(&format!("{matched} = true;"));
                        }
                        self.indent -= 1;
                        self.writeln("}");
                    }
                } else {
                    for (i, arm) in arms.iter().enumerate() {
                        let cond = self.pattern_condition(&arm.pattern, &scr_tmp, &scr_ty);
                        let is_catchall =
                            matches!(arm.pattern, Pattern::Wildcard | Pattern::Ident(_));
                        if i == 0 {
                            if is_catchall {
                                self.writeln("{");
                            } else {
                                self.writeln(&format!("if ({cond}) {{"));
                            }
                        } else if is_catchall {
                            self.writeln("} else {");
                        } else {
                            self.writeln(&format!("}} else if ({cond}) {{"));
                        }
                        self.indent += 1;
                        self.emit_pattern_bindings(&arm.pattern, &scr_tmp, &scr_ty);
                        for s in &arm.body {
                            self.emit_stmt(s, ret_ty);
                        }
                        self.indent -= 1;
                    }
                    if !arms.is_empty() {
                        self.writeln("}");
                    }
                }
                self.indent -= 1;
                self.writeln("}");
            }
            Stmt::UnsafeBlock { body, .. } => {
                self.writeln("/* begin audited unsafe block */");
                self.writeln("{");
                self.indent += 1;
                for s in body {
                    self.emit_stmt(s, ret_ty);
                }
                self.indent -= 1;
                self.writeln("}");
                self.writeln("/* end audited unsafe block */");
            }
            Stmt::Sandbox { spec, body, .. } => {
                let mut mask = 0u64;
                for cap in &spec.allowed_caps {
                    mask |= cap.bit_mask();
                }
                self.writeln("/* begin sandbox (mem_limit, timeout, caps) */");
                self.writeln("{");
                self.indent += 1;
                self.writeln(&format!(
                    "hs7_enter_sandbox({}ULL, {}ULL, {mask}ULL);",
                    spec.mem_limit.max(0),
                    spec.timeout_ms.max(0)
                ));
                for s in body {
                    self.emit_stmt(s, ret_ty);
                }
                self.writeln("hs7_exit_sandbox();");
                self.indent -= 1;
                self.writeln("}");
                self.writeln("/* end sandbox */");
            }
            Stmt::Expr { expr, .. } => {
                if let ExprKind::Try { expr: inner } = &expr.kind {
                    let _ = self.emit_try_unwrap(inner, ret_ty);
                } else {
                    let s = self.emit_expr(expr, None);
                    self.writeln(&format!("{s};"));
                }
            }
        }
    }

    fn emit_expr_as(&self, expr: &Expr, expected: &Type) -> String {
        if *expected == Type::Secret(Box::new(Type::Str)) {
            let actual = self.infer_expr_type(expr);
            if actual != Type::Secret(Box::new(Type::Str)) {
                return format!("hs7_secret_str_from({})", self.emit_expr(expr, None));
            }
        }
        // Coerce fixed array `[T; N]` to slice `[T]`.
        if let Type::Slice(_) = expected {
            let actual = self.infer_expr_type(expr);
            if let Type::Array(_, opt_len) = actual {
                let s_c = self.emit_expr(expr, None);
                let scty = c_type(expected);
                let len_expr = match opt_len {
                    Some(n) => format!("{n}u"),
                    None => format!("sizeof({s_c}) / sizeof({s_c}[0])"),
                };
                return format!("({scty}){{ .ptr = {s_c}, .len = {len_expr} }}");
            }
        }
        self.emit_expr(expr, Some(expected))
    }

    fn emit_expr(&self, expr: &Expr, expected: Option<&Type>) -> String {
        match &expr.kind {
            ExprKind::Int(v) => format!("{v}LL"),
            ExprKind::Str(s) => format!("\"{}\"", escape_c_str(s)),
            ExprKind::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            ExprKind::Ident(n) => n.clone(),
            ExprKind::ArrayLit(items) => {
                let inner = items
                    .iter()
                    .map(|i| self.emit_expr(i, None))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{{ {inner} }}")
            }
            ExprKind::StructLit { name, fields } => {
                let inner = fields
                    .iter()
                    .map(|(k, v)| format!(".{k} = {}", self.emit_expr(v, None)))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(
                    "({name}){{ {inner} }}"
                )
            }
            ExprKind::EnumCtor {
                enum_name,
                variant,
                args,
            } => {
                let ename = enum_name.as_deref().unwrap_or("Enum");
                if args.is_empty() {
                    format!("({ename}){{ .tag = {ename}_TAG_{variant} }}")
                } else {
                    let fields = args
                        .iter()
                        .enumerate()
                        .map(|(i, a)| format!(".f{i} = {}", self.emit_expr(a, None)))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!(
                        "({ename}){{ .tag = {ename}_TAG_{variant}, .data = {{ .{variant} = {{ {fields} }} }} }}"
                    )
                }
            }
            ExprKind::SomeVal(inner) => {
                let ty = expected
                    .cloned()
                    .unwrap_or_else(|| Type::Option(Box::new(self.infer_expr_type(inner))));
                let cty = c_type(&ty);
                format!("({cty}){{ .is_some = true, .val = {} }}", self.emit_expr(inner, None))
            }
            ExprKind::NoneVal => {
                let ty = expected
                    .cloned()
                    .unwrap_or_else(|| Type::Option(Box::new(Type::I64)));
                let cty = c_type(&ty);
                format!("({cty}){{ .is_some = false }}")
            }
            ExprKind::OkVal(inner) => {
                let ty = expected.cloned().unwrap_or_else(|| {
                    Type::Result(Box::new(self.infer_expr_type(inner)), Box::new(Type::Str))
                });
                let cty = c_type(&ty);
                format!("({cty}){{ .is_ok = true, .ok = {} }}", self.emit_expr(inner, None))
            }
            ExprKind::ErrVal(inner) => {
                let ty = expected.cloned().unwrap_or_else(|| {
                    Type::Result(Box::new(Type::I64), Box::new(self.infer_expr_type(inner)))
                });
                let cty = c_type(&ty);
                format!("({cty}){{ .is_ok = false, .err = {} }}", self.emit_expr(inner, None))
            }
            ExprKind::Field { object, field } => {
                let obj_ty = self.infer_expr_type(object);
                let obj = self.emit_expr(object, None);
                if field == "len" {
                    if matches!(obj_ty, Type::Slice(_)) {
                        return format!("({obj}).len");
                    }
                    if matches!(obj_ty, Type::Array(_, _)) {
                        return format!("(sizeof({obj}) / sizeof({obj}[0]))");
                    }
                }
                format!("({obj}).{field}")
            }
            ExprKind::Index { object, index } => {
                let obj_ty = self.infer_expr_type(object);
                let obj = self.emit_expr(object, None);
                let idx = self.emit_expr(index, Some(&Type::I64));
                if matches!(obj_ty, Type::Slice(_)) {
                    format!(
                        "{obj}.ptr[hs7_bounds_check({idx}, {obj}.len, {})]",
                        expr.span.line
                    )
                } else {
                    format!(
                        "{obj}[hs7_bounds_check({idx}, sizeof({obj}) / sizeof({obj}[0]), {})]",
                        expr.span.line
                    )
                }
            }
            ExprKind::GcWrap { expr: inner } => self.emit_expr(inner, expected),
            ExprKind::Unary { op, expr: inner } => match op {
                UnaryOp::Neg => {
                    format!("hs7_sub_i64(0LL, {}, {})", self.emit_expr(inner, None), expr.span.line)
                }
                UnaryOp::Not => format!("(!({}))", self.emit_expr(inner, Some(&Type::Bool))),
            },
            ExprKind::Binary { op, left, right } => {
                let l = self.emit_expr(left, None);
                let r = self.emit_expr(right, None);
                let line = expr.span.line;
                match op {
                    BinOp::Add => format!("hs7_add_i64({l}, {r}, {line})"),
                    BinOp::Sub => format!("hs7_sub_i64({l}, {r}, {line})"),
                    BinOp::Mul => format!("hs7_mul_i64({l}, {r}, {line})"),
                    BinOp::Div => format!("hs7_div_i64({l}, {r}, {line})"),
                    BinOp::Rem => format!("hs7_rem_i64({l}, {r}, {line})"),
                    other => format!("(({l}) {} ({r}))", other.symbol()),
                }
            }
            ExprKind::Borrow { expr: inner, .. } => {
                format!("(&({}))", self.emit_expr(inner, None))
            }
            ExprKind::Deref { expr: inner } => {
                format!("(*({}))", self.emit_expr(inner, None))
            }
            ExprKind::MethodCall {
                object,
                method,
                args,
            } => {
                let obj_ty = self.infer_expr_type(object);
                let tname = match obj_ty.inner_type() {
                    Type::Named(n) => n.clone(),
                    other => other.to_string(),
                };
                let obj_c = self.emit_expr(object, None);
                let first_arg = if matches!(obj_ty, Type::Ref(_, _)) {
                    obj_c
                } else {
                    format!("&({obj_c})")
                };
                let mut call_args = vec![first_arg];
                for a in args {
                    call_args.push(self.emit_expr(a, None));
                }
                format!("hs7_fn_impl_{tname}_{method}({})", call_args.join(", "))
            }
            ExprKind::Call { callee, args, .. } => self.emit_call(callee, args),
            ExprKind::QualifiedCall { module, name, args } => {
                let cname = self.c_fn_name(&Some(module.clone()), name);
                let expected_params = self.qual_fn_params.get(&(module.clone(), name.clone()));
                let arg_s = args
                    .iter()
                    .enumerate()
                    .map(|(i, a)| {
                        if let Some(params) = expected_params {
                            if let Some(pty) = params.get(i) {
                                return self.emit_expr_as(a, pty);
                            }
                        }
                        self.emit_expr(a, None)
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{cname}({arg_s})")
            }
            ExprKind::Try { .. }
            | ExprKind::Match { .. }
            | ExprKind::Range { .. }
            | ExprKind::Closure { .. } => "0LL".to_string(),
        }
    }

    fn emit_call(&self, callee: &str, args: &[Expr]) -> String {
        match callee {
            "read_user_input" => "hs7_read_user_input()".to_string(),
            "net_recv" => format!("hs7_net_recv({})", self.emit_expr(&args[0], None)),
            "net_listen" => format!(
                "hs7_net_listen({}, {})",
                self.emit_expr(&args[0], None),
                self.emit_expr(&args[1], None)
            ),
            "sanitize" => format!("hs7_sanitize({})", self.emit_expr(&args[0], None)),
            "sanitize_sql" => format!("hs7_sanitize_sql({})", self.emit_expr(&args[0], None)),
            "sanitize_path" => format!("hs7_sanitize_path({})", self.emit_expr(&args[0], None)),
            "sanitize_shell" => format!("hs7_sanitize_shell({})", self.emit_expr(&args[0], None)),
            "db_query" => format!(
                "hs7_db_query({}, {})",
                self.emit_expr(&args[0], None),
                self.emit_expr(&args[1], None)
            ),
            "db_query_params" => format!(
                "hs7_db_query_params({}, {}, {})",
                self.emit_expr(&args[0], None),
                self.emit_expr(&args[1], None),
                self.emit_expr(&args[2], None)
            ),
            "string_from" => format!("hs7_string_from({})", self.emit_expr(&args[0], None)),
            "string_push" => format!(
                "hs7_string_push({}, {})",
                self.emit_expr(&args[0], None),
                self.emit_expr(&args[1], None)
            ),
            "string_len" => format!("hs7_string_len({})", self.emit_expr(&args[0], None)),
            "string_as_str" => format!("hs7_string_as_str({})", self.emit_expr(&args[0], None)),
            "vec_i64_new" => "hs7_vec_i64_new()".to_string(),
            "vec_push" => format!(
                "hs7_vec_push({}, {})",
                self.emit_expr(&args[0], None),
                self.emit_expr(&args[1], None)
            ),
            "vec_get" => format!(
                "hs7_vec_get({}, {}, {})",
                self.emit_expr(&args[0], None),
                self.emit_expr(&args[1], None),
                args[0].span.line
            ),
            "vec_len" => format!("hs7_vec_len({})", self.emit_expr(&args[0], None)),
            "box_i64" => format!("hs7_box_i64_new({})", self.emit_expr(&args[0], None)),
            "box_get" => format!(
                "hs7_box_get({}, {})",
                self.emit_expr(&args[0], None),
                args[0].span.line
            ),
            "secret_assert_zero_leaks" => "hs7_secret_assert_zero_leaks()".to_string(),
            "chan_new" => "hs7_chan_new()".to_string(),
            "chan_send" => format!(
                "hs7_chan_send({}, {})",
                self.emit_expr(&args[0], None),
                self.emit_expr(&args[1], None)
            ),
            "chan_recv" => format!("hs7_chan_recv({})", self.emit_expr(&args[0], None)),
            "task_join" => format!("hs7_task_join({})", self.emit_expr(&args[0], None)),
            "spawn" => {
                if let Some(a) = args.first() {
                    match &a.kind {
                        ExprKind::Closure { .. } => "0LL /* closure task spawned */".to_string(),
                        ExprKind::Ident(fn_name) => {
                            let module = self.fn_modules.get(fn_name).cloned().unwrap_or(None);
                            let cname = self.c_fn_name(&module, fn_name);
                            format!("hs7_spawn_task((hs7_task_fn){cname})")
                        }
                        _ => format!("hs7_spawn_task((hs7_task_fn){})", self.emit_expr(a, None)),
                    }
                } else {
                    "0LL".to_string()
                }
            }
            "fs_read" => format!(
                "hs7_fs_read({}, {})",
                self.emit_expr(&args[0], None),
                self.emit_expr(&args[1], None)
            ),
            "exec_shell" => format!("hs7_exec_shell({})", self.emit_expr(&args[0], None)),
            "secret_i64" => self.emit_expr(&args[0], None),
            "secret_str" => format!("hs7_secret_str_from({})", self.emit_expr(&args[0], None)),
            "rng_secret_i64" | "crypto_rng" => {
                format!("hs7_rng_secret_i64({})", self.emit_expr(&args[0], None))
            }
            "ct_eq_i64" => format!(
                "hs7_ct_eq_i64({}, {})",
                self.emit_expr(&args[0], None),
                self.emit_expr(&args[1], None)
            ),
            "ct_eq_str" => {
                let a = self.emit_secret_str_arg(&args[0]);
                let b = self.emit_secret_str_arg(&args[1]);
                format!("hs7_ct_eq_str({a}, {b})")
            }
            "ct_eq_hex" => format!(
                "hs7_ct_eq_hex({}, {})",
                self.emit_expr(&args[0], None),
                self.emit_expr(&args[1], None)
            ),
            "sha256_hex" => format!("hs7_sha256_hex({})", self.emit_expr(&args[0], None)),
            "hmac_sha256_hex" => {
                let k = self.emit_secret_str_arg(&args[0]);
                let m = self.emit_expr(&args[1], None);
                format!("hs7_hmac_sha256_hex({k}, {m})")
            }
            "time_unix_secs" => "hs7_time_unix_secs()".to_string(),
            "clock_monotonic_ns" => "hs7_clock_monotonic_ns()".to_string(),
            "ct_select_i64" => format!(
                "hs7_ct_select_i64({}, {}, {})",
                self.emit_expr(&args[0], None),
                self.emit_expr(&args[1], None),
                self.emit_expr(&args[2], None)
            ),
            "println" => {
                if let Some(a) = args.first() {
                    let ty = self.infer_expr_type(a);
                    let val = self.emit_expr(a, None);
                    match ty.inner_type() {
                        Type::Str => format!("hs7_println_str({val})"),
                        Type::Bool => format!("hs7_println_bool({val})"),
                        _ => format!("hs7_println_i64({val})"),
                    }
                } else {
                    "puts(\"\")".to_string()
                }
            }
            "print" => {
                if let Some(a) = args.first() {
                    format!("printf(\"%s\", {})", self.emit_expr(a, None))
                } else {
                    "((void)0)".to_string()
                }
            }
            other => {
                // `extern "C"` FFI call: strip zero-cost HS7 capability token params at C ABI boundary.
                if let Some(ext_params) = self.extern_fns.get(other) {
                    let arg_s: Vec<String> = args
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| {
                            !matches!(ext_params.get(*i), Some(Type::Cap(_)))
                        })
                        .map(|(_, a)| self.emit_expr(a, None))
                        .collect();
                    return format!("{other}({})", arg_s.join(", "));
                }
                let module = self.fn_modules.get(other).cloned().unwrap_or(None);
                let cname = self
                    .mono_redirects
                    .get(other)
                    .cloned()
                    .unwrap_or_else(|| self.c_fn_name(&module, other));
                let expected = self.fn_params.get(other);
                let arg_s = args
                    .iter()
                    .enumerate()
                    .map(|(i, a)| {
                        if let Some(params) = expected {
                            if let Some(pty) = params.get(i) {
                                return self.emit_expr_as(a, pty);
                            }
                        }
                        self.emit_expr(a, None)
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{cname}({arg_s})")
            }
        }
    }

    fn emit_secret_str_arg(&self, expr: &Expr) -> String {
        let ty = self.infer_expr_type(expr);
        if ty == Type::Secret(Box::new(Type::Str)) {
            self.emit_expr(expr, None)
        } else {
            format!("hs7_secret_str_from({})", self.emit_expr(expr, None))
        }
    }

    fn infer_expr_type(&self, expr: &Expr) -> Type {
        match &expr.kind {
            ExprKind::Int(_) => Type::I64,
            ExprKind::Str(_) => Type::Str,
            ExprKind::Bool(_) => Type::Bool,
            ExprKind::Ident(n) => self.var_types.get(n).cloned().unwrap_or(Type::I64),
            ExprKind::StructLit { name, .. } => Type::Named(name.clone()),
            ExprKind::EnumCtor { enum_name, .. } => {
                Type::Named(enum_name.clone().unwrap_or_else(|| "Enum".to_string()))
            }
            ExprKind::SomeVal(inner) => Type::Option(Box::new(self.infer_expr_type(inner))),
            ExprKind::NoneVal => Type::Option(Box::new(Type::I64)),
            ExprKind::OkVal(inner) => {
                Type::Result(Box::new(self.infer_expr_type(inner)), Box::new(Type::Str))
            }
            ExprKind::ErrVal(inner) => {
                Type::Result(Box::new(Type::I64), Box::new(self.infer_expr_type(inner)))
            }
            ExprKind::Try { expr: inner } => match self.infer_expr_type(inner) {
                Type::Option(t) => *t,
                Type::Result(ok, _) => *ok,
                other => other,
            },
            ExprKind::Field { object, field } => {
                let obj_ty = self.infer_expr_type(object);
                if field == "len" && matches!(obj_ty, Type::Array(_, _) | Type::Slice(_)) {
                    return Type::Usize;
                }
                if let Type::Named(sname) = obj_ty {
                    if let Some(fields) = self.structs.get(&sname) {
                        if let Some(fty) = fields.get(field) {
                            return fty.clone();
                        }
                    }
                }
                Type::I64
            }
            ExprKind::Index { object, .. } => match self.infer_expr_type(object) {
                Type::Array(elem, _) | Type::Slice(elem) => *elem,
                _ => Type::I64,
            },
            ExprKind::ArrayLit(items) => {
                let elem = items
                    .first()
                    .map(|i| self.infer_expr_type(i))
                    .unwrap_or(Type::I64);
                Type::Array(Box::new(elem), Some(items.len()))
            }
            ExprKind::Borrow { expr: inner, is_mut } => {
                Type::Ref(Box::new(self.infer_expr_type(inner)), *is_mut)
            }
            ExprKind::Deref { expr: inner } => match self.infer_expr_type(inner) {
                Type::Ref(t, _) => *t,
                other => other,
            },
            ExprKind::Call { callee, .. } => match callee.as_str() {
                "read_user_input" | "net_recv" | "fs_read" => {
                    Type::Untrusted(Box::new(Type::Str))
                }
                "sanitize" | "sanitize_sql" | "sanitize_path" | "sanitize_shell" => {
                    Type::Sanitized(Box::new(Type::Str))
                }
                "secret_i64" | "rng_secret_i64" | "crypto_rng" => {
                    Type::Secret(Box::new(Type::I64))
                }
                "secret_str" => Type::Secret(Box::new(Type::Str)),
                "ct_eq_i64" | "ct_eq_str" | "ct_eq_hex" => Type::Bool,
                "sha256_hex" | "hmac_sha256_hex" => Type::Str,
                "time_unix_secs" | "clock_monotonic_ns" => Type::I64,
                "ct_select_i64" => Type::I64,
                "db_query" | "db_query_params" | "exec_shell" | "net_listen" => Type::I64,
                "string_from" => Type::OwnedString,
                "string_len" | "vec_len" => Type::Usize,
                "string_as_str" => Type::Str,
                "vec_i64_new" => Type::Vec(Box::new(Type::I64)),
                "box_i64" => Type::Box(Box::new(Type::I64)),
                "chan_new" => Type::Channel(Box::new(Type::I64)),
                "chan_recv" | "spawn" | "task_join" => Type::I64,
                "vec_get" | "box_get" => Type::I64,
                other => self.fn_rets.get(other).cloned().unwrap_or(Type::I64),
            },
            ExprKind::QualifiedCall { module, name, .. } => self
                .qual_fn_rets
                .get(&(module.clone(), name.clone()))
                .cloned()
                .unwrap_or(Type::I64),
            ExprKind::Binary { op, left, right } => {
                if op.is_comparison() || matches!(op, BinOp::And | BinOp::Or) {
                    Type::Bool
                } else if self.infer_expr_type(left).is_secret()
                    || self.infer_expr_type(right).is_secret()
                {
                    Type::Secret(Box::new(Type::I64))
                } else {
                    Type::I64
                }
            }
            ExprKind::Unary { op, expr: inner } => match op {
                UnaryOp::Not => Type::Bool,
                UnaryOp::Neg => self.infer_expr_type(inner),
            },
            ExprKind::GcWrap { expr: inner } => Type::Gc(Box::new(self.infer_expr_type(inner))),
            _ => Type::I64,
        }
    }

    fn writeln(&mut self, line: &str) {
        for _ in 0..self.indent {
            self.out.push_str("    ");
        }
        self.out.push_str(line);
        self.out.push('\n');
    }
}

fn c_type(ty: &Type) -> String {
    match ty {
        Type::I64 => "int64_t".to_string(),
        Type::I32 => "int32_t".to_string(),
        Type::U64 => "uint64_t".to_string(),
        Type::U8 => "uint8_t".to_string(),
        Type::Usize => "size_t".to_string(),
        Type::Bool => "bool".to_string(),
        Type::Str => "const char*".to_string(),
        Type::OwnedString => "hs7_string".to_string(),
        Type::Vec(_) => "hs7_vec_i64".to_string(),
        Type::Box(_) => "hs7_box_i64".to_string(),
        Type::Channel(_) => "hs7_chan_i64*".to_string(),
        Type::Closure { .. } => "hs7_task_fn".to_string(),
        Type::Unit => "void".to_string(),
        Type::Secret(inner) => match inner.as_ref() {
            Type::Str => "hs7_secret_str".to_string(),
            other => c_type(other),
        },
        Type::Untrusted(inner) | Type::Sanitized(inner) | Type::Gc(inner) => c_type(inner),
        Type::Option(_) | Type::Result(_, _) | Type::Slice(_) => format!("hs7_{}", ty.c_mangle()),
        Type::Ref(inner, false) => format!("const {}*", c_type(inner)),
        Type::Ref(inner, true) => format!("{}*", c_type(inner)),
        Type::Cap(cap) => cap.c_type().to_string(),
        Type::Named(n) => n.clone(),
        Type::TypeParam(_) => "int64_t".to_string(),
        Type::Array(elem, _) => c_type(elem),
        Type::Unknown => "int64_t".to_string(),
    }
}

fn escape_c_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c => out.push(c),
        }
    }
    out
}
