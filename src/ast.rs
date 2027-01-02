//! AST structures and HS7 security types (Phase 3).

use crate::diag::Span;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CapKind {
    CryptoRng,
    Db,
    FsRead,
    NetListen,
}

impl CapKind {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "CryptoRngCap" => Some(Self::CryptoRng),
            "DbCap" => Some(Self::Db),
            "FsReadCap" => Some(Self::FsRead),
            "NetListenCap" => Some(Self::NetListen),
            _ => None,
        }
    }

    pub fn type_name(self) -> &'static str {
        match self {
            Self::CryptoRng => "CryptoRngCap",
            Self::Db => "DbCap",
            Self::FsRead => "FsReadCap",
            Self::NetListen => "NetListenCap",
        }
    }

    pub fn c_type(self) -> &'static str {
        match self {
            Self::CryptoRng => "hs7_cap_crypto_rng",
            Self::Db => "hs7_cap_db",
            Self::FsRead => "hs7_cap_fs_read",
            Self::NetListen => "hs7_cap_net_listen",
        }
    }

    pub fn bit_mask(self) -> u64 {
        match self {
            Self::CryptoRng => 1u64 << 0,
            Self::Db => 1u64 << 1,
            Self::FsRead => 1u64 << 2,
            Self::NetListen => 1u64 << 3,
        }
    }
}

impl fmt::Display for CapKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.type_name())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Type {
    I64,
    I32,
    U64,
    U8,
    Usize,
    Bool,
    Str,
    OwnedString,
    Vec(Box<Type>),
    Box(Box<Type>),
    Channel(Box<Type>),
    Closure {
        params: Vec<Type>,
        ret: Box<Type>,
    },
    Unit,
    Secret(Box<Type>),
    Untrusted(Box<Type>),
    Sanitized(Box<Type>),
    Gc(Box<Type>),
    Option(Box<Type>),
    Result(Box<Type>, Box<Type>),
    Array(Box<Type>, Option<usize>),
    Slice(Box<Type>),
    /// Borrowed reference `&T` (`is_mut = false`) or `&mut T` (`is_mut = true`).
    Ref(Box<Type>, bool),
    Cap(CapKind),
    Named(String),
    /// Generic type parameter `T`.
    TypeParam(String),
    Unknown,
}

impl Type {
    pub fn is_secret(&self) -> bool {
        matches!(self, Type::Secret(_))
    }

    pub fn is_untrusted(&self) -> bool {
        matches!(self, Type::Untrusted(_))
    }

    pub fn is_sanitized(&self) -> bool {
        matches!(self, Type::Sanitized(_))
    }

    pub fn is_gc(&self) -> bool {
        matches!(self, Type::Gc(_))
    }

    /// Returns `true` if values of this type are trivially copyable rather than moved.
    pub fn is_copy(&self) -> bool {
        match self {
            Type::I64
            | Type::I32
            | Type::U64
            | Type::U8
            | Type::Usize
            | Type::Bool
            | Type::Str
            | Type::Unit
            | Type::Cap(_)
            | Type::Ref(_, false) => true,
            Type::Ref(_, true) => false, // `&mut T` is move-only (exclusive borrow)
            Type::Secret(_) => false,    // secrets are moved and deterministically zeroized
            Type::Named(_) => false,     // structs/enums have move semantics by default
            Type::OwnedString => false,  // RAII heap string (move-only, dropped on exit)
            Type::Vec(_) => false,       // RAII heap vector (move-only, dropped on exit)
            Type::Box(_) => false,       // RAII heap box (move-only, dropped on exit)
            Type::Channel(_) => false,   // RAII typed channel handle
            Type::Closure { .. } => false,
            Type::Array(_, _) => false,
            Type::Slice(_) => true,
            Type::Untrusted(inner) | Type::Sanitized(inner) => inner.is_copy(),
            Type::Option(inner) => inner.is_copy(),
            Type::Result(ok, err) => ok.is_copy() && err.is_copy(),
            Type::Gc(_) => true,
            Type::TypeParam(_) | Type::Unknown => false,
        }
    }

    /// Returns `true` if values of this type are safe to transfer across threads (`Send`).
    pub fn is_send(&self) -> bool {
        match self {
            Type::I64
            | Type::I32
            | Type::U64
            | Type::U8
            | Type::Usize
            | Type::Bool
            | Type::Str
            | Type::OwnedString
            | Type::Unit
            | Type::Cap(_) => true,
            Type::Vec(t) | Type::Box(t) | Type::Option(t) | Type::Array(t, _) | Type::Slice(t) | Type::Channel(t) => t.is_send(),
            Type::Result(ok, err) => ok.is_send() && err.is_send(),
            Type::Untrusted(t) | Type::Sanitized(t) => t.is_send(),
            // Secrets, GC pointers, and arbitrary borrowed references are NOT Send!
            Type::Secret(_) | Type::Gc(_) | Type::Ref(_, _) => false,
            Type::Closure { .. } => true, // checked via captured variables in checker
            Type::Named(_) | Type::TypeParam(_) | Type::Unknown => true,
        }
    }

    /// Returns `true` if references `&T` may be safely shared across threads (`Sync`).
    pub fn is_sync(&self) -> bool {
        match self {
            Type::I64
            | Type::I32
            | Type::U64
            | Type::U8
            | Type::Usize
            | Type::Bool
            | Type::Str
            | Type::OwnedString
            | Type::Unit
            | Type::Cap(_)
            | Type::Channel(_) => true,
            Type::Vec(t) | Type::Box(t) | Type::Option(t) | Type::Array(t, _) | Type::Slice(t) => t.is_sync(),
            Type::Result(ok, err) => ok.is_sync() && err.is_sync(),
            Type::Untrusted(t) | Type::Sanitized(t) => t.is_sync(),
            Type::Ref(t, false) => t.is_sync(),
            Type::Ref(_, true) | Type::Secret(_) | Type::Gc(_) => false,
            Type::Closure { .. } => false,
            Type::Named(_) | Type::TypeParam(_) | Type::Unknown => true,
        }
    }

    pub fn contains_secret(&self) -> bool {
        match self {
            Type::Secret(_) => true,
            Type::Gc(inner)
            | Type::Untrusted(inner)
            | Type::Sanitized(inner)
            | Type::Option(inner)
            | Type::Array(inner, _)
            | Type::Slice(inner)
            | Type::Vec(inner)
            | Type::Box(inner)
            | Type::Ref(inner, _) => inner.contains_secret(),
            Type::Result(ok, err) => ok.contains_secret() || err.contains_secret(),
            _ => false,
        }
    }

    pub fn contains_gc(&self) -> bool {
        match self {
            Type::Gc(_) => true,
            Type::Secret(inner)
            | Type::Untrusted(inner)
            | Type::Sanitized(inner)
            | Type::Option(inner)
            | Type::Array(inner, _)
            | Type::Slice(inner)
            | Type::Vec(inner)
            | Type::Box(inner)
            | Type::Ref(inner, _) => inner.contains_gc(),
            Type::Result(ok, err) => ok.contains_gc() || err.contains_gc(),
            _ => false,
        }
    }

    pub fn inner_type(&self) -> &Type {
        match self {
            Type::Secret(t) | Type::Untrusted(t) | Type::Sanitized(t) | Type::Gc(t) => t,
            Type::Ref(t, _) => t,
            other => other,
        }
    }

    pub fn is_int(&self) -> bool {
        matches!(
            self.inner_type(),
            Type::I64 | Type::I32 | Type::U64 | Type::U8 | Type::Usize
        )
    }

    pub fn is_str(&self) -> bool {
        matches!(self.inner_type(), Type::Str)
    }

    /// Substitute generic type parameters using `subst`.
    pub fn substitute(&self, subst: &std::collections::HashMap<String, Type>) -> Type {
        match self {
            Type::TypeParam(name) => subst.get(name).cloned().unwrap_or_else(|| self.clone()),
            Type::Named(name) => subst.get(name).cloned().unwrap_or_else(|| self.clone()),
            Type::Secret(t) => Type::Secret(Box::new(t.substitute(subst))),
            Type::Untrusted(t) => Type::Untrusted(Box::new(t.substitute(subst))),
            Type::Sanitized(t) => Type::Sanitized(Box::new(t.substitute(subst))),
            Type::Gc(t) => Type::Gc(Box::new(t.substitute(subst))),
            Type::Option(t) => Type::Option(Box::new(t.substitute(subst))),
            Type::Result(o, e) => {
                Type::Result(Box::new(o.substitute(subst)), Box::new(e.substitute(subst)))
            }
            Type::Array(t, n) => Type::Array(Box::new(t.substitute(subst)), *n),
            Type::Slice(t) => Type::Slice(Box::new(t.substitute(subst))),
            Type::Vec(t) => Type::Vec(Box::new(t.substitute(subst))),
            Type::Box(t) => Type::Box(Box::new(t.substitute(subst))),
            Type::Ref(t, m) => Type::Ref(Box::new(t.substitute(subst)), *m),
            other => other.clone(),
        }
    }

    /// Returns a deterministic C-safe identifier fragment for generic wrapper types.
    pub fn c_mangle(&self) -> String {
        match self {
            Type::I64 => "i64".to_string(),
            Type::I32 => "i32".to_string(),
            Type::U64 => "u64".to_string(),
            Type::U8 => "u8".to_string(),
            Type::Usize => "usize".to_string(),
            Type::Bool => "bool".to_string(),
            Type::Str => "str".to_string(),
            Type::OwnedString => "string".to_string(),
            Type::Vec(t) => format!("vec_{}", t.c_mangle()),
            Type::Box(t) => format!("box_{}", t.c_mangle()),
            Type::Channel(t) => format!("chan_{}", t.c_mangle()),
            Type::Closure { .. } => "closure".to_string(),
            Type::Unit => "unit".to_string(),
            Type::Secret(t) => format!("sec_{}", t.c_mangle()),
            Type::Untrusted(t) => format!("unt_{}", t.c_mangle()),
            Type::Sanitized(t) => format!("san_{}", t.c_mangle()),
            Type::Gc(t) => format!("gc_{}", t.c_mangle()),
            Type::Option(t) => format!("opt_{}", t.c_mangle()),
            Type::Result(o, e) => format!("res_{}_{}", o.c_mangle(), e.c_mangle()),
            Type::Array(t, Some(n)) => format!("arr_{n}_{}", t.c_mangle()),
            Type::Array(t, None) | Type::Slice(t) => format!("slice_{}", t.c_mangle()),
            Type::Ref(t, false) => format!("ref_{}", t.c_mangle()),
            Type::Ref(t, true) => format!("mutref_{}", t.c_mangle()),
            Type::Cap(c) => format!("cap_{}", c.type_name().to_lowercase()),
            Type::Named(n) => format!("t_{n}"),
            Type::TypeParam(n) => format!("tp_{n}"),
            Type::Unknown => "i64".to_string(),
        }
    }
}

impl fmt::Display for Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Type::I64 => write!(f, "i64"),
            Type::I32 => write!(f, "i32"),
            Type::U64 => write!(f, "u64"),
            Type::U8 => write!(f, "u8"),
            Type::Usize => write!(f, "usize"),
            Type::Bool => write!(f, "bool"),
            Type::Str => write!(f, "str"),
            Type::OwnedString => write!(f, "String"),
            Type::Vec(t) => write!(f, "Vec<{t}>"),
            Type::Box(t) => write!(f, "Box<{t}>"),
            Type::Channel(t) => write!(f, "Channel<{t}>"),
            Type::Closure { params, ret } => {
                let ps = params
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                write!(f, "fn({ps}) -> {ret}")
            }
            Type::Unit => write!(f, "()"),
            Type::Secret(t) => write!(f, "Secret<{t}>"),
            Type::Untrusted(t) => write!(f, "Untrusted<{t}>"),
            Type::Sanitized(t) => write!(f, "Sanitized<{t}>"),
            Type::Gc(t) => write!(f, "gc<{t}>"),
            Type::Option(t) => write!(f, "Option<{t}>"),
            Type::Result(ok, err) => write!(f, "Result<{ok}, {err}>"),
            Type::Array(t, Some(n)) => write!(f, "[{t}; {n}]"),
            Type::Array(t, None) | Type::Slice(t) => write!(f, "[{t}]"),
            Type::Ref(t, false) => write!(f, "&{t}"),
            Type::Ref(t, true) => write!(f, "&mut {t}"),
            Type::Cap(c) => write!(f, "{c}"),
            Type::Named(n) => write!(f, "{n}"),
            Type::TypeParam(n) => write!(f, "{n}"),
            Type::Unknown => write!(f, "<unknown>"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttrArg {
    Ident(String),
    Named { key: String, value: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    pub name: String,
    pub args: Vec<AttrArg>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditMeta {
    pub id: String,
    pub reason: String,
    pub span: Span,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModulePolicy {
    pub forbid_unsafe: bool,
    pub forbid_gc: bool,
    pub forbid_unsafe_span: Option<Span>,
    pub forbid_gc_span: Option<Span>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportDecl {
    pub path: Vec<String>,
    pub items: Option<Vec<String>>,
    pub span: Span,
}

impl ImportDecl {
    pub fn module_key(&self) -> String {
        self.path.join("::")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenericParam {
    pub name: String,
    pub bounds: Vec<String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct TraitMethodSig {
    pub name: String,
    pub params: Vec<Param>,
    pub ret_type: Type,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct TraitDef {
    pub name: String,
    pub is_pub: bool,
    pub module: Option<String>,
    pub generics: Vec<GenericParam>,
    pub methods: Vec<TraitMethodSig>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct ImplBlock {
    pub trait_name: Option<String>,
    pub target_type: String,
    pub module: Option<String>,
    pub methods: Vec<Function>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct ExternFnDecl {
    pub name: String,
    pub abi: String,
    pub module: Option<String>,
    pub attrs: Vec<Attribute>,
    pub audit: Option<AuditMeta>,
    pub params: Vec<Param>,
    pub ret_type: Type,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct ConstDecl {
    pub name: String,
    pub is_pub: bool,
    pub module: Option<String>,
    pub ty: Type,
    pub value: Expr,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct Program {
    pub module_name: Option<String>,
    pub imports: Vec<ImportDecl>,
    pub module_attrs: Vec<Attribute>,
    pub policy: ModulePolicy,
    pub consts: Vec<ConstDecl>,
    pub structs: Vec<StructDef>,
    pub enums: Vec<EnumDef>,
    pub traits: Vec<TraitDef>,
    pub impls: Vec<ImplBlock>,
    pub extern_fns: Vec<ExternFnDecl>,
    pub functions: Vec<Function>,
}

#[derive(Debug, Clone)]
pub struct StructField {
    pub name: String,
    pub ty: Type,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct StructDef {
    pub name: String,
    pub is_pub: bool,
    pub module: Option<String>,
    pub generics: Vec<GenericParam>,
    pub attrs: Vec<Attribute>,
    pub repr_c: bool,
    pub fields: Vec<StructField>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct EnumVariant {
    pub name: String,
    pub fields: Vec<Type>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct EnumDef {
    pub name: String,
    pub is_pub: bool,
    pub module: Option<String>,
    pub generics: Vec<GenericParam>,
    pub variants: Vec<EnumVariant>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct Param {
    pub name: String,
    pub ty: Type,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct Contract {
    pub expr: Expr,
    pub text: String,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct Function {
    pub name: String,
    pub is_pub: bool,
    pub is_ct: bool,
    pub is_test: bool,
    pub should_panic: bool,
    pub module: Option<String>,
    pub attrs: Vec<Attribute>,
    pub audit: Option<AuditMeta>,
    pub generics: Vec<GenericParam>,
    pub params: Vec<Param>,
    pub ret_type: Type,
    pub requires: Vec<Contract>,
    pub ensures: Vec<Contract>,
    pub body: Vec<Stmt>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct SandboxSpec {
    pub mem_limit: i64,
    pub timeout_ms: i64,
    pub allowed_caps: Vec<CapKind>,
}

#[derive(Debug, Clone)]
pub enum Stmt {
    Let {
        name: String,
        is_mut: bool,
        ty: Option<Type>,
        value: Expr,
        span: Span,
    },
    Assign {
        name: String,
        value: Expr,
        span: Span,
    },
    Return {
        value: Option<Expr>,
        span: Span,
    },
    If {
        cond: Expr,
        then_body: Vec<Stmt>,
        else_body: Option<Vec<Stmt>>,
        span: Span,
    },
    While {
        cond: Expr,
        body: Vec<Stmt>,
        span: Span,
    },
    Break {
        span: Span,
    },
    Continue {
        span: Span,
    },
    For {
        var: String,
        iter: Expr,
        body: Vec<Stmt>,
        span: Span,
    },
    Match {
        scrutinee: Expr,
        arms: Vec<MatchArm>,
        span: Span,
    },
    UnsafeBlock {
        body: Vec<Stmt>,
        span: Span,
    },
    Sandbox {
        spec: SandboxSpec,
        body: Vec<Stmt>,
        span: Span,
    },
    Expr {
        expr: Expr,
        span: Span,
    },
}

#[derive(Debug, Clone)]
pub struct MatchArm {
    pub pattern: Pattern,
    pub guard: Option<Expr>,
    pub body: Vec<Stmt>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct MatchExprArm {
    pub pattern: Pattern,
    pub guard: Option<Expr>,
    pub expr: Expr,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum Pattern {
    Int(i64),
    Bool(bool),
    Wildcard,
    Ident(String),
    EnumVariant {
        enum_name: Option<String>,
        variant: String,
        bindings: Vec<String>,
        subpatterns: Vec<Pattern>,
    },
    Some(String),
    SomePat(Box<Pattern>),
    None,
    Ok(String),
    OkPat(Box<Pattern>),
    Err(String),
    ErrPat(Box<Pattern>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
}

impl BinOp {
    pub fn is_comparison(self) -> bool {
        matches!(
            self,
            Self::Eq | Self::Ne | Self::Lt | Self::Le | Self::Gt | Self::Ge
        )
    }

    pub fn is_div_or_rem(self) -> bool {
        matches!(self, Self::Div | Self::Rem)
    }

    pub fn symbol(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::Rem => "%",
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::And => "&&",
            Self::Or => "||",
            Self::BitAnd => "&",
            Self::BitOr => "|",
            Self::BitXor => "^",
            Self::Shl => "<<",
            Self::Shr => ">>",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Neg,
    Not,
}

#[derive(Debug, Clone)]
pub enum ExprKind {
    Int(i64),
    Str(String),
    Bool(bool),
    Ident(String),
    ArrayLit(Vec<Expr>),
    StructLit {
        name: String,
        fields: Vec<(String, Expr)>,
    },
    EnumCtor {
        enum_name: Option<String>,
        variant: String,
        args: Vec<Expr>,
    },
    SomeVal(Box<Expr>),
    NoneVal,
    OkVal(Box<Expr>),
    ErrVal(Box<Expr>),
    Try {
        expr: Box<Expr>,
    },
    Range {
        start: Box<Expr>,
        end: Box<Expr>,
        inclusive: bool,
    },
    Match {
        scrutinee: Box<Expr>,
        arms: Vec<MatchExprArm>,
    },
    Field {
        object: Box<Expr>,
        field: String,
    },
    MethodCall {
        object: Box<Expr>,
        method: String,
        args: Vec<Expr>,
    },
    Index {
        object: Box<Expr>,
        index: Box<Expr>,
    },
    Borrow {
        expr: Box<Expr>,
        is_mut: bool,
    },
    Deref {
        expr: Box<Expr>,
    },
    Call {
        callee: String,
        type_args: Vec<Type>,
        args: Vec<Expr>,
    },
    QualifiedCall {
        module: String,
        name: String,
        args: Vec<Expr>,
    },
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    GcWrap {
        expr: Box<Expr>,
    },
    Closure {
        params: Vec<Param>,
        ret_type: Type,
        body: Vec<Stmt>,
    },
}

#[derive(Debug, Clone)]
pub struct Expr {
    pub kind: ExprKind,
    pub span: Span,
}

impl Expr {
    pub fn pretty(&self) -> String {
        match &self.kind {
            ExprKind::Int(v) => v.to_string(),
            ExprKind::Str(s) => format!("\"{s}\""),
            ExprKind::Bool(b) => b.to_string(),
            ExprKind::Ident(n) => n.clone(),
            ExprKind::ArrayLit(items) => {
                let s = items.iter().map(Expr::pretty).collect::<Vec<_>>().join(", ");
                format!("[{s}]")
            }
            ExprKind::StructLit { name, fields } => {
                let s = fields
                    .iter()
                    .map(|(k, v)| format!("{k}: {}", v.pretty()))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{name} {{ {s} }}")
            }
            ExprKind::EnumCtor {
                enum_name,
                variant,
                args,
            } => {
                let prefix = enum_name
                    .as_deref()
                    .map(|e| format!("{e}::"))
                    .unwrap_or_default();
                if args.is_empty() {
                    format!("{prefix}{variant}")
                } else {
                    let s = args.iter().map(Expr::pretty).collect::<Vec<_>>().join(", ");
                    format!("{prefix}{variant}({s})")
                }
            }
            ExprKind::SomeVal(e) => format!("Some({})", e.pretty()),
            ExprKind::NoneVal => "None".to_string(),
            ExprKind::OkVal(e) => format!("Ok({})", e.pretty()),
            ExprKind::ErrVal(e) => format!("Err({})", e.pretty()),
            ExprKind::Try { expr } => format!("{}?", expr.pretty()),
            ExprKind::Range {
                start,
                end,
                inclusive,
            } => {
                if *inclusive {
                    format!("{}..={}", start.pretty(), end.pretty())
                } else {
                    format!("{}..{}", start.pretty(), end.pretty())
                }
            }
            ExprKind::Match { scrutinee, arms } => {
                format!("match {} {{ {} arms }}", scrutinee.pretty(), arms.len())
            }
            ExprKind::Field { object, field } => format!("{}.{field}", object.pretty()),
            ExprKind::MethodCall {
                object,
                method,
                args,
            } => {
                let s = args.iter().map(Expr::pretty).collect::<Vec<_>>().join(", ");
                format!("{}.{method}({s})", object.pretty())
            }
            ExprKind::Index { object, index } => {
                format!("{}[{}]", object.pretty(), index.pretty())
            }
            ExprKind::Borrow { expr, is_mut } => {
                if *is_mut {
                    format!("&mut {}", expr.pretty())
                } else {
                    format!("&{}", expr.pretty())
                }
            }
            ExprKind::Deref { expr } => format!("*{}", expr.pretty()),
            ExprKind::Call { callee, args, .. } => {
                let s = args.iter().map(Expr::pretty).collect::<Vec<_>>().join(", ");
                format!("{callee}({s})")
            }
            ExprKind::QualifiedCall { module, name, args } => {
                let s = args.iter().map(Expr::pretty).collect::<Vec<_>>().join(", ");
                format!("{module}::{name}({s})")
            }
            ExprKind::Unary { op, expr } => match op {
                UnaryOp::Neg => format!("-{}", expr.pretty()),
                UnaryOp::Not => format!("!{}", expr.pretty()),
            },
            ExprKind::Binary { op, left, right } => {
                format!("{} {} {}", left.pretty(), op.symbol(), right.pretty())
            }
            ExprKind::GcWrap { expr } => format!("gc({})", expr.pretty()),
            ExprKind::Closure { params, .. } => {
                let ps = params
                    .iter()
                    .map(|p| format!("{}: {}", p.name, p.ty))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("|{ps}| {{ ... }}")
            }
        }
    }
}
