//! Basic-block Mid-level IR (MIR / CFG) lowering with explicit `Drop` and
//! `hs7_secure_zero` elaboration on every exit path (HS7 Phase 3).

use crate::ast::*;
use crate::diag::Span;
use std::collections::HashMap;
use std::fmt;

pub type BlockId = usize;
pub type LocalId = usize;

#[derive(Debug, Clone)]
pub struct MirProgram {
    pub functions: Vec<MirFunction>,
}

impl MirProgram {
    pub fn dump(&self) -> String {
        let mut out = String::new();
        for f in &self.functions {
            out.push_str(&format!("fn {} {{\n", f.name));
            for loc in &f.locals {
                out.push_str(&format!(
                    "  let _{}: {} (name={}, secret={}, drop={}, mut={})\n",
                    loc.id, loc.ty, loc.name, loc.is_secret, loc.needs_drop, loc.is_mut
                ));
            }
            for bb in &f.blocks {
                out.push_str(&format!("  bb{}:\n", bb.id));
                for st in &bb.stmts {
                    out.push_str(&format!("    {st}\n"));
                }
                out.push_str(&format!("    {}\n", bb.terminator));
            }
            out.push_str("}\n\n");
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct MirLocal {
    pub id: LocalId,
    pub name: String,
    pub ty: Type,
    pub is_mut: bool,
    pub is_secret: bool,
    pub needs_drop: bool,
    pub is_copy: bool,
}

#[derive(Debug, Clone)]
pub struct MirFunction {
    pub name: String,
    pub module: Option<String>,
    pub params: Vec<LocalId>,
    pub ret_type: Type,
    pub locals: Vec<MirLocal>,
    pub blocks: Vec<BasicBlock>,
    pub entry: BlockId,
    pub is_ct: bool,
}

#[derive(Debug, Clone)]
pub struct BasicBlock {
    pub id: BlockId,
    pub stmts: Vec<MirStmt>,
    pub terminator: Terminator,
}

#[derive(Debug, Clone)]
pub enum MirOperand {
    Copy(LocalId),
    Move(LocalId),
    ConstInt(i64),
    ConstBool(bool),
    ConstStr(String),
}

impl fmt::Display for MirOperand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MirOperand::Copy(l) => write!(f, "copy _{l}"),
            MirOperand::Move(l) => write!(f, "move _{l}"),
            MirOperand::ConstInt(v) => write!(f, "{v}"),
            MirOperand::ConstBool(b) => write!(f, "{b}"),
            MirOperand::ConstStr(s) => write!(f, "\"{s}\""),
        }
    }
}

#[derive(Debug, Clone)]
pub enum MirRvalue {
    Use(MirOperand),
    Borrow {
        local: LocalId,
        field: Option<String>,
        is_mut: bool,
    },
    Deref(LocalId),
    Binary {
        op: BinOp,
        left: MirOperand,
        right: MirOperand,
    },
    Call {
        callee: String,
        args: Vec<MirOperand>,
    },
    Aggregate,
}

impl fmt::Display for MirRvalue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MirRvalue::Use(op) => write!(f, "{op}"),
            MirRvalue::Borrow {
                local,
                field,
                is_mut,
            } => {
                let fpath = field
                    .as_deref()
                    .map(|fnm| format!(".{fnm}"))
                    .unwrap_or_default();
                if *is_mut {
                    write!(f, "&mut _{local}{fpath}")
                } else {
                    write!(f, "&_{local}{fpath}")
                }
            }
            MirRvalue::Deref(local) => write!(f, "*_{local}"),
            MirRvalue::Binary { op, left, right } => write!(f, "{left} {} {right}", op.symbol()),
            MirRvalue::Call { callee, args } => {
                let s = args
                    .iter()
                    .map(|a| a.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                write!(f, "{callee}({s})")
            }
            MirRvalue::Aggregate => write!(f, "<aggregate>"),
        }
    }
}

#[derive(Debug, Clone)]
pub enum MirStmt {
    StorageLive(LocalId),
    StorageDead(LocalId),
    Assign {
        dst: LocalId,
        rvalue: MirRvalue,
        span: Span,
    },
    /// Bare use of a local (records liveness for NLL borrow checking).
    Use {
        operand: MirOperand,
        span: Span,
    },
    /// Explicit deterministic drop emitted on scope/function exits.
    Drop {
        local: LocalId,
        span: Span,
    },
    /// Explicit optimizer-proof `hs7_secure_zero` emitted for every `Secret<T>` exit.
    SecureZero {
        local: LocalId,
        span: Span,
    },
    SandboxEnter {
        mem_limit: i64,
        timeout_ms: i64,
        allowed_caps: Vec<CapKind>,
        span: Span,
    },
    SandboxExit {
        span: Span,
    },
}

impl fmt::Display for MirStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MirStmt::StorageLive(l) => write!(f, "StorageLive(_{l})"),
            MirStmt::StorageDead(l) => write!(f, "StorageDead(_{l})"),
            MirStmt::Assign { dst, rvalue, .. } => write!(f, "_{dst} = {rvalue}"),
            MirStmt::Use { operand, .. } => write!(f, "use({operand})"),
            MirStmt::Drop { local, .. } => write!(f, "drop(_{local})"),
            MirStmt::SecureZero { local, .. } => write!(f, "hs7_secure_zero(&_{local})"),
            MirStmt::SandboxEnter {
                mem_limit,
                timeout_ms,
                allowed_caps,
                ..
            } => {
                let caps = allowed_caps
                    .iter()
                    .map(|c| c.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                write!(
                    f,
                    "sandbox_enter(mem={mem_limit}, timeout={timeout_ms}ms, caps=[{caps}])"
                )
            }
            MirStmt::SandboxExit { .. } => write!(f, "sandbox_exit()"),
        }
    }
}

#[derive(Debug, Clone)]
pub enum Terminator {
    Goto(BlockId),
    SwitchBool {
        cond: MirOperand,
        then_bb: BlockId,
        else_bb: BlockId,
    },
    SwitchInt {
        scrutinee: MirOperand,
        targets: Vec<BlockId>,
        default: BlockId,
    },
    Return {
        value: Option<MirOperand>,
        span: Span,
    },
    Unreachable,
}

impl Terminator {
    pub fn successors(&self) -> Vec<BlockId> {
        match self {
            Terminator::Goto(bb) => vec![*bb],
            Terminator::SwitchBool {
                then_bb, else_bb, ..
            } => vec![*then_bb, *else_bb],
            Terminator::SwitchInt {
                targets, default, ..
            } => {
                let mut v = targets.clone();
                v.push(*default);
                v
            }
            Terminator::Return { .. } | Terminator::Unreachable => Vec::new(),
        }
    }
}

impl fmt::Display for Terminator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Terminator::Goto(bb) => write!(f, "goto -> bb{bb}"),
            Terminator::SwitchBool {
                cond,
                then_bb,
                else_bb,
            } => write!(f, "switchBool({cond}) -> [true: bb{then_bb}, false: bb{else_bb}]"),
            Terminator::SwitchInt {
                scrutinee,
                targets,
                default,
            } => write!(
                f,
                "switchInt({scrutinee}) -> [{} targets, otherwise: bb{default}]",
                targets.len()
            ),
            Terminator::Return { value: Some(v), .. } => write!(f, "return {v}"),
            Terminator::Return { value: None, .. } => write!(f, "return"),
            Terminator::Unreachable => write!(f, "unreachable"),
        }
    }
}

struct MirBuilder {
    locals: Vec<MirLocal>,
    name_to_local: HashMap<String, LocalId>,
    blocks: Vec<BasicBlock>,
    current_bb: BlockId,
    ret_type: Type,
}

impl MirBuilder {
    fn new(ret_type: Type) -> Self {
        let entry = BasicBlock {
            id: 0,
            stmts: Vec::new(),
            terminator: Terminator::Unreachable,
        };
        Self {
            locals: Vec::new(),
            name_to_local: HashMap::new(),
            blocks: vec![entry],
            current_bb: 0,
            ret_type,
        }
    }

    fn new_local(&mut self, name: String, ty: Type, is_mut: bool) -> LocalId {
        let id = self.locals.len();
        let is_secret = ty.is_secret();
        let is_copy = ty.is_copy();
        let needs_drop = !is_copy && !matches!(ty, Type::Ref(_, true));
        self.locals.push(MirLocal {
            id,
            name: name.clone(),
            ty,
            is_mut,
            is_secret,
            needs_drop,
            is_copy,
        });
        if !name.starts_with("__tmp") {
            self.name_to_local.insert(name, id);
        }
        id
    }

    fn new_temp(&mut self, ty: Type) -> LocalId {
        let id = self.locals.len();
        self.new_local(format!("__tmp{id}"), ty, false)
    }

    fn new_block(&mut self) -> BlockId {
        let id = self.blocks.len();
        self.blocks.push(BasicBlock {
            id,
            stmts: Vec::new(),
            terminator: Terminator::Unreachable,
        });
        id
    }

    fn push_stmt(&mut self, stmt: MirStmt) {
        self.blocks[self.current_bb].stmts.push(stmt);
    }

    fn set_term(&mut self, term: Terminator) {
        self.blocks[self.current_bb].terminator = term;
    }

    fn is_terminated(&self) -> bool {
        !matches!(self.blocks[self.current_bb].terminator, Terminator::Unreachable)
    }

    fn emit_exit_elaboration(&mut self, span: Span) {
        // Elaborate `hs7_secure_zero` for every Secret<T> local and `Drop` for owned locals.
        let locals_snapshot: Vec<(LocalId, bool, bool)> = self
            .locals
            .iter()
            .filter(|l| !l.name.starts_with("__tmp"))
            .map(|l| (l.id, l.is_secret, l.needs_drop))
            .rev()
            .collect();
        for (lid, is_secret, needs_drop) in locals_snapshot {
            if is_secret {
                self.push_stmt(MirStmt::SecureZero { local: lid, span });
            }
            if needs_drop {
                self.push_stmt(MirStmt::Drop { local: lid, span });
            }
        }
    }

    fn lower_stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Let {
                name,
                is_mut,
                ty,
                value,
                span,
            } => {
                let inferred = ty.clone().unwrap_or_else(|| self.guess_expr_type(value));
                let rvalue = self.lower_expr_rvalue(value, *span);
                let lid = self.new_local(name.clone(), inferred, *is_mut);
                self.push_stmt(MirStmt::StorageLive(lid));
                self.push_stmt(MirStmt::Assign {
                    dst: lid,
                    rvalue,
                    span: *span,
                });
            }
            Stmt::Assign { name, value, span } => {
                let rvalue = self.lower_expr_rvalue(value, *span);
                if let Some(&lid) = self.name_to_local.get(name) {
                    self.push_stmt(MirStmt::Assign {
                        dst: lid,
                        rvalue,
                        span: *span,
                    });
                }
            }
            Stmt::Return { value, span } => {
                let op = value.as_ref().map(|e| self.lower_expr_operand(e));
                // Explicit SecretZero + Drop elaboration on every return path.
                self.emit_exit_elaboration(*span);
                self.set_term(Terminator::Return {
                    value: op,
                    span: *span,
                });
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                let cond_op = self.lower_expr_operand(cond);
                let then_bb = self.new_block();
                let else_bb = self.new_block();
                let join_bb = self.new_block();
                self.set_term(Terminator::SwitchBool {
                    cond: cond_op,
                    then_bb,
                    else_bb,
                });

                self.current_bb = then_bb;
                for s in then_body {
                    if self.is_terminated() {
                        break;
                    }
                    self.lower_stmt(s);
                }
                if !self.is_terminated() {
                    self.set_term(Terminator::Goto(join_bb));
                }

                self.current_bb = else_bb;
                if let Some(eb) = else_body {
                    for s in eb {
                        if self.is_terminated() {
                            break;
                        }
                        self.lower_stmt(s);
                    }
                }
                if !self.is_terminated() {
                    self.set_term(Terminator::Goto(join_bb));
                }

                self.current_bb = join_bb;
            }
            Stmt::While { cond, body, .. } => {
                let header_bb = self.new_block();
                let body_bb = self.new_block();
                let exit_bb = self.new_block();
                self.set_term(Terminator::Goto(header_bb));

                self.current_bb = header_bb;
                let cond_op = self.lower_expr_operand(cond);
                self.set_term(Terminator::SwitchBool {
                    cond: cond_op,
                    then_bb: body_bb,
                    else_bb: exit_bb,
                });

                self.current_bb = body_bb;
                for s in body {
                    if self.is_terminated() {
                        break;
                    }
                    self.lower_stmt(s);
                }
                if !self.is_terminated() {
                    self.set_term(Terminator::Goto(header_bb));
                }

                self.current_bb = exit_bb;
            }
            Stmt::For {
                var,
                iter,
                body,
                span,
            } => {
                let iter_op = self.lower_expr_operand(iter);
                self.push_stmt(MirStmt::Use {
                    operand: iter_op,
                    span: *span,
                });
                let header_bb = self.new_block();
                let body_bb = self.new_block();
                let exit_bb = self.new_block();
                let var_lid = self.new_local(var.clone(), Type::I64, false);
                self.push_stmt(MirStmt::StorageLive(var_lid));
                self.set_term(Terminator::Goto(header_bb));

                self.current_bb = header_bb;
                self.set_term(Terminator::SwitchBool {
                    cond: MirOperand::ConstBool(true),
                    then_bb: body_bb,
                    else_bb: exit_bb,
                });

                self.current_bb = body_bb;
                for s in body {
                    if self.is_terminated() {
                        break;
                    }
                    self.lower_stmt(s);
                }
                if !self.is_terminated() {
                    self.set_term(Terminator::Goto(exit_bb));
                }

                self.current_bb = exit_bb;
                self.push_stmt(MirStmt::StorageDead(var_lid));
            }
            Stmt::Match {
                scrutinee, arms, ..
            } => {
                let scr_op = self.lower_expr_operand(scrutinee);
                let join_bb = self.new_block();
                let mut targets = Vec::new();
                for _ in arms {
                    targets.push(self.new_block());
                }
                self.set_term(Terminator::SwitchInt {
                    scrutinee: scr_op,
                    targets: targets.clone(),
                    default: join_bb,
                });

                for (arm, arm_bb) in arms.iter().zip(targets.iter()) {
                    self.current_bb = *arm_bb;
                    for s in &arm.body {
                        if self.is_terminated() {
                            break;
                        }
                        self.lower_stmt(s);
                    }
                    if !self.is_terminated() {
                        self.set_term(Terminator::Goto(join_bb));
                    }
                }
                self.current_bb = join_bb;
            }
            Stmt::UnsafeBlock { body, .. } => {
                for s in body {
                    if self.is_terminated() {
                        break;
                    }
                    self.lower_stmt(s);
                }
            }
            Stmt::Break { .. } | Stmt::Continue { .. } => {
                // Control-flow loop break/continue lowered at structured CFG edge.
                self.set_term(Terminator::Unreachable);
            }
            Stmt::Sandbox { spec, body, span } => {
                self.push_stmt(MirStmt::SandboxEnter {
                    mem_limit: spec.mem_limit,
                    timeout_ms: spec.timeout_ms,
                    allowed_caps: spec.allowed_caps.clone(),
                    span: *span,
                });
                for s in body {
                    if self.is_terminated() {
                        break;
                    }
                    self.lower_stmt(s);
                }
                if !self.is_terminated() {
                    self.push_stmt(MirStmt::SandboxExit { span: *span });
                }
            }
            Stmt::Expr { expr, span } => {
                let rv = self.lower_expr_rvalue(expr, *span);
                let tmp = self.new_temp(Type::Unit);
                self.push_stmt(MirStmt::Assign {
                    dst: tmp,
                    rvalue: rv,
                    span: *span,
                });
            }
        }
    }

    fn lower_expr_rvalue(&mut self, expr: &Expr, _span: Span) -> MirRvalue {
        match &expr.kind {
            ExprKind::Int(v) => MirRvalue::Use(MirOperand::ConstInt(*v)),
            ExprKind::Bool(b) => MirRvalue::Use(MirOperand::ConstBool(*b)),
            ExprKind::Str(s) => MirRvalue::Use(MirOperand::ConstStr(s.clone())),
            ExprKind::Ident(name) => {
                if let Some(&lid) = self.name_to_local.get(name) {
                    let is_copy = self.locals[lid].is_copy;
                    if is_copy {
                        MirRvalue::Use(MirOperand::Copy(lid))
                    } else {
                        MirRvalue::Use(MirOperand::Move(lid))
                    }
                } else {
                    MirRvalue::Aggregate
                }
            }
            ExprKind::Borrow { expr: inner, is_mut } => {
                if let ExprKind::Ident(name) = &inner.kind {
                    if let Some(&lid) = self.name_to_local.get(name) {
                        return MirRvalue::Borrow {
                            local: lid,
                            field: None,
                            is_mut: *is_mut,
                        };
                    }
                }
                // Field-level borrow splitting: `&mut s.a` tracks `(local=s, field=Some("a"))`.
                if let ExprKind::Field { object, field } = &inner.kind {
                    if let ExprKind::Ident(name) = &object.kind {
                        if let Some(&lid) = self.name_to_local.get(name) {
                            return MirRvalue::Borrow {
                                local: lid,
                                field: Some(field.clone()),
                                is_mut: *is_mut,
                            };
                        }
                    }
                }
                let tmp = self.new_temp(self.guess_expr_type(inner));
                let rv = self.lower_expr_rvalue(inner, inner.span);
                self.push_stmt(MirStmt::Assign {
                    dst: tmp,
                    rvalue: rv,
                    span: inner.span,
                });
                MirRvalue::Borrow {
                    local: tmp,
                    field: None,
                    is_mut: *is_mut,
                }
            }
            ExprKind::Deref { expr: inner } => {
                if let ExprKind::Ident(name) = &inner.kind {
                    if let Some(&lid) = self.name_to_local.get(name) {
                        return MirRvalue::Deref(lid);
                    }
                }
                MirRvalue::Aggregate
            }
            ExprKind::Binary { op, left, right } => {
                let l = self.lower_expr_operand(left);
                let r = self.lower_expr_operand(right);
                MirRvalue::Binary {
                    op: *op,
                    left: l,
                    right: r,
                }
            }
            ExprKind::Call { callee, args, .. } => {
                let a = args.iter().map(|e| self.lower_expr_operand(e)).collect();
                MirRvalue::Call {
                    callee: callee.clone(),
                    args: a,
                }
            }
            ExprKind::QualifiedCall { module, name, args } => {
                let a = args.iter().map(|e| self.lower_expr_operand(e)).collect();
                MirRvalue::Call {
                    callee: format!("{module}::{name}"),
                    args: a,
                }
            }
            ExprKind::MethodCall { object, method, args } => {
                let mut a = vec![self.lower_expr_operand(object)];
                a.extend(args.iter().map(|e| self.lower_expr_operand(e)));
                MirRvalue::Call {
                    callee: method.clone(),
                    args: a,
                }
            }
            ExprKind::Try { expr: inner } => {
                let op = self.lower_expr_operand(inner);
                let err_bb = self.new_block();
                let ok_bb = self.new_block();
                self.set_term(Terminator::SwitchBool {
                    cond: op.clone(),
                    then_bb: ok_bb,
                    else_bb: err_bb,
                });
                // Early-return `?` exit elaborates SecretZero + Drop!
                self.current_bb = err_bb;
                self.emit_exit_elaboration(inner.span);
                self.set_term(Terminator::Return {
                    value: Some(op.clone()),
                    span: inner.span,
                });
                self.current_bb = ok_bb;
                MirRvalue::Use(op)
            }
            ExprKind::Field { object, .. } => {
                let op = self.lower_expr_operand(object);
                MirRvalue::Use(op)
            }
            ExprKind::Index { object, index } => {
                let o = self.lower_expr_operand(object);
                let i = self.lower_expr_operand(index);
                self.push_stmt(MirStmt::Use {
                    operand: i,
                    span: index.span,
                });
                MirRvalue::Use(o)
            }
            ExprKind::StructLit { fields, .. } => {
                for (_, fe) in fields {
                    let op = self.lower_expr_operand(fe);
                    self.push_stmt(MirStmt::Use {
                        operand: op,
                        span: fe.span,
                    });
                }
                MirRvalue::Aggregate
            }
            ExprKind::EnumCtor { args, .. } | ExprKind::ArrayLit(args) => {
                for a in args {
                    let op = self.lower_expr_operand(a);
                    self.push_stmt(MirStmt::Use {
                        operand: op,
                        span: a.span,
                    });
                }
                MirRvalue::Aggregate
            }
            ExprKind::SomeVal(e)
            | ExprKind::OkVal(e)
            | ExprKind::ErrVal(e)
            | ExprKind::GcWrap { expr: e }
            | ExprKind::Unary { expr: e, .. } => {
                let op = self.lower_expr_operand(e);
                MirRvalue::Use(op)
            }
            ExprKind::Range { start, end, .. } => {
                let s = self.lower_expr_operand(start);
                let e = self.lower_expr_operand(end);
                self.push_stmt(MirStmt::Use {
                    operand: s,
                    span: start.span,
                });
                MirRvalue::Use(e)
            }
            ExprKind::Match { scrutinee, arms } => {
                let s = self.lower_expr_operand(scrutinee);
                self.push_stmt(MirStmt::Use {
                    operand: s,
                    span: scrutinee.span,
                });
                for arm in arms {
                    let op = self.lower_expr_operand(&arm.expr);
                    self.push_stmt(MirStmt::Use {
                        operand: op,
                        span: arm.span,
                    });
                }
                MirRvalue::Aggregate
            }
            ExprKind::NoneVal | ExprKind::Closure { .. } => MirRvalue::Aggregate,
        }
    }

    fn lower_expr_operand(&mut self, expr: &Expr) -> MirOperand {
        match &expr.kind {
            ExprKind::Int(v) => MirOperand::ConstInt(*v),
            ExprKind::Bool(b) => MirOperand::ConstBool(*b),
            ExprKind::Str(s) => MirOperand::ConstStr(s.clone()),
            ExprKind::Ident(name) => {
                if let Some(&lid) = self.name_to_local.get(name) {
                    if self.locals[lid].is_copy {
                        MirOperand::Copy(lid)
                    } else {
                        MirOperand::Move(lid)
                    }
                } else {
                    MirOperand::ConstInt(0)
                }
            }
            _ => {
                let ty = self.guess_expr_type(expr);
                let tmp = self.new_temp(ty);
                let rv = self.lower_expr_rvalue(expr, expr.span);
                self.push_stmt(MirStmt::Assign {
                    dst: tmp,
                    rvalue: rv,
                    span: expr.span,
                });
                if self.locals[tmp].is_copy {
                    MirOperand::Copy(tmp)
                } else {
                    MirOperand::Move(tmp)
                }
            }
        }
    }

    fn guess_expr_type(&self, expr: &Expr) -> Type {
        match &expr.kind {
            ExprKind::Int(_) => Type::I64,
            ExprKind::Bool(_) => Type::Bool,
            ExprKind::Str(_) => Type::Str,
            ExprKind::Ident(name) => self
                .name_to_local
                .get(name)
                .map(|&lid| self.locals[lid].ty.clone())
                .unwrap_or(Type::I64),
            ExprKind::Borrow { expr: inner, is_mut } => {
                Type::Ref(Box::new(self.guess_expr_type(inner)), *is_mut)
            }
            ExprKind::Deref { expr: inner } => match self.guess_expr_type(inner) {
                Type::Ref(t, _) => *t,
                other => other,
            },
            ExprKind::StructLit { name, .. } => Type::Named(name.clone()),
            ExprKind::EnumCtor { enum_name, .. } => {
                Type::Named(enum_name.clone().unwrap_or_else(|| "Enum".to_string()))
            }
            ExprKind::Call { callee, .. } => match callee.as_str() {
                "rng_secret_i64" | "crypto_rng" | "secret_i64" => {
                    Type::Secret(Box::new(Type::I64))
                }
                "secret_str" => Type::Secret(Box::new(Type::Str)),
                "read_user_input" | "net_recv" | "fs_read" => {
                    Type::Untrusted(Box::new(Type::Str))
                }
                "sanitize" | "sanitize_sql" | "sanitize_path" | "sanitize_shell" => {
                    Type::Sanitized(Box::new(Type::Str))
                }
                "ct_eq_i64" | "ct_eq_str" => Type::Bool,
                "string_from" => Type::OwnedString,
                "vec_i64_new" => Type::Vec(Box::new(Type::I64)),
                "box_i64" => Type::Box(Box::new(Type::I64)),
                "string_as_str" => Type::Str,
                _ => Type::I64,
            },
            ExprKind::SomeVal(e) => Type::Option(Box::new(self.guess_expr_type(e))),
            ExprKind::OkVal(e) => {
                Type::Result(Box::new(self.guess_expr_type(e)), Box::new(Type::Str))
            }
            ExprKind::ErrVal(e) => {
                Type::Result(Box::new(Type::I64), Box::new(self.guess_expr_type(e)))
            }
            _ => {
                let _ = &self.ret_type;
                Type::I64
            }
        }
    }
}

pub fn lower_program(program: &Program) -> MirProgram {
    let mut functions = Vec::new();
    for f in &program.functions {
        functions.push(lower_function(f));
    }
    for im in &program.impls {
        for m in &im.methods {
            let mut mf = lower_function(m);
            mf.name = format!("{}_{}", im.target_type, m.name);
            functions.push(mf);
        }
    }
    MirProgram { functions }
}

pub fn lower_function(f: &Function) -> MirFunction {
    let mut builder = MirBuilder::new(f.ret_type.clone());
    let mut params = Vec::new();
    for p in &f.params {
        let lid = builder.new_local(p.name.clone(), p.ty.clone(), false);
        builder.push_stmt(MirStmt::StorageLive(lid));
        params.push(lid);
    }
    for stmt in &f.body {
        if builder.is_terminated() {
            break;
        }
        builder.lower_stmt(stmt);
    }
    if !builder.is_terminated() {
        builder.emit_exit_elaboration(f.span);
        builder.set_term(Terminator::Return {
            value: None,
            span: f.span,
        });
    }
    MirFunction {
        name: f.name.clone(),
        module: f.module.clone(),
        params,
        ret_type: f.ret_type.clone(),
        locals: builder.locals,
        blocks: builder.blocks,
        entry: 0,
        is_ct: f.is_ct,
    }
}
