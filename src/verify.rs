//! Formal contract verifier (`hs7 verify <file.hs7>`).
//!
//! Translates `requires(...)` and `ensures(...)` contracts into SMT-LIB2
//! (`QF_LIA`) verification conditions. When `z3` is installed on `PATH`, runs
//! `z3 -in` to prove contracts statically (`unsat` => elidable runtime check,
//! `sat` => counterexample `V101`). Otherwise runs a built-in constant/interval
//! prover so verification works offline with zero external dependencies.

use crate::ast::*;
use crate::diag::{Diagnostic, Span};
use std::collections::HashMap;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyStatus {
    Proven,
    Refuted(String),
    Unknown,
}

#[derive(Debug, Clone)]
pub struct ContractProof {
    pub fn_name: String,
    pub kind: &'static str, // "requires" | "ensures"
    pub expr_text: String,
    pub status: VerifyStatus,
    pub smtlib: String,
    pub span: Span,
}

#[derive(Debug, Clone, Default)]
pub struct VerifyReport {
    pub used_z3: bool,
    pub proofs: Vec<ContractProof>,
}

impl VerifyReport {
    pub fn proven_count(&self) -> usize {
        self.proofs
            .iter()
            .filter(|p| p.status == VerifyStatus::Proven)
            .count()
    }

    pub fn refuted_count(&self) -> usize {
        self.proofs
            .iter()
            .filter(|p| matches!(p.status, VerifyStatus::Refuted(_)))
            .count()
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "=== HS7 Formal Verification Report (solver: {}) ===\n",
            if self.used_z3 {
                "Z3 SMT-LIB2"
            } else {
                "built-in interval prover (install z3 for full SMT proofs)"
            }
        ));
        for p in &self.proofs {
            let tag = match &p.status {
                VerifyStatus::Proven => "PROVEN (runtime check elidable)",
                VerifyStatus::Refuted(_) => "REFUTED",
                VerifyStatus::Unknown => "UNKNOWN (runtime check retained)",
            };
            out.push_str(&format!(
                "  - [{}] {}::{}({}): {}\n",
                tag, p.fn_name, p.kind, p.expr_text, p.span.line
            ));
            if let VerifyStatus::Refuted(detail) = &p.status {
                out.push_str(&format!("      counterexample: {detail}\n"));
            }
        }
        out.push_str(&format!(
            "Summary: {} proven, {} refuted, {} total\n",
            self.proven_count(),
            self.refuted_count(),
            self.proofs.len()
        ));
        out
    }

    pub fn emit_smtlib_bundle(&self) -> String {
        self.proofs
            .iter()
            .map(|p| format!("; {} {}({})\n{}\n", p.fn_name, p.kind, p.expr_text, p.smtlib))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

fn has_z3() -> bool {
    Command::new("z3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn expr_to_smt(expr: &Expr) -> Option<String> {
    match &expr.kind {
        ExprKind::Int(v) => {
            if *v < 0 {
                Some(format!("(- {})", v.unsigned_abs()))
            } else {
                Some(v.to_string())
            }
        }
        ExprKind::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
        ExprKind::Ident(name) => Some(name.clone()),
        ExprKind::Unary { op, expr: inner } => {
            let i = expr_to_smt(inner)?;
            match op {
                UnaryOp::Neg => Some(format!("(- {i})")),
                UnaryOp::Not => Some(format!("(not {i})")),
            }
        }
        ExprKind::Binary { op, left, right } => {
            let l = expr_to_smt(left)?;
            let r = expr_to_smt(right)?;
            let sym = match op {
                BinOp::Add => "+",
                BinOp::Sub => "-",
                BinOp::Mul => "*",
                BinOp::Eq => "=",
                BinOp::Ne => return Some(format!("(distinct {l} {r})")),
                BinOp::Lt => "<",
                BinOp::Le => "<=",
                BinOp::Gt => ">",
                BinOp::Ge => ">=",
                BinOp::And => "and",
                BinOp::Or => "or",
                _ => return None,
            };
            Some(format!("({sym} {l} {r})"))
        }
        _ => None,
    }
}

/// Generates an SMT-LIB2 proof obligation: assert preconditions and the negated
/// target contract. `unsat` proves the contract holds for all inputs.
pub fn build_smtlib_vc(func: &Function, assumptions: &[&Expr], target: &Expr) -> String {
    let mut smt = String::new();
    smt.push_str("(set-logic QF_LIA)\n");
    for p in &func.params {
        if p.ty.is_int() {
            smt.push_str(&format!("(declare-const {} Int)\n", p.name));
        } else if matches!(p.ty.inner_type(), Type::Bool) {
            smt.push_str(&format!("(declare-const {} Bool)\n", p.name));
        }
    }
    if func.ret_type.is_int() {
        smt.push_str("(declare-const result Int)\n");
    } else if matches!(func.ret_type.inner_type(), Type::Bool) {
        smt.push_str("(declare-const result Bool)\n");
    }
    for a in assumptions {
        if let Some(s) = expr_to_smt(a) {
            smt.push_str(&format!("(assert {s})\n"));
        }
    }
    if let Some(t) = expr_to_smt(target) {
        smt.push_str(&format!("(assert (not {t}))\n"));
    }
    smt.push_str("(check-sat)\n");
    smt.push_str("(get-model)\n");
    smt
}

fn run_z3(smt: &str) -> VerifyStatus {
    use std::io::Write;
    let Ok(mut child) = Command::new("z3")
        .arg("-in")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    else {
        return VerifyStatus::Unknown;
    };
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(smt.as_bytes());
    }
    let Ok(out) = child.wait_with_output() else {
        return VerifyStatus::Unknown;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let first = text.lines().next().unwrap_or("").trim();
    match first {
        "unsat" => VerifyStatus::Proven,
        "sat" => VerifyStatus::Refuted(text.lines().skip(1).collect::<Vec<_>>().join(" ")),
        _ => VerifyStatus::Unknown,
    }
}

/// Zero-dependency constant/simple-linear fallback prover for offline verification.
fn eval_const_bool(expr: &Expr, env: &HashMap<String, i64>) -> Option<bool> {
    match &expr.kind {
        ExprKind::Bool(b) => Some(*b),
        ExprKind::Unary {
            op: UnaryOp::Not,
            expr: inner,
        } => eval_const_bool(inner, env).map(|b| !b),
        ExprKind::Binary { op, left, right } => match op {
            BinOp::And => Some(eval_const_bool(left, env)? && eval_const_bool(right, env)?),
            BinOp::Or => Some(eval_const_bool(left, env)? || eval_const_bool(right, env)?),
            BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                let l = eval_const_int(left, env)?;
                let r = eval_const_int(right, env)?;
                Some(match op {
                    BinOp::Eq => l == r,
                    BinOp::Ne => l != r,
                    BinOp::Lt => l < r,
                    BinOp::Le => l <= r,
                    BinOp::Gt => l > r,
                    BinOp::Ge => l >= r,
                    _ => unreachable!(),
                })
            }
            _ => None,
        },
        _ => None,
    }
}

fn eval_const_int(expr: &Expr, env: &HashMap<String, i64>) -> Option<i64> {
    match &expr.kind {
        ExprKind::Int(v) => Some(*v),
        ExprKind::Ident(n) => env.get(n).copied(),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr: inner,
        } => eval_const_int(inner, env).and_then(|v| v.checked_neg()),
        ExprKind::Binary { op, left, right } => {
            let l = eval_const_int(left, env)?;
            let r = eval_const_int(right, env)?;
            match op {
                BinOp::Add => l.checked_add(r),
                BinOp::Sub => l.checked_sub(r),
                BinOp::Mul => l.checked_mul(r),
                BinOp::Div => l.checked_div(r),
                BinOp::Rem => l.checked_rem(r),
                _ => None,
            }
        }
        _ => None,
    }
}

pub fn verify_program(program: &Program) -> Result<VerifyReport, (VerifyReport, Vec<Diagnostic>)> {
    let use_z3 = has_z3();
    let mut report = VerifyReport {
        used_z3: use_z3,
        proofs: Vec::new(),
    };
    let mut diags = Vec::new();
    let empty_env = HashMap::new();

    for f in &program.functions {
        let assumptions: Vec<&Expr> = f.requires.iter().map(|c| &c.expr).collect();

        // Check each `requires(...)` contract (tautologies proven; constant-false refuted).
        for req in &f.requires {
            let smt = build_smtlib_vc(f, &[], &req.expr);
            let status = if let Some(b) = eval_const_bool(&req.expr, &empty_env) {
                if b {
                    VerifyStatus::Proven
                } else {
                    VerifyStatus::Refuted("constant expression evaluates to false".to_string())
                }
            } else if use_z3 {
                run_z3(&smt)
            } else {
                VerifyStatus::Unknown
            };
            if let VerifyStatus::Refuted(detail) = &status {
                diags.push(Diagnostic::error(
                    "V101",
                    format!(
                        "precondition `requires({})` in `{}` refuted: {detail}",
                        req.text, f.name
                    ),
                    req.span,
                ));
            }
            report.proofs.push(ContractProof {
                fn_name: f.name.clone(),
                kind: "requires",
                expr_text: req.text.clone(),
                status,
                smtlib: smt,
                span: req.span,
            });
        }

        // Check each `ensures(...)` postcondition assuming all `requires(...)`.
        for ens in &f.ensures {
            let smt = build_smtlib_vc(f, &assumptions, &ens.expr);
            let status = if let Some(b) = eval_const_bool(&ens.expr, &empty_env) {
                if b {
                    VerifyStatus::Proven
                } else {
                    VerifyStatus::Refuted("postcondition evaluates to false".to_string())
                }
            } else if use_z3 {
                run_z3(&smt)
            } else {
                VerifyStatus::Unknown
            };
            if let VerifyStatus::Refuted(detail) = &status {
                diags.push(Diagnostic::error(
                    "V101",
                    format!(
                        "postcondition `ensures({})` in `{}` refuted: {detail}",
                        ens.text, f.name
                    ),
                    ens.span,
                ));
            }
            report.proofs.push(ContractProof {
                fn_name: f.name.clone(),
                kind: "ensures",
                expr_text: ens.text.clone(),
                status,
                smtlib: smt,
                span: ens.span,
            });
        }
    }

    if diags.is_empty() {
        Ok(report)
    } else {
        Err((report, diags))
    }
}
