//! Ownership/move tracker and Non-Lexical Lifetimes (NLL) borrow checker
//! operating directly on HS7's basic-block MIR CFG (Phase 3).
//!
//! Error codes:
//! - `E401`: Use of moved value (use-after-move)
//! - `E402`: Conflicting mutable borrow (double `&mut` or `&mut` while `&` is live)
//! - `E403`: Shared borrow `&T` while `&mut T` is live
//! - `E404`: Move or assignment to variable while it has a live borrow
//! - `E405`: Mutable borrow `&mut T` of an immutable variable

use crate::diag::{Diagnostic, Span};
use crate::mir::*;
use std::collections::{BTreeSet, HashSet};

#[derive(Debug, Clone)]
struct Loan {
    borrower: LocalId,
    target: LocalId,
    field: Option<String>,
    is_mut: bool,
    _span: Span,
}

fn fields_conflict(a: &Option<String>, b: &Option<String>) -> bool {
    match (a, b) {
        (Some(f1), Some(f2)) => f1 == f2,
        // Whole-struct borrow (`None`) conflicts with any field borrow.
        _ => true,
    }
}

pub fn check_program(mir: &MirProgram) -> Result<(), Vec<Diagnostic>> {
    let mut diags = Vec::new();
    for f in &mir.functions {
        check_function(f, &mut diags);
    }
    if diags.is_empty() {
        Ok(())
    } else {
        Err(diags)
    }
}

fn check_function(f: &MirFunction, diags: &mut Vec<Diagnostic>) {
    let n_blocks = f.blocks.len();
    if n_blocks == 0 {
        return;
    }

    // Step 1: Backward liveness fixpoint over the CFG (for exact NLL loan expiration).
    let mut live_in: Vec<BTreeSet<LocalId>> = vec![BTreeSet::new(); n_blocks];
    let mut live_out: Vec<BTreeSet<LocalId>> = vec![BTreeSet::new(); n_blocks];

    let mut changed = true;
    while changed {
        changed = false;
        for bb in (0..n_blocks).rev() {
            let mut new_out = BTreeSet::new();
            for succ in f.blocks[bb].terminator.successors() {
                if let Some(s_in) = live_in.get(succ) {
                    new_out.extend(s_in.iter().copied());
                }
            }
            let mut cur = new_out.clone();
            apply_terminator_liveness(&f.blocks[bb].terminator, &mut cur);
            for st in f.blocks[bb].stmts.iter().rev() {
                apply_stmt_liveness(st, &mut cur);
            }
            if cur != live_in[bb] || new_out != live_out[bb] {
                live_in[bb] = cur;
                live_out[bb] = new_out;
                changed = true;
            }
        }
    }

    // Step 2: Forward dataflow pass checking moves and NLL borrows.
    let mut moved_in: Vec<Option<HashSet<LocalId>>> = vec![None; n_blocks];
    let mut loans_in: Vec<Option<Vec<Loan>>> = vec![None; n_blocks];
    moved_in[f.entry] = Some(HashSet::new());
    loans_in[f.entry] = Some(Vec::new());

    let mut worklist = vec![f.entry];
    let mut visits = vec![0usize; n_blocks];

    while let Some(bb) = worklist.pop() {
        visits[bb] += 1;
        if visits[bb] > 8 {
            continue;
        }
        let mut moved = moved_in[bb].clone().unwrap_or_default();
        let mut loans = loans_in[bb].clone().unwrap_or_default();

        // Compute per-statement liveness backwards inside this block so each
        // statement point knows which borrowers are still live *after* it.
        let stmts = &f.blocks[bb].stmts;
        let mut live_after: Vec<BTreeSet<LocalId>> = vec![BTreeSet::new(); stmts.len()];
        let mut cur_live = live_out[bb].clone();
        apply_terminator_liveness(&f.blocks[bb].terminator, &mut cur_live);
        for i in (0..stmts.len()).rev() {
            live_after[i] = cur_live.clone();
            apply_stmt_liveness(&stmts[i], &mut cur_live);
        }

        for (i, stmt) in stmts.iter().enumerate() {
            // Compute locals live *at* (just before or including) this statement.
            let mut live_now = live_after[i].clone();
            stmt_uses(stmt, &mut live_now);

            // NLL expiration: drop any loan whose borrower is no longer live.
            loans.retain(|loan| live_now.contains(&loan.borrower));

            match stmt {
                MirStmt::Assign { dst, rvalue, span } => {
                    // Check right-hand side reads, moves, and borrows.
                    match rvalue {
                        MirRvalue::Use(op) => {
                            check_operand(f, op, &mut moved, &loans, *span, diags);
                        }
                        MirRvalue::Binary { left, right, .. } => {
                            check_operand(f, left, &mut moved, &loans, *span, diags);
                            check_operand(f, right, &mut moved, &loans, *span, diags);
                        }
                        MirRvalue::Call { args, .. } => {
                            for arg in args {
                                check_operand(f, arg, &mut moved, &loans, *span, diags);
                            }
                        }
                        MirRvalue::Deref(ptr_lid) => {
                            if moved.contains(ptr_lid) {
                                let name = &f.locals[*ptr_lid].name;
                                diags.push(Diagnostic::error(
                                    "E401",
                                    format!("use of moved reference `{name}`"),
                                    *span,
                                ));
                            }
                        }
                        MirRvalue::Borrow {
                            local: target,
                            field,
                            is_mut,
                        } => {
                            let target_name = &f.locals[*target].name;
                            let place_disp = match field {
                                Some(fnm) => format!("{target_name}.{fnm}"),
                                None => target_name.clone(),
                            };
                            if moved.contains(target) {
                                diags.push(Diagnostic::error(
                                    "E401",
                                    format!("cannot borrow moved value `{place_disp}`"),
                                    *span,
                                ));
                            } else if *is_mut {
                                if !f.locals[*target].is_mut {
                                    diags.push(
                                        Diagnostic::error(
                                            "E405",
                                            format!(
                                                "cannot borrow immutable variable `{place_disp}` as mutable (`&mut`)"
                                            ),
                                            *span,
                                        )
                                        .with_hint(format!(
                                            "declare `{target_name}` as `let mut {target_name} = ...`"
                                        )),
                                    );
                                }
                                if let Some(existing) = loans
                                    .iter()
                                    .find(|l| l.target == *target && fields_conflict(&l.field, field))
                                {
                                    let kind = if existing.is_mut {
                                        "mutable"
                                    } else {
                                        "immutable"
                                    };
                                    diags.push(
                                        Diagnostic::error(
                                            "E402",
                                            format!(
                                                "cannot borrow `{place_disp}` as mutable more than once or while {kind} borrow is still active"
                                            ),
                                            *span,
                                        )
                                        .with_hint("finish using the previous borrow or split into disjoint struct fields"),
                                    );
                                }
                            } else if loans.iter().any(|l| {
                                l.target == *target && l.is_mut && fields_conflict(&l.field, field)
                            }) {
                                diags.push(
                                    Diagnostic::error(
                                        "E403",
                                        format!(
                                            "cannot borrow `{place_disp}` as immutable while a mutable borrow is still active"
                                        ),
                                        *span,
                                    )
                                    .with_hint("finish using the `&mut` borrow before taking `&`"),
                                );
                            }

                            // Record new active loan if borrower is live after assignment.
                            if live_after[i].contains(dst) {
                                loans.push(Loan {
                                    borrower: *dst,
                                    target: *target,
                                    field: field.clone(),
                                    is_mut: *is_mut,
                                    _span: *span,
                                });
                            }
                        }
                        MirRvalue::Aggregate => {}
                    }

                    // Assigning to a variable that is currently borrowed is forbidden.
                    if loans.iter().any(|l| l.target == *dst) {
                        let name = &f.locals[*dst].name;
                        diags.push(
                            Diagnostic::error(
                                "E404",
                                format!("cannot assign to `{name}` while it is borrowed"),
                                *span,
                            )
                            .with_hint("finish using the active borrow before mutating this variable"),
                        );
                    }

                    // Re-initialization clears any prior moved state.
                    moved.remove(dst);
                }
                MirStmt::Use { operand, span } => {
                    check_operand(f, operand, &mut moved, &loans, *span, diags);
                }
                MirStmt::StorageDead(lid) => {
                    loans.retain(|l| l.borrower != *lid && l.target != *lid);
                    moved.remove(lid);
                }
                MirStmt::Drop { .. }
                | MirStmt::SecureZero { .. }
                | MirStmt::StorageLive(_)
                | MirStmt::SandboxEnter { .. }
                | MirStmt::SandboxExit { .. } => {}
            }
        }

        // Check terminator operands with final block state.
        match &f.blocks[bb].terminator {
            Terminator::SwitchBool { cond, .. } => {
                check_operand(f, cond, &mut moved, &loans, Span::dummy(), diags);
            }
            Terminator::SwitchInt { scrutinee, .. } => {
                check_operand(f, scrutinee, &mut moved, &loans, Span::dummy(), diags);
            }
            Terminator::Return {
                value: Some(op),
                span,
            } => {
                check_operand(f, op, &mut moved, &loans, *span, diags);
            }
            _ => {}
        }

        // Propagate merged state to successor blocks.
        for succ in f.blocks[bb].terminator.successors() {
            let mut changed_succ = false;
            match &mut moved_in[succ] {
                None => {
                    moved_in[succ] = Some(moved.clone());
                    changed_succ = true;
                }
                Some(existing) => {
                    let before = existing.len();
                    existing.extend(moved.iter().copied());
                    if existing.len() > before {
                        changed_succ = true;
                    }
                }
            }
            match &mut loans_in[succ] {
                None => {
                    loans_in[succ] = Some(loans.clone());
                    changed_succ = true;
                }
                Some(existing) => {
                    let before = existing.len();
                    for loan in &loans {
                        if !existing.iter().any(|e| {
                            e.borrower == loan.borrower
                                && e.target == loan.target
                                && e.field == loan.field
                                && e.is_mut == loan.is_mut
                        }) {
                            existing.push(loan.clone());
                        }
                    }
                    if existing.len() > before {
                        changed_succ = true;
                    }
                }
            }
            if changed_succ {
                worklist.push(succ);
            }
        }
    }
}

fn check_operand(
    f: &MirFunction,
    op: &MirOperand,
    moved: &mut HashSet<LocalId>,
    loans: &[Loan],
    span: Span,
    diags: &mut Vec<Diagnostic>,
) {
    match op {
        MirOperand::Copy(lid) => {
            if moved.contains(lid) {
                let name = &f.locals[*lid].name;
                diags.push(Diagnostic::error(
                    "E401",
                    format!("use of moved value `{name}`"),
                    span,
                ));
            }
        }
        MirOperand::Move(lid) => {
            let name = &f.locals[*lid].name;
            if moved.contains(lid) {
                diags.push(
                    Diagnostic::error(
                        "E401",
                        format!("use of moved value `{name}`"),
                        span,
                    )
                    .with_hint("borrow with `&` instead of moving, or avoid reusing a moved value"),
                );
                return;
            }
            if loans.iter().any(|l| l.target == *lid) {
                diags.push(
                    Diagnostic::error(
                        "E404",
                        format!("cannot move out of `{name}` while it is borrowed"),
                        span,
                    )
                    .with_hint("finish using the active borrow before moving the value"),
                );
                return;
            }
            if !f.locals[*lid].is_copy {
                moved.insert(*lid);
            }
        }
        MirOperand::ConstInt(_) | MirOperand::ConstBool(_) | MirOperand::ConstStr(_) => {}
    }
}

fn apply_terminator_liveness(term: &Terminator, live: &mut BTreeSet<LocalId>) {
    match term {
        Terminator::SwitchBool { cond, .. } => op_use(cond, live),
        Terminator::SwitchInt { scrutinee, .. } => op_use(scrutinee, live),
        Terminator::Return { value: Some(v), .. } => op_use(v, live),
        _ => {}
    }
}

fn apply_stmt_liveness(stmt: &MirStmt, live: &mut BTreeSet<LocalId>) {
    match stmt {
        MirStmt::Assign { dst, rvalue, .. } => {
            live.remove(dst);
            match rvalue {
                MirRvalue::Use(op) => op_use(op, live),
                MirRvalue::Borrow { local, .. } | MirRvalue::Deref(local) => {
                    live.insert(*local);
                }
                MirRvalue::Binary { left, right, .. } => {
                    op_use(left, live);
                    op_use(right, live);
                }
                MirRvalue::Call { args, .. } => {
                    for a in args {
                        op_use(a, live);
                    }
                }
                MirRvalue::Aggregate => {}
            }
        }
        MirStmt::Use { operand, .. } => op_use(operand, live),
        MirStmt::StorageDead(lid) => {
            live.remove(lid);
        }
        _ => {}
    }
}

fn stmt_uses(stmt: &MirStmt, live: &mut BTreeSet<LocalId>) {
    match stmt {
        MirStmt::Assign { rvalue, .. } => match rvalue {
            MirRvalue::Use(op) => op_use(op, live),
            MirRvalue::Borrow { local, .. } | MirRvalue::Deref(local) => {
                live.insert(*local);
            }
            MirRvalue::Binary { left, right, .. } => {
                op_use(left, live);
                op_use(right, live);
            }
            MirRvalue::Call { args, .. } => {
                for a in args {
                    op_use(a, live);
                }
            }
            MirRvalue::Aggregate => {}
        },
        MirStmt::Use { operand, .. } => op_use(operand, live),
        _ => {}
    }
}

fn op_use(op: &MirOperand, live: &mut BTreeSet<LocalId>) {
    match op {
        MirOperand::Copy(l) | MirOperand::Move(l) => {
            live.insert(*l);
        }
        _ => {}
    }
}
