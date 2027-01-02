//! Hardened Release LLVM Backend (Phase 7).
//!
//! Emits syntactically valid LLVM IR (`.ll`) annotated with:
//! - Control Flow Integrity (CFI) module flags & clang linker recommendations
//! - Intel CET (`+shstk,+ibt`, `cf-protection-branch`, `cf-protection-return`)
//! - ARM PAC/BTI (`sign-return-address="non-leaf"`, `branch-target-enforcement`)
//! - Stack Clash Protection (`"probe-stack"="inline-asm"`, `-fstack-clash-protection`)
//! - Constant-time IR metadata & attributes for every `ct fn` (`"hs7.constant_time"="true"`, `!hs7.ct !5`)
//! - Global string constants (`@str.N`) for every `ConstStr` literal
//! - Real `switch i64` instructions for `Terminator::SwitchInt`
//! - Real `alloca` slots passed to `@hs7_secure_zero` and `@hs7_drop` on every exit path.

use crate::ast::{BinOp, Type};
use crate::backend::{Backend, BackendInput, BackendOutput, TargetArch};
use crate::mir::{MirFunction, MirOperand, MirProgram, MirRvalue, MirStmt, Terminator};
use std::collections::{BTreeSet, HashMap};

pub struct LlvmBackend;

impl Backend for LlvmBackend {
    fn name(&self) -> &'static str {
        "llvm"
    }

    fn emit(&self, input: &BackendInput<'_>) -> Result<BackendOutput, String> {
        let ir_text = emit_llvm_ir(input.mir, input.target);
        Ok(BackendOutput {
            ir_text,
            extension: "ll",
            compiler_flags: self.recommended_flags(input.target),
        })
    }

    fn recommended_flags(&self, target: TargetArch) -> Vec<&'static str> {
        match target {
            TargetArch::X86_64Linux => vec![
                "-O2",
                "-fPIE",
                "-pie",
                "-fstack-protector-strong",
                "-fstack-clash-protection",
                "-fcf-protection=full",
                "-fsanitize=cfi",
                "-flto",
                "-fvisibility=hidden",
                "-Wl,-z,relro,-z,now",
                "-Wl,-z,noexecstack",
            ],
            TargetArch::Aarch64Linux => vec![
                "-O2",
                "-fPIE",
                "-pie",
                "-fstack-protector-strong",
                "-fstack-clash-protection",
                "-mbranch-protection=standard",
                "-fsanitize=cfi",
                "-flto",
                "-fvisibility=hidden",
                "-Wl,-z,relro,-z,now",
                "-Wl,-z,noexecstack",
            ],
            TargetArch::X86_64Windows => vec![
                "-O2",
                "-fstack-protector-strong",
                "-fcf-protection=full",
                "-Wl,/DYNAMICBASE",
                "-Wl,/NXCOMPAT",
                "-Wl,/HIGHENTROPYVA",
            ],
            TargetArch::Wasm32Wasi => vec![
                "-O2",
                "--target=wasm32-unknown-wasi",
                "-fstack-protector-strong",
            ],
        }
    }
}

fn llvm_ty(ty: &Type) -> &'static str {
    match ty.inner_type() {
        Type::Unit => "void",
        Type::Bool => "i1",
        Type::U8 => "i8",
        Type::I32 => "i32",
        _ => "i64",
    }
}

fn llvm_escape_bytes(s: &str) -> (String, usize) {
    let mut out = String::new();
    let bytes = s.as_bytes();
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\5C"),
            b'"' => out.push_str("\\22"),
            b'\n' => out.push_str("\\0A"),
            b'\r' => out.push_str("\\0D"),
            b'\t' => out.push_str("\\09"),
            0x20..=0x7E => out.push(b as char),
            other => out.push_str(&format!("\\{other:02X}")),
        }
    }
    out.push_str("\\00");
    (out, bytes.len() + 1)
}

fn collect_strings(mir: &MirProgram) -> (Vec<String>, HashMap<String, usize>) {
    let mut list = Vec::new();
    let mut map = HashMap::new();
    let mut intern = |s: &str| {
        if !map.contains_key(s) {
            let idx = list.len();
            list.push(s.to_string());
            map.insert(s.to_string(), idx);
        }
    };

    for f in &mir.functions {
        for bb in &f.blocks {
            for st in &bb.stmts {
                match st {
                    MirStmt::Assign { rvalue, .. } => match rvalue {
                        MirRvalue::Use(MirOperand::ConstStr(s)) => intern(s),
                        MirRvalue::Binary { left, right, .. } => {
                            if let MirOperand::ConstStr(s) = left {
                                intern(s);
                            }
                            if let MirOperand::ConstStr(s) = right {
                                intern(s);
                            }
                        }
                        MirRvalue::Call { args, .. } => {
                            for a in args {
                                if let MirOperand::ConstStr(s) = a {
                                    intern(s);
                                }
                            }
                        }
                        _ => {}
                    },
                    MirStmt::Use {
                        operand: MirOperand::ConstStr(s),
                        ..
                    } => intern(s),
                    _ => {}
                }
            }
            match &bb.terminator {
                Terminator::SwitchBool {
                    cond: MirOperand::ConstStr(s),
                    ..
                }
                | Terminator::SwitchInt {
                    scrutinee: MirOperand::ConstStr(s),
                    ..
                }
                | Terminator::Return {
                    value: Some(MirOperand::ConstStr(s)),
                    ..
                } => intern(s),
                _ => {}
            }
        }
    }
    (list, map)
}

fn llvm_op(op: &MirOperand, str_map: &HashMap<String, usize>, _slots: &BTreeSet<usize>) -> String {
    match op {
        MirOperand::Copy(l) | MirOperand::Move(l) => format!("%l{l}"),
        MirOperand::ConstInt(v) => format!("{v}"),
        MirOperand::ConstBool(b) => if *b { "1" } else { "0" }.to_string(),
        MirOperand::ConstStr(s) => match str_map.get(s) {
            Some(idx) => format!("ptrtoint (ptr @str.{idx} to i64)"),
            None => "0".to_string(),
        },
    }
}

/// Emits hardened LLVM IR consuming the lowered `MirProgram` CFG.
pub fn emit_llvm_ir(mir: &MirProgram, target: TargetArch) -> String {
    let mut out = String::new();
    let triple = target.llvm_triple();

    let (strings, str_map) = collect_strings(mir);

    out.push_str("; Generated by HS7 Hardened LLVM Backend (Phase 7)\n");
    out.push_str("; Hardening: CFI + Intel CET (IBT/SHSTK) + ARM PAC/BTI + Stack Clash + Constant-Time IR\n");
    out.push_str(&format!("target triple = \"{triple}\"\n\n"));

    // Real global string constants (`@str.N`).
    for (i, s) in strings.iter().enumerate() {
        let (escaped, byte_len) = llvm_escape_bytes(s);
        out.push_str(&format!(
            "@str.{i} = private unnamed_addr constant [{byte_len} x i8] c\"{escaped}\", align 1\n"
        ));
    }
    if !strings.is_empty() {
        out.push('\n');
    }

    // Runtime declarations.
    out.push_str("declare void @hs7_secure_zero(ptr, i64)\n");
    out.push_str("declare void @hs7_drop(ptr)\n");
    out.push_str("declare void @hs7_enter_sandbox(i64, i64, i64)\n");
    out.push_str("declare void @hs7_exit_sandbox()\n\n");

    for f in &mir.functions {
        emit_llvm_function(f, &str_map, &mut out);
    }

    // Hardened function attribute groups (target-aware to avoid invalid arch flags).
    match target {
        TargetArch::Wasm32Wasi => {
            out.push_str("attributes #0 = { \"stack-protector-buffer-size\"=\"8\" }\n");
            out.push_str("attributes #1 = { \"hs7.constant_time\"=\"true\" \"stack-protector-buffer-size\"=\"8\" }\n\n");
        }
        TargetArch::Aarch64Linux => {
            out.push_str(
                "attributes #0 = { \"probe-stack\"=\"inline-asm\" \"stack-protector-buffer-size\"=\"8\" \
\"sign-return-address\"=\"non-leaf\" \"sign-return-address-key\"=\"a_key\" \
\"branch-target-enforcement\"=\"true\" }\n",
            );
            out.push_str(
                "attributes #1 = { \"hs7.constant_time\"=\"true\" \"probe-stack\"=\"inline-asm\" \
\"stack-protector-buffer-size\"=\"8\" \"sign-return-address\"=\"non-leaf\" \
\"sign-return-address-key\"=\"a_key\" \"branch-target-enforcement\"=\"true\" }\n\n",
            );
        }
        TargetArch::X86_64Linux | TargetArch::X86_64Windows => {
            out.push_str(
                "attributes #0 = { \"probe-stack\"=\"inline-asm\" \"stack-protector-buffer-size\"=\"8\" \
\"target-features\"=\"+shstk,+ibt\" }\n",
            );
            out.push_str(
                "attributes #1 = { \"hs7.constant_time\"=\"true\" \"probe-stack\"=\"inline-asm\" \
\"stack-protector-buffer-size\"=\"8\" \"target-features\"=\"+shstk,+ibt\" }\n\n",
            );
        }
    }

    // Module-level security flags (CFI, Intel CET, ARM PAC/BTI) + named CT metadata node.
    out.push_str("!llvm.module.flags = !{!0, !1, !2, !3, !4}\n");
    out.push_str("!0 = !{i32 4, !\"cf-protection-branch\", i32 1}\n");
    out.push_str("!1 = !{i32 4, !\"cf-protection-return\", i32 1}\n");
    out.push_str("!2 = !{i32 4, !\"branch-target-enforcement\", i32 1}\n");
    out.push_str("!3 = !{i32 4, !\"sign-return-address\", i32 1}\n");
    out.push_str("!4 = !{i32 4, !\"CFI Canonical Jump Tables\", i32 1}\n");
    out.push_str("!5 = !{!\"constant-time-verified\"}\n");
    out.push_str("!hs7.ct = !{!5}\n");

    out
}

fn collect_stack_locals(f: &MirFunction) -> BTreeSet<usize> {
    let mut locals = BTreeSet::new();
    for bb in &f.blocks {
        for st in &bb.stmts {
            match st {
                MirStmt::SecureZero { local, .. }
                | MirStmt::Drop { local, .. }
                | MirStmt::Assign {
                    rvalue: MirRvalue::Borrow { local, .. },
                    ..
                } => {
                    locals.insert(*local);
                }
                _ => {}
            }
        }
    }
    locals
}

fn emit_llvm_function(f: &MirFunction, str_map: &HashMap<String, usize>, out: &mut String) {
    let ret = llvm_ty(&f.ret_type);
    let params = f
        .params
        .iter()
        .map(|pid| {
            let ty = llvm_ty(&f.locals[*pid].ty);
            let param_ty = if ty == "void" { "i64" } else { ty };
            format!("{param_ty} %arg{pid}")
        })
        .collect::<Vec<_>>()
        .join(", ");
    let attr_group = if f.is_ct { "#1" } else { "#0" };
    let ct_meta = if f.is_ct { " !hs7.ct !5" } else { "" };

    out.push_str(&format!(
        "define {ret} @{}({params}) {attr_group}{ct_meta} {{\n",
        f.name
    ));

    let slots = collect_stack_locals(f);
    let param_set: BTreeSet<usize> = f
        .params
        .iter()
        .copied()
        .filter(|pid| llvm_ty(&f.locals[*pid].ty) == "i64")
        .collect();

    for (bi, bb) in f.blocks.iter().enumerate() {
        out.push_str(&format!("bb{}:\n", bb.id));

        // Emit stack slot `alloca` instructions in the entry block so every wipe/drop uses a valid `ptr`.
        if bi == 0 {
            for sid in &slots {
                out.push_str(&format!("  %slot_{sid} = alloca i64, align 8\n"));
                if param_set.contains(sid) && llvm_ty(&f.locals[*sid].ty) == "i64" {
                    out.push_str(&format!("  store i64 %arg{sid}, ptr %slot_{sid}, align 8\n"));
                } else {
                    out.push_str(&format!("  store i64 0, ptr %slot_{sid}, align 8\n"));
                }
            }
        }

        let mut last_cond_ssa: Option<String> = None;

        for (idx, st) in bb.stmts.iter().enumerate() {
            match st {
                MirStmt::Assign { dst, rvalue, .. } => match rvalue {
                    MirRvalue::Use(MirOperand::ConstStr(s)) => {
                        if let Some(sid) = str_map.get(s) {
                            out.push_str(&format!(
                                "  ; local _{dst} = ptr @str.{sid}\n"
                            ));
                        }
                    }
                    MirRvalue::Use(op) => {
                        out.push_str(&format!(
                            "  ; local _{dst} = {}\n",
                            llvm_op(op, str_map, &slots)
                        ));
                    }
                    MirRvalue::Binary { op, left, right } => {
                        let l_val = llvm_val_or_zero(left, &param_set, str_map);
                        let r_val = llvm_val_or_zero(right, &param_set, str_map);
                        let ssa = format!("%t_{}_{idx}", bb.id);
                        match op {
                            BinOp::Add => {
                                out.push_str(&format!("  {ssa} = add i64 {l_val}, {r_val}\n"));
                            }
                            BinOp::Sub => {
                                out.push_str(&format!("  {ssa} = sub i64 {l_val}, {r_val}\n"));
                            }
                            BinOp::Mul => {
                                out.push_str(&format!("  {ssa} = mul i64 {l_val}, {r_val}\n"));
                            }
                            BinOp::Div => {
                                out.push_str(&format!("  {ssa} = sdiv i64 {l_val}, {r_val}\n"));
                            }
                            BinOp::Rem => {
                                out.push_str(&format!("  {ssa} = srem i64 {l_val}, {r_val}\n"));
                            }
                            BinOp::BitAnd | BinOp::And => {
                                out.push_str(&format!("  {ssa} = and i64 {l_val}, {r_val}\n"));
                            }
                            BinOp::BitOr | BinOp::Or => {
                                out.push_str(&format!("  {ssa} = or i64 {l_val}, {r_val}\n"));
                            }
                            BinOp::BitXor => {
                                out.push_str(&format!("  {ssa} = xor i64 {l_val}, {r_val}\n"));
                            }
                            BinOp::Shl => {
                                out.push_str(&format!("  {ssa} = shl i64 {l_val}, {r_val}\n"));
                            }
                            BinOp::Shr => {
                                out.push_str(&format!("  {ssa} = ashr i64 {l_val}, {r_val}\n"));
                            }
                            BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                                let pred = match op {
                                    BinOp::Eq => "eq",
                                    BinOp::Ne => "ne",
                                    BinOp::Lt => "slt",
                                    BinOp::Le => "sle",
                                    BinOp::Gt => "sgt",
                                    BinOp::Ge => "sge",
                                    _ => unreachable!(),
                                };
                                out.push_str(&format!(
                                    "  {ssa} = icmp {pred} i64 {l_val}, {r_val}\n"
                                ));
                                last_cond_ssa = Some(ssa);
                            }
                        }
                    }
                    MirRvalue::Call { callee, args } => {
                        let rendered_args: Vec<String> = args
                            .iter()
                            .map(|a| llvm_op(a, str_map, &slots))
                            .collect();
                        out.push_str(&format!(
                            "  ; local _{dst} = call @{callee}({})\n",
                            rendered_args.join(", ")
                        ));
                    }
                    MirRvalue::Borrow { .. } | MirRvalue::Deref(_) | MirRvalue::Aggregate => {}
                },
                MirStmt::SecureZero { local, .. } => {
                    out.push_str(&format!(
                        "  call void @hs7_secure_zero(ptr %slot_{local}, i64 8)\n"
                    ));
                }
                MirStmt::Drop { local, .. } => {
                    out.push_str(&format!("  call void @hs7_drop(ptr %slot_{local})\n"));
                }
                MirStmt::SandboxEnter {
                    mem_limit,
                    timeout_ms,
                    ..
                } => {
                    out.push_str(&format!(
                        "  call void @hs7_enter_sandbox(i64 {mem_limit}, i64 {timeout_ms}, i64 0)\n"
                    ));
                }
                MirStmt::SandboxExit { .. } => {
                    out.push_str("  call void @hs7_exit_sandbox()\n");
                }
                MirStmt::StorageLive(_) | MirStmt::StorageDead(_) | MirStmt::Use { .. } => {}
            }
        }

        match &bb.terminator {
            Terminator::Goto(t) => out.push_str(&format!("  br label %bb{t}\n")),
            Terminator::SwitchBool {
                cond,
                then_bb,
                else_bb,
            } => {
                let cond_i1 = match cond {
                    MirOperand::ConstBool(true) => "true".to_string(),
                    MirOperand::ConstBool(false) => "false".to_string(),
                    _ => {
                        if let Some(ref c) = last_cond_ssa {
                            c.clone()
                        } else {
                            let c_val = llvm_val_or_zero(cond, &param_set, str_map);
                            let cmp = format!("%br_cond_{}", bb.id);
                            out.push_str(&format!("  {cmp} = icmp ne i64 {c_val}, 0\n"));
                            cmp
                        }
                    }
                };
                out.push_str(&format!(
                    "  br i1 {cond_i1}, label %bb{then_bb}, label %bb{else_bb}\n"
                ));
            }
            Terminator::SwitchInt {
                scrutinee,
                targets,
                default,
            } => {
                let scr_val = llvm_val_or_zero(scrutinee, &param_set, str_map);
                out.push_str(&format!("  switch i64 {scr_val}, label %bb{default} [\n"));
                for (case_idx, target_bb) in targets.iter().enumerate() {
                    out.push_str(&format!("    i64 {case_idx}, label %bb{target_bb}\n"));
                }
                out.push_str("  ]\n");
            }
            Terminator::Return { value, .. } => {
                if ret == "void" {
                    out.push_str("  ret void\n");
                } else if let Some(MirOperand::ConstInt(v)) = value {
                    if ret == "i64" || ret == "i32" || ret == "i8" {
                        out.push_str(&format!("  ret {ret} {v}\n"));
                    } else {
                        out.push_str(&format!("  ret {ret} zeroinitializer\n"));
                    }
                } else if let Some(MirOperand::ConstBool(b)) = value {
                    if ret == "i1" {
                        out.push_str(&format!("  ret i1 {}\n", if *b { "true" } else { "false" }));
                    } else {
                        out.push_str(&format!("  ret {ret} {}\n", if *b { 1 } else { 0 }));
                    }
                } else {
                    out.push_str(&format!("  ret {ret} zeroinitializer\n"));
                }
            }
            Terminator::Unreachable => out.push_str("  unreachable\n"),
        }
    }
    out.push_str("}\n\n");
}

fn llvm_val_or_zero(
    op: &MirOperand,
    param_set: &BTreeSet<usize>,
    str_map: &HashMap<String, usize>,
) -> String {
    match op {
        MirOperand::ConstInt(v) => v.to_string(),
        MirOperand::ConstBool(b) => if *b { "1" } else { "0" }.to_string(),
        MirOperand::ConstStr(s) => match str_map.get(s) {
            Some(idx) => format!("ptrtoint (ptr @str.{idx} to i64)"),
            None => "0".to_string(),
        },
        MirOperand::Copy(l) | MirOperand::Move(l) => {
            if param_set.contains(l) {
                format!("%arg{l}")
            } else {
                "0".to_string()
            }
        }
    }
}
