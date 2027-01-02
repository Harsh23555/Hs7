# HS7 Keywords Reference

Audit directly verified against `src/lexer.rs` (`keyword_or_ident`).

## 1. Active Keywords **[Implemented v0.1 — 35 Keywords]**

| Category | Keywords | Compiler Status |
| --- | --- | --- |
| Declarations | `fn`, `pub`, `ct`, `struct`, `enum`, `trait`, `interface`, `impl`, `extern`, `const` | Implemented in lexer, parser, checker, C99 |
| Bindings | `let`, `mut` | Implemented |
| Control Flow | `if`, `else`, `while`, `for`, `in`, `break`, `continue`, `match`, `return` | Implemented |
| Literals | `true`, `false` | Implemented |
| Modules | `module`, `mod`, `import`, `use` | Implemented (`::` and `.` separators) |
| Security & Contracts | `unsafe`, `sandbox`, `requires`, `ensures`, `gc` | Implemented (`ensures` parsed/exported to SMT verifier) |
| Reserved (lexed, not yet parsed) | `class`, `as`, `comptime` | Lexed in `src/lexer.rs` only — **not yet implemented in parser/backend** |

## 2. Proposed Independent HS7 Keywords **[Proposed v1.0 — Not Yet Implemented]**

These are **not** currently recognized by `src/lexer.rs` and are **not** mere renames of Rust keywords — they express HS7's unique security-first model directly:

| Proposed Keyword | Purpose | Maps To |
| --- | --- | --- |
| `secret` | First-class secret declaration (`secret token: Text = ...`) | `Secret<T>` + auto-zeroize |
| `untrusted` | Explicit untrusted input marker | `Untrusted<T>` taint |
| `sanitized` | Explicit validated data marker | `Sanitized<T>` |
| `validate` | Context-specific validator expression | `Sanitized<T>` constructor |
| `grant` | Explicit capability grant block/declaration | `CapKind` token injection |
| `policy` | Named module security policy block | `ModulePolicy` |
| `audit` | First-class audit block (alongside `@audit`) | `AuditMeta` |
| `consttime` | Readable alias for `ct` | `ct fn` verifier |
| `task` | Structured concurrent task scope | `Send`/`Sync` + join scope |
| `contract` | Grouped `requires`/`ensures` block | SMT/runtime contract verifier |

## 3. Keyword Policy
- Never claim a proposed keyword works until it is implemented across `lexer.rs`, `parser.rs`, `ast.rs`, `checker.rs`, `mir.rs`, and backend codegen **with automated tests**.
- Keep existing v0.1 keywords supported during any future transition.
