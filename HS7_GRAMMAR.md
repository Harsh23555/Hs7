# HS7 Grammar Specification

See also [docs/GRAMMAR.md](docs/GRAMMAR.md) for the exact v0.1 parser reference.

## 1. Lexical Structure **[Implemented v0.1]**
- **Whitespace:** skipped (`' '`, `'\t'`, `'\r'`, `'\n'`)
- **Comments:** `// ...` (line) and nested `/* ... */` (block)
- **Identifiers:** `[A-Za-z_][A-Za-z0-9_]*`
- **Integers:** decimal (`42`, `1_000`) and hex (`0x5A7F_31C9`)
- **Strings:** `"..."` with `\n`, `\r`, `\t`, `\\`, `\"`, `\0`, `\uXXXX`, `\u{...}`
- **Attributes:** `@name` or `@name(arg1, key = "value", ...)` (accepts `unsafe` and `gc` inside `@forbid(...)`)

## 2. Concrete v0.1 Grammar **[Implemented v0.1]**

```ebnf
program        = { module_attr | top_item } EOF ;
module_attr    = "@forbid" "(" ("unsafe" | "gc") ")" [";"] ;
top_item       = module_decl | import_decl | { attr } ( pub_item | item ) ;

module_decl    = ("module" | "mod") IDENT [";"] ;
import_decl    = ("import" | "use") IDENT { ("::" | ".") IDENT } [ "::" "{" ident_list "}" ] [";"] ;
ident_list     = IDENT { "," IDENT } [","] ;

pub_item       = "pub" ( const_decl | struct_def | enum_def | trait_def | fn_def ) ;
item           = const_decl | struct_def | enum_def | trait_def | impl_block | extern_fn | fn_def ;

const_decl     = "const" IDENT ":" type "=" expr ";" ;
struct_def     = "struct" IDENT [ generic_params ] "{" { IDENT ":" type ["," | ";"] } "}" ;
enum_def       = "enum" IDENT [ generic_params ] "{" [ variant { "," variant } [","] ] "}" ;
trait_def      = ("trait" | "interface") IDENT [ generic_params ] "{" { trait_method } "}" ;
impl_block     = "impl" IDENT [ "for" IDENT ] "{" { { attr } fn_def } "}" ;
extern_fn      = "extern" STRING "fn" IDENT "(" [ param_list ] ")" [ "->" type ] ";" ;
fn_def         = ["pub"] ["ct"] "fn" IDENT [ generic_params ] "(" [ param_list ] ")"
                 [ "->" type ] { contract } block ;
contract       = ("requires" | "ensures") "(" expr ")" ;

stmt           = let_stmt | const_decl | return_stmt | if_stmt | while_stmt
               | for_stmt | break_stmt | continue_stmt | match_stmt
               | unsafe_stmt | sandbox_stmt | assign_stmt | expr_stmt ;
let_stmt       = "let" ["mut"] IDENT [ ":" type ] "=" expr ";" ;
match_stmt     = "match" expr "{" { pattern [ "if" expr ] "=>" ( block | expr ) [","] } "}" ;
```

## 3. Proposed Independent v1.0 Grammar Extensions **[Proposed — Not Yet Implemented]**

```ebnf
(* Optional readable security-first declarations, lowered to the same HIR/MIR *)
secret_binding = "secret" IDENT ":" type "=" expr [";"] ;
cap_grant_decl = "grant" IDENT { "," IDENT } ";" ;
policy_block   = "policy" IDENT "{" { policy_rule } "}" ;
validate_expr  = "validate" expr "as" type "with" expr ;
task_fn        = "task" "fn" IDENT "(" [ param_list ] ")" [ "->" type ] block ;
```

Every proposed production maps cleanly onto existing HS7 security semantics (`Secret<T>`, `CapKind`, `ModulePolicy`, `Sanitized<T>`, and structured `spawn`/`task_join`) without removing any v0.1 syntax.
