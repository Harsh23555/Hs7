# HS7 Formal Grammar (v0.1 EBNF)

Matches `src/lexer.rs` and `src/parser.rs`.

```ebnf
program        = { module_attr | top_item } EOF ;
module_attr    = "@forbid" "(" ("unsafe" | "gc") ")" [";"] ;
top_item       = module_decl | import_decl | { attr } ( pub_item | item ) ;

module_decl    = ("module" | "mod") IDENT [";"] ;
import_decl    = ("import" | "use") IDENT { "::" IDENT } [ "::" "{" ident_list "}" ] [";"] ;
ident_list     = IDENT { "," IDENT } [","] ;

pub_item       = "pub" ( const_decl | struct_def | enum_def | trait_def | fn_def ) ;
item           = const_decl | struct_def | enum_def | trait_def | impl_block | extern_fn | fn_def ;

attr           = "@" IDENT [ "(" [ attr_arg { "," attr_arg } ] ")" ] ;
attr_arg       = ("unsafe" | "gc" | IDENT) [ "=" ( STRING | IDENT ) ] ;

const_decl     = "const" IDENT ":" type "=" expr ";" ;

struct_def     = "struct" IDENT [ generic_params ] "{" { IDENT ":" type ["," | ";"] } "}" ;
enum_def       = "enum" IDENT [ generic_params ] "{" [ variant { "," variant } [","] ] "}" ;
variant        = IDENT [ "(" type { "," type } ")" ] ;

trait_def      = ("trait" | "interface") IDENT [ generic_params ] "{" { trait_method } "}" ;
trait_method   = ["pub"] "fn" IDENT "(" [ param_list ] ")" [ "->" type ] [";"] ;

impl_block     = "impl" IDENT [ "for" IDENT ] "{" { { attr } fn_def } "}" ;
extern_fn      = "extern" STRING "fn" IDENT "(" [ param_list ] ")" [ "->" type ] ";" ;

fn_def         = ["pub"] ["ct"] "fn" IDENT [ generic_params ] "(" [ param_list ] ")"
                 [ "->" type ] { contract } block ;
contract       = ("requires" | "ensures") "(" expr ")" ;
generic_params = "<" IDENT [ ":" IDENT { "+" IDENT } ] { "," ... } ">" ;
param_list     = param { "," param } [","] ;
param          = IDENT ":" type ;

type           = ( "&" ["mut"] type
                 | "gc" "<" type ">"
                 | "(" ")"
                 | "[" type [ ";" INT ] "]"
                 | ("Vec" | "Box" | "Channel" | "Secret" | "Untrusted" | "Sanitized" | "Option") "<" type ">"
                 | "Result" "<" type "," type ">"
                 | IDENT [ "<" type { "," type } ">" ]
                 ) ["?"] ;

block          = "{" { stmt } "}" ;
stmt           = let_stmt | const_decl | return_stmt | if_stmt | while_stmt
               | for_stmt | break_stmt | continue_stmt | match_stmt
               | unsafe_stmt | sandbox_stmt | assign_stmt | expr_stmt ;

let_stmt       = "let" ["mut"] IDENT [ ":" type ] "=" expr ";" ;
assign_stmt    = IDENT "=" expr ";" ;
return_stmt    = "return" [ expr ] [";"] ;
if_stmt        = "if" expr block [ "else" ( if_stmt | block ) ] ;
while_stmt     = "while" expr block ;
for_stmt       = "for" IDENT "in" expr block ;
break_stmt     = "break" [";"] ;
continue_stmt  = "continue" [";"] ;
unsafe_stmt    = "unsafe" block ;
sandbox_stmt   = "sandbox" "(" sandbox_spec ")" block ;
match_stmt     = "match" expr "{" { pattern [ "if" expr ] "=>" ( block | expr ) [","] } "}" ;
expr_stmt      = expr [";"] ;

pattern        = INT | "-" INT | "true" | "false" | "_"
               | "None" | ("Some" | "Ok" | "Err") [ "(" pattern ")" ]
               | IDENT "::" IDENT [ "(" [ pattern { "," pattern } ] ")" ]
               | IDENT [ "(" [ pattern { "," pattern } ] ")" ] ;

expr           = pratt_expr ;
(* Precedence (low -> high): ||, &&, |, ^, &, == !=, < <= > >=, << >>, + -, * / %, unary (- ! & &mut *), postfix (? [] . () ) *)
```

## Reserved Keywords
`fn`, `pub`, `ct`, `let`, `const`, `mut`, `return`, `if`, `else`, `while`, `break`, `continue`, `for`, `in`, `match`, `unsafe`, `requires`, `ensures`, `struct`, `enum`, `class`, `interface`, `trait`, `impl`, `sandbox`, `extern`, `true`, `false`, `gc`, `as`, `comptime`, `use`, `mod`, `module`, `import`.
