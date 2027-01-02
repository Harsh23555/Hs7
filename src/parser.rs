//! Recursive-descent parser with Pratt precedence climbing for HS7 (Phase 2).

use crate::ast::*;
use crate::diag::{Diagnostic, Span};
use crate::lexer::{Token, TokenKind};

pub struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    diags: Vec<Diagnostic>,
}

impl Parser {
    pub fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            pos: 0,
            diags: Vec::new(),
        }
    }

    pub fn parse_program(mut self) -> Result<Program, Vec<Diagnostic>> {
        let mut module_name = None;
        let mut imports = Vec::new();
        let mut module_attrs = Vec::new();
        let mut policy = ModulePolicy::default();
        let mut consts = Vec::new();
        let mut structs = Vec::new();
        let mut enums = Vec::new();
        let mut traits = Vec::new();
        let mut impls = Vec::new();
        let mut extern_fns = Vec::new();
        let mut functions = Vec::new();

        while !self.is_eof() {
            let mut attrs = Vec::new();
            while self.check(&TokenKind::At) {
                if let Some(attr) = self.parse_attribute() {
                    if attr.name == "forbid" {
                        for arg in &attr.args {
                            if let AttrArg::Ident(id) = arg {
                                match id.as_str() {
                                    "unsafe" => {
                                        policy.forbid_unsafe = true;
                                        policy.forbid_unsafe_span = Some(attr.span);
                                    }
                                    "gc" => {
                                        policy.forbid_gc = true;
                                        policy.forbid_gc_span = Some(attr.span);
                                    }
                                    other => {
                                        self.diags.push(Diagnostic::error(
                                            "E002",
                                            format!("unknown policy `{other}` in @forbid(...)"),
                                            attr.span,
                                        ));
                                    }
                                }
                            }
                        }
                        module_attrs.push(attr);
                        self.eat(&TokenKind::Semi);
                    } else {
                        attrs.push(attr);
                    }
                } else {
                    self.synchronize();
                }
            }

            if self.is_eof() {
                if !attrs.is_empty() {
                    self.diags.push(Diagnostic::error(
                        "E002",
                        "attribute is not attached to any item",
                        attrs[0].span,
                    ));
                }
                break;
            }

            match self.peek_kind() {
                TokenKind::Module | TokenKind::Mod => {
                    self.advance();
                    if let Some(name) = self.expect_ident("expected module name") {
                        module_name = Some(name);
                    }
                    self.eat(&TokenKind::Semi);
                }
                TokenKind::Import | TokenKind::Use => {
                    if let Some(imp) = self.parse_import() {
                        imports.push(imp);
                    } else {
                        self.synchronize();
                    }
                }
                TokenKind::Pub => {
                    // Look ahead to decide pub fn / pub ct fn / pub struct / pub enum
                    match self.peek_offset(1) {
                        Some(TokenKind::Struct) => {
                            self.advance();
                            if let Some(s) = self.parse_struct(attrs, true) {
                                structs.push(s);
                            } else {
                                self.synchronize();
                            }
                        }
                        Some(TokenKind::Enum) => {
                            self.advance();
                            if let Some(e) = self.parse_enum(true) {
                                enums.push(e);
                            } else {
                                self.synchronize();
                            }
                        }
                        Some(TokenKind::Const) => {
                            self.advance();
                            if let Some(c) = self.parse_const_decl(true) {
                                consts.push(c);
                            } else {
                                self.synchronize();
                            }
                        }
                        Some(TokenKind::Trait) | Some(TokenKind::Interface) => {
                            self.advance();
                            if let Some(t) = self.parse_trait(true) {
                                traits.push(t);
                            } else {
                                self.synchronize();
                            }
                        }
                        _ => {
                            if let Some(func) = self.parse_function(attrs) {
                                functions.push(func);
                            } else {
                                self.synchronize();
                            }
                        }
                    }
                }
                TokenKind::Const => {
                    if let Some(c) = self.parse_const_decl(false) {
                        consts.push(c);
                    } else {
                        self.synchronize();
                    }
                }
                TokenKind::Trait | TokenKind::Interface => {
                    if let Some(t) = self.parse_trait(false) {
                        traits.push(t);
                    } else {
                        self.synchronize();
                    }
                }
                TokenKind::Impl => {
                    if let Some(im) = self.parse_impl() {
                        impls.push(im);
                    } else {
                        self.synchronize();
                    }
                }
                TokenKind::Extern => {
                    if let Some(ef) = self.parse_extern_fn(attrs) {
                        extern_fns.push(ef);
                    } else {
                        self.synchronize();
                    }
                }
                TokenKind::Ct | TokenKind::Fn => {
                    if let Some(func) = self.parse_function(attrs) {
                        functions.push(func);
                    } else {
                        self.synchronize();
                    }
                }
                TokenKind::Struct => {
                    if let Some(s) = self.parse_struct(attrs, false) {
                        structs.push(s);
                    } else {
                        self.synchronize();
                    }
                }
                TokenKind::Enum => {
                    if let Some(e) = self.parse_enum(false) {
                        enums.push(e);
                    } else {
                        self.synchronize();
                    }
                }
                _ => {
                    let span = self.current_span();
                    let found = format!("{:?}", self.peek_kind());
                    self.diags.push(Diagnostic::error(
                        "E002",
                        format!("unexpected top-level token {found}; expected `module`, `import`, `fn`, `struct`, `enum`, or `@attribute`"),
                        span,
                    ));
                    self.advance();
                }
            }
        }

        if self.diags.is_empty() {
            Ok(Program {
                module_name,
                imports,
                module_attrs,
                policy,
                consts,
                structs,
                enums,
                traits,
                impls,
                extern_fns,
                functions,
            })
        } else {
            Err(self.diags)
        }
    }

    fn parse_import(&mut self) -> Option<ImportDecl> {
        let span = self.advance().span; // import / use
        let mut path = Vec::new();
        path.push(self.expect_ident("expected module name after `import`")?);

        let mut items = None;
        while self.eat(&TokenKind::ColonColon) || self.eat(&TokenKind::Dot) {
            if self.eat(&TokenKind::LBrace) {
                let mut selected = Vec::new();
                while !self.check(&TokenKind::RBrace) && !self.is_eof() {
                    selected.push(self.expect_ident("expected imported item name")?);
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
                self.expect(&TokenKind::RBrace, "expected `}` after import list")?;
                items = Some(selected);
                break;
            }
            path.push(self.expect_ident("expected module segment after `::` or `.`")?);
        }
        self.eat(&TokenKind::Semi);
        Some(ImportDecl { path, items, span })
    }

    fn parse_attribute(&mut self) -> Option<Attribute> {
        let at_tok = self.expect(&TokenKind::At, "expected `@`")?;
        let name = self.expect_ident("expected attribute name after `@`")?;
        let mut args = Vec::new();

        if self.eat(&TokenKind::LParen) {
            while !self.check(&TokenKind::RParen) && !self.is_eof() {
                let key = match self.peek_kind().clone() {
                    TokenKind::Ident(id) => {
                        self.advance();
                        id
                    }
                    TokenKind::Unsafe => {
                        self.advance();
                        "unsafe".to_string()
                    }
                    TokenKind::Gc => {
                        self.advance();
                        "gc".to_string()
                    }
                    _ => {
                        self.diags.push(Diagnostic::error(
                            "E002",
                            "expected identifier inside attribute arguments",
                            self.current_span(),
                        ));
                        return None;
                    }
                };
                if self.eat(&TokenKind::Eq) {
                    let val = match self.peek_kind().clone() {
                        TokenKind::Str(s) => {
                            self.advance();
                            s
                        }
                        TokenKind::Ident(id) => {
                            self.advance();
                            id
                        }
                        _ => {
                            self.diags.push(Diagnostic::error(
                                "E002",
                                "expected string or identifier value in attribute argument",
                                self.current_span(),
                            ));
                            return None;
                        }
                    };
                    args.push(AttrArg::Named { key, value: val });
                } else {
                    args.push(AttrArg::Ident(key));
                }

                if !self.eat(&TokenKind::Comma) {
                    break;
                }
            }
            self.expect(&TokenKind::RParen, "expected `)` after attribute arguments")?;
        }

        Some(Attribute {
            name,
            args,
            span: at_tok.span,
        })
    }

    fn extract_audit_meta(attrs: &[Attribute]) -> Option<AuditMeta> {
        for attr in attrs {
            if attr.name == "audit" {
                let mut id = String::new();
                let mut reason = String::new();
                for arg in &attr.args {
                    if let AttrArg::Named { key, value } = arg {
                        match key.as_str() {
                            "id" => id = value.clone(),
                            "reason" => reason = value.clone(),
                            _ => {}
                        }
                    }
                }
                return Some(AuditMeta {
                    id,
                    reason,
                    span: attr.span,
                });
            }
        }
        None
    }

    fn parse_struct(&mut self, attrs: Vec<Attribute>, is_pub: bool) -> Option<StructDef> {
        let start = self.expect(&TokenKind::Struct, "expected `struct`")?.span;
        let name = self.expect_ident("expected struct name")?;
        let generics = self.parse_generic_params()?;
        let repr_c = attrs.iter().any(|a| {
            a.name == "repr"
                && a.args
                    .iter()
                    .any(|arg| matches!(arg, AttrArg::Ident(id) if id == "C"))
        });

        self.expect(&TokenKind::LBrace, "expected `{` after struct name")?;
        let mut fields = Vec::new();
        while !self.check(&TokenKind::RBrace) && !self.is_eof() {
            let fspan = self.current_span();
            let fname = self.expect_ident("expected field name")?;
            self.expect(&TokenKind::Colon, "expected `:` after field name")?;
            let fty = self.parse_type()?;
            fields.push(StructField {
                name: fname,
                ty: fty,
                span: fspan,
            });
            if !self.eat(&TokenKind::Comma) {
                self.eat(&TokenKind::Semi);
            }
        }
        self.expect(&TokenKind::RBrace, "expected `}` after struct fields")?;

        Some(StructDef {
            name,
            is_pub,
            module: None,
            generics,
            attrs,
            repr_c,
            fields,
            span: start,
        })
    }

    fn parse_enum(&mut self, is_pub: bool) -> Option<EnumDef> {
        let start = self.expect(&TokenKind::Enum, "expected `enum`")?.span;
        let name = self.expect_ident("expected enum name")?;
        let generics = self.parse_generic_params()?;
        self.expect(&TokenKind::LBrace, "expected `{` after enum name")?;
        let mut variants = Vec::new();
        while !self.check(&TokenKind::RBrace) && !self.is_eof() {
            let vspan = self.current_span();
            let vname = self.expect_ident("expected enum variant name")?;
            let mut fields = Vec::new();
            if self.eat(&TokenKind::LParen) {
                while !self.check(&TokenKind::RParen) && !self.is_eof() {
                    fields.push(self.parse_type()?);
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
                self.expect(&TokenKind::RParen, "expected `)` after enum variant payload")?;
            }
            variants.push(EnumVariant {
                name: vname,
                fields,
                span: vspan,
            });
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RBrace, "expected `}` after enum variants")?;
        Some(EnumDef {
            name,
            is_pub,
            module: None,
            generics,
            variants,
            span: start,
        })
    }

    fn parse_trait(&mut self, is_pub: bool) -> Option<TraitDef> {
        let start = self.advance().span; // trait or interface
        let name = self.expect_ident("expected trait/interface name")?;
        let generics = self.parse_generic_params()?;
        self.expect(&TokenKind::LBrace, "expected `{` after trait name")?;
        let mut methods = Vec::new();
        while !self.check(&TokenKind::RBrace) && !self.is_eof() {
            let mspan = self.current_span();
            self.eat(&TokenKind::Pub);
            self.expect(&TokenKind::Fn, "expected `fn` in trait definition")?;
            let mname = self.expect_ident("expected method name")?;
            self.expect(&TokenKind::LParen, "expected `(` after method name")?;
            let mut params = Vec::new();
            while !self.check(&TokenKind::RParen) && !self.is_eof() {
                let pspan = self.current_span();
                let pname = self.expect_ident("expected parameter name")?;
                self.expect(&TokenKind::Colon, "expected `:` after parameter name")?;
                let pty = self.parse_type()?;
                params.push(Param {
                    name: pname,
                    ty: pty,
                    span: pspan,
                });
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
            }
            self.expect(&TokenKind::RParen, "expected `)` after method params")?;
            let ret_type = if self.eat(&TokenKind::Arrow) {
                self.parse_type()?
            } else {
                Type::Unit
            };
            self.eat(&TokenKind::Semi);
            methods.push(TraitMethodSig {
                name: mname,
                params,
                ret_type,
                span: mspan,
            });
        }
        self.expect(&TokenKind::RBrace, "expected `}` after trait body")?;
        Some(TraitDef {
            name,
            is_pub,
            module: None,
            generics,
            methods,
            span: start,
        })
    }

    fn parse_extern_fn(&mut self, attrs: Vec<Attribute>) -> Option<ExternFnDecl> {
        let start = self.expect(&TokenKind::Extern, "expected `extern`")?.span;
        let abi = match self.peek_kind().clone() {
            TokenKind::Str(s) => {
                self.advance();
                s
            }
            _ => {
                self.diags.push(Diagnostic::error(
                    "E002",
                    "expected ABI string literal (e.g. \"C\") after `extern`",
                    self.current_span(),
                ));
                return None;
            }
        };
        self.expect(&TokenKind::Fn, "expected `fn` after `extern \"C\"`")?;
        let name = self.expect_ident("expected extern function name")?;
        self.expect(&TokenKind::LParen, "expected `(` after extern function name")?;
        let mut params = Vec::new();
        while !self.check(&TokenKind::RParen) && !self.is_eof() {
            let pspan = self.current_span();
            let pname = self.expect_ident("expected parameter name")?;
            self.expect(&TokenKind::Colon, "expected `:` after parameter name")?;
            let pty = self.parse_type()?;
            params.push(Param {
                name: pname,
                ty: pty,
                span: pspan,
            });
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RParen, "expected `)` after extern parameters")?;
        let ret_type = if self.eat(&TokenKind::Arrow) {
            self.parse_type()?
        } else {
            Type::Unit
        };
        self.expect(&TokenKind::Semi, "expected `;` after `extern` declaration")?;
        let audit = Self::extract_audit_meta(&attrs);
        Some(ExternFnDecl {
            name,
            abi,
            module: None,
            attrs,
            audit,
            params,
            ret_type,
            span: start,
        })
    }

    fn parse_impl(&mut self) -> Option<ImplBlock> {
        let start = self.expect(&TokenKind::Impl, "expected `impl`")?.span;
        let first = self.expect_ident("expected trait or type name after `impl`")?;
        let (trait_name, target_type) = if matches!(self.peek_kind(), TokenKind::For) {
            self.advance();
            let target = self.expect_ident("expected target type name after `for`")?;
            (Some(first), target)
        } else {
            (None, first)
        };
        self.expect(&TokenKind::LBrace, "expected `{` after `impl` header")?;
        let mut methods = Vec::new();
        while !self.check(&TokenKind::RBrace) && !self.is_eof() {
            let mut attrs = Vec::new();
            while self.check(&TokenKind::At) {
                if let Some(a) = self.parse_attribute() {
                    attrs.push(a);
                }
            }
            if let Some(func) = self.parse_function(attrs) {
                methods.push(func);
            } else {
                self.synchronize();
            }
        }
        self.expect(&TokenKind::RBrace, "expected `}` after `impl` block")?;
        Some(ImplBlock {
            trait_name,
            target_type,
            module: None,
            methods,
            span: start,
        })
    }

    fn parse_generic_params(&mut self) -> Option<Vec<GenericParam>> {
        let mut params = Vec::new();
        if !self.eat(&TokenKind::Lt) {
            return Some(params);
        }
        while !self.check(&TokenKind::Gt) && !self.is_eof() {
            let gspan = self.current_span();
            let name = self.expect_ident("expected generic type parameter name")?;
            let mut bounds = Vec::new();
            if self.eat(&TokenKind::Colon) {
                loop {
                    bounds.push(self.expect_ident("expected trait bound name")?);
                    if !self.eat(&TokenKind::Plus) {
                        break;
                    }
                }
            }
            params.push(GenericParam {
                name,
                bounds,
                span: gspan,
            });
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::Gt, "expected `>` after generic parameters")?;
        Some(params)
    }

    fn parse_function(&mut self, attrs: Vec<Attribute>) -> Option<Function> {
        let start_span = self.current_span();
        let is_pub = self.eat(&TokenKind::Pub);
        let is_ct = self.eat(&TokenKind::Ct);
        let fn_tok = self.expect(&TokenKind::Fn, "expected `fn`")?;
        let name = self.expect_ident("expected function name")?;
        let generics = self.parse_generic_params()?;

        self.expect(&TokenKind::LParen, "expected `(` after function name")?;
        let mut params = Vec::new();
        while !self.check(&TokenKind::RParen) && !self.is_eof() {
            let pspan = self.current_span();
            let pname = self.expect_ident("expected parameter name")?;
            self.expect(&TokenKind::Colon, "expected `:` after parameter name")?;
            let pty = self.parse_type()?;
            params.push(Param {
                name: pname,
                ty: pty,
                span: pspan,
            });
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RParen, "expected `)` after parameters")?;

        let ret_type = if self.eat(&TokenKind::Arrow) {
            self.parse_type()?
        } else {
            Type::Unit
        };

        let mut requires = Vec::new();
        let mut ensures = Vec::new();
        loop {
            if self.eat(&TokenKind::Requires) {
                let rspan = self.prev_span();
                self.expect(&TokenKind::LParen, "expected `(` after `requires`")?;
                let expr = self.parse_expr(0)?;
                let text = expr.pretty();
                self.expect(&TokenKind::RParen, "expected `)` after contract expression")?;
                requires.push(Contract {
                    expr,
                    text,
                    span: rspan,
                });
            } else if self.eat(&TokenKind::Ensures) {
                let espan = self.prev_span();
                self.expect(&TokenKind::LParen, "expected `(` after `ensures`")?;
                let expr = self.parse_expr(0)?;
                let text = expr.pretty();
                self.expect(&TokenKind::RParen, "expected `)` after contract expression")?;
                ensures.push(Contract {
                    expr,
                    text,
                    span: espan,
                });
            } else {
                break;
            }
        }

        let body = self.parse_block()?;
        let audit = Self::extract_audit_meta(&attrs);
        let is_test = attrs.iter().any(|a| a.name == "test");
        let should_panic = attrs.iter().any(|a| a.name == "should_panic");

        Some(Function {
            name,
            is_pub,
            is_ct,
            is_test,
            should_panic,
            module: None,
            attrs,
            audit,
            generics,
            params,
            ret_type,
            requires,
            ensures,
            body,
            span: if is_pub || is_ct {
                start_span
            } else {
                fn_tok.span
            },
        })
    }

    fn parse_type(&mut self) -> Option<Type> {
        let base = if self.eat(&TokenKind::Amp) {
            let is_mut = self.eat(&TokenKind::Mut);
            let inner = self.parse_type()?;
            Type::Ref(Box::new(inner), is_mut)
        } else if self.eat(&TokenKind::Gc) {
            self.expect(&TokenKind::Lt, "expected `<` after `gc`")?;
            let inner = self.parse_type()?;
            self.expect_gt("expected `>` after gc type argument")?;
            Type::Gc(Box::new(inner))
        } else if self.eat(&TokenKind::LParen) {
            self.expect(&TokenKind::RParen, "expected `)` for unit type `()`")?;
            Type::Unit
        } else if self.eat(&TokenKind::LBracket) {
            let elem = self.parse_type()?;
            let ty = if self.eat(&TokenKind::Semi) {
                match self.peek_kind().clone() {
                    TokenKind::Int(n) if n >= 0 => {
                        self.advance();
                        Type::Array(Box::new(elem), Some(n as usize))
                    }
                    _ => {
                        self.diags.push(Diagnostic::error(
                            "E002",
                            "expected non-negative integer array length",
                            self.current_span(),
                        ));
                        return None;
                    }
                }
            } else {
                Type::Slice(Box::new(elem))
            };
            self.expect(&TokenKind::RBracket, "expected `]` in array/slice type")?;
            ty
        } else {
            let name = self.expect_ident("expected type name")?;
            match name.as_str() {
                "i64" => Type::I64,
                "i32" => Type::I32,
                "u64" => Type::U64,
                "u8" => Type::U8,
                "usize" => Type::Usize,
                "bool" => Type::Bool,
                "str" => Type::Str,
                "String" => Type::OwnedString,
                "Vec" => {
                    self.expect(&TokenKind::Lt, "expected `<` after `Vec`")?;
                    let inner = self.parse_type()?;
                    self.expect_gt("expected `>` after `Vec<...>`")?;
                    Type::Vec(Box::new(inner))
                }
                "Box" => {
                    self.expect(&TokenKind::Lt, "expected `<` after `Box`")?;
                    let inner = self.parse_type()?;
                    self.expect_gt("expected `>` after `Box<...>`")?;
                    Type::Box(Box::new(inner))
                }
                "Channel" => {
                    self.expect(&TokenKind::Lt, "expected `<` after `Channel`")?;
                    let inner = self.parse_type()?;
                    self.expect_gt("expected `>` after `Channel<...>`")?;
                    Type::Channel(Box::new(inner))
                }
                "Secret" => {
                    self.expect(&TokenKind::Lt, "expected `<` after `Secret`")?;
                    let inner = self.parse_type()?;
                    self.expect_gt("expected `>` after `Secret<...>`")?;
                    Type::Secret(Box::new(inner))
                }
                "Untrusted" => {
                    self.expect(&TokenKind::Lt, "expected `<` after `Untrusted`")?;
                    let inner = self.parse_type()?;
                    self.expect_gt("expected `>` after `Untrusted<...>`")?;
                    Type::Untrusted(Box::new(inner))
                }
                "Sanitized" => {
                    self.expect(&TokenKind::Lt, "expected `<` after `Sanitized`")?;
                    let inner = self.parse_type()?;
                    self.expect_gt("expected `>` after `Sanitized<...>`")?;
                    Type::Sanitized(Box::new(inner))
                }
                "Option" => {
                    self.expect(&TokenKind::Lt, "expected `<` after `Option`")?;
                    let inner = self.parse_type()?;
                    self.expect_gt("expected `>` after `Option<...>`")?;
                    Type::Option(Box::new(inner))
                }
                "Result" => {
                    self.expect(&TokenKind::Lt, "expected `<` after `Result`")?;
                    let ok = self.parse_type()?;
                    self.expect(&TokenKind::Comma, "expected `,` in `Result<T, E>`")?;
                    let err = self.parse_type()?;
                    self.expect_gt("expected `>` after `Result<T, E>`")?;
                    Type::Result(Box::new(ok), Box::new(err))
                }
                other => {
                    if let Some(cap) = CapKind::from_name(other) {
                        Type::Cap(cap)
                    } else {
                        if self.eat(&TokenKind::Lt) {
                            while !self.check(&TokenKind::Gt)
                                && !self.check(&TokenKind::Shr)
                                && !self.is_eof()
                            {
                                let _ = self.parse_type()?;
                                if !self.eat(&TokenKind::Comma) {
                                    break;
                                }
                            }
                            self.expect_gt("expected `>` after generic type arguments")?;
                        }
                        Type::Named(other.to_string())
                    }
                }
            }
        };

        if self.eat(&TokenKind::Question) {
            Some(Type::Option(Box::new(base)))
        } else {
            Some(base)
        }
    }

    fn parse_block(&mut self) -> Option<Vec<Stmt>> {
        self.expect(&TokenKind::LBrace, "expected `{`")?;
        let mut stmts = Vec::new();
        while !self.check(&TokenKind::RBrace) && !self.is_eof() {
            if let Some(s) = self.parse_stmt() {
                stmts.push(s);
            } else {
                self.synchronize_stmt();
            }
        }
        self.expect(&TokenKind::RBrace, "expected `}`")?;
        Some(stmts)
    }

    fn parse_stmt(&mut self) -> Option<Stmt> {
        match self.peek_kind() {
            TokenKind::Let => self.parse_let(),
            TokenKind::Const => self.parse_local_const(),
            TokenKind::Return => self.parse_return(),
            TokenKind::If => self.parse_if(),
            TokenKind::While => self.parse_while(),
            TokenKind::Break => {
                let span = self.advance().span;
                self.eat(&TokenKind::Semi);
                Some(Stmt::Break { span })
            }
            TokenKind::Continue => {
                let span = self.advance().span;
                self.eat(&TokenKind::Semi);
                Some(Stmt::Continue { span })
            }
            TokenKind::For => self.parse_for(),
            TokenKind::Match => self.parse_match_stmt(),
            TokenKind::Unsafe => {
                let span = self.advance().span;
                let body = self.parse_block()?;
                Some(Stmt::UnsafeBlock { body, span })
            }
            TokenKind::Sandbox => self.parse_sandbox(),
            TokenKind::Ident(_) if matches!(self.peek_offset(1), Some(TokenKind::Eq)) => {
                let span = self.current_span();
                let name = self.expect_ident("expected identifier")?;
                self.expect(&TokenKind::Eq, "expected `=`")?;
                let value = self.parse_expr(0)?;
                self.eat(&TokenKind::Semi);
                Some(Stmt::Assign { name, value, span })
            }
            _ => {
                let span = self.current_span();
                let expr = self.parse_expr(0)?;
                self.eat(&TokenKind::Semi);
                Some(Stmt::Expr { expr, span })
            }
        }
    }

    fn parse_const_decl(&mut self, is_pub: bool) -> Option<ConstDecl> {
        let span = self.expect(&TokenKind::Const, "expected `const`")?.span;
        let name = self.expect_ident("expected constant name after `const`")?;
        self.expect(&TokenKind::Colon, "expected `: Type` after `const` name")?;
        let ty = self.parse_type()?;
        self.expect(&TokenKind::Eq, "expected `=` in `const` declaration")?;
        let value = self.parse_expr(0)?;
        self.expect(&TokenKind::Semi, "expected `;` after `const` declaration")?;
        Some(ConstDecl {
            name,
            is_pub,
            module: None,
            ty,
            value,
            span,
        })
    }

    fn parse_local_const(&mut self) -> Option<Stmt> {
        let c = self.parse_const_decl(false)?;
        Some(Stmt::Let {
            name: c.name,
            is_mut: false,
            ty: Some(c.ty),
            value: c.value,
            span: c.span,
        })
    }

    fn parse_let(&mut self) -> Option<Stmt> {
        let span = self.expect(&TokenKind::Let, "expected `let`")?.span;
        let is_mut = self.eat(&TokenKind::Mut);
        let name = self.expect_ident("expected variable name after `let`")?;
        let ty = if self.eat(&TokenKind::Colon) {
            Some(self.parse_type()?)
        } else {
            None
        };
        self.expect(&TokenKind::Eq, "expected `=` in `let` binding")?;
        let value = self.parse_expr(0)?;
        self.expect(&TokenKind::Semi, "expected `;` after `let` binding")?;
        Some(Stmt::Let {
            name,
            is_mut,
            ty,
            value,
            span,
        })
    }

    fn parse_return(&mut self) -> Option<Stmt> {
        let span = self.expect(&TokenKind::Return, "expected `return`")?.span;
        let value = if self.check(&TokenKind::Semi) || self.check(&TokenKind::RBrace) {
            None
        } else {
            Some(self.parse_expr(0)?)
        };
        self.eat(&TokenKind::Semi);
        Some(Stmt::Return { value, span })
    }

    fn parse_if(&mut self) -> Option<Stmt> {
        let span = self.expect(&TokenKind::If, "expected `if`")?.span;
        let cond = self.parse_expr(0)?;
        let then_body = self.parse_block()?;
        let else_body = if self.eat(&TokenKind::Else) {
            if self.check(&TokenKind::If) {
                let nested = self.parse_if()?;
                Some(vec![nested])
            } else {
                Some(self.parse_block()?)
            }
        } else {
            None
        };
        Some(Stmt::If {
            cond,
            then_body,
            else_body,
            span,
        })
    }

    fn parse_while(&mut self) -> Option<Stmt> {
        let span = self.expect(&TokenKind::While, "expected `while`")?.span;
        let cond = self.parse_expr(0)?;
        let body = self.parse_block()?;
        Some(Stmt::While { cond, body, span })
    }

    fn parse_sandbox(&mut self) -> Option<Stmt> {
        let span = self.expect(&TokenKind::Sandbox, "expected `sandbox`")?.span;
        self.expect(&TokenKind::LParen, "expected `(` after `sandbox`")?;
        let mut mem_limit = 65536i64;
        let mut timeout_ms = 1000i64;
        let mut allowed_caps = Vec::new();
        let mut pos_idx = 0usize;

        while !self.check(&TokenKind::RParen) && !self.is_eof() {
            // Support both named (`mem_limit: 1024`) and positional (`1024, 500, [CryptoRngCap]`) forms.
            if matches!(self.peek_kind(), TokenKind::Ident(_))
                && matches!(self.peek_offset(1), Some(TokenKind::Colon))
            {
                let key = self.expect_ident("expected sandbox parameter name")?;
                self.expect(&TokenKind::Colon, "expected `:`")?;
                match key.as_str() {
                    "mem_limit" => {
                        if let TokenKind::Int(v) = self.peek_kind().clone() {
                            self.advance();
                            mem_limit = v;
                        } else {
                            self.diags.push(Diagnostic::error(
                                "E002",
                                "expected integer byte limit for `mem_limit`",
                                self.current_span(),
                            ));
                            return None;
                        }
                    }
                    "timeout" => {
                        if let TokenKind::Int(v) = self.peek_kind().clone() {
                            self.advance();
                            timeout_ms = v;
                        } else {
                            self.diags.push(Diagnostic::error(
                                "E002",
                                "expected integer milliseconds for `timeout`",
                                self.current_span(),
                            ));
                            return None;
                        }
                    }
                    "caps" => {
                        allowed_caps = self.parse_cap_list()?;
                    }
                    other => {
                        self.diags.push(Diagnostic::error(
                            "E002",
                            format!("unknown sandbox parameter `{other}`"),
                            self.current_span(),
                        ));
                        return None;
                    }
                }
            } else {
                match pos_idx {
                    0 => {
                        if let TokenKind::Int(v) = self.peek_kind().clone() {
                            self.advance();
                            mem_limit = v;
                        } else {
                            self.diags.push(Diagnostic::error(
                                "E002",
                                "expected integer `mem_limit`",
                                self.current_span(),
                            ));
                            return None;
                        }
                    }
                    1 => {
                        if let TokenKind::Int(v) = self.peek_kind().clone() {
                            self.advance();
                            timeout_ms = v;
                        } else {
                            self.diags.push(Diagnostic::error(
                                "E002",
                                "expected integer `timeout`",
                                self.current_span(),
                            ));
                            return None;
                        }
                    }
                    2 => {
                        allowed_caps = self.parse_cap_list()?;
                    }
                    _ => {
                        self.diags.push(Diagnostic::error(
                            "E002",
                            "too many arguments in `sandbox(...)`",
                            self.current_span(),
                        ));
                        return None;
                    }
                }
                pos_idx += 1;
            }
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RParen, "expected `)` after sandbox spec")?;
        let body = self.parse_block()?;
        Some(Stmt::Sandbox {
            spec: SandboxSpec {
                mem_limit,
                timeout_ms,
                allowed_caps,
            },
            body,
            span,
        })
    }

    fn parse_cap_list(&mut self) -> Option<Vec<CapKind>> {
        self.expect(&TokenKind::LBracket, "expected `[` for sandbox capability list")?;
        let mut caps = Vec::new();
        while !self.check(&TokenKind::RBracket) && !self.is_eof() {
            let cname = self.expect_ident("expected capability name")?;
            match CapKind::from_name(&cname) {
                Some(cap) => caps.push(cap),
                None => {
                    self.diags.push(Diagnostic::error(
                        "S501",
                        format!("unknown capability `{cname}` in sandbox allowlist"),
                        self.prev_span(),
                    ));
                }
            }
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RBracket, "expected `]` after sandbox capability list")?;
        Some(caps)
    }

    fn parse_for(&mut self) -> Option<Stmt> {
        let span = self.expect(&TokenKind::For, "expected `for`")?.span;
        let var = self.expect_ident("expected loop variable name after `for`")?;
        self.expect(&TokenKind::In, "expected `in` after `for` loop variable")?;
        let iter = self.parse_expr(0)?;
        let body = self.parse_block()?;
        Some(Stmt::For {
            var,
            iter,
            body,
            span,
        })
    }

    fn parse_pattern(&mut self) -> Option<Pattern> {
        match self.peek_kind().clone() {
            TokenKind::Int(v) => {
                self.advance();
                Some(Pattern::Int(v))
            }
            TokenKind::Minus => {
                self.advance();
                if let TokenKind::Int(v) = self.peek_kind().clone() {
                    self.advance();
                    Some(Pattern::Int(-v))
                } else {
                    self.diags.push(Diagnostic::error(
                        "E002",
                        "expected integer literal after `-` in pattern",
                        self.current_span(),
                    ));
                    None
                }
            }
            TokenKind::True => {
                self.advance();
                Some(Pattern::Bool(true))
            }
            TokenKind::False => {
                self.advance();
                Some(Pattern::Bool(false))
            }
            TokenKind::Ident(s) => {
                self.advance();
                if s == "_" {
                    return Some(Pattern::Wildcard);
                }
                if self.eat(&TokenKind::ColonColon) {
                    let variant = self.expect_ident("expected variant name after `::`")?;
                    let subpatterns = self.parse_subpatterns()?;
                    let bindings = extract_simple_bindings(&subpatterns);
                    return Some(Pattern::EnumVariant {
                        enum_name: Some(s),
                        variant,
                        bindings,
                        subpatterns,
                    });
                }
                match s.as_str() {
                    "None" => Some(Pattern::None),
                    "Some" => {
                        if self.eat(&TokenKind::LParen) {
                            let inner = self.parse_pattern()?;
                            self.expect(&TokenKind::RParen, "expected `)` in `Some(...)`")?;
                            match inner {
                                Pattern::Ident(b) => Some(Pattern::Some(b)),
                                Pattern::Wildcard => Some(Pattern::Some("_".to_string())),
                                other => Some(Pattern::SomePat(Box::new(other))),
                            }
                        } else {
                            Some(Pattern::Some("_".to_string()))
                        }
                    }
                    "Ok" => {
                        if self.eat(&TokenKind::LParen) {
                            let inner = self.parse_pattern()?;
                            self.expect(&TokenKind::RParen, "expected `)` in `Ok(...)`")?;
                            match inner {
                                Pattern::Ident(b) => Some(Pattern::Ok(b)),
                                Pattern::Wildcard => Some(Pattern::Ok("_".to_string())),
                                other => Some(Pattern::OkPat(Box::new(other))),
                            }
                        } else {
                            Some(Pattern::Ok("_".to_string()))
                        }
                    }
                    "Err" => {
                        if self.eat(&TokenKind::LParen) {
                            let inner = self.parse_pattern()?;
                            self.expect(&TokenKind::RParen, "expected `)` in `Err(...)`")?;
                            match inner {
                                Pattern::Ident(b) => Some(Pattern::Err(b)),
                                Pattern::Wildcard => Some(Pattern::Err("_".to_string())),
                                other => Some(Pattern::ErrPat(Box::new(other))),
                            }
                        } else {
                            Some(Pattern::Err("_".to_string()))
                        }
                    }
                    _ => {
                        if self.check(&TokenKind::LParen) {
                            let subpatterns = self.parse_subpatterns()?;
                            let bindings = extract_simple_bindings(&subpatterns);
                            Some(Pattern::EnumVariant {
                                enum_name: None,
                                variant: s,
                                bindings,
                                subpatterns,
                            })
                        } else {
                            Some(Pattern::Ident(s))
                        }
                    }
                }
            }
            _ => {
                self.diags.push(Diagnostic::error(
                    "E002",
                    "expected match pattern",
                    self.current_span(),
                ));
                None
            }
        }
    }

    fn parse_subpatterns(&mut self) -> Option<Vec<Pattern>> {
        let mut subs = Vec::new();
        if self.eat(&TokenKind::LParen) {
            while !self.check(&TokenKind::RParen) && !self.is_eof() {
                subs.push(self.parse_pattern()?);
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
            }
            self.expect(&TokenKind::RParen, "expected `)` in pattern")?;
        }
        Some(subs)
    }

    fn parse_match_stmt(&mut self) -> Option<Stmt> {
        let span = self.expect(&TokenKind::Match, "expected `match`")?.span;
        let scrutinee = self.parse_expr(0)?;
        self.expect(&TokenKind::LBrace, "expected `{` after `match` expression")?;
        let mut arms = Vec::new();
        while !self.check(&TokenKind::RBrace) && !self.is_eof() {
            let aspan = self.current_span();
            let pattern = self.parse_pattern()?;
            let guard = if self.eat(&TokenKind::If) {
                Some(self.parse_expr(0)?)
            } else {
                None
            };
            self.expect(&TokenKind::FatArrow, "expected `=>` after match pattern")?;
            let body = if self.check(&TokenKind::LBrace) {
                self.parse_block()?
            } else {
                let expr = self.parse_expr(0)?;
                let espan = expr.span;
                vec![Stmt::Expr { expr, span: espan }]
            };
            self.eat(&TokenKind::Comma);
            arms.push(MatchArm {
                pattern,
                guard,
                body,
                span: aspan,
            });
        }
        self.expect(&TokenKind::RBrace, "expected `}` after match arms")?;
        Some(Stmt::Match {
            scrutinee,
            arms,
            span,
        })
    }

    fn parse_match_expr(&mut self) -> Option<Expr> {
        let span = self.expect(&TokenKind::Match, "expected `match`")?.span;
        let scrutinee = self.parse_expr(0)?;
        self.expect(&TokenKind::LBrace, "expected `{` after `match` expression")?;
        let mut arms = Vec::new();
        while !self.check(&TokenKind::RBrace) && !self.is_eof() {
            let aspan = self.current_span();
            let pattern = self.parse_pattern()?;
            let guard = if self.eat(&TokenKind::If) {
                Some(self.parse_expr(0)?)
            } else {
                None
            };
            self.expect(&TokenKind::FatArrow, "expected `=>` after match pattern")?;
            let expr = if self.check(&TokenKind::LBrace) {
                self.advance();
                let e = self.parse_expr(0)?;
                self.eat(&TokenKind::Semi);
                self.expect(&TokenKind::RBrace, "expected `}` after match arm block")?;
                e
            } else {
                self.parse_expr(0)?
            };
            self.eat(&TokenKind::Comma);
            arms.push(MatchExprArm {
                pattern,
                guard,
                expr,
                span: aspan,
            });
        }
        self.expect(&TokenKind::RBrace, "expected `}` after match arms")?;
        Some(Expr {
            kind: ExprKind::Match {
                scrutinee: Box::new(scrutinee),
                arms,
            },
            span,
        })
    }

    fn parse_closure(&mut self) -> Option<Expr> {
        let span = self.current_span();
        let mut params = Vec::new();
        if self.eat(&TokenKind::PipePipe) {
            // zero-argument closure `|| ...`
        } else {
            self.expect(&TokenKind::Pipe, "expected `|` starting closure")?;
            while !self.check(&TokenKind::Pipe) && !self.is_eof() {
                let pspan = self.current_span();
                let pname = self.expect_ident("expected closure parameter name")?;
                let pty = if self.eat(&TokenKind::Colon) {
                    self.parse_type()?
                } else {
                    Type::I64
                };
                params.push(Param {
                    name: pname,
                    ty: pty,
                    span: pspan,
                });
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
            }
            self.expect(&TokenKind::Pipe, "expected `|` ending closure parameters")?;
        }

        let ret_type = if self.eat(&TokenKind::Arrow) {
            self.parse_type()?
        } else {
            Type::Unit
        };

        let body = if self.check(&TokenKind::LBrace) {
            self.parse_block()?
        } else {
            let expr = self.parse_expr(0)?;
            let espan = expr.span;
            vec![Stmt::Return {
                value: Some(expr),
                span: espan,
            }]
        };

        Some(Expr {
            kind: ExprKind::Closure {
                params,
                ret_type,
                body,
            },
            span,
        })
    }

    // Pratt precedence climbing expression parser.
    fn parse_expr(&mut self, min_bp: u8) -> Option<Expr> {
        let mut lhs = self.parse_prefix()?;

        loop {
            // Postfix operators: `?`, indexing `[...]`, and field access `.field`.
            if self.check(&TokenKind::Question) {
                let span = self.advance().span;
                lhs = Expr {
                    kind: ExprKind::Try {
                        expr: Box::new(lhs),
                    },
                    span,
                };
                continue;
            }
            if self.check(&TokenKind::LBracket) {
                let span = self.advance().span;
                let index = self.parse_expr(0)?;
                self.expect(&TokenKind::RBracket, "expected `]` after index expression")?;
                lhs = Expr {
                    kind: ExprKind::Index {
                        object: Box::new(lhs),
                        index: Box::new(index),
                    },
                    span,
                };
                continue;
            }
            if self.check(&TokenKind::Dot) {
                let span = self.advance().span;
                let member = self.expect_ident("expected field or method name after `.`")?;
                if self.eat(&TokenKind::LParen) {
                    let mut args = Vec::new();
                    while !self.check(&TokenKind::RParen) && !self.is_eof() {
                        args.push(self.parse_expr(0)?);
                        if !self.eat(&TokenKind::Comma) {
                            break;
                        }
                    }
                    self.expect(&TokenKind::RParen, "expected `)` after method arguments")?;
                    lhs = Expr {
                        kind: ExprKind::MethodCall {
                            object: Box::new(lhs),
                            method: member,
                            args,
                        },
                        span,
                    };
                } else {
                    lhs = Expr {
                        kind: ExprKind::Field {
                            object: Box::new(lhs),
                            field: member,
                        },
                        span,
                    };
                }
                continue;
            }

            // Range operators `..` and `..=` (lowest precedence above statement delimiters)
            if matches!(self.peek_kind(), TokenKind::DotDot | TokenKind::DotDotEq) && min_bp == 0 {
                let inclusive = matches!(self.peek_kind(), TokenKind::DotDotEq);
                let span = self.advance().span;
                let rhs = self.parse_expr(1)?;
                lhs = Expr {
                    kind: ExprKind::Range {
                        start: Box::new(lhs),
                        end: Box::new(rhs),
                        inclusive,
                    },
                    span,
                };
                continue;
            }

            let op = match self.peek_kind() {
                TokenKind::PipePipe => BinOp::Or,
                TokenKind::AmpAmp => BinOp::And,
                TokenKind::Pipe => BinOp::BitOr,
                TokenKind::Caret => BinOp::BitXor,
                TokenKind::Amp => BinOp::BitAnd,
                TokenKind::EqEq => BinOp::Eq,
                TokenKind::BangEq => BinOp::Ne,
                TokenKind::Lt => BinOp::Lt,
                TokenKind::LtEq => BinOp::Le,
                TokenKind::Gt => BinOp::Gt,
                TokenKind::GtEq => BinOp::Ge,
                TokenKind::Shl => BinOp::Shl,
                TokenKind::Shr => BinOp::Shr,
                TokenKind::Plus => BinOp::Add,
                TokenKind::Minus => BinOp::Sub,
                TokenKind::Star => BinOp::Mul,
                TokenKind::Slash => BinOp::Div,
                TokenKind::Percent => BinOp::Rem,
                _ => break,
            };

            let (l_bp, r_bp) = infix_binding_power(op);
            if l_bp < min_bp {
                break;
            }

            let op_span = self.advance().span;
            let rhs = self.parse_expr(r_bp)?;
            lhs = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(lhs),
                    right: Box::new(rhs),
                },
                span: op_span,
            };
        }

        Some(lhs)
    }

    fn parse_prefix(&mut self) -> Option<Expr> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Int(v) => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Int(v),
                    span: tok.span,
                })
            }
            TokenKind::Str(s) => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Str(s),
                    span: tok.span,
                })
            }
            TokenKind::True => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Bool(true),
                    span: tok.span,
                })
            }
            TokenKind::False => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Bool(false),
                    span: tok.span,
                })
            }
            TokenKind::Match => self.parse_match_expr(),
            TokenKind::Pipe | TokenKind::PipePipe => self.parse_closure(),
            TokenKind::Amp => {
                self.advance();
                let is_mut = self.eat(&TokenKind::Mut);
                let rhs = self.parse_expr(21)?;
                Some(Expr {
                    kind: ExprKind::Borrow {
                        expr: Box::new(rhs),
                        is_mut,
                    },
                    span: tok.span,
                })
            }
            TokenKind::Star => {
                self.advance();
                let rhs = self.parse_expr(21)?;
                Some(Expr {
                    kind: ExprKind::Deref {
                        expr: Box::new(rhs),
                    },
                    span: tok.span,
                })
            }
            TokenKind::Minus => {
                self.advance();
                let rhs = self.parse_expr(19)?;
                Some(Expr {
                    kind: ExprKind::Unary {
                        op: UnaryOp::Neg,
                        expr: Box::new(rhs),
                    },
                    span: tok.span,
                })
            }
            TokenKind::Bang => {
                self.advance();
                let rhs = self.parse_expr(19)?;
                Some(Expr {
                    kind: ExprKind::Unary {
                        op: UnaryOp::Not,
                        expr: Box::new(rhs),
                    },
                    span: tok.span,
                })
            }
            TokenKind::Gc => {
                self.advance();
                self.expect(&TokenKind::LParen, "expected `(` after `gc`")?;
                let inner = self.parse_expr(0)?;
                self.expect(&TokenKind::RParen, "expected `)` after `gc(...)`")?;
                Some(Expr {
                    kind: ExprKind::GcWrap {
                        expr: Box::new(inner),
                    },
                    span: tok.span,
                })
            }
            TokenKind::LParen => {
                self.advance();
                let inner = self.parse_expr(0)?;
                self.expect(&TokenKind::RParen, "expected `)`")?;
                Some(inner)
            }
            TokenKind::LBracket => {
                self.advance();
                let mut items = Vec::new();
                while !self.check(&TokenKind::RBracket) && !self.is_eof() {
                    items.push(self.parse_expr(0)?);
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
                self.expect(&TokenKind::RBracket, "expected `]` after array literal")?;
                Some(Expr {
                    kind: ExprKind::ArrayLit(items),
                    span: tok.span,
                })
            }
            TokenKind::Ident(name) => {
                self.advance();
                // Built-in Option / Result constructors
                if name == "None" && !self.check(&TokenKind::ColonColon) && !self.check(&TokenKind::LParen) {
                    return Some(Expr {
                        kind: ExprKind::NoneVal,
                        span: tok.span,
                    });
                }
                if name == "Some" && self.eat(&TokenKind::LParen) {
                    let inner = self.parse_expr(0)?;
                    self.expect(&TokenKind::RParen, "expected `)` after `Some(...)`")?;
                    return Some(Expr {
                        kind: ExprKind::SomeVal(Box::new(inner)),
                        span: tok.span,
                    });
                }
                if name == "Ok" && self.eat(&TokenKind::LParen) {
                    let inner = self.parse_expr(0)?;
                    self.expect(&TokenKind::RParen, "expected `)` after `Ok(...)`")?;
                    return Some(Expr {
                        kind: ExprKind::OkVal(Box::new(inner)),
                        span: tok.span,
                    });
                }
                if name == "Err" && self.eat(&TokenKind::LParen) {
                    let inner = self.parse_expr(0)?;
                    self.expect(&TokenKind::RParen, "expected `)` after `Err(...)`")?;
                    return Some(Expr {
                        kind: ExprKind::ErrVal(Box::new(inner)),
                        span: tok.span,
                    });
                }
                // Qualified path: `Enum::Variant`, `Enum::Variant(args)`, or `module::func(args)`
                if self.eat(&TokenKind::ColonColon) {
                    let member = self.expect_ident("expected item or variant name after `::`")?;
                    let is_type = name.chars().next().is_some_and(|c| c.is_ascii_uppercase());
                    if self.eat(&TokenKind::LParen) {
                        let mut args = Vec::new();
                        while !self.check(&TokenKind::RParen) && !self.is_eof() {
                            args.push(self.parse_expr(0)?);
                            if !self.eat(&TokenKind::Comma) {
                                break;
                            }
                        }
                        self.expect(&TokenKind::RParen, "expected `)` after arguments")?;
                        if is_type {
                            return Some(Expr {
                                kind: ExprKind::EnumCtor {
                                    enum_name: Some(name),
                                    variant: member,
                                    args,
                                },
                                span: tok.span,
                            });
                        } else {
                            return Some(Expr {
                                kind: ExprKind::QualifiedCall {
                                    module: name,
                                    name: member,
                                    args,
                                },
                                span: tok.span,
                            });
                        }
                    } else {
                        return Some(Expr {
                            kind: ExprKind::EnumCtor {
                                enum_name: Some(name),
                                variant: member,
                                args: Vec::new(),
                            },
                            span: tok.span,
                        });
                    }
                }
                if self.eat(&TokenKind::LParen) {
                    let mut args = Vec::new();
                    while !self.check(&TokenKind::RParen) && !self.is_eof() {
                        args.push(self.parse_expr(0)?);
                        if !self.eat(&TokenKind::Comma) {
                            break;
                        }
                    }
                    self.expect(&TokenKind::RParen, "expected `)` after function arguments")?;
                    Some(Expr {
                        kind: ExprKind::Call {
                            callee: name,
                            type_args: Vec::new(),
                            args,
                        },
                        span: tok.span,
                    })
                } else if self.check(&TokenKind::LBrace)
                    && name.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                {
                    self.advance();
                    let mut fields = Vec::new();
                    while !self.check(&TokenKind::RBrace) && !self.is_eof() {
                        let fname = self.expect_ident("expected field name in struct literal")?;
                        self.expect(&TokenKind::Colon, "expected `:` after field name")?;
                        let fval = self.parse_expr(0)?;
                        fields.push((fname, fval));
                        if !self.eat(&TokenKind::Comma) {
                            break;
                        }
                    }
                    self.expect(&TokenKind::RBrace, "expected `}` after struct literal")?;
                    Some(Expr {
                        kind: ExprKind::StructLit { name, fields },
                        span: tok.span,
                    })
                } else {
                    Some(Expr {
                        kind: ExprKind::Ident(name),
                        span: tok.span,
                    })
                }
            }
            _ => {
                self.diags.push(Diagnostic::error(
                    "E002",
                    format!("expected expression, found `{:?}`", tok.kind),
                    tok.span,
                ));
                self.advance();
                None
            }
        }
    }

    fn peek(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| self.tokens.last().unwrap())
    }

    fn peek_kind(&self) -> &TokenKind {
        &self.peek().kind
    }

    fn peek_offset(&self, offset: usize) -> Option<&TokenKind> {
        self.tokens.get(self.pos + offset).map(|t| &t.kind)
    }

    fn current_span(&self) -> Span {
        self.peek().span
    }

    fn prev_span(&self) -> Span {
        if self.pos > 0 {
            self.tokens[self.pos - 1].span
        } else {
            Span::dummy()
        }
    }

    fn is_eof(&self) -> bool {
        matches!(self.peek_kind(), TokenKind::Eof)
    }

    fn check(&self, kind: &TokenKind) -> bool {
        std::mem::discriminant(self.peek_kind()) == std::mem::discriminant(kind)
    }

    fn advance(&mut self) -> Token {
        let tok = self.peek().clone();
        if !self.is_eof() {
            self.pos += 1;
        }
        tok
    }

    fn eat(&mut self, kind: &TokenKind) -> bool {
        if self.check(kind) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, kind: &TokenKind, msg: &str) -> Option<Token> {
        if self.check(kind) {
            Some(self.advance())
        } else {
            self.diags
                .push(Diagnostic::error("E002", msg, self.current_span()));
            None
        }
    }

    fn expect_gt(&mut self, msg: &str) -> Option<()> {
        if self.check(&TokenKind::Gt) {
            self.advance();
            Some(())
        } else if self.check(&TokenKind::Shr) {
            let span = self.tokens[self.pos].span;
            self.tokens[self.pos] = Token {
                kind: TokenKind::Gt,
                span: Span::new(span.line, span.col + 1, 1),
            };
            Some(())
        } else {
            self.diags
                .push(Diagnostic::error("E002", msg, self.current_span()));
            None
        }
    }

    fn expect_ident(&mut self, msg: &str) -> Option<String> {
        match self.peek_kind().clone() {
            TokenKind::Ident(s) => {
                self.advance();
                Some(s)
            }
            _ => {
                self.diags
                    .push(Diagnostic::error("E002", msg, self.current_span()));
                None
            }
        }
    }

    fn synchronize(&mut self) {
        while !self.is_eof() {
            match self.peek_kind() {
                TokenKind::Fn
                | TokenKind::Pub
                | TokenKind::Ct
                | TokenKind::Struct
                | TokenKind::Enum
                | TokenKind::At
                | TokenKind::Import
                | TokenKind::Module => {
                    return;
                }
                _ => {
                    self.advance();
                }
            }
        }
    }

    fn synchronize_stmt(&mut self) {
        while !self.is_eof() {
            match self.peek_kind() {
                TokenKind::Semi => {
                    self.advance();
                    return;
                }
                TokenKind::RBrace
                | TokenKind::Let
                | TokenKind::Return
                | TokenKind::If
                | TokenKind::While
                | TokenKind::For
                | TokenKind::Match => {
                    return;
                }
                _ => {
                    self.advance();
                }
            }
        }
    }
}

fn extract_simple_bindings(subs: &[Pattern]) -> Vec<String> {
    subs.iter()
        .map(|p| match p {
            Pattern::Ident(s) => s.clone(),
            _ => "_".to_string(),
        })
        .collect()
}

fn infix_binding_power(op: BinOp) -> (u8, u8) {
    match op {
        BinOp::Or => (1, 2),
        BinOp::And => (3, 4),
        BinOp::BitOr => (5, 6),
        BinOp::BitXor => (7, 8),
        BinOp::BitAnd => (9, 10),
        BinOp::Eq | BinOp::Ne => (11, 12),
        BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => (13, 14),
        BinOp::Shl | BinOp::Shr => (15, 16),
        BinOp::Add | BinOp::Sub => (17, 18),
        BinOp::Mul | BinOp::Div | BinOp::Rem => (19, 20),
    }
}
