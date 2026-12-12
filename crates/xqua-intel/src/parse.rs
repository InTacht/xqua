//! Deterministic `syn` + `quote` Rust source parser for `xqua-intel`.
//!
//! Extracts package-agnostic symbols, out-of-line `mod` declarations with
//! enclosing inline `#[path]` context (R5), static and dynamic `include*!`
//! macros including inside `Attribute.meta` (R6), macro token scans for
//! `mod`/`include*!` (R5), and span-independent non-`#[cfg(test)]` hashes.

use std::collections::BTreeSet;

use proc_macro2::{Delimiter, Spacing, TokenStream, TokenTree};
use quote::ToTokens;
use syn::{
    Attribute, Block, ExprClosure, ExprMacro, ExprMethodCall, File, FnArg, ImplItem, Item,
    ItemImpl, ItemMacro, ItemMod, ItemTrait, LitStr, Local, Macro, Meta, Pat, Path as SynPath,
    Signature, StmtMacro, TraitItem, Visibility as SynVis, spanned::Spanned, visit::Visit,
};
use xqua_cas::hash::{hash_bytes, hex_encode, hex_trunc};

use crate::model::{
    DOMAIN_INTEL_FILE, DOMAIN_INTEL_NONTEST, FileIndex, FileSymbol, InlineModStep, MAX_SYMBOL_REFS,
    ModDecl, ParseStatus, SymbolKind, Visibility, join_rel_posix, parent_rel_posix,
};

/// Build a [`FileIndex`] for a symlink entry without parsing it as Rust (R7).
pub fn symlink_file_index(content_bytes: &[u8]) -> FileIndex {
    FileIndex {
        content_hash: hex_encode(&hash_bytes(DOMAIN_INTEL_FILE, content_bytes)),
        parse_status: ParseStatus::Symlink,
        symbols: Vec::new(),
        mod_decls: Vec::new(),
        static_includes: Vec::new(),
        has_dynamic_include: false,
        non_test_hash: None,
    }
}

/// Build a [`FileIndex`] for an oversized file without reading or parsing it.
pub fn too_large_file_index(content_bytes: &[u8]) -> FileIndex {
    FileIndex {
        content_hash: hex_encode(&hash_bytes(DOMAIN_INTEL_FILE, content_bytes)),
        parse_status: ParseStatus::TooLarge,
        symbols: Vec::new(),
        mod_decls: Vec::new(),
        static_includes: Vec::new(),
        has_dynamic_include: false,
        non_test_hash: None,
    }
}

/// Parse one workspace-relative `.rs` file from its raw bytes.
pub fn parse_rust_bytes(rel_path: &str, bytes: &[u8], max_file_bytes: u64) -> FileIndex {
    let content_hash = hex_encode(&hash_bytes(DOMAIN_INTEL_FILE, bytes));
    if bytes.len() as u64 > max_file_bytes {
        return FileIndex {
            content_hash,
            parse_status: ParseStatus::TooLarge,
            symbols: Vec::new(),
            mod_decls: Vec::new(),
            static_includes: Vec::new(),
            has_dynamic_include: false,
            non_test_hash: None,
        };
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return FileIndex {
            content_hash,
            parse_status: ParseStatus::NonUtf8,
            symbols: Vec::new(),
            mod_decls: Vec::new(),
            static_includes: Vec::new(),
            has_dynamic_include: false,
            non_test_hash: None,
        };
    };
    let Ok(file) = syn::parse_file(text) else {
        return FileIndex {
            content_hash,
            parse_status: ParseStatus::SyntaxError,
            symbols: Vec::new(),
            mod_decls: Vec::new(),
            static_includes: Vec::new(),
            has_dynamic_include: false,
            non_test_hash: None,
        };
    };

    let non_test_hash = Some(compute_non_test_hash(&file));
    let mut visitor = FileVisitor {
        file_dir: parent_rel_posix(rel_path).to_string(),
        inline_steps: Vec::new(),
        cfg_test_depth: 0,
        symbols: Vec::new(),
        mod_decls: Vec::new(),
        static_includes: BTreeSet::new(),
        has_dynamic_include: false,
    };
    visitor.visit_file(&file);
    visitor.symbols.sort();

    FileIndex {
        content_hash,
        parse_status: ParseStatus::Ok,
        symbols: visitor.symbols,
        mod_decls: visitor.mod_decls,
        static_includes: visitor.static_includes.into_iter().collect(),
        has_dynamic_include: visitor.has_dynamic_include,
        non_test_hash,
    }
}

struct FileVisitor {
    file_dir: String,
    inline_steps: Vec<InlineModStep>,
    cfg_test_depth: usize,
    symbols: Vec<FileSymbol>,
    mod_decls: Vec<ModDecl>,
    static_includes: BTreeSet<String>,
    has_dynamic_include: bool,
}

impl FileVisitor {
    fn in_cfg_test(&self) -> bool {
        self.cfg_test_depth > 0
    }

    fn qualify(&self, tail: &str) -> String {
        if self.inline_steps.is_empty() {
            tail.to_string()
        } else {
            let mut prefix = String::new();
            for step in &self.inline_steps {
                prefix.push_str(&step.name);
                prefix.push_str("::");
            }
            prefix.push_str(tail);
            prefix
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push_symbol(
        &mut self,
        name: String,
        qualified_name: String,
        kind: SymbolKind,
        visibility: Visibility,
        span: proc_macro2::Span,
        sig_end_line: u32,
        is_test: bool,
        is_test_fn: bool,
        tokens: &dyn ToTokens,
        refs: Vec<String>,
    ) {
        let start_line = span.start().line as u32;
        let end_line = span.end().line as u32;
        let sig_end_line = sig_end_line.clamp(start_line, end_line);
        let token_hash = hash_tokens_16(tokens);
        self.symbols.push(FileSymbol {
            qualified_name,
            name,
            kind,
            visibility,
            start_line,
            end_line,
            is_test,
            is_test_fn,
            token_hash,
            sig_end_line,
            refs,
        });
    }

    fn inspect_macro(&mut self, mac: &Macro) {
        let last = mac.path.segments.last().map(|s| s.ident.to_string());
        if matches!(
            last.as_deref(),
            Some("include" | "include_str" | "include_bytes")
        ) {
            if let Ok(lit) = syn::parse2::<LitStr>(mac.tokens.clone()) {
                match join_rel_posix(&self.file_dir, &lit.value()) {
                    Some(resolved) if !resolved.is_empty() => {
                        self.static_includes.insert(resolved);
                    }
                    _ => {
                        self.has_dynamic_include = true;
                    }
                }
            } else {
                self.has_dynamic_include = true;
            }
        } else if token_stream_has_mod_or_include(&mac.tokens) {
            // R5: macro token scan for `mod` or `include*!` tokens.
            self.has_dynamic_include = true;
        }
    }

    fn inspect_attribute(&mut self, attr: &Attribute) {
        // R6: explicitly inspect `Attribute.meta` so `#![doc = include_str!(...)]`
        // and `#[cfg_attr(..., doc = include_str!(...))]` are never missed.
        match &attr.meta {
            Meta::NameValue(nv) => {
                syn::visit::visit_expr(self, &nv.value);
            }
            Meta::List(list) => {
                // If an attribute list (e.g. `#[cfg_attr(..., doc = include_str!(...))]`)
                // contains any `include*!` invocation, inspect it directly.
                self.inspect_attr_tokens(&list.tokens);
            }
            Meta::Path(_) => {}
        }
    }

    fn inspect_attr_tokens(&mut self, stream: &TokenStream) {
        let trees: Vec<TokenTree> = stream.clone().into_iter().collect();
        let mut i = 0;
        while i < trees.len() {
            match &trees[i] {
                TokenTree::Ident(id)
                    if matches!(
                        id.to_string().as_str(),
                        "include" | "include_str" | "include_bytes"
                    ) =>
                {
                    let is_bang = matches!(
                        trees.get(i + 1),
                        Some(TokenTree::Punct(p)) if p.as_char() == '!'
                    );
                    if is_bang {
                        if let Some(TokenTree::Group(group)) = trees.get(i + 2) {
                            if let Ok(lit) = syn::parse2::<LitStr>(group.stream()) {
                                match join_rel_posix(&self.file_dir, &lit.value()) {
                                    Some(resolved) if !resolved.is_empty() => {
                                        self.static_includes.insert(resolved);
                                    }
                                    _ => {
                                        self.has_dynamic_include = true;
                                    }
                                }
                            } else {
                                self.has_dynamic_include = true;
                            }
                            i += 3;
                            continue;
                        }
                        self.has_dynamic_include = true;
                    }
                }
                TokenTree::Group(group) => {
                    self.inspect_attr_tokens(&group.stream());
                }
                _ => {}
            }
            i += 1;
        }
    }
}

impl<'ast> Visit<'ast> for FileVisitor {
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        self.inspect_attribute(attr);
        syn::visit::visit_attribute(self, attr);
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        self.inspect_macro(mac);
        syn::visit::visit_macro(self, mac);
    }

    fn visit_item_macro(&mut self, item: &'ast ItemMacro) {
        let is_cfg_test = has_exact_cfg_test(&item.attrs);
        if is_cfg_test {
            self.cfg_test_depth += 1;
        }
        if let Some(ident) = &item.ident {
            let name = ident.to_string();
            let qname = self.qualify(&name);
            let vis = if has_macro_export(&item.attrs) {
                Visibility::Public
            } else {
                Visibility::Private
            };
            let sig_end = ident.span().end().line as u32;
            let refs = extract_refs(&name, |v| v.visit_macro(&item.mac));
            self.push_symbol(
                name,
                qname,
                SymbolKind::Macro,
                vis,
                item.span(),
                sig_end,
                self.in_cfg_test(),
                false,
                item,
                refs,
            );
        }
        for attr in &item.attrs {
            self.visit_attribute(attr);
        }
        // R5: always scan item macro tokens (including `macro_rules!` bodies) for `mod`/`include*!`.
        self.inspect_macro(&item.mac);
        if is_cfg_test {
            self.cfg_test_depth -= 1;
        }
    }

    fn visit_expr_macro(&mut self, expr: &'ast ExprMacro) {
        for attr in &expr.attrs {
            self.visit_attribute(attr);
        }
        self.inspect_macro(&expr.mac);
    }

    fn visit_stmt_macro(&mut self, stmt: &'ast StmtMacro) {
        for attr in &stmt.attrs {
            self.visit_attribute(attr);
        }
        self.inspect_macro(&stmt.mac);
    }

    fn visit_item(&mut self, item: &'ast Item) {
        match item {
            Item::Fn(func) => {
                let is_cfg_test = has_exact_cfg_test(&func.attrs);
                if is_cfg_test {
                    self.cfg_test_depth += 1;
                }
                let name = func.sig.ident.to_string();
                let qname = self.qualify(&name);
                let is_test_fn = has_test_fn_attr(&func.attrs);
                let sig_end = func.sig.span().end().line as u32;
                let refs = extract_refs(&name, |v| v.visit_item_fn(func));
                self.push_symbol(
                    name,
                    qname,
                    SymbolKind::Fn,
                    map_visibility(&func.vis),
                    func.span(),
                    sig_end,
                    self.in_cfg_test() || is_test_fn,
                    is_test_fn,
                    func,
                    refs,
                );
                syn::visit::visit_item_fn(self, func);
                if is_cfg_test {
                    self.cfg_test_depth -= 1;
                }
            }
            Item::Struct(s) => {
                let is_cfg_test = has_exact_cfg_test(&s.attrs);
                if is_cfg_test {
                    self.cfg_test_depth += 1;
                }
                let name = s.ident.to_string();
                let qname = self.qualify(&name);
                let sig_end = s.span().end().line as u32;
                let refs = extract_refs(&name, |v| v.visit_item_struct(s));
                self.push_symbol(
                    name,
                    qname,
                    SymbolKind::Struct,
                    map_visibility(&s.vis),
                    s.span(),
                    sig_end,
                    self.in_cfg_test(),
                    false,
                    s,
                    refs,
                );
                syn::visit::visit_item_struct(self, s);
                if is_cfg_test {
                    self.cfg_test_depth -= 1;
                }
            }
            Item::Enum(e) => {
                let is_cfg_test = has_exact_cfg_test(&e.attrs);
                if is_cfg_test {
                    self.cfg_test_depth += 1;
                }
                let name = e.ident.to_string();
                let qname = self.qualify(&name);
                let sig_end = e.span().end().line as u32;
                let refs = extract_refs(&name, |v| v.visit_item_enum(e));
                self.push_symbol(
                    name,
                    qname,
                    SymbolKind::Enum,
                    map_visibility(&e.vis),
                    e.span(),
                    sig_end,
                    self.in_cfg_test(),
                    false,
                    e,
                    refs,
                );
                syn::visit::visit_item_enum(self, e);
                if is_cfg_test {
                    self.cfg_test_depth -= 1;
                }
            }
            Item::Trait(t) => {
                self.visit_trait_with_items(t);
            }
            Item::Impl(imp) => {
                self.visit_impl_with_items(imp);
            }
            Item::Type(ty) => {
                let is_cfg_test = has_exact_cfg_test(&ty.attrs);
                if is_cfg_test {
                    self.cfg_test_depth += 1;
                }
                let name = ty.ident.to_string();
                let qname = self.qualify(&name);
                let sig_end = ty.span().end().line as u32;
                let refs = extract_refs(&name, |v| v.visit_item_type(ty));
                self.push_symbol(
                    name,
                    qname,
                    SymbolKind::TypeAlias,
                    map_visibility(&ty.vis),
                    ty.span(),
                    sig_end,
                    self.in_cfg_test(),
                    false,
                    ty,
                    refs,
                );
                syn::visit::visit_item_type(self, ty);
                if is_cfg_test {
                    self.cfg_test_depth -= 1;
                }
            }
            Item::Const(c) => {
                let is_cfg_test = has_exact_cfg_test(&c.attrs);
                if is_cfg_test {
                    self.cfg_test_depth += 1;
                }
                let name = c.ident.to_string();
                let qname = self.qualify(&name);
                let sig_end = c.span().end().line as u32;
                let refs = extract_refs(&name, |v| v.visit_item_const(c));
                self.push_symbol(
                    name,
                    qname,
                    SymbolKind::Const,
                    map_visibility(&c.vis),
                    c.span(),
                    sig_end,
                    self.in_cfg_test(),
                    false,
                    c,
                    refs,
                );
                syn::visit::visit_item_const(self, c);
                if is_cfg_test {
                    self.cfg_test_depth -= 1;
                }
            }
            Item::Static(st) => {
                let is_cfg_test = has_exact_cfg_test(&st.attrs);
                if is_cfg_test {
                    self.cfg_test_depth += 1;
                }
                let name = st.ident.to_string();
                let qname = self.qualify(&name);
                let sig_end = st.span().end().line as u32;
                let refs = extract_refs(&name, |v| v.visit_item_static(st));
                self.push_symbol(
                    name,
                    qname,
                    SymbolKind::Static,
                    map_visibility(&st.vis),
                    st.span(),
                    sig_end,
                    self.in_cfg_test(),
                    false,
                    st,
                    refs,
                );
                syn::visit::visit_item_static(self, st);
                if is_cfg_test {
                    self.cfg_test_depth -= 1;
                }
            }
            Item::Mod(m) => {
                self.visit_mod_item(m);
            }
            Item::Macro(mac) => {
                self.visit_item_macro(mac);
            }
            _ => {
                syn::visit::visit_item(self, item);
            }
        }
    }
}

impl FileVisitor {
    fn visit_mod_item(&mut self, m: &ItemMod) {
        let is_cfg_test = has_exact_cfg_test(&m.attrs);
        if is_cfg_test {
            self.cfg_test_depth += 1;
        }
        let name = m.ident.to_string();
        let qname = self.qualify(&name);
        let sig_end = if m.content.is_some() {
            m.ident.span().end().line as u32
        } else {
            m.span().end().line as u32
        };
        self.push_symbol(
            name.clone(),
            qname,
            SymbolKind::Mod,
            map_visibility(&m.vis),
            m.span(),
            sig_end,
            self.in_cfg_test(),
            false,
            m,
            Vec::new(),
        );
        for attr in &m.attrs {
            self.visit_attribute(attr);
        }
        let (explicit_path, non_literal_path) = extract_path_attr(&m.attrs);
        if let Some((_, items)) = &m.content {
            self.inline_steps.push(InlineModStep {
                name,
                explicit_path,
                non_literal_path,
            });
            for item in items {
                self.visit_item(item);
            }
            self.inline_steps.pop();
        } else {
            self.mod_decls.push(ModDecl {
                name,
                explicit_path,
                non_literal_path,
                inline_steps: self.inline_steps.clone(),
                in_cfg_test: self.in_cfg_test(),
            });
        }
        if is_cfg_test {
            self.cfg_test_depth -= 1;
        }
    }

    fn visit_trait_with_items(&mut self, t: &ItemTrait) {
        let is_cfg_test = has_exact_cfg_test(&t.attrs);
        if is_cfg_test {
            self.cfg_test_depth += 1;
        }
        let trait_name = t.ident.to_string();
        let trait_qname = self.qualify(&trait_name);
        let trait_vis = map_visibility(&t.vis);
        let trait_sig_end = trait_sig_end_line(t);
        let trait_refs = extract_refs(&trait_name, |v| {
            v.visit_generics(&t.generics);
            for bound in &t.supertraits {
                v.visit_type_param_bound(bound);
            }
        });
        self.push_symbol(
            trait_name.clone(),
            trait_qname.clone(),
            SymbolKind::Trait,
            trait_vis,
            t.span(),
            trait_sig_end,
            self.in_cfg_test(),
            false,
            t,
            trait_refs,
        );
        for attr in &t.attrs {
            self.visit_attribute(attr);
        }
        for item in &t.items {
            match item {
                TraitItem::Fn(method) => {
                    let m_cfg_test = has_exact_cfg_test(&method.attrs);
                    if m_cfg_test {
                        self.cfg_test_depth += 1;
                    }
                    let mname = method.sig.ident.to_string();
                    let mqname = format!("{trait_qname}::{mname}");
                    let is_test_fn = has_test_fn_attr(&method.attrs);
                    let sig_end = if method.default.is_some() {
                        method.sig.span().end().line as u32
                    } else {
                        method.span().end().line as u32
                    };
                    let refs = extract_refs(&mname, |v| v.visit_trait_item_fn(method));
                    self.push_symbol(
                        mname,
                        mqname,
                        SymbolKind::Method,
                        trait_vis,
                        method.span(),
                        sig_end,
                        self.in_cfg_test() || is_test_fn,
                        is_test_fn,
                        method,
                        refs,
                    );
                    syn::visit::visit_trait_item_fn(self, method);
                    if m_cfg_test {
                        self.cfg_test_depth -= 1;
                    }
                }
                TraitItem::Type(ty) => {
                    let tname = ty.ident.to_string();
                    let tqname = format!("{trait_qname}::{tname}");
                    let sig_end = ty.span().end().line as u32;
                    let refs = extract_refs(&tname, |v| v.visit_trait_item_type(ty));
                    self.push_symbol(
                        tname,
                        tqname,
                        SymbolKind::TypeAlias,
                        trait_vis,
                        ty.span(),
                        sig_end,
                        self.in_cfg_test(),
                        false,
                        ty,
                        refs,
                    );
                    syn::visit::visit_trait_item_type(self, ty);
                }
                TraitItem::Const(c) => {
                    let cname = c.ident.to_string();
                    let cqname = format!("{trait_qname}::{cname}");
                    let sig_end = c.span().end().line as u32;
                    let refs = extract_refs(&cname, |v| v.visit_trait_item_const(c));
                    self.push_symbol(
                        cname,
                        cqname,
                        SymbolKind::Const,
                        trait_vis,
                        c.span(),
                        sig_end,
                        self.in_cfg_test(),
                        false,
                        c,
                        refs,
                    );
                    syn::visit::visit_trait_item_const(self, c);
                }
                other => {
                    syn::visit::visit_trait_item(self, other);
                }
            }
        }
        if is_cfg_test {
            self.cfg_test_depth -= 1;
        }
    }

    fn visit_impl_with_items(&mut self, imp: &ItemImpl) {
        let is_cfg_test = has_exact_cfg_test(&imp.attrs);
        if is_cfg_test {
            self.cfg_test_depth += 1;
        }
        let self_ty = compact_tokens(&imp.self_ty);
        let impl_name = match &imp.trait_ {
            Some((path, _)) => format!("{} for {self_ty}", compact_tokens(path)),
            None => self_ty.clone(),
        };
        let impl_qname = self.qualify(&impl_name);
        let method_owner_prefix = self.qualify(&self_ty);
        let impl_sig_end = impl_sig_end_line(imp);
        let impl_refs = extract_refs("", |v| {
            v.visit_generics(&imp.generics);
            if let Some((path, _)) = &imp.trait_ {
                v.visit_path(path);
            }
            v.visit_type(&imp.self_ty);
        });
        self.push_symbol(
            impl_name,
            impl_qname,
            SymbolKind::Impl,
            Visibility::Private,
            imp.span(),
            impl_sig_end,
            self.in_cfg_test(),
            false,
            imp,
            impl_refs,
        );
        for attr in &imp.attrs {
            self.visit_attribute(attr);
        }
        for item in &imp.items {
            match item {
                ImplItem::Fn(method) => {
                    let m_cfg_test = has_exact_cfg_test(&method.attrs);
                    if m_cfg_test {
                        self.cfg_test_depth += 1;
                    }
                    let mname = method.sig.ident.to_string();
                    let mqname = format!("{method_owner_prefix}::{mname}");
                    let is_test_fn = has_test_fn_attr(&method.attrs);
                    let vis = if imp.trait_.is_some() {
                        Visibility::Public
                    } else {
                        map_visibility(&method.vis)
                    };
                    let sig_end = method.sig.span().end().line as u32;
                    let refs = extract_refs(&mname, |v| v.visit_impl_item_fn(method));
                    self.push_symbol(
                        mname,
                        mqname,
                        SymbolKind::Method,
                        vis,
                        method.span(),
                        sig_end,
                        self.in_cfg_test() || is_test_fn,
                        is_test_fn,
                        method,
                        refs,
                    );
                    syn::visit::visit_impl_item_fn(self, method);
                    if m_cfg_test {
                        self.cfg_test_depth -= 1;
                    }
                }
                ImplItem::Type(ty) => {
                    let tname = ty.ident.to_string();
                    let tqname = format!("{method_owner_prefix}::{tname}");
                    let sig_end = ty.span().end().line as u32;
                    let refs = extract_refs(&tname, |v| v.visit_impl_item_type(ty));
                    self.push_symbol(
                        tname,
                        tqname,
                        SymbolKind::TypeAlias,
                        map_visibility(&ty.vis),
                        ty.span(),
                        sig_end,
                        self.in_cfg_test(),
                        false,
                        ty,
                        refs,
                    );
                    syn::visit::visit_impl_item_type(self, ty);
                }
                ImplItem::Const(c) => {
                    let cname = c.ident.to_string();
                    let cqname = format!("{method_owner_prefix}::{cname}");
                    let sig_end = c.span().end().line as u32;
                    let refs = extract_refs(&cname, |v| v.visit_impl_item_const(c));
                    self.push_symbol(
                        cname,
                        cqname,
                        SymbolKind::Const,
                        map_visibility(&c.vis),
                        c.span(),
                        sig_end,
                        self.in_cfg_test(),
                        false,
                        c,
                        refs,
                    );
                    syn::visit::visit_impl_item_const(self, c);
                }
                other => {
                    syn::visit::visit_impl_item(self, other);
                }
            }
        }
        if is_cfg_test {
            self.cfg_test_depth -= 1;
        }
    }
}

fn trait_sig_end_line(t: &ItemTrait) -> u32 {
    if let Some(wc) = &t.generics.where_clause {
        return wc.span().end().line as u32;
    }
    if !t.supertraits.is_empty() {
        return t.supertraits.span().end().line as u32;
    }
    if t.generics.lt_token.is_some() {
        return t.generics.span().end().line as u32;
    }
    let ident_line = t.ident.span().end().line as u32;
    let brace_line = t.brace_token.span.open().start().line as u32;
    if brace_line == ident_line {
        brace_line
    } else {
        ident_line
    }
}

fn impl_sig_end_line(imp: &ItemImpl) -> u32 {
    if let Some(wc) = &imp.generics.where_clause {
        return wc.span().end().line as u32;
    }
    imp.self_ty.span().end().line as u32
}

struct RefVisitor {
    own_name: String,
    locals: BTreeSet<String>,
    refs: BTreeSet<String>,
}

fn extract_refs<F>(own_name: &str, f: F) -> Vec<String>
where
    F: FnOnce(&mut RefVisitor),
{
    let mut locals = BTreeSet::new();
    if !own_name.is_empty() {
        locals.insert(own_name.to_string());
    }
    let mut visitor = RefVisitor {
        own_name: own_name.to_string(),
        locals,
        refs: BTreeSet::new(),
    };
    f(&mut visitor);
    visitor.refs.into_iter().take(MAX_SYMBOL_REFS).collect()
}

impl RefVisitor {
    fn record_ident(&mut self, ident: &str) {
        if ident.len() > 1
            && ident != self.own_name
            && !self.locals.contains(ident)
            && !is_noise_ident(ident)
        {
            self.refs.insert(ident.to_string());
        }
    }

    fn scan_macro_tokens(&mut self, stream: &TokenStream) {
        for tree in stream.clone() {
            match tree {
                TokenTree::Ident(id) => {
                    self.record_ident(&id.to_string());
                }
                TokenTree::Group(group) => {
                    self.scan_macro_tokens(&group.stream());
                }
                _ => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for RefVisitor {
    fn visit_attribute(&mut self, _attr: &'ast Attribute) {}

    fn visit_path(&mut self, path: &'ast SynPath) {
        let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        if segs.len() == 1 {
            self.record_ident(&segs[0]);
        } else if segs.len() > 1 {
            let is_std_root = matches!(segs[0].as_str(), "std" | "core" | "alloc");
            if !is_std_root {
                let full = segs.join("::");
                if full != self.own_name {
                    self.refs.insert(full);
                }
                if let Some(tail) = segs.last() {
                    self.record_ident(tail);
                }
            }
        }
        syn::visit::visit_path(self, path);
    }

    fn visit_expr_method_call(&mut self, call: &'ast ExprMethodCall) {
        let method = call.method.to_string();
        if method.len() > 1 && method != self.own_name && !is_noise_ident(&method) {
            self.refs.insert(method);
        }
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        self.visit_path(&mac.path);
        self.scan_macro_tokens(&mac.tokens);
    }

    fn visit_signature(&mut self, sig: &'ast Signature) {
        for arg in &sig.inputs {
            if let FnArg::Typed(pt) = arg {
                collect_pat_idents(&pt.pat, &mut self.locals);
            }
        }
        syn::visit::visit_signature(self, sig);
    }

    fn visit_local(&mut self, local: &'ast Local) {
        syn::visit::visit_local(self, local);
        collect_pat_idents(&local.pat, &mut self.locals);
    }

    fn visit_block(&mut self, block: &'ast Block) {
        let saved = self.locals.clone();
        syn::visit::visit_block(self, block);
        self.locals = saved;
    }

    fn visit_expr_closure(&mut self, closure: &'ast ExprClosure) {
        let saved = self.locals.clone();
        for pat in &closure.inputs {
            collect_pat_idents(pat, &mut self.locals);
        }
        syn::visit::visit_expr_closure(self, closure);
        self.locals = saved;
    }
}

fn collect_pat_idents(pat: &Pat, out: &mut BTreeSet<String>) {
    match pat {
        Pat::Ident(pi) => {
            out.insert(pi.ident.to_string());
            if let Some((_, sub)) = &pi.subpat {
                collect_pat_idents(sub, out);
            }
        }
        Pat::Tuple(pt) => {
            for elem in &pt.elems {
                collect_pat_idents(elem, out);
            }
        }
        Pat::TupleStruct(pts) => {
            for elem in &pts.elems {
                collect_pat_idents(elem, out);
            }
        }
        Pat::Struct(ps) => {
            for f in &ps.fields {
                collect_pat_idents(&f.pat, out);
            }
        }
        Pat::Reference(pr) => collect_pat_idents(&pr.pat, out),
        Pat::Type(pt) => collect_pat_idents(&pt.pat, out),
        Pat::Slice(ps) => {
            for elem in &ps.elems {
                collect_pat_idents(elem, out);
            }
        }
        Pat::Or(po) => {
            for case in &po.cases {
                collect_pat_idents(case, out);
            }
        }
        _ => {}
    }
}

fn is_noise_ident(ident: &str) -> bool {
    matches!(
        ident,
        "self"
            | "Self"
            | "super"
            | "crate"
            | "as"
            | "async"
            | "await"
            | "break"
            | "const"
            | "continue"
            | "dyn"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "fn"
            | "for"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "pub"
            | "ref"
            | "return"
            | "static"
            | "struct"
            | "trait"
            | "true"
            | "type"
            | "unsafe"
            | "use"
            | "where"
            | "while"
            | "try"
            | "yield"
            | "abstract"
            | "become"
            | "box"
            | "do"
            | "final"
            | "macro"
            | "override"
            | "priv"
            | "typeof"
            | "unsized"
            | "virtual"
            | "macro_rules"
            | "bool"
            | "char"
            | "str"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "f32"
            | "f64"
            | "Option"
            | "Some"
            | "None"
            | "Result"
            | "Ok"
            | "Err"
            | "Vec"
            | "String"
            | "Box"
            | "Drop"
            | "Send"
            | "Sync"
            | "Sized"
            | "Copy"
            | "Clone"
            | "Debug"
            | "Default"
            | "Display"
            | "PartialEq"
            | "Eq"
            | "PartialOrd"
            | "Ord"
            | "Hash"
            | "From"
            | "Into"
            | "TryFrom"
            | "TryInto"
            | "AsRef"
            | "AsMut"
            | "Deref"
            | "DerefMut"
            | "Iterator"
            | "IntoIterator"
            | "ExactSizeIterator"
            | "DoubleEndedIterator"
            | "Fn"
            | "FnMut"
            | "FnOnce"
            | "ToOwned"
            | "ToString"
            | "Borrow"
            | "BorrowMut"
            | "PhantomData"
            | "ManuallyDrop"
            | "MaybeUninit"
            | "Pin"
            | "Unpin"
            | "std"
            | "core"
            | "alloc"
            | "clone"
            | "to_string"
            | "to_owned"
            | "into"
            | "unwrap"
            | "expect"
            | "is_some"
            | "is_none"
            | "is_ok"
            | "is_err"
            | "unwrap_or"
            | "unwrap_or_else"
            | "unwrap_or_default"
            | "iter"
            | "into_iter"
            | "collect"
            | "len"
            | "is_empty"
            | "println"
            | "eprintln"
            | "print"
            | "eprint"
            | "format"
            | "format_args"
            | "writeln"
            | "panic"
            | "unreachable"
            | "unimplemented"
            | "todo"
            | "assert"
            | "assert_eq"
            | "assert_ne"
            | "debug_assert"
            | "debug_assert_eq"
            | "debug_assert_ne"
            | "vec"
            | "cfg"
            | "derive"
            | "allow"
            | "warn"
            | "deny"
            | "forbid"
            | "test"
            | "doc"
            | "inline"
            | "must_use"
            | "include"
            | "include_str"
            | "include_bytes"
            | "env"
            | "option_env"
            | "concat"
            | "stringify"
            | "file"
            | "line"
            | "column"
            | "module_path"
            | "compile_error"
            | "matches"
    )
}

fn map_visibility(vis: &SynVis) -> Visibility {
    match vis {
        SynVis::Public(_) => Visibility::Public,
        SynVis::Restricted(_) => Visibility::Restricted,
        SynVis::Inherited => Visibility::Private,
    }
}

fn has_macro_export(attrs: &[Attribute]) -> bool {
    attrs
        .iter()
        .any(|attr| attr.path().is_ident("macro_export"))
}

/// True ONLY for an exact `#[cfg(test)]` attribute (never `#[cfg(any(test, ...))]`,
/// `#[cfg(not(test))]`, `#[cfg(all(test, ...))]`, or `#[cfg_attr(...)]`).
pub fn has_exact_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let Meta::List(list) = &attr.meta else {
            return false;
        };
        let mut iter = list.tokens.clone().into_iter();
        matches!(
            (iter.next(), iter.next()),
            (Some(TokenTree::Ident(id)), None) if id == "test"
        )
    })
}

fn has_test_fn_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "test")
    })
}

fn extract_path_attr(attrs: &[Attribute]) -> (Option<String>, bool) {
    let mut explicit = None;
    let mut non_literal = false;
    for attr in attrs {
        if !attr.path().is_ident("path") {
            continue;
        }
        match &attr.meta {
            Meta::NameValue(nv) => {
                if let syn::Expr::Lit(expr_lit) = &nv.value
                    && let syn::Lit::Str(lit) = &expr_lit.lit
                {
                    explicit = Some(lit.value());
                } else {
                    non_literal = true;
                }
            }
            _ => {
                non_literal = true;
            }
        }
    }
    (explicit, non_literal)
}

/// Recursively scan a macro token stream for `mod` or `include*!` tokens (R5).
fn token_stream_has_mod_or_include(stream: &TokenStream) -> bool {
    let trees: Vec<TokenTree> = stream.clone().into_iter().collect();
    for (idx, tree) in trees.iter().enumerate() {
        match tree {
            TokenTree::Ident(id) => {
                let s = id.to_string();
                if s == "mod" {
                    return true;
                }
                if matches!(s.as_str(), "include" | "include_str" | "include_bytes")
                    && matches!(trees.get(idx + 1), Some(TokenTree::Punct(p)) if p.as_char() == '!')
                {
                    return true;
                }
            }
            TokenTree::Group(group) if token_stream_has_mod_or_include(&group.stream()) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn compact_tokens(node: &dyn ToTokens) -> String {
    let ts = node.to_token_stream();
    let mut out = String::new();
    format_compact_tokens(ts, &mut out);
    out.trim().to_string()
}

fn format_compact_tokens(ts: TokenStream, out: &mut String) {
    for tree in ts {
        match tree {
            TokenTree::Group(g) => {
                let (open, close) = match g.delimiter() {
                    Delimiter::Parenthesis => ("(", ")"),
                    Delimiter::Bracket => ("[", "]"),
                    Delimiter::Brace => ("{", "}"),
                    Delimiter::None => ("", ""),
                };
                out.push_str(open);
                format_compact_tokens(g.stream(), out);
                out.push_str(close);
            }
            TokenTree::Ident(id) => {
                if out
                    .chars()
                    .last()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_')
                {
                    out.push(' ');
                }
                out.push_str(&id.to_string());
            }
            TokenTree::Punct(p) => {
                out.push(p.as_char());
            }
            TokenTree::Literal(lit) => {
                out.push_str(&lit.to_string());
            }
        }
    }
}

fn compute_non_test_hash(file: &File) -> String {
    let mut buf = Vec::new();
    for attr in &file.attrs {
        serialize_token_stream(attr.to_token_stream(), &mut buf);
    }
    serialize_non_test_items(&file.items, &mut buf);
    hex_encode(&hash_bytes(DOMAIN_INTEL_NONTEST, &buf))
}

fn serialize_non_test_items(items: &[Item], out: &mut Vec<u8>) {
    for item in items {
        if item_has_exact_cfg_test(item) {
            continue;
        }
        if let Item::Mod(m) = item
            && let Some((_, inner)) = &m.content
        {
            for attr in &m.attrs {
                serialize_token_stream(attr.to_token_stream(), out);
            }
            serialize_token_stream(m.vis.to_token_stream(), out);
            out.extend_from_slice(b"MOD{");
            out.extend_from_slice(m.ident.to_string().as_bytes());
            out.push(b':');
            serialize_non_test_items(inner, out);
            out.push(b'}');
            continue;
        }
        serialize_token_stream(item.to_token_stream(), out);
    }
}

fn item_has_exact_cfg_test(item: &Item) -> bool {
    let attrs: &[Attribute] = match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => &[],
    };
    has_exact_cfg_test(attrs)
}

fn hash_tokens_16(node: &dyn ToTokens) -> String {
    let mut buf = Vec::new();
    serialize_token_stream(node.to_token_stream(), &mut buf);
    hex_trunc(&hash_bytes(DOMAIN_INTEL_NONTEST, &buf), 8)
}

fn serialize_token_stream(stream: TokenStream, out: &mut Vec<u8>) {
    for tree in stream {
        match tree {
            TokenTree::Group(g) => {
                let tag = match g.delimiter() {
                    Delimiter::Parenthesis => b'(',
                    Delimiter::Bracket => b'[',
                    Delimiter::Brace => b'{',
                    Delimiter::None => b'N',
                };
                out.push(b'G');
                out.push(tag);
                serialize_token_stream(g.stream(), out);
                out.push(b')');
            }
            TokenTree::Ident(id) => {
                let s = id.to_string();
                out.push(b'I');
                out.extend_from_slice(&(s.len() as u32).to_le_bytes());
                out.extend_from_slice(s.as_bytes());
            }
            TokenTree::Punct(p) => {
                out.push(b'P');
                out.push(p.as_char() as u8);
                out.push(match p.spacing() {
                    Spacing::Alone => b'A',
                    Spacing::Joint => b'J',
                });
            }
            TokenTree::Literal(lit) => {
                let s = lit.to_string();
                out.push(b'L');
                out.extend_from_slice(&(s.len() as u32).to_le_bytes());
                out.extend_from_slice(s.as_bytes());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_symbols_cfg_test_hash_and_includes() {
        let src_a = r#"
#![doc = include_str!("../README.md")]

pub fn alpha(x: i32) -> i32 {
    x + 1
}

#[path = "alt"]
mod outer {
    mod inner;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn it_works() {
        assert_eq!(alpha(1), 2);
    }
}
"#;
        let src_b = r#"
#![doc = include_str!("../README.md")]

pub fn alpha(x: i32) -> i32 {
    x + 1
}

#[path = "alt"]
mod outer {
    mod inner;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn it_works() {
        assert_eq!(alpha(2), 3);
    }
    #[test]
    fn added_test() {}
}
"#;
        let idx_a = parse_rust_bytes("crates/a/src/lib.rs", src_a.as_bytes(), 1024 * 1024);
        let idx_b = parse_rust_bytes("crates/a/src/lib.rs", src_b.as_bytes(), 1024 * 1024);
        assert_eq!(idx_a.parse_status, ParseStatus::Ok);
        assert_eq!(idx_a.non_test_hash, idx_b.non_test_hash);
        assert_eq!(idx_a.static_includes, vec!["crates/a/README.md"]);
        assert!(!idx_a.has_dynamic_include);
        assert_eq!(idx_a.mod_decls.len(), 1);
        assert_eq!(idx_a.mod_decls[0].name, "inner");
        assert_eq!(idx_a.mod_decls[0].inline_steps.len(), 1);
        assert_eq!(
            idx_a.mod_decls[0].inline_steps[0].explicit_path.as_deref(),
            Some("alt")
        );

        // Editing a doc comment must change non_test_hash (doctests!).
        let src_doc = src_a.replace("pub fn alpha", "/// doc edit\npub fn alpha");
        let idx_doc = parse_rust_bytes("crates/a/src/lib.rs", src_doc.as_bytes(), 1024 * 1024);
        assert_ne!(idx_a.non_test_hash, idx_doc.non_test_hash);

        // #[cfg(any(test, feature = "x"))] is NOT exact #[cfg(test)].
        let src_any = "pub fn a() {}\n#[cfg(any(test, feature = \"x\"))]\npub fn b() {}\n";
        let src_any2 =
            "pub fn a() {}\n#[cfg(any(test, feature = \"x\"))]\npub fn b() { let _ = 1; }\n";
        let i1 = parse_rust_bytes("src/lib.rs", src_any.as_bytes(), 1024 * 1024);
        let i2 = parse_rust_bytes("src/lib.rs", src_any2.as_bytes(), 1024 * 1024);
        assert_ne!(i1.non_test_hash, i2.non_test_hash);
    }

    #[test]
    fn test_parse_macro_scan_and_errors() {
        let dyn_inc = r#"include!(concat!(env!("OUT_DIR"), "/gen.rs"));"#;
        let idx = parse_rust_bytes("src/lib.rs", dyn_inc.as_bytes(), 1024 * 1024);
        assert!(idx.has_dynamic_include);

        let macro_mod = r#"cfg_if::cfg_if! { if #[cfg(unix)] { mod unix; } }"#;
        let idx2 = parse_rust_bytes("src/lib.rs", macro_mod.as_bytes(), 1024 * 1024);
        assert!(idx2.has_dynamic_include);

        let bad = parse_rust_bytes("src/lib.rs", b"fn broken( {", 1024 * 1024);
        assert_eq!(bad.parse_status, ParseStatus::SyntaxError);
        assert!(bad.non_test_hash.is_none());

        let non_utf8 = parse_rust_bytes("src/lib.rs", &[0xff, 0xfe], 1024 * 1024);
        assert_eq!(non_utf8.parse_status, ParseStatus::NonUtf8);

        let big = parse_rust_bytes("src/lib.rs", b"pub fn x() {}", 4);
        assert_eq!(big.parse_status, ParseStatus::TooLarge);
    }

    #[test]
    fn test_parse_macro_rules_body_scan_for_mod_and_include() {
        let mac_inc = r#"
macro_rules! gen_inc {
    () => {
        pub const DATA: &str = include_str!("../data.txt");
    };
}
gen_inc!();
"#;
        let idx_inc = parse_rust_bytes("crates/a/src/lib.rs", mac_inc.as_bytes(), 1024 * 1024);
        assert_eq!(idx_inc.parse_status, ParseStatus::Ok);
        assert!(idx_inc.has_dynamic_include);

        let mac_mod = r#"
macro_rules! gen_mod {
    () => {
        mod hidden;
    };
}
gen_mod!();
"#;
        let idx_mod = parse_rust_bytes("crates/a/src/lib.rs", mac_mod.as_bytes(), 1024 * 1024);
        assert_eq!(idx_mod.parse_status, ParseStatus::Ok);
        assert!(idx_mod.has_dynamic_include);

        let mac_plain = r#"
macro_rules! gen_fn {
    () => {
        pub fn answer() -> u32 { 42 }
    };
}
gen_fn!();
"#;
        let idx_plain = parse_rust_bytes("crates/a/src/lib.rs", mac_plain.as_bytes(), 1024 * 1024);
        assert_eq!(idx_plain.parse_status, ParseStatus::Ok);
        assert!(!idx_plain.has_dynamic_include);
    }

    #[test]
    fn test_sig_end_line_accuracy() {
        let src = r#"pub fn one_line(x: i32) -> i32 { x }

pub fn multi_line(
    a: i32,
    b: i32,
) -> i32
where
    i32: Copy,
{
    a + b
}

pub trait Greeter<T>
where
    T: Clone,
{
    fn req(&self, val: T) -> T;
    fn def(&self, val: T) -> T {
        val
    }
}

pub struct Config {
    pub x: u32,
}

pub enum Mode {
    Fast,
}

pub type Alias = Config;

impl<T> Greeter<T> for Config
where
    T: Clone,
{
    fn req(&self, val: T) -> T {
        val
    }
}
"#;
        let idx = parse_rust_bytes("src/lib.rs", src.as_bytes(), 1024 * 1024);
        assert_eq!(idx.parse_status, ParseStatus::Ok);
        let find = |q: &str, kind: SymbolKind| -> &FileSymbol {
            idx.symbols
                .iter()
                .find(|s| s.qualified_name == q && s.kind == kind)
                .unwrap_or_else(|| panic!("missing {q} {kind:?}"))
        };

        let one = find("one_line", SymbolKind::Fn);
        assert_eq!((one.start_line, one.sig_end_line, one.end_line), (1, 1, 1));

        let multi = find("multi_line", SymbolKind::Fn);
        assert_eq!(
            (multi.start_line, multi.sig_end_line, multi.end_line),
            (3, 8, 11)
        );

        let tr = find("Greeter", SymbolKind::Trait);
        assert_eq!((tr.start_line, tr.sig_end_line, tr.end_line), (13, 15, 21));

        let req = find("Greeter::req", SymbolKind::Method);
        assert_eq!(
            (req.start_line, req.sig_end_line, req.end_line),
            (17, 17, 17)
        );

        let def = find("Greeter::def", SymbolKind::Method);
        assert_eq!(
            (def.start_line, def.sig_end_line, def.end_line),
            (18, 18, 20)
        );

        let cfg = find("Config", SymbolKind::Struct);
        assert_eq!(
            (cfg.start_line, cfg.sig_end_line, cfg.end_line),
            (23, 25, 25)
        );

        let mode = find("Mode", SymbolKind::Enum);
        assert_eq!(
            (mode.start_line, mode.sig_end_line, mode.end_line),
            (27, 29, 29)
        );

        let alias = find("Alias", SymbolKind::TypeAlias);
        assert_eq!(
            (alias.start_line, alias.sig_end_line, alias.end_line),
            (31, 31, 31)
        );

        let imp = find("Greeter<T> for Config", SymbolKind::Impl);
        assert_eq!(
            (imp.start_line, imp.sig_end_line, imp.end_line),
            (33, 35, 40)
        );
    }

    #[test]
    fn test_sig_end_line_impl_and_bodyless_multiline_trait_method() {
        let src = r#"pub struct Foo;
impl Foo {
    pub fn bar(&self) {}
}
pub trait MultiReq {
    fn long_sig(
        &self,
        arg: usize,
    ) -> usize;
}
"#;
        let idx = parse_rust_bytes("src/lib.rs", src.as_bytes(), 1024 * 1024);
        let imp = idx
            .symbols
            .iter()
            .find(|s| s.kind == SymbolKind::Impl)
            .expect("impl");
        assert_eq!((imp.start_line, imp.sig_end_line, imp.end_line), (2, 2, 4));

        let req = idx
            .symbols
            .iter()
            .find(|s| s.qualified_name == "MultiReq::long_sig")
            .expect("req");
        assert_eq!((req.start_line, req.sig_end_line, req.end_line), (6, 9, 9));
    }

    #[test]
    fn test_refs_extraction_filters_and_cap() {
        let src = r#"
pub fn caller(param: MyInput) -> MyOutput {
    let local_val = foo::compute(param);
    local_val.finalize();
    custom_macro!(HelperType);
    Option::<usize>::Some(1);
    caller(param)
}
"#;
        let idx = parse_rust_bytes("src/lib.rs", src.as_bytes(), 1024 * 1024);
        let sym = idx
            .symbols
            .iter()
            .find(|s| s.name == "caller")
            .expect("caller");
        assert!(sym.refs.contains(&"MyInput".to_string()));
        assert!(sym.refs.contains(&"MyOutput".to_string()));
        assert!(sym.refs.contains(&"foo::compute".to_string()));
        assert!(sym.refs.contains(&"compute".to_string()));
        assert!(sym.refs.contains(&"finalize".to_string()));
        assert!(sym.refs.contains(&"custom_macro".to_string()));
        assert!(sym.refs.contains(&"HelperType".to_string()));
        assert!(!sym.refs.contains(&"caller".to_string()));
        assert!(!sym.refs.contains(&"param".to_string()));
        assert!(!sym.refs.contains(&"local_val".to_string()));
        assert!(!sym.refs.contains(&"Option".to_string()));
        assert!(!sym.refs.contains(&"usize".to_string()));

        // Cap at MAX_SYMBOL_REFS (128).
        let mut many = String::from("pub fn mega() {\n");
        for i in 0..200 {
            many.push_str(&format!("    helper_{i:03}();\n"));
        }
        many.push_str("}\n");
        let capped = parse_rust_bytes("src/lib.rs", many.as_bytes(), 1024 * 1024);
        let mega = capped
            .symbols
            .iter()
            .find(|s| s.name == "mega")
            .expect("mega");
        assert_eq!(mega.refs.len(), MAX_SYMBOL_REFS);
    }

    #[test]
    fn test_refs_container_header_only() {
        let src = r#"
pub trait Runner: BaseTrait {
    fn go(&self) {
        inside_trait_method();
    }
}
impl Runner for TargetStruct {
    fn go(&self) {
        inside_impl_method();
    }
}
pub mod inline_mod {
    pub fn inner() {
        inside_mod_fn();
    }
}
"#;
        let idx = parse_rust_bytes("src/lib.rs", src.as_bytes(), 1024 * 1024);
        let tr = idx
            .symbols
            .iter()
            .find(|s| s.qualified_name == "Runner" && s.kind == SymbolKind::Trait)
            .expect("trait");
        assert!(tr.refs.contains(&"BaseTrait".to_string()));
        assert!(!tr.refs.contains(&"inside_trait_method".to_string()));

        let imp = idx
            .symbols
            .iter()
            .find(|s| s.kind == SymbolKind::Impl)
            .expect("impl");
        assert!(imp.refs.contains(&"Runner".to_string()));
        assert!(imp.refs.contains(&"TargetStruct".to_string()));
        assert!(!imp.refs.contains(&"inside_impl_method".to_string()));

        let md = idx
            .symbols
            .iter()
            .find(|s| s.kind == SymbolKind::Mod)
            .expect("mod");
        assert!(md.refs.is_empty());
    }
}
