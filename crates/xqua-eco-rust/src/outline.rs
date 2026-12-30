//! Sound Rust AST-token outline canonicalizer for dev `check`/`clippy` early cutoff.
//!
//! Strips comments and whitespace and replaces `{ ... }` bodies of non-generic,
//! non-`const`, non-`async`, non-RPIT, non-`#[inline]` functions/methods with
//! `{}` when the body contains no exported symbols, macros, `include!*`, or
//! inner `pub` items. Fails closed (`None`) on lex errors, unbalanced
//! delimiters, or top-level `include!`.

use xqua_cas::hash::{hash, hex_encode};

const OUTLINE_DOMAIN: &str = "xqua-rust-outline-v1";

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Lit(String),
    Lifetime(String),
    Punct(char),
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Delim {
    Paren,
    Bracket,
    Brace,
}

/// Produce a canonical outline byte stream for a single Rust source file, or
/// `None` if lexing/delimiting fails or top-level `include!` is present.
pub fn outline_rust_source(src: &str) -> Option<Vec<u8>> {
    let toks = tokenize(src)?;
    if has_top_level_include(&toks) {
        return None;
    }
    let mut out = Vec::with_capacity(src.len() / 2 + 16);
    emit_scope(&toks, &mut out, false, false);
    Some(out)
}

/// Compute a deterministic crate-wide outline digest over `(path, bytes)` pairs.
/// Returns `None` (fail closed) if any file is non-UTF-8 or fails [`outline_rust_source`].
pub fn crate_outline_digest(files: &[(&str, &[u8])]) -> Option<String> {
    let mut sorted: Vec<(&str, &[u8])> = files.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let mut parts: Vec<Vec<u8>> = Vec::with_capacity(sorted.len() * 2);
    for (path, bytes) in sorted {
        let src = std::str::from_utf8(bytes).ok()?;
        let outline = outline_rust_source(src)?;
        parts.push(path.as_bytes().to_vec());
        parts.push(outline);
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    Some(hex_encode(&hash(OUTLINE_DOMAIN, &refs)))
}

fn tokenize(src: &str) -> Option<Vec<Tok>> {
    let b = src.as_bytes();
    let n = b.len();
    let mut i = 0usize;
    let mut toks = Vec::new();
    let mut stack: Vec<Delim> = Vec::new();

    while i < n {
        let ch = b[i];
        // Whitespace
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment
        if ch == b'/' && i + 1 < n && b[i + 1] == b'/' {
            i += 2;
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment
        if ch == b'/' && i + 1 < n && b[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < n && depth > 0 {
                if b[i] == b'/' && i + 1 < n && b[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && i + 1 < n && b[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth > 0 {
                return None;
            }
            continue;
        }
        // Raw / byte-raw / c-raw string literals: r#"..."#, br#"..."#, cr#"..."#
        if let Some((end, lit)) = try_raw_string(src, i) {
            toks.push(Tok::Lit(lit));
            i = end;
            continue;
        }
        // Byte/c-string or byte-char literals: b"...", c"...", b'...'
        if (ch == b'b' || ch == b'c') && i + 1 < n && b[i + 1] == b'"' {
            let end = scan_quoted(b, i + 1, b'"')?;
            toks.push(Tok::Lit(src[i..end].to_string()));
            i = end;
            continue;
        }
        if ch == b'b' && i + 1 < n && b[i + 1] == b'\'' {
            let end = scan_quoted(b, i + 1, b'\'')?;
            toks.push(Tok::Lit(src[i..end].to_string()));
            i = end;
            continue;
        }
        // Normal string literal
        if ch == b'"' {
            let end = scan_quoted(b, i, b'"')?;
            toks.push(Tok::Lit(src[i..end].to_string()));
            i = end;
            continue;
        }
        // Raw identifier: r#ident
        if ch == b'r'
            && i + 2 < n
            && b[i + 1] == b'#'
            && is_ident_start(src[i + 2..].chars().next()?)
        {
            let start = i;
            i += 2;
            while i < n {
                let c = src[i..].chars().next()?;
                if is_ident_continue(c) {
                    i += c.len_utf8();
                } else {
                    break;
                }
            }
            toks.push(Tok::Ident(src[start..i].to_string()));
            continue;
        }
        // Char literal vs lifetime
        if ch == b'\'' {
            if let Some(end) = try_char_literal(src, i) {
                toks.push(Tok::Lit(src[i..end].to_string()));
                i = end;
                continue;
            }
            i += 1;
            if i < n {
                let c = src[i..].chars().next()?;
                if is_ident_start(c) {
                    let start = i;
                    i += c.len_utf8();
                    while i < n {
                        let c2 = src[i..].chars().next()?;
                        if is_ident_continue(c2) {
                            i += c2.len_utf8();
                        } else {
                            break;
                        }
                    }
                    toks.push(Tok::Lifetime(src[start..i].to_string()));
                    continue;
                }
            }
            return None;
        }
        // Delimiters
        match ch {
            b'(' => {
                stack.push(Delim::Paren);
                toks.push(Tok::LParen);
                i += 1;
                continue;
            }
            b')' => {
                if stack.pop() != Some(Delim::Paren) {
                    return None;
                }
                toks.push(Tok::RParen);
                i += 1;
                continue;
            }
            b'[' => {
                stack.push(Delim::Bracket);
                toks.push(Tok::LBracket);
                i += 1;
                continue;
            }
            b']' => {
                if stack.pop() != Some(Delim::Bracket) {
                    return None;
                }
                toks.push(Tok::RBracket);
                i += 1;
                continue;
            }
            b'{' => {
                stack.push(Delim::Brace);
                toks.push(Tok::LBrace);
                i += 1;
                continue;
            }
            b'}' => {
                if stack.pop() != Some(Delim::Brace) {
                    return None;
                }
                toks.push(Tok::RBrace);
                i += 1;
                continue;
            }
            _ => {}
        }
        // Identifiers / numbers / Unicode
        let c = src[i..].chars().next()?;
        if is_ident_start(c) || c.is_ascii_digit() {
            let start = i;
            i += c.len_utf8();
            while i < n {
                let c2 = src[i..].chars().next()?;
                if is_ident_continue(c2) {
                    i += c2.len_utf8();
                } else {
                    break;
                }
            }
            let text = &src[start..i];
            if c.is_ascii_digit() {
                toks.push(Tok::Lit(text.to_string()));
            } else {
                toks.push(Tok::Ident(text.to_string()));
            }
            continue;
        }
        // Punctuation
        if c.is_ascii_punctuation() {
            toks.push(Tok::Punct(c));
            i += 1;
            continue;
        }
        return None;
    }

    if !stack.is_empty() {
        return None;
    }
    Some(toks)
}

fn is_ident_start(c: char) -> bool {
    c == '_' || c.is_alphabetic()
}

fn is_ident_continue(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

fn scan_quoted(b: &[u8], start: usize, quote: u8) -> Option<usize> {
    let mut i = start + 1;
    while i < b.len() {
        if b[i] == b'\\' {
            i = i.checked_add(2)?;
            continue;
        }
        if b[i] == quote {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn try_raw_string(src: &str, start: usize) -> Option<(usize, String)> {
    let b = src.as_bytes();
    let mut i = start;
    if i < b.len() && (b[i] == b'b' || b[i] == b'c') {
        i += 1;
    }
    if i >= b.len() || b[i] != b'r' {
        return None;
    }
    i += 1;
    let mut hashes = 0usize;
    while i < b.len() && b[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if i >= b.len() || b[i] != b'"' {
        return None;
    }
    i += 1;
    while i < b.len() {
        if b[i] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && i + 1 + matched < b.len() && b[i + 1 + matched] == b'#' {
                matched += 1;
            }
            if matched == hashes {
                let end = i + 1 + hashes;
                return Some((end, src[start..end].to_string()));
            }
        }
        i += 1;
    }
    None
}

fn try_char_literal(src: &str, start: usize) -> Option<usize> {
    let b = src.as_bytes();
    let mut i = start + 1;
    if i >= b.len() {
        return None;
    }
    if b[i] == b'\\' {
        i += 1;
        if i >= b.len() {
            return None;
        }
        i += 1;
        while i < b.len() && b[i] != b'\'' {
            if b[i] == b'\n' || b[i] == b';' || b[i] == b'{' || b[i] == b'}' {
                return None;
            }
            i += 1;
        }
        return (i < b.len() && b[i] == b'\'').then_some(i + 1);
    }
    let ch = src[i..].chars().next()?;
    if ch == '\'' || ch == '\n' {
        return None;
    }
    let after = i + ch.len_utf8();
    (after < b.len() && b[after] == b'\'').then_some(after + 1)
}

fn has_top_level_include(toks: &[Tok]) -> bool {
    let mut i = 0usize;
    while i + 1 < toks.len() {
        if matches!(&toks[i], Tok::Ident(s) if s == "include")
            && matches!(toks[i + 1], Tok::Punct('!'))
        {
            return true;
        }
        i += 1;
    }
    false
}

fn find_matching_delim(toks: &[Tok], open_idx: usize) -> usize {
    let (open, close) = match toks[open_idx] {
        Tok::LParen => (Tok::LParen, Tok::RParen),
        Tok::LBracket => (Tok::LBracket, Tok::RBracket),
        Tok::LBrace => (Tok::LBrace, Tok::RBrace),
        _ => return open_idx,
    };
    let mut depth = 0usize;
    for (idx, tok) in toks.iter().enumerate().skip(open_idx) {
        if *tok == open {
            depth += 1;
        } else if *tok == close {
            depth -= 1;
            if depth == 0 {
                return idx;
            }
        }
    }
    toks.len().saturating_sub(1)
}

fn attr_disallows_strip(attr_toks: &[Tok]) -> bool {
    attr_toks.iter().any(|t| {
        matches!(
            t,
            Tok::Ident(s)
                if matches!(
                    s.as_str(),
                    "inline"
                        | "cfg_attr"
                        | "track_caller"
                        | "macro_export"
                        | "proc_macro"
                        | "proc_macro_derive"
                        | "proc_macro_attribute"
                )
        )
    })
}

fn body_forbids_strip(body: &[Tok]) -> bool {
    let mut i = 0usize;
    while i < body.len() {
        match &body[i] {
            Tok::Ident(s)
                if matches!(
                    s.as_str(),
                    "macro_rules" | "include" | "include_str" | "include_bytes"
                ) && i + 1 < body.len()
                    && body[i + 1] == Tok::Punct('!') =>
            {
                return true;
            }
            Tok::Ident(s)
                if s == "pub"
                    && i + 1 < body.len()
                    && matches!(
                        &body[i + 1],
                        Tok::Ident(next)
                            if matches!(
                                next.as_str(),
                                "fn" | "struct"
                                    | "enum"
                                    | "trait"
                                    | "type"
                                    | "const"
                                    | "static"
                                    | "mod"
                                    | "use"
                                    | "macro"
                                    | "async"
                                    | "unsafe"
                                    | "extern"
                            )
                    ) =>
            {
                return true;
            }
            Tok::Punct('#') if i + 1 < body.len() && body[i + 1] == Tok::LBracket => {
                let end = find_matching_delim(body, i + 1);
                if body[i + 1..=end].iter().any(|t| {
                    matches!(
                        t,
                        Tok::Ident(s)
                            if matches!(
                                s.as_str(),
                                "no_mangle"
                                    | "export_name"
                                    | "link_section"
                                    | "used"
                                    | "global_allocator"
                                    | "panic_handler"
                                    | "macro_export"
                            )
                    )
                }) {
                    return true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn emit_tok(tok: &Tok, out: &mut Vec<u8>) {
    match tok {
        Tok::Ident(s) | Tok::Lit(s) => {
            out.extend_from_slice(s.as_bytes());
            out.push(b' ');
        }
        Tok::Lifetime(s) => {
            out.push(b'\'');
            out.extend_from_slice(s.as_bytes());
            out.push(b' ');
        }
        Tok::Punct(c) => {
            out.push(*c as u8);
            out.push(b' ');
        }
        Tok::LParen => out.extend_from_slice(b"( "),
        Tok::RParen => out.extend_from_slice(b") "),
        Tok::LBracket => out.extend_from_slice(b"[ "),
        Tok::RBracket => out.extend_from_slice(b"] "),
        Tok::LBrace => out.extend_from_slice(b"{ "),
        Tok::RBrace => out.extend_from_slice(b"} "),
    }
}

fn emit_scope(toks: &[Tok], out: &mut Vec<u8>, in_trait: bool, in_generic_impl: bool) {
    let mut i = 0usize;
    let mut item_forbids_strip = false;
    let mut crate_forbids_strip = false;

    while i < toks.len() {
        // Inner crate attribute `#![...]`
        if toks[i] == Tok::Punct('#')
            && i + 2 < toks.len()
            && toks[i + 1] == Tok::Punct('!')
            && toks[i + 2] == Tok::LBracket
        {
            let end = find_matching_delim(toks, i + 2);
            if attr_disallows_strip(&toks[i + 2..=end]) {
                crate_forbids_strip = true;
            }
            for t in &toks[i..=end] {
                emit_tok(t, out);
            }
            i = end + 1;
            continue;
        }
        // Outer attribute `#[...]`
        if toks[i] == Tok::Punct('#') && i + 1 < toks.len() && toks[i + 1] == Tok::LBracket {
            let end = find_matching_delim(toks, i + 1);
            if attr_disallows_strip(&toks[i + 1..=end]) {
                item_forbids_strip = true;
            }
            for t in &toks[i..=end] {
                emit_tok(t, out);
            }
            i = end + 1;
            continue;
        }

        // `mod foo { ... }`
        if matches!(&toks[i], Tok::Ident(s) if s == "mod") {
            let mod_forbids = crate_forbids_strip || item_forbids_strip;
            item_forbids_strip = false;
            emit_tok(&toks[i], out);
            i += 1;
            while i < toks.len() {
                match toks[i] {
                    Tok::LBrace => {
                        let end = find_matching_delim(toks, i);
                        emit_tok(&Tok::LBrace, out);
                        if mod_forbids {
                            for t in &toks[i + 1..end] {
                                emit_tok(t, out);
                            }
                        } else {
                            emit_scope(&toks[i + 1..end], out, false, false);
                        }
                        emit_tok(&Tok::RBrace, out);
                        i = end + 1;
                        break;
                    }
                    Tok::Punct(';') => {
                        emit_tok(&Tok::Punct(';'), out);
                        i += 1;
                        break;
                    }
                    _ => {
                        emit_tok(&toks[i], out);
                        i += 1;
                    }
                }
            }
            continue;
        }

        // `trait ... { ... }`
        if matches!(&toks[i], Tok::Ident(s) if s == "trait") {
            item_forbids_strip = false;
            while i < toks.len() {
                if toks[i] == Tok::LBrace {
                    let end = find_matching_delim(toks, i);
                    emit_tok(&Tok::LBrace, out);
                    emit_scope(&toks[i + 1..end], out, true, false);
                    emit_tok(&Tok::RBrace, out);
                    i = end + 1;
                    break;
                }
                emit_tok(&toks[i], out);
                i += 1;
            }
            continue;
        }

        // `impl [<...>] ... { ... }`
        if matches!(&toks[i], Tok::Ident(s) if s == "impl") {
            let impl_forbids = crate_forbids_strip || item_forbids_strip;
            item_forbids_strip = false;
            let mut is_generic = false;
            let mut seen_type = false;
            let mut angle_depth = 0usize;
            while i < toks.len() {
                if toks[i] == Tok::Punct('<') && !seen_type {
                    is_generic = true;
                    angle_depth += 1;
                } else if toks[i] == Tok::Punct('>') && angle_depth > 0 {
                    angle_depth -= 1;
                } else if toks[i] == Tok::LBrace && angle_depth == 0 {
                    let end = find_matching_delim(toks, i);
                    emit_tok(&Tok::LBrace, out);
                    if impl_forbids {
                        for t in &toks[i + 1..end] {
                            emit_tok(t, out);
                        }
                    } else {
                        emit_scope(&toks[i + 1..end], out, false, is_generic);
                    }
                    emit_tok(&Tok::RBrace, out);
                    i = end + 1;
                    break;
                } else if angle_depth == 0 && !matches!(&toks[i], Tok::Ident(s) if s == "impl") {
                    seen_type = true;
                }
                emit_tok(&toks[i], out);
                i += 1;
            }
            continue;
        }

        // Function signature + body check
        if is_fn_item_start(toks, i) {
            let fn_forbids =
                crate_forbids_strip || item_forbids_strip || in_trait || in_generic_impl;
            item_forbids_strip = false;
            let mut is_const = false;
            let mut is_async = false;
            let mut is_generic_fn = false;
            let mut has_rpit = false;
            let mut after_fn_name = false;
            let mut after_arrow = false;
            let mut paren_depth = 0usize;

            while i < toks.len() {
                match &toks[i] {
                    Tok::Ident(s) if s == "const" && !after_fn_name => is_const = true,
                    Tok::Ident(s) if s == "async" && !after_fn_name => is_async = true,
                    Tok::Ident(s) if s == "fn" => {
                        emit_tok(&toks[i], out);
                        i += 1;
                        if i < toks.len() {
                            emit_tok(&toks[i], out);
                            i += 1;
                        }
                        after_fn_name = true;
                        if i < toks.len() && toks[i] == Tok::Punct('<') {
                            is_generic_fn = true;
                        }
                        continue;
                    }
                    Tok::LParen => paren_depth += 1,
                    Tok::RParen => paren_depth = paren_depth.saturating_sub(1),
                    Tok::Punct('-')
                        if paren_depth == 0
                            && i + 1 < toks.len()
                            && toks[i + 1] == Tok::Punct('>') =>
                    {
                        after_arrow = true;
                    }
                    Tok::Ident(s) if after_arrow && s == "impl" => has_rpit = true,
                    Tok::Punct(';') if paren_depth == 0 => {
                        emit_tok(&Tok::Punct(';'), out);
                        i += 1;
                        break;
                    }
                    Tok::LBrace if paren_depth == 0 => {
                        let end = find_matching_delim(toks, i);
                        let body = &toks[i + 1..end];
                        let can_strip = !fn_forbids
                            && !is_const
                            && !is_async
                            && !is_generic_fn
                            && !has_rpit
                            && !body_forbids_strip(body);
                        emit_tok(&Tok::LBrace, out);
                        if can_strip {
                            // Empty canonical placeholder `{ }`.
                        } else {
                            emit_scope(body, out, false, false);
                        }
                        emit_tok(&Tok::RBrace, out);
                        i = end + 1;
                        break;
                    }
                    _ => {}
                }
                emit_tok(&toks[i], out);
                i += 1;
            }
            continue;
        }

        // Any other brace block (struct, enum, const block, etc.)
        if toks[i] == Tok::LBrace {
            item_forbids_strip = false;
            let end = find_matching_delim(toks, i);
            for t in &toks[i..=end] {
                emit_tok(t, out);
            }
            i = end + 1;
            continue;
        }

        if toks[i] == Tok::Punct(';') {
            item_forbids_strip = false;
        }
        emit_tok(&toks[i], out);
        i += 1;
    }
}

fn is_fn_item_start(toks: &[Tok], i: usize) -> bool {
    let mut k = i;
    if matches!(&toks[k], Tok::Ident(s) if s == "pub") {
        k += 1;
        if k < toks.len() && toks[k] == Tok::LParen {
            k = find_matching_delim(toks, k) + 1;
        }
    }
    while k < toks.len() {
        match &toks[k] {
            Tok::Ident(s) if matches!(s.as_str(), "const" | "async" | "unsafe" | "default") => {
                k += 1;
            }
            Tok::Ident(s) if s == "extern" => {
                k += 1;
                if k < toks.len() && matches!(toks[k], Tok::Lit(_)) {
                    k += 1;
                }
            }
            Tok::Ident(s) if s == "fn" => return true,
            _ => return false,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_body_comments_and_whitespace_are_invariant() {
        let a = r#"
            /// doc comment
            pub fn compute(x: i32) -> i32 {
                let y = x + 1;
                y * 2
            }
        "#;
        let b = r#"
            /// doc comment
            pub fn compute(x: i32) -> i32 {
                /* changed body + line shifts */


                let z = x + 99;
                z - 5
            }
        "#;
        assert_eq!(outline_rust_source(a), outline_rust_source(b));
    }

    #[test]
    fn signature_visibility_and_types_remain_sensitive() {
        let base = "pub fn f(x: i32) -> i32 { x + 1 } pub struct S { pub a: u8 }";
        let diff_sig = "pub fn f(x: i64) -> i32 { x + 1 } pub struct S { pub a: u8 }";
        let diff_vis = "fn f(x: i32) -> i32 { x + 1 } pub struct S { pub a: u8 }";
        let diff_struct = "pub fn f(x: i32) -> i32 { x + 1 } pub struct S { pub a: u16 }";
        assert_ne!(outline_rust_source(base), outline_rust_source(diff_sig));
        assert_ne!(outline_rust_source(base), outline_rust_source(diff_vis));
        assert_ne!(outline_rust_source(base), outline_rust_source(diff_struct));
    }

    #[test]
    fn generic_inline_const_async_rpit_and_trait_defaults_are_not_stripped() {
        let cases = [
            (
                "pub fn g<T: Copy>(x: T) -> T { x }",
                "pub fn g<T: Copy>(x: T) -> T { let _ = 1; x }",
            ),
            (
                "impl<T> Foo<T> { pub fn m(&self) -> usize { 1 } }",
                "impl<T> Foo<T> { pub fn m(&self) -> usize { 2 } }",
            ),
            (
                "#[inline]\npub fn h(x: i32) -> i32 { x + 1 }",
                "#[inline]\npub fn h(x: i32) -> i32 { x + 2 }",
            ),
            (
                "pub const fn c(x: i32) -> i32 { x + 1 }",
                "pub const fn c(x: i32) -> i32 { x + 2 }",
            ),
            (
                "pub async fn a() -> i32 { 1 }",
                "pub async fn a() -> i32 { 2 }",
            ),
            (
                "pub fn r() -> impl Copy { 1 }",
                "pub fn r() -> impl Copy { 2 }",
            ),
            (
                "pub trait Tr { fn d(&self) -> i32 { 1 } }",
                "pub trait Tr { fn d(&self) -> i32 { 2 } }",
            ),
            (
                "pub fn m() { macro_rules! inner { () => {} } }",
                "pub fn m() { macro_rules! inner { ($x:tt) => {} } }",
            ),
            (
                "pub fn nm() { #[no_mangle] pub extern \"C\" fn e1() {} }",
                "pub fn nm() { #[no_mangle] pub extern \"C\" fn e2() {} }",
            ),
        ];
        for (x, y) in cases {
            assert_ne!(
                outline_rust_source(x),
                outline_rust_source(y),
                "must stay sensitive for: {x}"
            );
        }
    }

    #[test]
    fn unbalanced_or_top_level_include_fails_closed() {
        assert!(outline_rust_source("pub fn broken() { ").is_none());
        assert!(outline_rust_source("include!(\"gen.rs\"); pub fn ok() {}").is_none());
    }

    #[test]
    fn crate_outline_digest_order_independent_and_sound() {
        let f1 = ("src/lib.rs", b"pub fn a() -> i32 { 1 }" as &[u8]);
        let f2 = ("src/m.rs", b"pub fn b() -> i32 { 2 }" as &[u8]);
        let d1 = crate_outline_digest(&[f1, f2]).expect("d1");
        let d2 = crate_outline_digest(&[f2, f1]).expect("d2");
        assert_eq!(d1, d2);
        let f1_body = ("src/lib.rs", b"pub fn a() -> i32 { 99 }" as &[u8]);
        assert_eq!(crate_outline_digest(&[f1_body, f2]).expect("d3"), d1);
    }
}
