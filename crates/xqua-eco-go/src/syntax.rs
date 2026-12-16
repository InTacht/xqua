//! Deterministic Go lexer and structural outline.
//!
//! `//go:build`, `// +build`, `//go:embed`, `//go:generate`, `//go:linkname`,
//! `//go:noinline`, `//nolint`, and `//lint:ignore` stay inside [`non_test_hash`].

use std::path::Path;

use serde::{Deserialize, Serialize};
use xqua_cas::hash::{hash_bytes, hex_encode};

use crate::ids::{DOMAIN_GO_NONTEST, MAX_GO_BRACE_DEPTH};

/// Parse status for one `.go` file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoParseStatus {
    /// The outline was extracted.
    Ok,
    /// Tokens or brace depth could not be recovered.
    SyntaxError,
    /// The file is not UTF-8.
    NonUtf8,
}

/// Kind of a top-level declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoSymbolKind {
    /// A function.
    Func,
    /// A method with a receiver.
    Method,
    /// `type Name struct`.
    Struct,
    /// `type Name interface`.
    Interface,
    /// `type Name =` or `type Name Other`.
    Alias,
    /// A `const` name.
    Const,
    /// A `var` name.
    Var,
    /// `Test*`.
    Test,
    /// `Benchmark*`.
    Benchmark,
    /// `Fuzz*`.
    Fuzz,
    /// `Example*`.
    Example,
}

/// One import spec.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoImport {
    /// Import path without quotes.
    pub path: String,
    /// Explicit alias, `.`, or `_`. Absent for the default name.
    pub alias: Option<String>,
    /// 1-based line.
    pub line: u32,
}

/// One top-level symbol.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoSymbol {
    /// Declared name.
    pub name: String,
    /// Declaration kind.
    pub kind: GoSymbolKind,
    /// Receiver type for methods, without a pointer sigil.
    pub receiver: Option<String>,
    /// 1-based line.
    pub line: u32,
}

/// One `//go:embed` pattern.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoEmbed {
    /// Pattern with an `all:` prefix removed.
    pub pattern: String,
    /// True when the pattern used the `all:` prefix.
    pub all: bool,
    /// 1-based line.
    pub line: u32,
}

/// Structural outline of one Go file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoFileOutline {
    /// Parse status.
    pub status: GoParseStatus,
    /// `package` name.
    pub package: Option<String>,
    /// True when the file name ends in `_test.go`.
    pub is_test_file: bool,
    /// True when the package name ends in `_test` (external test package).
    pub external_test: bool,
    /// Import specs in source order.
    pub imports: Vec<GoImport>,
    /// Top-level symbols in source order.
    pub symbols: Vec<GoSymbol>,
    /// `//go:embed` patterns.
    pub embeds: Vec<GoEmbed>,
    /// Directive-preserving fingerprint.
    pub non_test_hash: String,
}

#[derive(Clone, Debug)]
struct Tok {
    kind: TokKind,
    text: String,
    line: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokKind {
    Ident,
    String,
    Comment,
    LBrace,
    RBrace,
    LParen,
    RParen,
    Comma,
    Eq,
    Semi,
}

/// True for `*_test.go`.
pub fn is_go_test_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with("_test.go"))
}

/// Fingerprint that keeps Go build and lint directives and drops other comments.
pub fn non_test_hash(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let kept = retain_directives(&text);
    hex_encode(&hash_bytes(DOMAIN_GO_NONTEST, kept.as_bytes()))
}

/// Parse `.go` bytes into an outline. Non-UTF-8 yields [`GoParseStatus::NonUtf8`].
pub fn parse_go_bytes(bytes: &[u8], path: &Path) -> GoFileOutline {
    let hash = non_test_hash(bytes);
    let test_file = is_go_test_file(path);
    let Ok(text) = std::str::from_utf8(bytes) else {
        return GoFileOutline {
            status: GoParseStatus::NonUtf8,
            package: None,
            is_test_file: test_file,
            external_test: false,
            imports: Vec::new(),
            symbols: Vec::new(),
            embeds: Vec::new(),
            non_test_hash: hash,
        };
    };
    let Ok(toks) = lex(text) else {
        return empty_error(test_file, hash);
    };
    match outline(&toks, test_file) {
        Ok(mut parsed) => {
            parsed.non_test_hash = hash;
            parsed
        }
        Err(()) => empty_error(test_file, hash),
    }
}

fn empty_error(test_file: bool, hash: String) -> GoFileOutline {
    GoFileOutline {
        status: GoParseStatus::SyntaxError,
        package: None,
        is_test_file: test_file,
        external_test: false,
        imports: Vec::new(),
        symbols: Vec::new(),
        embeds: Vec::new(),
        non_test_hash: hash,
    }
}

fn outline(toks: &[Tok], test_file: bool) -> Result<GoFileOutline, ()> {
    let mut package = None;
    let mut imports = Vec::new();
    let mut symbols = Vec::new();
    let mut embeds = Vec::new();
    let mut depth = 0usize;
    let mut i = 0;
    while i < toks.len() {
        match toks[i].kind {
            TokKind::LBrace => {
                depth += 1;
                if depth > MAX_GO_BRACE_DEPTH {
                    return Err(());
                }
                i += 1;
                continue;
            }
            TokKind::RBrace => {
                if depth == 0 {
                    return Err(());
                }
                depth -= 1;
                i += 1;
                continue;
            }
            TokKind::Comment if depth == 0 => {
                if let Some(parsed) = parse_embed(&toks[i]) {
                    embeds.extend(parsed);
                }
                i += 1;
                continue;
            }
            _ if depth != 0 => {
                i += 1;
                continue;
            }
            TokKind::Ident => {}
            _ => {
                i += 1;
                continue;
            }
        }
        match toks[i].text.as_str() {
            "package" => {
                let name = next_ident(toks, i + 1).ok_or(())?;
                if package.is_some() {
                    return Err(());
                }
                package = Some(name.0);
                i = name.1;
            }
            "import" => {
                let (specs, next) = parse_import(toks, i + 1)?;
                imports.extend(specs);
                i = next;
            }
            "func" => {
                let (sym, next) = parse_func(toks, i + 1, test_file)?;
                if let Some(sym) = sym {
                    symbols.push(sym);
                }
                i = next;
            }
            "type" => {
                let (syms, next) = parse_type(toks, i + 1)?;
                symbols.extend(syms);
                i = next;
            }
            "const" => {
                let (syms, next) = parse_names(toks, i + 1, GoSymbolKind::Const)?;
                symbols.extend(syms);
                i = next;
            }
            "var" => {
                let (syms, next) = parse_names(toks, i + 1, GoSymbolKind::Var)?;
                symbols.extend(syms);
                i = next;
            }
            _ => i += 1,
        }
    }
    let external_test = package
        .as_deref()
        .is_some_and(|name| name.ends_with("_test"));
    Ok(GoFileOutline {
        status: GoParseStatus::Ok,
        package,
        is_test_file: test_file,
        external_test,
        imports,
        symbols,
        embeds,
        non_test_hash: String::new(),
    })
}

fn next_ident(toks: &[Tok], mut i: usize) -> Option<(String, usize)> {
    while i < toks.len() && matches!(toks[i].kind, TokKind::Semi | TokKind::Comment) {
        i += 1;
    }
    if i < toks.len() && toks[i].kind == TokKind::Ident {
        Some((toks[i].text.clone(), i + 1))
    } else {
        None
    }
}

fn parse_import(toks: &[Tok], mut i: usize) -> Result<(Vec<GoImport>, usize), ()> {
    while i < toks.len() && matches!(toks[i].kind, TokKind::Semi | TokKind::Comment) {
        i += 1;
    }
    if i >= toks.len() {
        return Err(());
    }
    if toks[i].kind != TokKind::LParen {
        let (spec, next) = one_import(toks, i)?;
        return Ok((vec![spec], next));
    }
    i += 1;
    let mut specs = Vec::new();
    let mut depth = 1usize;
    while i < toks.len() {
        match toks[i].kind {
            TokKind::LParen => {
                depth += 1;
                i += 1;
            }
            TokKind::RParen => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return Ok((specs, i));
                }
            }
            TokKind::String if depth == 1 => {
                let (spec, next) = one_import(toks, i)?;
                specs.push(spec);
                i = next;
            }
            _ => {
                if depth == 1
                    && (toks[i].kind == TokKind::Ident
                        || toks[i].text == "."
                        || toks[i].text == "_")
                {
                    let (spec, next) = one_import(toks, i)?;
                    specs.push(spec);
                    i = next;
                } else {
                    i += 1;
                }
            }
        }
    }
    Err(())
}

fn one_import(toks: &[Tok], i: usize) -> Result<(GoImport, usize), ()> {
    if i >= toks.len() {
        return Err(());
    }
    let (alias, path_at) = if toks[i].kind == TokKind::String {
        (None, i)
    } else if toks[i].kind == TokKind::Ident || toks[i].text == "." || toks[i].text == "_" {
        (Some(toks[i].text.clone()), i + 1)
    } else {
        return Err(());
    };
    if path_at >= toks.len() || toks[path_at].kind != TokKind::String {
        return Err(());
    }
    Ok((
        GoImport {
            path: toks[path_at].text.clone(),
            alias,
            line: toks[path_at].line,
        },
        path_at + 1,
    ))
}

fn parse_func(
    toks: &[Tok],
    mut i: usize,
    test_file: bool,
) -> Result<(Option<GoSymbol>, usize), ()> {
    while i < toks.len() && matches!(toks[i].kind, TokKind::Semi | TokKind::Comment) {
        i += 1;
    }
    // `func (` is a method only when a name follows the receiver. A bare
    // `func (...)` is a type or a literal and must not fail the file.
    if i < toks.len() && toks[i].kind == TokKind::LParen {
        if is_method_decl(toks, i) {
            let (recv, next) = receiver_type(toks, i)?;
            i = next;
            let Some((name, next)) = next_ident(toks, i) else {
                return Ok((None, i));
            };
            return Ok((
                Some(GoSymbol {
                    name,
                    kind: GoSymbolKind::Method,
                    receiver: Some(recv),
                    line: toks.get(next - 1).map(|t| t.line).unwrap_or(1),
                }),
                next,
            ));
        }
        let next = skip_signature(toks, i)?;
        return Ok((None, next));
    }
    let Some((name, next)) = next_ident(toks, i) else {
        return Ok((None, i));
    };
    let kind = if test_file {
        test_kind(&name).unwrap_or(GoSymbolKind::Func)
    } else {
        GoSymbolKind::Func
    };
    Ok((
        Some(GoSymbol {
            name,
            kind,
            receiver: None,
            line: toks.get(next - 1).map(|t| t.line).unwrap_or(1),
        }),
        next,
    ))
}

fn is_method_decl(toks: &[Tok], paren_at: usize) -> bool {
    if paren_has_comma(toks, paren_at) {
        return false;
    }
    let Ok(after) = skip_balanced_paren(toks, paren_at) else {
        return false;
    };
    let Some((name, name_end)) = next_ident(toks, after) else {
        return false;
    };
    if is_go_keyword(&name) {
        return false;
    }
    let mut k = name_end;
    while k < toks.len() && toks[k].kind == TokKind::Comment {
        k += 1;
    }
    k < toks.len() && toks[k].kind == TokKind::LParen
}

fn is_go_keyword(name: &str) -> bool {
    matches!(
        name,
        "break"
            | "case"
            | "chan"
            | "const"
            | "continue"
            | "default"
            | "defer"
            | "else"
            | "fallthrough"
            | "for"
            | "func"
            | "go"
            | "goto"
            | "if"
            | "import"
            | "interface"
            | "map"
            | "package"
            | "range"
            | "return"
            | "select"
            | "struct"
            | "switch"
            | "type"
            | "var"
    )
}

fn paren_has_comma(toks: &[Tok], start: usize) -> bool {
    let mut depth = 0usize;
    let mut i = start;
    while i < toks.len() {
        match toks[i].kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => {
                depth -= 1;
                if depth == 0 {
                    return false;
                }
            }
            TokKind::Comma if depth == 1 => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

fn skip_balanced_paren(toks: &[Tok], start: usize) -> Result<usize, ()> {
    let mut depth = 0usize;
    let mut i = start;
    while i < toks.len() {
        match toks[i].kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => {
                depth -= 1;
                if depth == 0 {
                    return Ok(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    Err(())
}

fn skip_balanced_brace(toks: &[Tok], start: usize) -> Result<usize, ()> {
    let mut depth = 0usize;
    let mut i = start;
    while i < toks.len() {
        match toks[i].kind {
            TokKind::LBrace => {
                depth += 1;
                if depth > MAX_GO_BRACE_DEPTH {
                    return Err(());
                }
            }
            TokKind::RBrace => {
                depth -= 1;
                if depth == 0 {
                    return Ok(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    Err(())
}

/// Consume a function signature, leaving a trailing `{` body for the brace tracker.
fn skip_signature(toks: &[Tok], mut i: usize) -> Result<usize, ()> {
    if i >= toks.len() || toks[i].kind != TokKind::LParen {
        return Ok(i);
    }
    i = skip_balanced_paren(toks, i)?;
    if i >= toks.len()
        || toks[i].kind == TokKind::LBrace
        || toks[i].kind == TokKind::Semi
        || toks[i].kind == TokKind::RParen
    {
        return Ok(i);
    }
    if toks[i].kind == TokKind::LParen {
        return skip_balanced_paren(toks, i);
    }
    skip_result_type(toks, i)
}

fn skip_result_type(toks: &[Tok], mut i: usize) -> Result<usize, ()> {
    if i >= toks.len() {
        return Ok(i);
    }
    if toks[i].kind == TokKind::Ident && toks[i].text == "func" {
        let next = i + 1;
        if next < toks.len() && toks[next].kind == TokKind::LParen {
            return skip_signature(toks, next);
        }
        return Ok(next);
    }
    if toks[i].kind == TokKind::Ident && (toks[i].text == "struct" || toks[i].text == "interface") {
        let next = i + 1;
        if next < toks.len() && toks[next].kind == TokKind::LBrace {
            return skip_balanced_brace(toks, next);
        }
        return Ok(next);
    }
    while i < toks.len() && (toks[i].kind == TokKind::Ident || toks[i].kind == TokKind::Comment) {
        i += 1;
    }
    Ok(i)
}

fn receiver_type(toks: &[Tok], start: usize) -> Result<(String, usize), ()> {
    let mut depth = 0usize;
    let mut last = None;
    let mut i = start;
    while i < toks.len() {
        match toks[i].kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => {
                depth -= 1;
                if depth == 0 {
                    let name = last.ok_or(())?;
                    return Ok((name, i + 1));
                }
            }
            TokKind::Ident if depth == 1 => last = Some(toks[i].text.clone()),
            _ => {}
        }
        i += 1;
    }
    Err(())
}

fn parse_type(toks: &[Tok], mut i: usize) -> Result<(Vec<GoSymbol>, usize), ()> {
    while i < toks.len() && matches!(toks[i].kind, TokKind::Semi | TokKind::Comment) {
        i += 1;
    }
    if i >= toks.len() {
        return Err(());
    }
    if toks[i].kind == TokKind::LParen {
        return parse_type_group(toks, i);
    }
    let (name, j) = next_ident(toks, i).ok_or(())?;
    let line = toks.get(j - 1).map(|t| t.line).unwrap_or(1);
    let kind = type_kind_after_name(toks, j);
    let next = skip_type_expr(toks, j)?;
    Ok((
        vec![GoSymbol {
            name,
            kind,
            receiver: None,
            line,
        }],
        next,
    ))
}

fn parse_type_group(toks: &[Tok], mut i: usize) -> Result<(Vec<GoSymbol>, usize), ()> {
    i += 1;
    let mut paren = 1usize;
    let mut brace = 0usize;
    let mut expect_name = true;
    let mut out = Vec::new();
    while i < toks.len() {
        match toks[i].kind {
            TokKind::LParen => {
                paren += 1;
                i += 1;
            }
            TokKind::RParen => {
                if brace == 0 {
                    paren -= 1;
                    i += 1;
                    if paren == 0 {
                        return Ok((out, i));
                    }
                    continue;
                }
                i += 1;
            }
            TokKind::LBrace => {
                brace += 1;
                if brace > MAX_GO_BRACE_DEPTH {
                    return Err(());
                }
                i += 1;
            }
            TokKind::RBrace => {
                brace = brace.saturating_sub(1);
                i += 1;
            }
            TokKind::Semi if paren == 1 && brace == 0 => {
                expect_name = true;
                i += 1;
            }
            TokKind::Ident if paren == 1 && brace == 0 && expect_name => {
                let name = toks[i].text.clone();
                let line = toks[i].line;
                let kind = type_kind_after_name(toks, i + 1);
                out.push(GoSymbol {
                    name,
                    kind,
                    receiver: None,
                    line,
                });
                expect_name = false;
                i = skip_type_expr(toks, i + 1)?;
            }
            _ => i += 1,
        }
    }
    Err(())
}

fn type_kind_after_name(toks: &[Tok], mut j: usize) -> GoSymbolKind {
    while j < toks.len() && toks[j].kind == TokKind::Comment {
        j += 1;
    }
    if j < toks.len() && toks[j].kind == TokKind::Ident {
        match toks[j].text.as_str() {
            "struct" => GoSymbolKind::Struct,
            "interface" => GoSymbolKind::Interface,
            _ => GoSymbolKind::Alias,
        }
    } else {
        GoSymbolKind::Alias
    }
}

/// Skip a type expression. Stops before a depth-0 semicolon, `)`, or `}`.
fn skip_type_expr(toks: &[Tok], mut i: usize) -> Result<usize, ()> {
    let mut paren = 0usize;
    let mut brace = 0usize;
    while i < toks.len() {
        match toks[i].kind {
            TokKind::Semi if paren == 0 && brace == 0 => return Ok(i),
            TokKind::LParen => paren += 1,
            TokKind::RParen => {
                if paren == 0 {
                    return Ok(i);
                }
                paren -= 1;
            }
            TokKind::LBrace => {
                brace += 1;
                if brace > MAX_GO_BRACE_DEPTH {
                    return Err(());
                }
            }
            TokKind::RBrace => {
                if brace == 0 {
                    return Ok(i);
                }
                brace -= 1;
            }
            _ => {}
        }
        i += 1;
    }
    Ok(i)
}

fn parse_names(
    toks: &[Tok],
    mut i: usize,
    kind: GoSymbolKind,
) -> Result<(Vec<GoSymbol>, usize), ()> {
    while i < toks.len() && matches!(toks[i].kind, TokKind::Semi | TokKind::Comment) {
        i += 1;
    }
    if i >= toks.len() {
        return Err(());
    }
    if toks[i].kind != TokKind::LParen {
        let (name, next) = next_ident(toks, i).ok_or(())?;
        return Ok((
            vec![GoSymbol {
                name,
                kind,
                receiver: None,
                line: toks[i].line,
            }],
            next,
        ));
    }
    i += 1;
    let mut depth = 1usize;
    let mut expect = true;
    let mut out = Vec::new();
    while i < toks.len() {
        match toks[i].kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => {
                depth -= 1;
                if depth == 0 {
                    return Ok((out, i + 1));
                }
            }
            TokKind::Semi if depth == 1 => expect = true,
            TokKind::Comma if depth == 1 && !expect => expect = true,
            TokKind::Eq if depth == 1 => expect = false,
            TokKind::Ident if depth == 1 && expect => {
                out.push(GoSymbol {
                    name: toks[i].text.clone(),
                    kind,
                    receiver: None,
                    line: toks[i].line,
                });
                expect = false;
            }
            _ => {}
        }
        i += 1;
    }
    Err(())
}

fn test_kind(name: &str) -> Option<GoSymbolKind> {
    for (prefix, kind) in [
        ("Test", GoSymbolKind::Test),
        ("Benchmark", GoSymbolKind::Benchmark),
        ("Fuzz", GoSymbolKind::Fuzz),
        ("Example", GoSymbolKind::Example),
    ] {
        if let Some(rest) = name.strip_prefix(prefix)
            && (rest.is_empty() || rest.chars().next().is_some_and(|c| c.is_ascii_uppercase()))
        {
            return Some(kind);
        }
    }
    None
}

fn parse_embed(tok: &Tok) -> Option<Vec<GoEmbed>> {
    let text = tok.text.trim();
    let rest = text.strip_prefix("//go:embed")?;
    let mut out = Vec::new();
    for pattern in rest.split_whitespace() {
        if let Some(pat) = pattern.strip_prefix("all:") {
            if !pat.is_empty() {
                out.push(GoEmbed {
                    pattern: pat.to_string(),
                    all: true,
                    line: tok.line,
                });
            }
        } else if !pattern.is_empty() {
            out.push(GoEmbed {
                pattern: pattern.to_string(),
                all: false,
                line: tok.line,
            });
        }
    }
    Some(out)
}

fn retain_directives(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            let comment = &src[start..i];
            if is_directive(comment) {
                out.push_str(comment);
            }
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 < bytes.len() {
                i += 2;
            }
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' || bytes[i] == b'`' {
            let quote = bytes[i];
            out.push(quote as char);
            i += 1;
            if quote == b'`' {
                while i < bytes.len() && bytes[i] != b'`' {
                    out.push(bytes[i] as char);
                    i += 1;
                }
            } else {
                while i < bytes.len() && bytes[i] != quote {
                    out.push(bytes[i] as char);
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                        out.push(bytes[i] as char);
                    }
                    i += 1;
                }
            }
            if i < bytes.len() {
                out.push(bytes[i] as char);
                i += 1;
            }
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn is_directive(comment: &str) -> bool {
    let trimmed = comment.trim_start();
    trimmed.starts_with("//go:")
        || trimmed.starts_with("// +build")
        || trimmed.starts_with("//nolint")
        || trimmed.starts_with("//lint:")
}

fn lex(src: &str) -> Result<Vec<Tok>, ()> {
    let bytes = src.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0;
    let mut line = 1u32;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            toks.push(tok(TokKind::Semi, ";", line));
            line += 1;
            i += 1;
            continue;
        }
        if b == b' ' || b == b'\t' || b == b'\r' {
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let start = i;
            let start_line = line;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            toks.push(tok(TokKind::Comment, &src[start..i], start_line));
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            if i + 1 >= bytes.len() {
                return Err(());
            }
            i += 2;
            continue;
        }
        if b == b'`' {
            let start_line = line;
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != b'`' {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            if i >= bytes.len() {
                return Err(());
            }
            toks.push(tok(TokKind::String, &src[start..i], start_line));
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            let start_line = line;
            let quote = b;
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != quote {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\n' {
                    return Err(());
                }
                i += 1;
            }
            if i >= bytes.len() {
                return Err(());
            }
            toks.push(tok(TokKind::String, &src[start..i], start_line));
            i += 1;
            continue;
        }
        if b == b'.' {
            toks.push(tok(TokKind::Ident, ".", line));
            i += 1;
            continue;
        }
        if b == b'{' || b == b'}' || b == b'(' || b == b')' || b == b',' || b == b'=' || b == b';' {
            let kind = match b {
                b'{' => TokKind::LBrace,
                b'}' => TokKind::RBrace,
                b'(' => TokKind::LParen,
                b')' => TokKind::RParen,
                b',' => TokKind::Comma,
                b'=' => TokKind::Eq,
                _ => TokKind::Semi,
            };
            toks.push(tok(kind, &src[i..i + 1], line));
            i += 1;
            continue;
        }
        if is_ident_start(b) {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_cont(bytes[i]) {
                i += 1;
            }
            toks.push(tok(TokKind::Ident, &src[start..i], line));
            continue;
        }
        i += 1;
    }
    Ok(toks)
}

fn tok(kind: TokKind, text: &str, line: u32) -> Tok {
    Tok {
        kind,
        text: text.to_string(),
        line,
    }
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_cont(b: u8) -> bool {
    is_ident_start(b) || b.is_ascii_digit()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn outline_splits_tests_embeds_and_keeps_directives() {
        let src = r#"package foo

//go:build linux
// +build linux
//go:embed all:static/* data.txt
// ordinary comment

import (
    "fmt"
    alias "example.com/bar"
)

type Server struct{}

func (s *Server) Run() {}

const (A = 1)

func TestServer(t *testing.T) {}
"#;
        let outline = parse_go_bytes(src.as_bytes(), Path::new("foo.go"));
        assert_eq!(outline.status, GoParseStatus::Ok);
        assert_eq!(outline.package.as_deref(), Some("foo"));
        assert!(!outline.is_test_file);
        assert!(!outline.external_test);
        assert_eq!(outline.imports.len(), 2);
        assert_eq!(outline.imports[1].alias.as_deref(), Some("alias"));
        assert!(
            outline
                .symbols
                .iter()
                .any(|s| s.kind == GoSymbolKind::Struct)
        );
        assert!(outline.symbols.iter().any(|s| {
            s.kind == GoSymbolKind::Method && s.receiver.as_deref() == Some("Server")
        }));
        assert_eq!(outline.embeds.len(), 2);
        assert!(outline.embeds[0].all);
        assert_eq!(outline.embeds[1].pattern, "data.txt");
        let hashed = non_test_hash(src.as_bytes());
        assert_ne!(
            hashed,
            non_test_hash(src.replace("//go:build linux", "// comment").as_bytes())
        );
        assert_eq!(
            hashed,
            non_test_hash(src.replace("// ordinary comment", "").as_bytes())
        );

        let test_src = "package foo_test\n\nfunc TestRun(t *testing.T) {}\nfunc helper() {}\n";
        let tests = parse_go_bytes(test_src.as_bytes(), Path::new("foo_test.go"));
        assert!(tests.is_test_file);
        assert!(tests.external_test);
        assert_eq!(tests.symbols[0].kind, GoSymbolKind::Test);
        assert_eq!(tests.symbols[1].kind, GoSymbolKind::Func);
        assert!(is_go_test_file(Path::new("x_test.go")));
        assert!(!is_go_test_file(Path::new("test.go")));
    }

    #[test]
    fn outline_func_types_and_literals() {
        let mapper = "package p\n\ntype Mapper func(err error) (*Error, bool)\n";
        let outline = parse_go_bytes(mapper.as_bytes(), Path::new("mapper.go"));
        assert_eq!(outline.status, GoParseStatus::Ok);
        assert_eq!(outline.symbols.len(), 1);
        assert_eq!(outline.symbols[0].name, "Mapper");
        assert_eq!(outline.symbols[0].kind, GoSymbolKind::Alias);

        let handler = "package p\n\ntype Handler func(int, string)\n\nfunc Real() {}\n";
        let outline = parse_go_bytes(handler.as_bytes(), Path::new("handler.go"));
        assert_eq!(outline.status, GoParseStatus::Ok);
        assert_eq!(outline.symbols.len(), 2);
        assert_eq!(outline.symbols[0].name, "Handler");
        assert_eq!(outline.symbols[0].kind, GoSymbolKind::Alias);
        assert_eq!(outline.symbols[1].name, "Real");
        assert_eq!(outline.symbols[1].kind, GoSymbolKind::Func);

        let group = "package p\n\ntype (\n\tA func() error\n\tB func(x int) (string, error)\n)\n";
        let outline = parse_go_bytes(group.as_bytes(), Path::new("group.go"));
        assert_eq!(outline.status, GoParseStatus::Ok);
        assert_eq!(outline.symbols.len(), 2);
        assert_eq!(outline.symbols[0].name, "A");
        assert_eq!(outline.symbols[0].kind, GoSymbolKind::Alias);
        assert_eq!(outline.symbols[1].name, "B");
        assert_eq!(outline.symbols[1].kind, GoSymbolKind::Alias);

        let mixed = "package p\n\ntype (\n\tA func() error\n\tB struct { X int }\n)\n";
        let outline = parse_go_bytes(mixed.as_bytes(), Path::new("mixed.go"));
        assert_eq!(outline.status, GoParseStatus::Ok);
        assert_eq!(outline.symbols[0].name, "A");
        assert_eq!(outline.symbols[1].name, "B");
        assert_eq!(outline.symbols[1].kind, GoSymbolKind::Struct);

        let literal = "package p\n\nvar f = func(x int) int { return x }\n";
        let outline = parse_go_bytes(literal.as_bytes(), Path::new("lit.go"));
        assert_eq!(outline.status, GoParseStatus::Ok);
        assert_eq!(outline.symbols.len(), 1);
        assert_eq!(outline.symbols[0].name, "f");
        assert_eq!(outline.symbols[0].kind, GoSymbolKind::Var);
    }
}
