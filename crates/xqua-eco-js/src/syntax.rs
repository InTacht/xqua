//! Pure-Rust deterministic TypeScript/JavaScript/JSX/TSX lexer and structural
//! outline parser for `xqua-intel`.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use xqua_cas::hash::{hash_bytes, hex_encode, hex_trunc};

/// Maximum identifier references recorded per [`JsParsedSymbol`].
pub const MAX_SYMBOL_REFS: usize = 128;
/// Hash domain for comment/whitespace/inline-test-stripped module fingerprints.
pub const DOMAIN_INTEL_NONTEST: &str = "xqua/intel-nontest/v1";
const DOMAIN_JS_SYM: &str = "xqua/js-sym/v1";

/// Parse status for one JS/TS source file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsParseStatus {
    Ok,
    SyntaxError,
    NonUtf8,
    TooLarge,
    Symlink,
}

/// Classification of an import/re-export edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsImportKind {
    StaticEs,
    TypeOnly,
    RequireLiteral,
    DynamicNonLiteral,
    Reexport,
}

/// One extracted import or re-export specifier.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct JsImportSpec {
    pub specifier: String,
    pub kind: JsImportKind,
    pub line: u32,
}

/// Kind of extracted JS/TS declaration symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsSymbolKind {
    Fn,
    Class,
    Interface,
    TypeAlias,
    Enum,
    Variable,
    Namespace,
    Method,
}

/// One structural symbol extracted from JS/TS source.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct JsParsedSymbol {
    pub name: String,
    pub kind: JsSymbolKind,
    pub exported: bool,
    pub start_line: u32,
    pub end_line: u32,
    pub sig_end_line: u32,
    pub token_hash: String,
    pub refs: Vec<String>,
}

/// One top-level test declaration (`test`, `it`, `describe`, `Deno.test`, `Bun.test`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct JsParsedTest {
    pub name: String,
    pub line: u32,
}

/// Complete structural outline of one JS/TS file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsModuleOutline {
    pub parse_status: JsParseStatus,
    pub non_test_hash: Option<String>,
    pub imports: Vec<JsImportSpec>,
    pub symbols: Vec<JsParsedSymbol>,
    pub tests: Vec<JsParsedTest>,
    pub has_dynamic_import: bool,
}

/// True when `rel_path` follows standard JS/TS test file naming conventions.
pub fn is_js_test_file(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    if norm.starts_with("__tests__/") || norm.contains("/__tests__/") {
        return true;
    }
    let file_name = norm.rsplit('/').next().unwrap_or(&norm);
    for suffix in [
        ".test.ts",
        ".test.tsx",
        ".test.mts",
        ".test.cts",
        ".test.js",
        ".test.jsx",
        ".test.mjs",
        ".test.cjs",
        ".spec.ts",
        ".spec.tsx",
        ".spec.mts",
        ".spec.cts",
        ".spec.js",
        ".spec.jsx",
        ".spec.mjs",
        ".spec.cjs",
    ] {
        if file_name.ends_with(suffix) {
            return true;
        }
    }
    false
}

/// Parse one JS/TS/JSX/TSX source buffer into a deterministic [`JsModuleOutline`].
pub fn parse_js_bytes(rel_path: &str, bytes: &[u8], max_file_bytes: u64) -> JsModuleOutline {
    if bytes.len() as u64 > max_file_bytes {
        return empty_outline(JsParseStatus::TooLarge);
    }
    let Ok(raw_text) = std::str::from_utf8(bytes) else {
        return empty_outline(JsParseStatus::NonUtf8);
    };
    let text = raw_text.strip_prefix('\u{feff}').unwrap_or(raw_text);
    let is_jsx = has_jsx_extension(rel_path);
    let is_test = is_js_test_file(rel_path);

    let tokens = match tokenize(text, is_jsx) {
        Ok(toks) => toks,
        Err(()) => return empty_outline(JsParseStatus::SyntaxError),
    };

    if !brackets_balanced(&tokens) {
        return empty_outline(JsParseStatus::SyntaxError);
    }

    extract_outline(&tokens, is_test)
}

fn empty_outline(parse_status: JsParseStatus) -> JsModuleOutline {
    JsModuleOutline {
        parse_status,
        non_test_hash: None,
        imports: Vec::new(),
        symbols: Vec::new(),
        tests: Vec::new(),
        has_dynamic_import: false,
    }
}

fn has_jsx_extension(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.ends_with(".tsx") || lower.ends_with(".jsx")
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TokKind {
    Ident(String),
    StringLit(String),
    TemplateChunk(String),
    RegexLit(String),
    Number(String),
    Punct(String),
    JsxText,
}

#[derive(Clone, Debug)]
struct Tok {
    kind: TokKind,
    line: u32,
}

impl Tok {
    fn is_ident(&self, s: &str) -> bool {
        matches!(&self.kind, TokKind::Ident(v) if v == s)
    }

    fn as_ident(&self) -> Option<&str> {
        match &self.kind {
            TokKind::Ident(v) => Some(v.as_str()),
            _ => None,
        }
    }

    fn as_str_lit(&self) -> Option<&str> {
        match &self.kind {
            TokKind::StringLit(v) => Some(v.as_str()),
            _ => None,
        }
    }

    fn is_punct(&self, s: &str) -> bool {
        matches!(&self.kind, TokKind::Punct(v) if v == s)
    }

    fn as_punct(&self) -> Option<&str> {
        match &self.kind {
            TokKind::Punct(v) => Some(v.as_str()),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BraceMode {
    Normal,
    TemplateExpr,
    JsxExpr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JsxState {
    TagHeader { brace_depth_at_tag: usize },
    Children { brace_depth_at_children: usize },
}

fn tokenize(text: &str, is_jsx: bool) -> std::result::Result<Vec<Tok>, ()> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut line: u32 = 1;
    let mut out = Vec::new();
    let mut brace_stack: Vec<BraceMode> = Vec::new();
    let mut jsx_stack: Vec<JsxState> = Vec::new();
    let mut prev_sig: Option<TokKind> = None;

    while i < bytes.len() {
        // Inside JSX children text (only when not inside an embedded `{expr}`):
        // only `<` (child/close tag) and `{` (JSX expr) switch modes.
        if let Some(JsxState::Children {
            brace_depth_at_children,
        }) = jsx_stack.last().copied()
            && brace_stack.len() == brace_depth_at_children
        {
            if bytes[i] == b'<' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    // Closing tag `</...>`
                    let tag_line = line;
                    out.push(Tok {
                        kind: TokKind::Punct("<".to_string()),
                        line: tag_line,
                    });
                    out.push(Tok {
                        kind: TokKind::Punct("/".to_string()),
                        line: tag_line,
                    });
                    i += 2;
                    while i < bytes.len() && bytes[i] != b'>' {
                        if bytes[i] == b'\n' {
                            line += 1;
                        }
                        i += 1;
                    }
                    if i >= bytes.len() {
                        return Err(());
                    }
                    out.push(Tok {
                        kind: TokKind::Punct(">".to_string()),
                        line,
                    });
                    i += 1;
                    jsx_stack.pop();
                    prev_sig = Some(TokKind::Punct(">".to_string()));
                    continue;
                } else {
                    // Nested JSX child opening tag `<Tag` or `<>`
                    out.push(Tok {
                        kind: TokKind::Punct("<".to_string()),
                        line,
                    });
                    i += 1;
                    jsx_stack.push(JsxState::TagHeader {
                        brace_depth_at_tag: brace_stack.len(),
                    });
                    prev_sig = Some(TokKind::Punct("<".to_string()));
                    continue;
                }
            } else if bytes[i] == b'{' {
                out.push(Tok {
                    kind: TokKind::Punct("{".to_string()),
                    line,
                });
                brace_stack.push(BraceMode::JsxExpr);
                prev_sig = Some(TokKind::Punct("{".to_string()));
                i += 1;
                continue;
            } else {
                let start_line = line;
                while i < bytes.len() && bytes[i] != b'<' && bytes[i] != b'{' {
                    if bytes[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
                out.push(Tok {
                    kind: TokKind::JsxText,
                    line: start_line,
                });
                continue;
            }
        }

        let b = bytes[i];
        // Whitespace
        if b.is_ascii_whitespace() {
            if b == b'\n' {
                line += 1;
            }
            i += 1;
            continue;
        }

        // Line comment
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Block comment
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            if !closed {
                return Err(());
            }
            continue;
        }

        // Single or double quoted string literal
        if b == b'\'' || b == b'"' {
            let start_line = line;
            let s = scan_quoted_string(bytes, &mut i, &mut line, b)?;
            let kind = TokKind::StringLit(s);
            prev_sig = Some(kind.clone());
            out.push(Tok {
                kind,
                line: start_line,
            });
            continue;
        }

        // Template literal start `` ` ``
        if b == b'`' {
            let start_line = line;
            i += 1;
            let (chunk, has_expr) = scan_template_segment(bytes, &mut i, &mut line)?;
            let kind = TokKind::TemplateChunk(chunk);
            prev_sig = Some(kind.clone());
            out.push(Tok {
                kind,
                line: start_line,
            });
            if has_expr {
                out.push(Tok {
                    kind: TokKind::Punct("${".to_string()),
                    line,
                });
                brace_stack.push(BraceMode::TemplateExpr);
                prev_sig = Some(TokKind::Punct("${".to_string()));
            }
            continue;
        }

        // Regex literal vs `/` division
        if b == b'/' {
            let in_jsx_header = matches!(jsx_stack.last(), Some(JsxState::TagHeader { .. }));
            if !in_jsx_header && regex_allowed_after(prev_sig.as_ref()) {
                let start_line = line;
                let lit = scan_regex_literal(text, bytes, &mut i)?;
                let kind = TokKind::RegexLit(lit);
                prev_sig = Some(kind.clone());
                out.push(Tok {
                    kind,
                    line: start_line,
                });
                continue;
            }
        }

        // JSX tag open detection (only in `.tsx`/`.jsx` when not already in a JSX tag header)
        if is_jsx
            && b == b'<'
            && !matches!(jsx_stack.last(), Some(JsxState::TagHeader { .. }))
            && looks_like_jsx_open(bytes, i, prev_sig.as_ref())
        {
            out.push(Tok {
                kind: TokKind::Punct("<".to_string()),
                line,
            });
            i += 1;
            jsx_stack.push(JsxState::TagHeader {
                brace_depth_at_tag: brace_stack.len(),
            });
            prev_sig = Some(TokKind::Punct("<".to_string()));
            continue;
        }

        // JSX tag header end (`/>` or `>`) when at the tag's own brace depth
        if let Some(JsxState::TagHeader { brace_depth_at_tag }) = jsx_stack.last().copied()
            && brace_stack.len() == brace_depth_at_tag
        {
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                out.push(Tok {
                    kind: TokKind::Punct("/>".to_string()),
                    line,
                });
                i += 2;
                jsx_stack.pop();
                prev_sig = Some(TokKind::Punct("/>".to_string()));
                continue;
            }
            if b == b'>' {
                out.push(Tok {
                    kind: TokKind::Punct(">".to_string()),
                    line,
                });
                i += 1;
                if let Some(top) = jsx_stack.last_mut() {
                    *top = JsxState::Children {
                        brace_depth_at_children: brace_depth_at_tag,
                    };
                }
                prev_sig = Some(TokKind::Punct(">".to_string()));
                continue;
            }
        }

        // Brace handling (including template `${...}` and JSX `{...}` exit)
        if b == b'{' {
            out.push(Tok {
                kind: TokKind::Punct("{".to_string()),
                line,
            });
            brace_stack.push(BraceMode::Normal);
            prev_sig = Some(TokKind::Punct("{".to_string()));
            i += 1;
            continue;
        }
        if b == b'}' {
            out.push(Tok {
                kind: TokKind::Punct("}".to_string()),
                line,
            });
            i += 1;
            prev_sig = Some(TokKind::Punct("}".to_string()));
            match brace_stack.pop() {
                Some(BraceMode::TemplateExpr) => {
                    let seg_line = line;
                    let (chunk, has_expr) = scan_template_segment(bytes, &mut i, &mut line)?;
                    let kind = TokKind::TemplateChunk(chunk);
                    prev_sig = Some(kind.clone());
                    out.push(Tok {
                        kind,
                        line: seg_line,
                    });
                    if has_expr {
                        out.push(Tok {
                            kind: TokKind::Punct("${".to_string()),
                            line,
                        });
                        brace_stack.push(BraceMode::TemplateExpr);
                        prev_sig = Some(TokKind::Punct("${".to_string()));
                    }
                }
                Some(BraceMode::JsxExpr) | Some(BraceMode::Normal) => {}
                None => return Err(()),
            }
            continue;
        }

        // Number literal
        if b.is_ascii_digit() || (b == b'.' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit())
        {
            let start = i;
            let start_line = line;
            scan_number(bytes, &mut i);
            let kind = TokKind::Number(text[start..i].to_string());
            prev_sig = Some(kind.clone());
            out.push(Tok {
                kind,
                line: start_line,
            });
            continue;
        }

        // Identifier / keyword (including `#private` and `$foo`)
        if is_ident_start(text, i) {
            let start = i;
            let start_line = line;
            let ch = text[i..].chars().next().ok_or(())?;
            i += ch.len_utf8();
            while i < bytes.len() {
                let next = text[i..].chars().next().ok_or(())?;
                if is_ident_continue(next) {
                    i += next.len_utf8();
                } else {
                    break;
                }
            }
            let kind = TokKind::Ident(text[start..i].to_string());
            prev_sig = Some(kind.clone());
            out.push(Tok {
                kind,
                line: start_line,
            });
            continue;
        }

        // Multi-char operators and single punctuation
        let op = scan_punct(text, &mut i);
        let kind = TokKind::Punct(op);
        prev_sig = Some(kind.clone());
        out.push(Tok { kind, line });
    }

    if !brace_stack.is_empty() || !jsx_stack.is_empty() {
        return Err(());
    }
    Ok(out)
}

fn scan_quoted_string(
    bytes: &[u8],
    i: &mut usize,
    line: &mut u32,
    quote: u8,
) -> std::result::Result<String, ()> {
    *i += 1;
    let mut val = Vec::new();
    while *i < bytes.len() {
        let b = bytes[*i];
        if b == quote {
            *i += 1;
            return Ok(String::from_utf8_lossy(&val).into_owned());
        }
        if b == b'\n' || b == b'\r' {
            return Err(());
        }
        if b == b'\\' {
            *i += 1;
            if *i >= bytes.len() {
                return Err(());
            }
            let esc = bytes[*i];
            if esc == b'\n' {
                *line += 1;
            } else {
                val.push(esc);
            }
            *i += 1;
            continue;
        }
        val.push(b);
        *i += 1;
    }
    Err(())
}

fn scan_template_segment(
    bytes: &[u8],
    i: &mut usize,
    line: &mut u32,
) -> std::result::Result<(String, bool), ()> {
    let mut val = Vec::new();
    while *i < bytes.len() {
        let b = bytes[*i];
        if b == b'`' {
            *i += 1;
            return Ok((String::from_utf8_lossy(&val).into_owned(), false));
        }
        if b == b'$' && *i + 1 < bytes.len() && bytes[*i + 1] == b'{' {
            *i += 2;
            return Ok((String::from_utf8_lossy(&val).into_owned(), true));
        }
        if b == b'\\' {
            *i += 1;
            if *i >= bytes.len() {
                return Err(());
            }
            if bytes[*i] == b'\n' {
                *line += 1;
            } else {
                val.push(bytes[*i]);
            }
            *i += 1;
            continue;
        }
        if b == b'\n' {
            *line += 1;
        }
        val.push(b);
        *i += 1;
    }
    Err(())
}

fn scan_regex_literal(text: &str, bytes: &[u8], i: &mut usize) -> std::result::Result<String, ()> {
    let start = *i;
    *i += 1;
    let mut in_class = false;
    while *i < bytes.len() {
        let b = bytes[*i];
        if b == b'\n' || b == b'\r' {
            return Err(());
        }
        if b == b'\\' {
            let Some(esc) = text[*i + 1..].chars().next() else {
                return Err(());
            };
            if esc == '\n' || esc == '\r' {
                return Err(());
            }
            *i += 1 + esc.len_utf8();
            continue;
        }
        if b == b'[' {
            in_class = true;
            *i += 1;
            continue;
        }
        if b == b']' && in_class {
            in_class = false;
            *i += 1;
            continue;
        }
        if b == b'/' && !in_class {
            *i += 1;
            while *i < bytes.len() && bytes[*i].is_ascii_alphabetic() {
                *i += 1;
            }
            return Ok(text[start..*i].to_string());
        }
        *i += 1;
    }
    Err(())
}

fn regex_allowed_after(prev: Option<&TokKind>) -> bool {
    match prev {
        None => true,
        Some(TokKind::Punct(p)) => !matches!(p.as_str(), ")" | "]" | "++" | "--"),
        Some(TokKind::Ident(id)) => matches!(
            id.as_str(),
            "return"
                | "throw"
                | "case"
                | "default"
                | "typeof"
                | "void"
                | "delete"
                | "await"
                | "yield"
                | "new"
                | "in"
                | "instanceof"
                | "of"
                | "else"
                | "do"
                | "export"
                | "extends"
        ),
        _ => false,
    }
}

fn looks_like_jsx_open(bytes: &[u8], lt_idx: usize, prev: Option<&TokKind>) -> bool {
    let expr_context = match prev {
        None => true,
        Some(TokKind::Punct(p)) => matches!(
            p.as_str(),
            "=" | "(" | "[" | "{" | "," | ":" | "?" | "=>" | ";" | "&&" | "||" | "??" | "!"
        ),
        Some(TokKind::Ident(id)) => matches!(
            id.as_str(),
            "return" | "throw" | "case" | "default" | "else" | "yield" | "await" | "export"
        ),
        _ => false,
    };
    if !expr_context {
        return false;
    }
    let next = bytes.get(lt_idx + 1).copied();
    match next {
        Some(b'>') => true, // `<>` fragment
        Some(c) if c.is_ascii_alphabetic() || c == b'_' || c == b'$' => {
            // Disambiguate `<T>(...)` / `<T, U>` arrow generics in `.tsx`: if `>` appears
            // right after `<Ident>` without spaces/attrs followed by `(`, or `<T,` -> generic.
            let mut j = lt_idx + 1;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric()
                    || bytes[j] == b'_'
                    || bytes[j] == b'$'
                    || bytes[j] == b'.')
            {
                j += 1;
            }
            !(j < bytes.len() && bytes[j] == b',')
        }
        _ => false,
    }
}

fn scan_number(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() {
        let b = bytes[*i];
        if b.is_ascii_alphanumeric()
            || b == b'_'
            || b == b'.'
            || ((b == b'+' || b == b'-') && *i > 0 && matches!(bytes[*i - 1], b'e' | b'E'))
        {
            *i += 1;
        } else {
            break;
        }
    }
}

fn is_ident_start(text: &str, idx: usize) -> bool {
    let Some(ch) = text[idx..].chars().next() else {
        return false;
    };
    ch == '_' || ch == '$' || ch == '#' || ch.is_alphabetic()
}

fn is_ident_continue(ch: char) -> bool {
    ch == '_' || ch == '$' || ch.is_alphanumeric()
}

fn scan_punct(text: &str, i: &mut usize) -> String {
    const THREE: &[&[u8]] = &[
        b"...", b"===", b"!==", b">>>", b"**=", b"<<=", b">>=", b"&&=", b"||=", b"??=",
    ];
    const TWO: &[&[u8]] = &[
        b"=>", b"==", b"!=", b"<=", b">=", b"&&", b"||", b"??", b"?.", b"++", b"--", b"**", b"<<",
        b">>", b"+=", b"-=", b"*=", b"/=", b"%=", b"&=", b"|=", b"^=",
    ];
    let rem = &text.as_bytes()[*i..];
    for pat in THREE {
        if rem.starts_with(pat) {
            *i += 3;
            return String::from_utf8_lossy(pat).into_owned();
        }
    }
    for pat in TWO {
        if rem.starts_with(pat) {
            *i += 2;
            return String::from_utf8_lossy(pat).into_owned();
        }
    }
    let ch = text[*i..]
        .chars()
        .next()
        .expect("scan_punct called at non-empty char boundary");
    *i += ch.len_utf8();
    ch.to_string()
}

fn brackets_balanced(tokens: &[Tok]) -> bool {
    let mut stack: Vec<&str> = Vec::new();
    for tok in tokens {
        let Some(p) = tok.as_punct() else {
            continue;
        };
        match p {
            "(" | "[" | "{" | "${" => stack.push(p),
            ")" => {
                if stack.pop() != Some("(") {
                    return false;
                }
            }
            "]" => {
                if stack.pop() != Some("[") {
                    return false;
                }
            }
            "}" => match stack.pop() {
                Some("{") | Some("${") => {}
                _ => return false,
            },
            _ => {}
        }
    }
    stack.is_empty()
}

fn extract_outline(tokens: &[Tok], is_test_file: bool) -> JsModuleOutline {
    let mut imports = Vec::new();
    let mut symbols = Vec::new();
    let mut tests = Vec::new();
    let mut has_dynamic_import = false;
    let mut non_test_ranges_to_skip: Vec<(usize, usize)> = Vec::new();

    // Scan top-level statements and nested require()/import() calls.
    let mut i = 0usize;
    let mut depth = 0usize;

    while i < tokens.len() {
        let tok = &tokens[i];
        if tok.is_punct("{") || tok.is_punct("(") || tok.is_punct("[") || tok.is_punct("${") {
            depth += 1;
            i += 1;
            continue;
        }
        if tok.is_punct("}") || tok.is_punct(")") || tok.is_punct("]") {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }

        // Check `import(...)` and `require(...)` at any depth.
        if tok.is_ident("import") && tokens.get(i + 1).is_some_and(|t| t.is_punct("(")) {
            let line = tok.line;
            if let Some(arg) = single_string_call_arg(tokens, i + 1) {
                imports.push(JsImportSpec {
                    specifier: arg.to_string(),
                    kind: JsImportKind::StaticEs,
                    line,
                });
            } else {
                has_dynamic_import = true;
                imports.push(JsImportSpec {
                    specifier: "<dynamic>".to_string(),
                    kind: JsImportKind::DynamicNonLiteral,
                    line,
                });
            }
        } else if tok.is_ident("require") && tokens.get(i + 1).is_some_and(|t| t.is_punct("(")) {
            let line = tok.line;
            if let Some(arg) = single_string_call_arg(tokens, i + 1) {
                imports.push(JsImportSpec {
                    specifier: arg.to_string(),
                    kind: JsImportKind::RequireLiteral,
                    line,
                });
            } else {
                has_dynamic_import = true;
                imports.push(JsImportSpec {
                    specifier: "<dynamic>".to_string(),
                    kind: JsImportKind::DynamicNonLiteral,
                    line,
                });
            }
        }

        if depth > 0 {
            i += 1;
            continue;
        }

        // Top-level `import` statement (not `import(`)
        if tok.is_ident("import")
            && !tokens.get(i + 1).is_some_and(|t| t.is_punct("("))
            && let Some((spec, next_i)) = parse_es_import(tokens, i)
        {
            imports.push(spec);
            i = next_i;
            continue;
        }

        // Top-level test call: `test(...)`, `it(...)`, `describe(...)`, `Deno.test(...)`, `Bun.test(...)`
        if let Some((test_entry, end_idx)) = try_parse_top_level_test(tokens, i) {
            scan_nested_import_require(
                tokens,
                i + 1,
                end_idx,
                &mut imports,
                &mut has_dynamic_import,
            );
            tests.push(test_entry);
            if !is_test_file {
                non_test_ranges_to_skip.push((i, end_idx));
            }
            i = end_idx + 1;
            continue;
        }

        // Top-level `export` or declaration
        let mut cursor = i;
        let exported = if tokens[cursor].is_ident("export") {
            cursor += 1;
            if let Some((reexp, next_i)) = try_parse_reexport(tokens, i) {
                imports.push(reexp);
                i = next_i;
                continue;
            }
            if tokens.get(cursor).is_some_and(|t| t.is_ident("default")) {
                cursor += 1;
            }
            true
        } else {
            false
        };

        // Optional `declare` / `abstract` / `async` modifiers
        while tokens
            .get(cursor)
            .is_some_and(|t| t.is_ident("declare") || t.is_ident("abstract") || t.is_ident("async"))
        {
            cursor += 1;
        }

        if let Some((parsed_syms, end_idx)) = try_parse_declaration(tokens, i, cursor, exported) {
            scan_nested_import_require(
                tokens,
                i + 1,
                end_idx,
                &mut imports,
                &mut has_dynamic_import,
            );
            symbols.extend(parsed_syms);
            i = end_idx + 1;
            continue;
        }

        i += 1;
    }

    let non_test_hash = Some(compute_non_test_hash(tokens, &non_test_ranges_to_skip));
    imports.sort();
    imports.dedup();
    symbols.sort();
    tests.sort();

    JsModuleOutline {
        parse_status: JsParseStatus::Ok,
        non_test_hash,
        imports,
        symbols,
        tests,
        has_dynamic_import,
    }
}

fn scan_nested_import_require(
    tokens: &[Tok],
    start: usize,
    end: usize,
    imports: &mut Vec<JsImportSpec>,
    has_dynamic_import: &mut bool,
) {
    let limit = end.min(tokens.len().saturating_sub(1));
    let mut k = start;
    while k <= limit {
        let tok = &tokens[k];
        if tok.is_ident("import") && tokens.get(k + 1).is_some_and(|t| t.is_punct("(")) {
            let line = tok.line;
            if let Some(arg) = single_string_call_arg(tokens, k + 1) {
                imports.push(JsImportSpec {
                    specifier: arg.to_string(),
                    kind: JsImportKind::StaticEs,
                    line,
                });
            } else {
                *has_dynamic_import = true;
                imports.push(JsImportSpec {
                    specifier: "<dynamic>".to_string(),
                    kind: JsImportKind::DynamicNonLiteral,
                    line,
                });
            }
        } else if tok.is_ident("require") && tokens.get(k + 1).is_some_and(|t| t.is_punct("(")) {
            let line = tok.line;
            if let Some(arg) = single_string_call_arg(tokens, k + 1) {
                imports.push(JsImportSpec {
                    specifier: arg.to_string(),
                    kind: JsImportKind::RequireLiteral,
                    line,
                });
            } else {
                *has_dynamic_import = true;
                imports.push(JsImportSpec {
                    specifier: "<dynamic>".to_string(),
                    kind: JsImportKind::DynamicNonLiteral,
                    line,
                });
            }
        }
        k += 1;
    }
}

fn single_string_call_arg(tokens: &[Tok], open_paren_idx: usize) -> Option<&str> {
    let close_idx = find_matching_delim(tokens, open_paren_idx)?;
    if close_idx == open_paren_idx + 2 {
        tokens[open_paren_idx + 1].as_str_lit()
    } else {
        None
    }
}

fn parse_es_import(tokens: &[Tok], start: usize) -> Option<(JsImportSpec, usize)> {
    let line = tokens[start].line;
    let mut j = start + 1;
    let is_type = tokens.get(j).is_some_and(|t| t.is_ident("type"));
    if is_type {
        j += 1;
    }
    // `import "side-effect"`
    if let Some(spec) = tokens.get(j).and_then(Tok::as_str_lit) {
        let mut end = j + 1;
        if tokens.get(end).is_some_and(|t| t.is_punct(";")) {
            end += 1;
        }
        return Some((
            JsImportSpec {
                specifier: spec.to_string(),
                kind: if is_type {
                    JsImportKind::TypeOnly
                } else {
                    JsImportKind::StaticEs
                },
                line,
            },
            end,
        ));
    }
    // Scan until `from "spec"` at statement level
    let mut brace_depth = 0usize;
    while j < tokens.len() {
        if tokens[j].is_punct("{") {
            brace_depth += 1;
        } else if tokens[j].is_punct("}") {
            brace_depth = brace_depth.saturating_sub(1);
        } else if brace_depth == 0 {
            if tokens[j].is_ident("from")
                && let Some(spec) = tokens.get(j + 1).and_then(Tok::as_str_lit)
            {
                let mut end = j + 2;
                if tokens.get(end).is_some_and(|t| t.is_punct(";")) {
                    end += 1;
                }
                return Some((
                    JsImportSpec {
                        specifier: spec.to_string(),
                        kind: if is_type {
                            JsImportKind::TypeOnly
                        } else {
                            JsImportKind::StaticEs
                        },
                        line,
                    },
                    end,
                ));
            }
            if tokens[j].is_punct(";") {
                return None;
            }
        }
        j += 1;
    }
    None
}

fn try_parse_reexport(tokens: &[Tok], start: usize) -> Option<(JsImportSpec, usize)> {
    let line = tokens[start].line;
    let mut j = start + 1;
    if tokens.get(j).is_some_and(|t| t.is_ident("type")) {
        j += 1;
    }
    let starts_reexport = tokens
        .get(j)
        .is_some_and(|t| t.is_punct("*") || t.is_punct("{"));
    if !starts_reexport {
        return None;
    }
    let mut brace_depth = 0usize;
    while j < tokens.len() {
        if tokens[j].is_punct("{") {
            brace_depth += 1;
        } else if tokens[j].is_punct("}") {
            brace_depth = brace_depth.saturating_sub(1);
        } else if brace_depth == 0 {
            if tokens[j].is_ident("from")
                && let Some(spec) = tokens.get(j + 1).and_then(Tok::as_str_lit)
            {
                let mut end = j + 2;
                if tokens.get(end).is_some_and(|t| t.is_punct(";")) {
                    end += 1;
                }
                return Some((
                    JsImportSpec {
                        specifier: spec.to_string(),
                        kind: JsImportKind::Reexport,
                        line,
                    },
                    end,
                ));
            }
            if tokens[j].is_punct(";") {
                return None;
            }
        }
        j += 1;
    }
    None
}

fn try_parse_top_level_test(tokens: &[Tok], start: usize) -> Option<(JsParsedTest, usize)> {
    let id = tokens[start].as_ident()?;
    let mut call_ident_end = start;
    let is_test_call = if matches!(id, "test" | "it" | "describe") {
        // Optional `.only` / `.skip` / `.todo`
        if tokens.get(start + 1).is_some_and(|t| t.is_punct("."))
            && tokens.get(start + 2).and_then(Tok::as_ident).is_some()
        {
            call_ident_end = start + 2;
        }
        true
    } else if matches!(id, "Deno" | "Bun")
        && tokens.get(start + 1).is_some_and(|t| t.is_punct("."))
        && tokens.get(start + 2).is_some_and(|t| t.is_ident("test"))
    {
        call_ident_end = start + 2;
        true
    } else {
        false
    };
    if !is_test_call {
        return None;
    }
    let open_paren = call_ident_end + 1;
    if !tokens.get(open_paren).is_some_and(|t| t.is_punct("(")) {
        return None;
    }
    let close_paren = find_matching_delim(tokens, open_paren)?;
    let name = tokens
        .get(open_paren + 1)
        .and_then(Tok::as_str_lit)
        .map(str::to_string)
        .unwrap_or_else(|| "<anon>".to_string());
    let mut end_idx = close_paren;
    if tokens.get(end_idx + 1).is_some_and(|t| t.is_punct(";")) {
        end_idx += 1;
    }
    Some((
        JsParsedTest {
            name,
            line: tokens[start].line,
        },
        end_idx,
    ))
}

fn try_parse_declaration(
    tokens: &[Tok],
    stmt_start: usize,
    cursor: usize,
    exported: bool,
) -> Option<(Vec<JsParsedSymbol>, usize)> {
    let kw = tokens.get(cursor)?.as_ident()?;
    let start_line = tokens[stmt_start].line;

    match kw {
        "function" => {
            let mut idx = cursor + 1;
            if tokens.get(idx).is_some_and(|t| t.is_punct("*")) {
                idx += 1;
            }
            let name = match tokens.get(idx).and_then(Tok::as_ident) {
                Some(n) => {
                    idx += 1;
                    n.to_string()
                }
                None if exported => "default".to_string(),
                None => return None,
            };
            let (sig_end_line, end_idx) = scan_block_or_semi(tokens, idx)?;
            let sym = build_symbol(
                name,
                JsSymbolKind::Fn,
                exported,
                start_line,
                sig_end_line,
                &tokens[stmt_start..=end_idx],
            );
            Some((vec![sym], end_idx))
        }
        "class" => {
            let mut idx = cursor + 1;
            let name = match tokens.get(idx).and_then(Tok::as_ident) {
                Some(n) => {
                    idx += 1;
                    n.to_string()
                }
                None if exported => "default".to_string(),
                None => return None,
            };
            let (sig_end_line, end_idx, body_range) = scan_brace_body(tokens, idx)?;
            let mut syms = vec![build_symbol(
                name.clone(),
                JsSymbolKind::Class,
                exported,
                start_line,
                sig_end_line,
                &tokens[stmt_start..=end_idx],
            )];
            if let Some((body_start, body_end)) = body_range {
                extract_class_methods(tokens, &name, body_start, body_end, exported, &mut syms);
            }
            Some((syms, end_idx))
        }
        "interface" => {
            let name = tokens.get(cursor + 1).and_then(Tok::as_ident)?.to_string();
            let (sig_end_line, end_idx, _) = scan_brace_body(tokens, cursor + 2)?;
            let sym = build_symbol(
                name,
                JsSymbolKind::Interface,
                exported,
                start_line,
                sig_end_line,
                &tokens[stmt_start..=end_idx],
            );
            Some((vec![sym], end_idx))
        }
        "type" => {
            let name = tokens.get(cursor + 1).and_then(Tok::as_ident)?.to_string();
            let end_idx = scan_statement_end(tokens, cursor + 2);
            let sym = build_symbol(
                name,
                JsSymbolKind::TypeAlias,
                exported,
                start_line,
                tokens[cursor + 1].line,
                &tokens[stmt_start..=end_idx],
            );
            Some((vec![sym], end_idx))
        }
        "enum" => {
            let name = tokens.get(cursor + 1).and_then(Tok::as_ident)?.to_string();
            let (sig_end_line, end_idx, _) = scan_brace_body(tokens, cursor + 2)?;
            let sym = build_symbol(
                name,
                JsSymbolKind::Enum,
                exported,
                start_line,
                sig_end_line,
                &tokens[stmt_start..=end_idx],
            );
            Some((vec![sym], end_idx))
        }
        "namespace" | "module" => {
            let name = tokens.get(cursor + 1).and_then(Tok::as_ident)?.to_string();
            let (sig_end_line, end_idx, _) = scan_brace_body(tokens, cursor + 2)?;
            let sym = build_symbol(
                name,
                JsSymbolKind::Namespace,
                exported,
                start_line,
                sig_end_line,
                &tokens[stmt_start..=end_idx],
            );
            Some((vec![sym], end_idx))
        }
        "const" | "let" | "var" => {
            // `const enum Foo { ... }`
            if kw == "const" && tokens.get(cursor + 1).is_some_and(|t| t.is_ident("enum")) {
                let name = tokens.get(cursor + 2).and_then(Tok::as_ident)?.to_string();
                let (sig_end_line, end_idx, _) = scan_brace_body(tokens, cursor + 3)?;
                let sym = build_symbol(
                    name,
                    JsSymbolKind::Enum,
                    exported,
                    start_line,
                    sig_end_line,
                    &tokens[stmt_start..=end_idx],
                );
                return Some((vec![sym], end_idx));
            }
            let name = tokens.get(cursor + 1).and_then(Tok::as_ident)?.to_string();
            let end_idx = scan_statement_end(tokens, cursor + 2);
            let slice = &tokens[stmt_start..=end_idx];
            let is_fn_init = slice
                .iter()
                .any(|t| t.is_punct("=>") || t.is_ident("function"));
            let kind = if is_fn_init {
                JsSymbolKind::Fn
            } else {
                JsSymbolKind::Variable
            };
            let sig_end_line = slice
                .iter()
                .find(|t| t.is_punct("=>") || t.is_punct("{") || t.is_punct(";"))
                .map(|t| t.line)
                .unwrap_or(tokens[end_idx].line);
            let sym = build_symbol(name, kind, exported, start_line, sig_end_line, slice);
            Some((vec![sym], end_idx))
        }
        _ => None,
    }
}

fn extract_class_methods(
    tokens: &[Tok],
    class_name: &str,
    body_start: usize,
    body_end: usize,
    class_exported: bool,
    out: &mut Vec<JsParsedSymbol>,
) {
    let mut i = body_start + 1;
    while i < body_end {
        if tokens[i].is_punct("{") {
            if let Some(close) = find_matching_delim(tokens, i) {
                i = close + 1;
                continue;
            }
            break;
        }
        // Look for method name followed by `(` or `<...>` `(`
        if let Some(id) = tokens[i].as_ident() {
            if matches!(
                id,
                "public"
                    | "private"
                    | "protected"
                    | "static"
                    | "async"
                    | "readonly"
                    | "override"
                    | "abstract"
                    | "get"
                    | "set"
            ) {
                i += 1;
                continue;
            }
            let mut paren_idx = i + 1;
            if tokens.get(paren_idx).is_some_and(|t| t.is_punct("<")) {
                while paren_idx < body_end && !tokens[paren_idx].is_punct(">") {
                    paren_idx += 1;
                }
                paren_idx += 1;
            }
            if paren_idx < body_end
                && tokens[paren_idx].is_punct("(")
                && let Some((sig_end_line, end_idx)) = scan_block_or_semi(tokens, paren_idx)
            {
                let clamped_end = end_idx.min(body_end - 1);
                out.push(build_symbol(
                    format!("{class_name}.{id}"),
                    JsSymbolKind::Method,
                    class_exported,
                    tokens[i].line,
                    sig_end_line,
                    &tokens[i..=clamped_end],
                ));
                i = clamped_end + 1;
                continue;
            }
        }
        i += 1;
    }
}

fn scan_block_or_semi(tokens: &[Tok], start: usize) -> Option<(u32, usize)> {
    let mut j = start;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut saw_params_close = false;
    let mut in_return_type = false;
    while j < tokens.len() {
        let tok = &tokens[j];
        if tok.is_punct("(") {
            paren_depth += 1;
        } else if tok.is_punct(")") {
            paren_depth = paren_depth.saturating_sub(1);
            if paren_depth == 0 && bracket_depth == 0 {
                saw_params_close = true;
            }
        } else if tok.is_punct("[") {
            bracket_depth += 1;
        } else if tok.is_punct("]") {
            bracket_depth = bracket_depth.saturating_sub(1);
        } else if paren_depth == 0 && bracket_depth == 0 {
            if saw_params_close && tok.is_punct(":") {
                in_return_type = true;
            } else if tok.is_punct("{") {
                let sig_line = tok.line;
                let close = find_matching_delim(tokens, j)?;
                if in_return_type
                    && let Some(next) = tokens.get(close + 1)
                    && (next.is_punct("{")
                        || next.is_punct("|")
                        || next.is_punct("&")
                        || next.is_punct(";"))
                {
                    j = close + 1;
                    continue;
                }
                return Some((sig_line, close));
            } else if tok.is_punct(";") {
                return Some((tok.line, j));
            }
        }
        j += 1;
    }
    tokens.last().map(|t| (t.line, tokens.len() - 1))
}

type BraceSpan = Option<(usize, usize)>;

fn scan_brace_body(tokens: &[Tok], start: usize) -> Option<(u32, usize, BraceSpan)> {
    let mut j = start;
    while j < tokens.len() {
        if tokens[j].is_punct("{") {
            let sig_line = tokens[j].line;
            let close = find_matching_delim(tokens, j)?;
            return Some((sig_line, close, Some((j, close))));
        }
        if tokens[j].is_punct(";") {
            return Some((tokens[j].line, j, None));
        }
        j += 1;
    }
    None
}

fn scan_statement_end(tokens: &[Tok], start: usize) -> usize {
    let mut j = start;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut last_line = tokens.get(start).map(|t| t.line).unwrap_or(1);

    while j < tokens.len() {
        let tok = &tokens[j];
        if paren == 0 && bracket == 0 && brace == 0 && tok.line > last_line {
            // Automatic semicolon insertion heuristic on top-level declaration keywords
            if tok.is_ident("export")
                || tok.is_ident("import")
                || tok.is_ident("function")
                || tok.is_ident("class")
                || tok.is_ident("interface")
                || tok.is_ident("type")
                || tok.is_ident("enum")
                || tok.is_ident("const")
                || tok.is_ident("let")
                || tok.is_ident("var")
            {
                let prev_continues = j > 0
                    && matches!(
                        tokens[j - 1].as_punct(),
                        Some("=" | "+" | "-" | "*" | "/" | "," | "." | "=>" | "&" | "|" | "?")
                    );
                if !prev_continues {
                    return j - 1;
                }
            }
        }
        last_line = tok.line;

        if tok.is_punct("(") {
            paren += 1;
        } else if tok.is_punct(")") {
            paren = paren.saturating_sub(1);
        } else if tok.is_punct("[") {
            bracket += 1;
        } else if tok.is_punct("]") {
            bracket = bracket.saturating_sub(1);
        } else if tok.is_punct("{") || tok.is_punct("${") {
            brace += 1;
        } else if tok.is_punct("}") {
            brace = brace.saturating_sub(1);
        } else if paren == 0 && bracket == 0 && brace == 0 && tok.is_punct(";") {
            return j;
        }
        j += 1;
    }
    tokens.len().saturating_sub(1)
}

fn find_matching_delim(tokens: &[Tok], open_idx: usize) -> Option<usize> {
    let open = tokens[open_idx].as_punct()?;
    let (target_open, target_close) = match open {
        "(" => ("(", ")"),
        "[" => ("[", "]"),
        "{" => ("{", "}"),
        _ => return None,
    };
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate().skip(open_idx) {
        if tok.is_punct(target_open) || (target_open == "{" && tok.is_punct("${")) {
            depth += 1;
        } else if tok.is_punct(target_close) {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

fn build_symbol(
    name: String,
    kind: JsSymbolKind,
    exported: bool,
    start_line: u32,
    sig_end_line: u32,
    slice: &[Tok],
) -> JsParsedSymbol {
    let end_line = slice.last().map(|t| t.line).unwrap_or(start_line);
    let sig_end_line = sig_end_line.clamp(start_line, end_line);
    let token_bytes = serialize_tokens(slice);
    let token_hash = hex_trunc(&hash_bytes(DOMAIN_JS_SYM, &token_bytes), 8);

    let short_name = name.rsplit('.').next().unwrap_or(&name);
    let mut refs_set = BTreeSet::new();
    for tok in slice {
        if let Some(id) = tok.as_ident()
            && id != short_name
            && !is_js_keyword(id)
        {
            refs_set.insert(id.to_string());
            if refs_set.len() >= MAX_SYMBOL_REFS {
                break;
            }
        }
    }

    JsParsedSymbol {
        name,
        kind,
        exported,
        start_line,
        end_line,
        sig_end_line,
        token_hash,
        refs: refs_set.into_iter().collect(),
    }
}

fn compute_non_test_hash(tokens: &[Tok], skip_ranges: &[(usize, usize)]) -> String {
    let mut buf = Vec::new();
    let mut idx = 0usize;
    let mut range_idx = 0usize;
    while idx < tokens.len() {
        while range_idx < skip_ranges.len() && idx > skip_ranges[range_idx].1 {
            range_idx += 1;
        }
        if let Some(&(s, e)) = skip_ranges.get(range_idx)
            && idx >= s
            && idx <= e
        {
            idx = e + 1;
            continue;
        }
        push_serialized_token(&tokens[idx], &mut buf);
        idx += 1;
    }
    hex_encode(&hash_bytes(DOMAIN_INTEL_NONTEST, &buf))
}

fn serialize_tokens(tokens: &[Tok]) -> Vec<u8> {
    let mut buf = Vec::new();
    for tok in tokens {
        push_serialized_token(tok, &mut buf);
    }
    buf
}

fn push_serialized_token(tok: &Tok, buf: &mut Vec<u8>) {
    match &tok.kind {
        TokKind::Ident(s) => {
            buf.push(b'I');
            buf.extend_from_slice(s.as_bytes());
        }
        TokKind::StringLit(s) => {
            buf.push(b'S');
            buf.extend_from_slice(s.as_bytes());
        }
        TokKind::TemplateChunk(s) => {
            buf.push(b'T');
            buf.extend_from_slice(s.as_bytes());
        }
        TokKind::RegexLit(s) => {
            buf.push(b'R');
            buf.extend_from_slice(s.as_bytes());
        }
        TokKind::Number(s) => {
            buf.push(b'N');
            buf.extend_from_slice(s.as_bytes());
        }
        TokKind::Punct(s) => {
            buf.push(b'P');
            buf.extend_from_slice(s.as_bytes());
        }
        TokKind::JsxText => {
            buf.push(b'X');
        }
    }
    buf.push(0);
}

fn is_js_keyword(s: &str) -> bool {
    matches!(
        s,
        "abstract"
            | "any"
            | "as"
            | "async"
            | "await"
            | "boolean"
            | "break"
            | "case"
            | "catch"
            | "class"
            | "const"
            | "constructor"
            | "continue"
            | "debugger"
            | "declare"
            | "default"
            | "delete"
            | "do"
            | "else"
            | "enum"
            | "export"
            | "extends"
            | "false"
            | "finally"
            | "for"
            | "from"
            | "function"
            | "get"
            | "if"
            | "implements"
            | "import"
            | "in"
            | "infer"
            | "instanceof"
            | "interface"
            | "is"
            | "keyof"
            | "let"
            | "module"
            | "namespace"
            | "never"
            | "new"
            | "null"
            | "number"
            | "object"
            | "of"
            | "override"
            | "package"
            | "private"
            | "protected"
            | "public"
            | "readonly"
            | "require"
            | "return"
            | "satisfies"
            | "set"
            | "static"
            | "string"
            | "super"
            | "switch"
            | "symbol"
            | "this"
            | "throw"
            | "true"
            | "try"
            | "type"
            | "typeof"
            | "undefined"
            | "unique"
            | "unknown"
            | "using"
            | "var"
            | "void"
            | "while"
            | "with"
            | "yield"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_regex_vs_division_and_bom_and_imports() {
        let src = "\u{feff}// leading comment\nconst ratio = a / b;\nimport { alpha } from \"./alpha\";\nimport type { Beta } from './beta';\nconst re = /foo\\/bar/gi;\nexport * from \"./reexp\";\nconst dyn = import(someVar);\nconst req = require(\"./cjs\");\n";
        let out = parse_js_bytes("src/index.ts", src.as_bytes(), 1024 * 1024);
        assert_eq!(out.parse_status, JsParseStatus::Ok);
        assert!(out.has_dynamic_import);
        assert_eq!(
            out.imports,
            vec![
                JsImportSpec {
                    specifier: "./alpha".to_string(),
                    kind: JsImportKind::StaticEs,
                    line: 3,
                },
                JsImportSpec {
                    specifier: "./beta".to_string(),
                    kind: JsImportKind::TypeOnly,
                    line: 4,
                },
                JsImportSpec {
                    specifier: "./cjs".to_string(),
                    kind: JsImportKind::RequireLiteral,
                    line: 8,
                },
                JsImportSpec {
                    specifier: "./reexp".to_string(),
                    kind: JsImportKind::Reexport,
                    line: 6,
                },
                JsImportSpec {
                    specifier: "<dynamic>".to_string(),
                    kind: JsImportKind::DynamicNonLiteral,
                    line: 7,
                },
            ]
        );
    }

    #[test]
    fn test_symbols_templates_and_jsx_apostrophes() {
        let src = r#"
export interface Props { label: string; }
export class Widget {
  render(p: Props) {
    const msg = `hello ${p.label} ${ { nested: 1 }.nested }`;
    return <div title="x">Don't break on apostrophe {msg}</div>;
  }
}
export const helper = (x: number) => x + 1;
export function makeObj(x: number): { a: number } {
  return { a: x };
}
"#;
        let out = parse_js_bytes("src/Widget.tsx", src.as_bytes(), 1024 * 1024);
        assert_eq!(out.parse_status, JsParseStatus::Ok);
        assert!(out.symbols.iter().any(|s| s.name == "makeObj"
            && s.kind == JsSymbolKind::Fn
            && s.end_line > s.sig_end_line));
        assert!(
            out.symbols
                .iter()
                .any(|s| s.name == "Props" && s.kind == JsSymbolKind::Interface && s.exported)
        );
        assert!(
            out.symbols
                .iter()
                .any(|s| s.name == "Widget" && s.kind == JsSymbolKind::Class && s.exported)
        );
        assert!(
            out.symbols
                .iter()
                .any(|s| s.name == "Widget.render" && s.kind == JsSymbolKind::Method)
        );
        assert!(
            out.symbols
                .iter()
                .any(|s| s.name == "helper" && s.kind == JsSymbolKind::Fn && s.exported)
        );
    }

    #[test]
    fn test_non_test_hash_ignores_comments_and_inline_tests() {
        let a = b"export function add(x: number, y: number) { return x + y; }\nDeno.test(\"v1\", () => { add(1, 2); });\n";
        let b = b"// comment\nexport function add(x: number, y: number) {\n  /* inner */\n  return x + y;\n}\nDeno.test(\"v2\", () => { add(3, 4); });\n";
        let c = b"export function add(x: number, y: number) { return x - y; }\n";

        let oa = parse_js_bytes("src/math.ts", a, 1024 * 1024);
        let ob = parse_js_bytes("src/math.ts", b, 1024 * 1024);
        let oc = parse_js_bytes("src/math.ts", c, 1024 * 1024);

        assert_eq!(oa.parse_status, JsParseStatus::Ok);
        assert_eq!(oa.tests.len(), 1);
        assert_eq!(oa.tests[0].name, "v1");
        assert_eq!(oa.non_test_hash, ob.non_test_hash);
        assert_ne!(oa.non_test_hash, oc.non_test_hash);

        assert!(is_js_test_file("src/math.test.ts"));
        assert!(is_js_test_file("packages/ui/__tests__/button.tsx"));
        assert!(!is_js_test_file("src/math.ts"));
    }

    #[test]
    fn test_syntax_error_non_utf8_and_too_large() {
        assert_eq!(
            parse_js_bytes("a.ts", b"export function f() { return 1;", 1024).parse_status,
            JsParseStatus::SyntaxError
        );
        assert_eq!(
            parse_js_bytes("a.ts", b"/* unterminated", 1024).parse_status,
            JsParseStatus::SyntaxError
        );
        assert_eq!(
            parse_js_bytes("a.ts", &[0xff, 0xfe], 1024).parse_status,
            JsParseStatus::NonUtf8
        );
        assert_eq!(
            parse_js_bytes("a.ts", b"export const x = 1;", 4).parse_status,
            JsParseStatus::TooLarge
        );
    }

    #[test]
    fn test_multibyte_utf8_punct_and_literals_no_panic() {
        let ts_src = r#"
// › → 🚀 日本語
/* block › → 🚀 日本語 */
export const sym = 1 › 2 → 3;
export const emojiBare = 🚀;
export const str = "hello › → 🚀 日本語 \›";
export const tmpl = `a ${sym} › → 🚀 日本語`;
export const re = /a›b→🚀日本語/g;
export const reEsc = /\›/u;
export function greet日本語(x: string): string {
  return x + "→";
}
"#;
        let ts_out = parse_js_bytes("src/utf8.ts", ts_src.as_bytes(), 1024 * 1024);
        assert_eq!(ts_out.parse_status, JsParseStatus::Ok);
        assert!(ts_out.symbols.iter().any(|s| s.name == "greet日本語"));

        let tsx_src = r#"
export function Breadcrumb() {
  const sep = "›";
  return (
    <nav aria-label="日本語 → 🚀">
      <span>Home › Docs → 🚀 日本語</span>
      {sep}
    </nav>
  );
}
"#;
        let tsx_out = parse_js_bytes("src/Breadcrumb.tsx", tsx_src.as_bytes(), 1024 * 1024);
        assert_eq!(tsx_out.parse_status, JsParseStatus::Ok);
        assert!(tsx_out.symbols.iter().any(|s| s.name == "Breadcrumb"));
    }
}
