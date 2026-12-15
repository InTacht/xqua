//! Indentation-aware pure-Rust Python lexer and structural outline.

use std::path::Path;

use serde::{Deserialize, Serialize};
use xqua_cas::hash::{hash_bytes, hex_encode};

/// Nested indentation ceiling. Deeper files become [`PyParseStatus::SyntaxError`].
pub const MAX_PY_INDENT_DEPTH: usize = 128;
/// Hash domain for directive-preserving non-test fingerprints.
pub const DOMAIN_PY_NONTEST: &str = "xqua/py-nontest/v1";

/// Parse status for one `.py` or `.pyi` file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PyParseStatus {
    Ok,
    SyntaxError,
    NonUtf8,
}

/// Kind of a structural symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PySymbolKind {
    Function,
    AsyncFunction,
    Class,
    Constant,
}

/// One `def`, `async def`, `class`, or module-level constant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PySymbol {
    pub name: String,
    pub kind: PySymbolKind,
    pub line: u32,
}

/// One `import` or `from` statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PyImport {
    /// Module text, including leading dots for relative imports.
    pub module: String,
    /// Imported names. Empty for `import module`.
    pub names: Vec<String>,
    /// Number of leading dots in a `from` import.
    pub relative: u32,
    pub line: u32,
}

/// Structural outline of one Python module.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PyModuleOutline {
    pub status: PyParseStatus,
    pub imports: Vec<PyImport>,
    pub symbols: Vec<PySymbol>,
    pub has_dynamic_import: bool,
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
    Newline,
    Indent,
    Dedent,
    Ident,
    Op,
}

/// True for `test_*.py`, `*_test.py`, and the `.pyi` forms. `conftest.py` is not a test file.
pub fn is_py_test_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let stem = name
        .strip_suffix(".py")
        .or_else(|| name.strip_suffix(".pyi"))
        .unwrap_or("");
    if stem.is_empty() || stem == name {
        return false;
    }
    stem.starts_with("test_") || stem.ends_with("_test")
}

/// Fingerprint that keeps `# type: ignore`, `# noqa`, and `# coding:` comments.
pub fn non_test_hash(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let kept = retain_directives(&text);
    hex_encode(&hash_bytes(DOMAIN_PY_NONTEST, kept.as_bytes()))
}

/// Scan `bytes` for `__import__(` or `importlib.import_module(`.
pub fn has_dynamic_import(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    match lex(text) {
        Ok(toks) => dynamic_from_tokens(&toks),
        Err(()) => text.contains("__import__(") || text.contains("importlib.import_module("),
    }
}

/// Parse `.py` / `.pyi` bytes into an outline. Non-UTF-8 yields [`PyParseStatus::NonUtf8`].
pub fn parse_py_bytes(bytes: &[u8]) -> PyModuleOutline {
    let hash = non_test_hash(bytes);
    let Ok(text) = std::str::from_utf8(bytes) else {
        return PyModuleOutline {
            status: PyParseStatus::NonUtf8,
            imports: Vec::new(),
            symbols: Vec::new(),
            has_dynamic_import: false,
            non_test_hash: hash,
        };
    };
    let Ok(toks) = lex(text) else {
        return PyModuleOutline {
            status: PyParseStatus::SyntaxError,
            imports: Vec::new(),
            symbols: Vec::new(),
            has_dynamic_import: has_dynamic_import(bytes),
            non_test_hash: hash,
        };
    };
    let (imports, symbols) = outline_from_tokens(&toks);
    PyModuleOutline {
        status: PyParseStatus::Ok,
        imports,
        symbols,
        has_dynamic_import: dynamic_from_tokens(&toks),
        non_test_hash: hash,
    }
}

fn retain_directives(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    let mut quote: Option<(u8, bool)> = None;
    while i < bytes.len() {
        if let Some((q, triple)) = quote {
            out.push(bytes[i] as char);
            if bytes[i] == q && !escaped(bytes, i) {
                if triple && i + 2 < bytes.len() && bytes[i + 1] == q && bytes[i + 2] == q {
                    out.push(q as char);
                    out.push(q as char);
                    i += 3;
                    quote = None;
                    continue;
                } else if !triple {
                    quote = None;
                }
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'#' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            let comment = &src[start..i];
            if comment.contains("type: ignore")
                || comment.contains("noqa")
                || comment.contains("coding:")
            {
                out.push_str(comment);
            }
            continue;
        }
        if bytes[i] == b'\'' || bytes[i] == b'"' {
            let q = bytes[i];
            let triple = i + 2 < bytes.len() && bytes[i + 1] == q && bytes[i + 2] == q;
            quote = Some((q, triple));
            out.push(q as char);
            if triple {
                out.push(q as char);
                out.push(q as char);
                i += 3;
            } else {
                i += 1;
            }
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn escaped(bytes: &[u8], idx: usize) -> bool {
    let mut slashes = 0;
    let mut j = idx;
    while j > 0 && bytes[j - 1] == b'\\' {
        slashes += 1;
        j -= 1;
    }
    slashes % 2 == 1
}

fn lex(src: &str) -> Result<Vec<Tok>, ()> {
    let bytes = src.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0usize;
    let mut line = 1u32;
    let mut at_line = true;
    let mut paren = 0i32;
    let mut indents = vec![0usize];
    let mut quote: Option<(u8, bool)> = None;
    while i < bytes.len() {
        if quote.is_none() && at_line && paren == 0 {
            let (width, _next, blank) = measure_indent(bytes, i)?;
            if blank {
                i = consume_blank_line(bytes, i, &mut line);
                continue;
            }
            if width > *indents.last().unwrap_or(&0) {
                if indents.len() >= MAX_PY_INDENT_DEPTH {
                    return Err(());
                }
                indents.push(width);
                toks.push(Tok {
                    kind: TokKind::Indent,
                    text: String::new(),
                    line,
                });
            } else {
                while width < *indents.last().unwrap_or(&0) {
                    indents.pop();
                    toks.push(Tok {
                        kind: TokKind::Dedent,
                        text: String::new(),
                        line,
                    });
                }
                if width != *indents.last().unwrap_or(&0) {
                    return Err(());
                }
            }
            i = skip_indent_chars(bytes, i);
            at_line = false;
            continue;
        }
        if let Some((q, triple)) = quote {
            if bytes[i] == q && !escaped(bytes, i) {
                if triple && i + 2 < bytes.len() && bytes[i + 1] == q && bytes[i + 2] == q {
                    i += 3;
                    quote = None;
                    continue;
                } else if !triple {
                    i += 1;
                    quote = None;
                    continue;
                }
            }
            if bytes[i] == b'\n' {
                line += 1;
            }
            i += 1;
            continue;
        }
        let b = bytes[i];
        if b == b'\n' {
            if paren == 0 {
                toks.push(Tok {
                    kind: TokKind::Newline,
                    text: String::new(),
                    line,
                });
                at_line = true;
            }
            line += 1;
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'\'' || b == b'"' || looks_like_string(bytes, i) {
            let (q, triple, next) = open_string(bytes, i)?;
            quote = Some((q, triple));
            i = next;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            toks.push(Tok {
                kind: TokKind::Ident,
                text: src[start..i].to_string(),
                line,
            });
            continue;
        }
        if matches!(b, b'(' | b'[' | b'{') {
            paren += 1;
        } else if matches!(b, b')' | b']' | b'}') {
            paren -= 1;
        }
        toks.push(Tok {
            kind: TokKind::Op,
            text: (b as char).to_string(),
            line,
        });
        i += 1;
    }
    while indents.len() > 1 {
        indents.pop();
        toks.push(Tok {
            kind: TokKind::Dedent,
            text: String::new(),
            line,
        });
    }
    Ok(toks)
}

fn measure_indent(bytes: &[u8], mut i: usize) -> Result<(usize, usize, bool), ()> {
    let start = i;
    let mut width = 0usize;
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        width += if bytes[i] == b'\t' { 8 } else { 1 };
        i += 1;
    }
    let blank = i >= bytes.len() || bytes[i] == b'\n' || bytes[i] == b'\r' || bytes[i] == b'#';
    let _ = start;
    Ok((width, i, blank))
}

fn consume_blank_line(bytes: &[u8], mut i: usize, line: &mut u32) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'\n' {
        i += 1;
        *line += 1;
    }
    i
}

fn skip_indent_chars(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    i
}

fn looks_like_string(bytes: &[u8], i: usize) -> bool {
    let rest = &bytes[i..];
    let prefixes: &[&[u8]] = &[b"rf", b"fr", b"rb", b"br", b"r", b"u", b"b", b"f"];
    for prefix in prefixes {
        if rest.len() > prefix.len() && rest.starts_with(prefix) {
            let n = rest[prefix.len()];
            if n == b'\'' || n == b'"' {
                let prev_ok =
                    i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
                if prev_ok {
                    return true;
                }
            }
        }
    }
    false
}

fn open_string(bytes: &[u8], i: usize) -> Result<(u8, bool, usize), ()> {
    let mut j = i;
    if looks_like_string(bytes, i) {
        while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
            j += 1;
        }
    }
    if j >= bytes.len() || (bytes[j] != b'\'' && bytes[j] != b'"') {
        return Err(());
    }
    let q = bytes[j];
    let triple = j + 2 < bytes.len() && bytes[j + 1] == q && bytes[j + 2] == q;
    let next = if triple { j + 3 } else { j + 1 };
    Ok((q, triple, next))
}

fn outline_from_tokens(toks: &[Tok]) -> (Vec<PyImport>, Vec<PySymbol>) {
    let mut imports = Vec::new();
    let mut symbols = Vec::new();
    let mut indent = 0i32;
    let mut i = 0;
    while i < toks.len() {
        match toks[i].kind {
            TokKind::Indent => {
                indent += 1;
                i += 1;
            }
            TokKind::Dedent => {
                indent -= 1;
                i += 1;
            }
            TokKind::Newline => i += 1,
            TokKind::Ident if toks[i].text == "import" => {
                if let Some((imp, next)) = parse_import(&toks[i..]) {
                    imports.push(imp);
                    i += next;
                } else {
                    i += 1;
                }
            }
            TokKind::Ident if toks[i].text == "from" => {
                if let Some((imp, next)) = parse_from(&toks[i..]) {
                    imports.push(imp);
                    i += next;
                } else {
                    i += 1;
                }
            }
            TokKind::Ident if toks[i].text == "async" && peek_ident(toks, i + 1) == Some("def") => {
                if let Some(name) = peek_ident(toks, i + 2) {
                    symbols.push(PySymbol {
                        name: name.to_string(),
                        kind: PySymbolKind::AsyncFunction,
                        line: toks[i].line,
                    });
                }
                i += 1;
            }
            TokKind::Ident if toks[i].text == "def" => {
                if let Some(name) = peek_ident(toks, i + 1) {
                    symbols.push(PySymbol {
                        name: name.to_string(),
                        kind: PySymbolKind::Function,
                        line: toks[i].line,
                    });
                }
                i += 1;
            }
            TokKind::Ident if toks[i].text == "class" => {
                if let Some(name) = peek_ident(toks, i + 1) {
                    symbols.push(PySymbol {
                        name: name.to_string(),
                        kind: PySymbolKind::Class,
                        line: toks[i].line,
                    });
                }
                i += 1;
            }
            TokKind::Ident
                if indent == 0
                    && is_constant(&toks[i].text)
                    && peek_op(toks, i + 1) == Some("=") =>
            {
                symbols.push(PySymbol {
                    name: toks[i].text.clone(),
                    kind: PySymbolKind::Constant,
                    line: toks[i].line,
                });
                i += 1;
            }
            _ => i += 1,
        }
    }
    (imports, symbols)
}

fn peek_ident(toks: &[Tok], idx: usize) -> Option<&str> {
    toks.get(idx)
        .filter(|t| t.kind == TokKind::Ident)
        .map(|t| t.text.as_str())
}

fn peek_op(toks: &[Tok], idx: usize) -> Option<&str> {
    toks.get(idx)
        .filter(|t| t.kind == TokKind::Op)
        .map(|t| t.text.as_str())
}

fn is_constant(name: &str) -> bool {
    let mut saw_alpha = false;
    for ch in name.chars() {
        if ch.is_ascii_lowercase() {
            return false;
        }
        if ch.is_ascii_uppercase() {
            saw_alpha = true;
        }
    }
    saw_alpha
}

fn parse_import(toks: &[Tok]) -> Option<(PyImport, usize)> {
    let line = toks.first()?.line;
    let mut i = 1;
    let mut module = String::new();
    while i < toks.len() && toks[i].kind != TokKind::Newline {
        if toks[i].kind == TokKind::Ident && toks[i].text == "as" {
            break;
        }
        if toks[i].kind == TokKind::Op && toks[i].text == "," {
            break;
        }
        if toks[i].kind == TokKind::Ident || (toks[i].kind == TokKind::Op && toks[i].text == ".") {
            module.push_str(&toks[i].text);
        }
        i += 1;
    }
    if module.is_empty() {
        return None;
    }
    Some((
        PyImport {
            module,
            names: Vec::new(),
            relative: 0,
            line,
        },
        i,
    ))
}

fn parse_from(toks: &[Tok]) -> Option<(PyImport, usize)> {
    let line = toks.first()?.line;
    let mut i = 1;
    let mut dots = 0u32;
    let mut module = String::new();
    let mut saw_ident = false;
    while i < toks.len() && toks[i].kind != TokKind::Newline {
        if toks[i].kind == TokKind::Ident && toks[i].text == "import" {
            i += 1;
            break;
        }
        if toks[i].kind == TokKind::Op && toks[i].text == "." {
            if !saw_ident {
                dots += 1;
            }
            module.push('.');
        } else if toks[i].kind == TokKind::Ident {
            saw_ident = true;
            module.push_str(&toks[i].text);
        }
        i += 1;
    }
    let mut names = Vec::new();
    while i < toks.len() && toks[i].kind != TokKind::Newline {
        if toks[i].kind == TokKind::Ident && toks[i].text != "as" {
            names.push(toks[i].text.clone());
            i += 1;
            if i < toks.len() && toks[i].kind == TokKind::Ident && toks[i].text == "as" {
                i += 2;
            }
            continue;
        }
        i += 1;
    }
    Some((
        PyImport {
            module,
            names,
            relative: dots,
            line,
        },
        i,
    ))
}

fn dynamic_from_tokens(toks: &[Tok]) -> bool {
    for (idx, tok) in toks.iter().enumerate() {
        if tok.kind == TokKind::Ident
            && tok.text == "__import__"
            && peek_op(toks, idx + 1) == Some("(")
        {
            return true;
        }
        if tok.kind == TokKind::Ident
            && tok.text == "importlib"
            && peek_op(toks, idx + 1) == Some(".")
            && peek_ident(toks, idx + 2) == Some("import_module")
            && peek_op(toks, idx + 3) == Some("(")
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn outline_imports_symbols_and_directive_hash() {
        let src = b"import os\nfrom .foo import bar\nfrom ..pkg import baz\nCONST = 1\n\ndef answer():\n    return 1\n\nclass Box:\n    async def run(self):\n        importlib.import_module('x')\n";
        let outline = parse_py_bytes(src);
        assert_eq!(outline.status, PyParseStatus::Ok);
        assert_eq!(outline.imports.len(), 3);
        assert_eq!(outline.imports[1].relative, 1);
        assert_eq!(outline.imports[2].module, "..pkg");
        assert!(
            outline
                .symbols
                .iter()
                .any(|s| s.name == "answer" && s.kind == PySymbolKind::Function)
        );
        assert!(
            outline
                .symbols
                .iter()
                .any(|s| s.name == "Box" && s.kind == PySymbolKind::Class)
        );
        assert!(
            outline
                .symbols
                .iter()
                .any(|s| s.name == "run" && s.kind == PySymbolKind::AsyncFunction)
        );
        assert!(
            outline
                .symbols
                .iter()
                .any(|s| s.name == "CONST" && s.kind == PySymbolKind::Constant)
        );
        assert!(outline.has_dynamic_import);
        assert!(is_py_test_file(Path::new("pkg/test_api.py")));
        assert!(is_py_test_file(Path::new("pkg/api_test.pyi")));
        assert!(!is_py_test_file(Path::new("pkg/conftest.py")));

        let with_note = b"x = 1  # type: ignore\n";
        let plain = b"x = 1  # comment\n";
        let other = b"x = 1  # another\n";
        assert_ne!(non_test_hash(with_note), non_test_hash(b"x = 1\n"));
        assert_eq!(non_test_hash(plain), non_test_hash(other));
        assert_ne!(non_test_hash(b"x = 1  # noqa\n"), non_test_hash(b"x = 1\n"));
    }
}
