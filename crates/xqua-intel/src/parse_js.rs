//! JS/TS/JSX/TSX adapter mapping [`xqua_eco_js::syntax`] outlines into [`FileIndex`].

use std::collections::BTreeSet;

use xqua_cas::hash::{hash_bytes, hex_encode};
use xqua_eco_js::{JsImportKind, JsParseStatus, JsSymbolKind, is_js_test_file, parse_js_bytes};

use crate::model::{
    DOMAIN_INTEL_FILE, FileIndex, FileSymbol, Language, ParseStatus, ParsedTestFn, SymbolKind,
    Visibility,
};

/// True when `rel_path` has a supported TypeScript or JavaScript source extension.
pub fn is_js_ts_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts")
        || lower.ends_with(".js")
        || lower.ends_with(".jsx")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
}

/// Classify a JS/TS file path into [`Language::Ts`] or [`Language::Js`].
pub fn language_for_path(rel_path: &str) -> Language {
    let lower = rel_path.to_ascii_lowercase();
    if lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts")
    {
        Language::Ts
    } else {
        Language::Js
    }
}

fn empty_js_file_index(
    language: Language,
    content_hash: String,
    parse_status: ParseStatus,
) -> FileIndex {
    FileIndex {
        content_hash,
        parse_status,
        symbols: Vec::new(),
        mod_decls: Vec::new(),
        static_includes: Vec::new(),
        has_dynamic_include: false,
        non_test_hash: None,
        test_fns: Vec::new(),
        has_dynamic_tests: false,
        has_doc_blocks: false,
        has_dynamic_doctests: false,
        doc_test_candidates: Vec::new(),
        language,
        js_imports: Vec::new(),
        has_dynamic_import: false,
    }
}

/// Build a [`FileIndex`] for a JS/TS symlink entry without parsing its target.
pub fn symlink_js_file_index(rel_path: &str, content_bytes: &[u8]) -> FileIndex {
    empty_js_file_index(
        language_for_path(rel_path),
        hex_encode(&hash_bytes(DOMAIN_INTEL_FILE, content_bytes)),
        ParseStatus::Symlink,
    )
}

/// Build a [`FileIndex`] for an oversized JS/TS file without reading or parsing it.
pub fn too_large_js_file_index(rel_path: &str, content_bytes: &[u8]) -> FileIndex {
    empty_js_file_index(
        language_for_path(rel_path),
        hex_encode(&hash_bytes(DOMAIN_INTEL_FILE, content_bytes)),
        ParseStatus::TooLarge,
    )
}

/// Parse one workspace-relative JS/TS/JSX/TSX file into a [`FileIndex`].
pub fn parse_js_file_bytes(rel_path: &str, bytes: &[u8], max_file_bytes: u64) -> FileIndex {
    let language = language_for_path(rel_path);
    let content_hash = hex_encode(&hash_bytes(DOMAIN_INTEL_FILE, bytes));
    let outline = parse_js_bytes(rel_path, bytes, max_file_bytes);
    let parse_status = match outline.parse_status {
        JsParseStatus::Ok => ParseStatus::Ok,
        JsParseStatus::SyntaxError => ParseStatus::SyntaxError,
        JsParseStatus::NonUtf8 => ParseStatus::NonUtf8,
        JsParseStatus::TooLarge => ParseStatus::TooLarge,
        JsParseStatus::Symlink => ParseStatus::Symlink,
    };
    if parse_status != ParseStatus::Ok {
        return empty_js_file_index(language, content_hash, parse_status);
    }

    let is_test = is_js_test_file(rel_path);
    let mut symbols: Vec<FileSymbol> = outline
        .symbols
        .into_iter()
        .map(|sym| {
            let short_name = sym.name.rsplit('.').next().unwrap_or(&sym.name).to_string();
            FileSymbol {
                qualified_name: sym.name,
                name: short_name,
                kind: map_symbol_kind(sym.kind),
                visibility: if sym.exported {
                    Visibility::Public
                } else {
                    Visibility::Private
                },
                start_line: sym.start_line,
                end_line: sym.end_line,
                is_test,
                is_test_fn: false,
                token_hash: sym.token_hash,
                sig_end_line: sym.sig_end_line,
                refs: sym.refs,
            }
        })
        .collect();
    symbols.sort();

    let mut test_fns: Vec<ParsedTestFn> = outline
        .tests
        .into_iter()
        .map(|t| ParsedTestFn {
            path: t.name,
            line: t.line,
        })
        .collect();
    test_fns.sort();

    let js_imports: BTreeSet<String> = outline
        .imports
        .into_iter()
        .filter(|imp| imp.kind != JsImportKind::DynamicNonLiteral)
        .map(|imp| imp.specifier)
        .collect();

    FileIndex {
        content_hash,
        parse_status: ParseStatus::Ok,
        symbols,
        mod_decls: Vec::new(),
        static_includes: Vec::new(),
        has_dynamic_include: false,
        non_test_hash: outline.non_test_hash,
        test_fns,
        has_dynamic_tests: false,
        has_doc_blocks: false,
        has_dynamic_doctests: false,
        doc_test_candidates: Vec::new(),
        language,
        js_imports: js_imports.into_iter().collect(),
        has_dynamic_import: outline.has_dynamic_import,
    }
}

fn map_symbol_kind(kind: JsSymbolKind) -> SymbolKind {
    match kind {
        JsSymbolKind::Fn => SymbolKind::Fn,
        JsSymbolKind::Class => SymbolKind::Class,
        JsSymbolKind::Interface => SymbolKind::Interface,
        JsSymbolKind::TypeAlias => SymbolKind::TypeAlias,
        JsSymbolKind::Enum => SymbolKind::Enum,
        JsSymbolKind::Variable => SymbolKind::Variable,
        JsSymbolKind::Namespace => SymbolKind::Namespace,
        JsSymbolKind::Method => SymbolKind::Method,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ts_symbols_imports_and_nontest_hash() {
        let src_a = r#"
import type { Props } from "./props.js";
import { helper } from "@intacht/flow-ui";
const req = require("./cjs_helper");
export { helper as reHelper } from "./re";

export interface WidgetProps {
    label: string;
}

export class Widget {
    render(p: Props): string {
        return helper(p);
    }
}

export const VERSION = "1.0.0";
"#;
        let f_a = parse_js_file_bytes("packages/app/src/widget.tsx", src_a.as_bytes(), 1024 * 1024);
        assert_eq!(f_a.language, Language::Ts);
        assert_eq!(f_a.parse_status, ParseStatus::Ok);
        assert!(!f_a.has_dynamic_import);
        assert_eq!(
            f_a.js_imports,
            vec![
                "./cjs_helper".to_string(),
                "./props.js".to_string(),
                "./re".to_string(),
                "@intacht/flow-ui".to_string(),
            ]
        );
        assert!(
            f_a.symbols
                .iter()
                .any(|s| s.qualified_name == "WidgetProps" && s.kind == SymbolKind::Interface)
        );
        assert!(
            f_a.symbols
                .iter()
                .any(|s| s.qualified_name == "Widget" && s.kind == SymbolKind::Class)
        );
        assert!(f_a.symbols.iter().any(|s| {
            s.qualified_name == "Widget.render"
                && s.name == "render"
                && s.kind == SymbolKind::Method
        }));
        assert!(
            f_a.symbols
                .iter()
                .any(|s| s.qualified_name == "VERSION" && s.kind == SymbolKind::Variable)
        );

        // Comment-only edit preserves non_test_hash.
        let src_comment = format!("// header comment\n{src_a}\n/* trailing */\n");
        let f_comment = parse_js_file_bytes(
            "packages/app/src/widget.tsx",
            src_comment.as_bytes(),
            1024 * 1024,
        );
        assert_eq!(f_a.non_test_hash, f_comment.non_test_hash);
        assert_ne!(f_a.content_hash, f_comment.content_hash);
    }

    #[test]
    fn test_parse_js_test_file_dynamic_import_and_errors() {
        let test_src = r#"
import { test } from "node:test";
import { add } from "./math.js";

test("adds numbers", () => {
    add(1, 2);
});
"#;
        let f_test = parse_js_file_bytes("src/math.test.ts", test_src.as_bytes(), 1024 * 1024);
        assert_eq!(f_test.language, Language::Ts);
        assert_eq!(f_test.parse_status, ParseStatus::Ok);
        assert_eq!(f_test.test_fns.len(), 1);
        assert_eq!(f_test.test_fns[0].path, "adds numbers");

        let dyn_src = "export async function load(name: string) { return import(name); }\n";
        let f_dyn = parse_js_file_bytes("src/load.mjs", dyn_src.as_bytes(), 1024 * 1024);
        assert_eq!(f_dyn.language, Language::Js);
        assert!(f_dyn.has_dynamic_import);

        let f_bad = parse_js_file_bytes("src/bad.ts", b"export function broken( {", 1024 * 1024);
        assert_eq!(f_bad.parse_status, ParseStatus::SyntaxError);

        let f_non_utf8 = parse_js_file_bytes("src/raw.js", &[0xff, 0xfe], 1024 * 1024);
        assert_eq!(f_non_utf8.parse_status, ParseStatus::NonUtf8);

        let f_big = parse_js_file_bytes("src/big.ts", b"export const x = 1;", 4);
        assert_eq!(f_big.parse_status, ParseStatus::TooLarge);
    }
}
