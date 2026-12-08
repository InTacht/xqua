//! `cfg(...)` expressions and target platform keys, as cargo reads them in
//! `[target.<platform>.dependencies]`, plus the `rustc --print=cfg` list they
//! are evaluated against.

use std::fmt;

use xqua_os::{Error, Result};

impl fmt::Display for CfgExpr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CfgExpr::Not(inner) => write!(f, "not({inner})"),
            CfgExpr::All(items) => write_list(f, "all", items),
            CfgExpr::Any(items) => write_list(f, "any", items),
            CfgExpr::Value(cfg) => write!(f, "{cfg}"),
        }
    }
}

fn write_list(f: &mut fmt::Formatter<'_>, name: &str, items: &[CfgExpr]) -> fmt::Result {
    write!(f, "{name}(")?;
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            write!(f, ", ")?;
        }
        write!(f, "{item}")?;
    }
    write!(f, ")")
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Platform::Name(name) => write!(f, "{name}"),
            Platform::Cfg(expr) => write!(f, "cfg({expr})"),
        }
    }
}

/// One configuration atom: `unix` or `target_os = "linux"`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Cfg {
    /// A bare name such as `unix`.
    Name(String),
    /// A key and a value such as `target_os = "linux"`.
    KeyPair(String, String),
}

impl fmt::Display for Cfg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Cfg::Name(name) => write!(f, "{name}"),
            Cfg::KeyPair(key, value) => write!(f, "{key}=\"{value}\""),
        }
    }
}

/// A `cfg` expression tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CfgExpr {
    /// `not(e)`.
    Not(Box<CfgExpr>),
    /// `all(e, ...)`, true when empty.
    All(Vec<CfgExpr>),
    /// `any(e, ...)`, false when empty.
    Any(Vec<CfgExpr>),
    /// One atom.
    Value(Cfg),
}

impl CfgExpr {
    /// Evaluate against a cfg set.
    pub fn matches(&self, cfgs: &[Cfg]) -> bool {
        match self {
            CfgExpr::Not(inner) => !inner.matches(cfgs),
            CfgExpr::All(items) => items.iter().all(|item| item.matches(cfgs)),
            CfgExpr::Any(items) => items.iter().any(|item| item.matches(cfgs)),
            CfgExpr::Value(cfg) => cfgs.contains(cfg),
        }
    }
}

/// A `[target.<platform>]` key: a target triple or a `cfg(...)` expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Platform {
    /// A target triple, compared literally.
    Name(String),
    /// A `cfg(...)` expression.
    Cfg(CfgExpr),
}

impl Platform {
    /// Parse a `[target.<platform>]` key.
    pub fn parse(text: &str) -> Result<Platform> {
        let trimmed = text.trim();
        if let Some(inner) = trimmed.strip_prefix("cfg(") {
            let inner = inner
                .strip_suffix(')')
                .ok_or_else(|| invalid(text, "missing closing parenthesis"))?;
            return Ok(Platform::Cfg(parse_cfg(inner)?));
        }
        let valid = !trimmed.is_empty()
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
        if !valid {
            return Err(invalid(text, "neither a target triple nor cfg(...)"));
        }
        Ok(Platform::Name(trimmed.to_string()))
    }

    /// True when the platform applies to `triple` with the cfg set `cfgs`.
    pub fn matches(&self, triple: &str, cfgs: &[Cfg]) -> bool {
        match self {
            Platform::Name(name) => name == triple,
            Platform::Cfg(expr) => expr.matches(cfgs),
        }
    }
}

fn invalid(text: &str, why: &str) -> Error {
    Error::operational(
        "manifest.cfg_invalid",
        format!("invalid cfg or platform {text:?}: {why}"),
    )
}

/// Parse the expression inside `cfg(...)`.
pub fn parse_cfg(text: &str) -> Result<CfgExpr> {
    let mut parser = Parser {
        text,
        bytes: text.as_bytes(),
        at: 0,
    };
    let expr = parser.expr()?;
    parser.skip_ws();
    if parser.at != parser.bytes.len() {
        return Err(invalid(text, "trailing input"));
    }
    Ok(expr)
}

struct Parser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn skip_ws(&mut self) {
        while self.at < self.bytes.len() && self.bytes[self.at].is_ascii_whitespace() {
            self.at += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> bool {
        self.skip_ws();
        if self.bytes.get(self.at) == Some(&byte) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn ident(&mut self) -> Result<String> {
        self.skip_ws();
        let start = self.at;
        while self.at < self.bytes.len() {
            let b = self.bytes[self.at];
            let ok =
                b == b'_' || b.is_ascii_alphabetic() || (self.at > start && b.is_ascii_digit());
            if !ok {
                break;
            }
            self.at += 1;
        }
        if start == self.at {
            return Err(invalid(self.text, "expected an identifier"));
        }
        Ok(self.text[start..self.at].to_string())
    }

    fn string(&mut self) -> Result<String> {
        self.skip_ws();
        if self.bytes.get(self.at) != Some(&b'"') {
            return Err(invalid(self.text, "expected a string"));
        }
        self.at += 1;
        let start = self.at;
        while self.at < self.bytes.len() && self.bytes[self.at] != b'"' {
            self.at += 1;
        }
        if self.at >= self.bytes.len() {
            return Err(invalid(self.text, "unterminated string"));
        }
        let value = self.text[start..self.at].to_string();
        self.at += 1;
        Ok(value)
    }

    fn list(&mut self) -> Result<Vec<CfgExpr>> {
        if !self.eat(b'(') {
            return Err(invalid(self.text, "expected `(`"));
        }
        let mut items = Vec::new();
        loop {
            if self.eat(b')') {
                return Ok(items);
            }
            items.push(self.expr()?);
            if self.eat(b',') {
                continue;
            }
            if self.eat(b')') {
                return Ok(items);
            }
            return Err(invalid(self.text, "expected `,` or `)`"));
        }
    }

    fn expr(&mut self) -> Result<CfgExpr> {
        let name = self.ident()?;
        self.skip_ws();
        match name.as_str() {
            "all" | "any" | "not" if self.bytes.get(self.at) == Some(&b'(') => {
                let items = self.list()?;
                Ok(match name.as_str() {
                    "all" => CfgExpr::All(items),
                    "any" => CfgExpr::Any(items),
                    _ => {
                        let mut items = items;
                        if items.len() != 1 {
                            return Err(invalid(self.text, "not() takes exactly one expression"));
                        }
                        CfgExpr::Not(Box::new(items.remove(0)))
                    }
                })
            }
            _ => {
                if self.eat(b'=') {
                    let value = self.string()?;
                    Ok(CfgExpr::Value(Cfg::KeyPair(name, value)))
                } else {
                    Ok(CfgExpr::Value(Cfg::Name(name)))
                }
            }
        }
    }
}

/// Parse `rustc --print=cfg` output: one `name` or `key="value"` per line.
pub fn parse_cfg_list(print_cfg: &str) -> Result<Vec<Cfg>> {
    let mut out = Vec::new();
    for line in print_cfg.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match parse_cfg(line)? {
            CfgExpr::Value(cfg) => out.push(cfg),
            _ => return Err(invalid(line, "not a single cfg atom")),
        }
    }
    Ok(out)
}
