use std::sync::Arc;

use crate::error::{Error, Result};
use crate::http::{Method, PathParams};
use crate::routing::Handler;

#[derive(Default)]
struct MethodTable {
    standard: [Option<Arc<dyn Handler>>; Method::STANDARD_COUNT],
    custom: Vec<(String, Arc<dyn Handler>)>,
    has_any: bool,
}

impl MethodTable {
    fn insert(&mut self, method: Method, handler: Arc<dyn Handler>) -> Result<()> {
        if let Some(idx) = method.standard_index() {
            if self.standard[idx].is_some() {
                return Err(Error::RouteConflict(format!(
                    "duplicate handler for method {method}"
                )));
            }
            self.standard[idx] = Some(handler);
        } else {
            let name = method.as_str();
            if self.custom.iter().any(|(m, _)| m == name) {
                return Err(Error::RouteConflict(format!(
                    "duplicate handler for method {name}"
                )));
            }
            self.custom.push((name.to_owned(), handler));
        }
        self.has_any = true;
        Ok(())
    }

    #[inline]
    fn get_ref(&self, method: &Method) -> Option<&Arc<dyn Handler>> {
        if let Some(idx) = method.standard_index() {
            if let Some(h) = &self.standard[idx] {
                return Some(h);
            }
            // RFC 9110 §9.3.2: HEAD automatically falls back to GET if no explicit HEAD exists.
            if *method == Method::Head {
                if let Some(get_idx) = Method::Get.standard_index() {
                    return self.standard[get_idx].as_ref();
                }
            }
            None
        } else {
            let name = method.as_str();
            self.custom.iter().find(|(m, _)| m == name).map(|(_, h)| h)
        }
    }

    fn is_empty(&self) -> bool {
        !self.has_any
    }

    fn allow_header(&self) -> String {
        let mut methods: Vec<&str> = Vec::with_capacity(8);
        let order = [
            Method::Get,
            Method::Head,
            Method::Post,
            Method::Put,
            Method::Delete,
            Method::Patch,
            Method::Options,
            Method::Trace,
            Method::Connect,
        ];
        let has_get = self.standard[Method::Get.standard_index().unwrap()].is_some();
        for m in &order {
            let idx = m.standard_index().unwrap();
            if self.standard[idx].is_some()
                || (*m == Method::Head && has_get)
                || *m == Method::Options
            {
                methods.push(m.as_str());
            }
        }
        for (name, _) in &self.custom {
            methods.push(name.as_str());
        }
        methods.join(", ")
    }
}

#[derive(Default)]
struct Node {
    prefix: String,
    static_children: Vec<Node>,
    param_child: Option<Box<ParamNode>>,
    wildcard_child: Option<Box<WildcardNode>>,
    handlers: MethodTable,
}

struct ParamNode {
    name: String,
    node: Node,
}

struct WildcardNode {
    name: String,
    handlers: MethodTable,
}

pub enum RadixLookup {
    Matched {
        handler: Arc<dyn Handler>,
        params: PathParams,
    },
    MethodNotAllowed {
        allow: String,
        #[allow(dead_code)]
        params: PathParams,
    },
    NotFound,
}

/// Zero-atomic borrowed lookup result avoiding cross-core `Arc` refcount bouncing on hot routes.
pub enum RadixLookupRef<'a> {
    Matched {
        handler: &'a Arc<dyn Handler>,
        params: PathParams,
    },
    MethodNotAllowed {
        allow: String,
        #[allow(dead_code)]
        params: PathParams,
    },
    NotFound,
}

#[derive(Default)]
pub struct RadixTree {
    root: Node,
}

impl RadixTree {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(
        &mut self,
        pattern: &str,
        method: Method,
        handler: Arc<dyn Handler>,
    ) -> Result<()> {
        if !pattern.starts_with('/') {
            return Err(Error::RouteConflict(format!(
                "route pattern must start with '/': {pattern}"
            )));
        }
        let tokens = tokenize_pattern(pattern)?;
        insert_tokens(&mut self.root, &tokens, method, handler)
    }

    #[inline]
    pub fn lookup_ref(&self, method: &Method, path: &str) -> RadixLookupRef<'_> {
        let mut params = PathParams::new();
        match match_node(&self.root, path, &mut params) {
            Some(table) => match table.get_ref(method) {
                Some(handler) => RadixLookupRef::Matched { handler, params },
                None => RadixLookupRef::MethodNotAllowed {
                    allow: table.allow_header(),
                    params,
                },
            },
            None => RadixLookupRef::NotFound,
        }
    }

    pub fn lookup(&self, method: &Method, path: &str) -> RadixLookup {
        match self.lookup_ref(method, path) {
            RadixLookupRef::Matched { handler, params } => RadixLookup::Matched {
                handler: Arc::clone(handler),
                params,
            },
            RadixLookupRef::MethodNotAllowed { allow, params } => {
                RadixLookup::MethodNotAllowed { allow, params }
            }
            RadixLookupRef::NotFound => RadixLookup::NotFound,
        }
    }

    /// Collects all distinct methods registered anywhere in the tree (for `OPTIONS *`).
    pub fn all_methods_allow_header(&self) -> String {
        let mut mask = 0u16;
        let mut custom = Vec::new();
        collect_methods(&self.root, &mut mask, &mut custom);
        if (mask & Method::Get.bit().unwrap()) != 0 {
            mask |= Method::Head.bit().unwrap();
        }
        mask |= Method::Options.bit().unwrap();
        let order = [
            Method::Get,
            Method::Head,
            Method::Post,
            Method::Put,
            Method::Delete,
            Method::Patch,
            Method::Options,
            Method::Trace,
            Method::Connect,
        ];
        let mut out: Vec<&str> = Vec::new();
        for m in &order {
            if (mask & m.bit().unwrap()) != 0 {
                out.push(m.as_str());
            }
        }
        for c in &custom {
            out.push(c.as_str());
        }
        out.join(", ")
    }
}

#[derive(Debug)]
enum Token<'a> {
    Static(&'a str),
    Param(&'a str),
    Wildcard(&'a str),
}

fn tokenize_pattern(pattern: &str) -> Result<Vec<Token<'_>>> {
    let mut tokens = Vec::new();
    let bytes = pattern.as_bytes();
    let mut i = 0;
    let mut static_start = 0;

    while i < bytes.len() {
        if bytes[i] == b':' || bytes[i] == b'*' {
            if i > static_start {
                tokens.push(Token::Static(&pattern[static_start..i]));
            }
            let is_wild = bytes[i] == b'*';
            let name_start = i + 1;
            let mut end = name_start;
            while end < bytes.len() && bytes[end] != b'/' {
                end += 1;
            }
            let name = &pattern[name_start..end];
            if name.is_empty() {
                return Err(Error::RouteConflict(format!(
                    "empty parameter name in pattern: {pattern}"
                )));
            }
            if is_wild {
                if end != bytes.len() {
                    return Err(Error::RouteConflict(format!(
                        "wildcard '*{name}' must be the final segment in pattern: {pattern}"
                    )));
                }
                tokens.push(Token::Wildcard(name));
                return Ok(tokens);
            } else {
                tokens.push(Token::Param(name));
                i = end;
                static_start = i;
            }
        } else {
            i += 1;
        }
    }

    if static_start < bytes.len() {
        tokens.push(Token::Static(&pattern[static_start..]));
    }
    Ok(tokens)
}

fn insert_tokens(
    node: &mut Node,
    tokens: &[Token<'_>],
    method: Method,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    let Some((first, rest)) = tokens.split_first() else {
        return node.handlers.insert(method, handler);
    };

    match *first {
        Token::Static(literal) => insert_static(node, literal, rest, method, handler),
        Token::Param(name) => {
            let param_node = match &mut node.param_child {
                Some(existing) => {
                    if existing.name != name {
                        return Err(Error::RouteConflict(format!(
                            "conflicting param names ':{existing_name}' and ':{name}' at same path level",
                            existing_name = existing.name
                        )));
                    }
                    existing
                }
                None => {
                    node.param_child = Some(Box::new(ParamNode {
                        name: name.to_owned(),
                        node: Node::default(),
                    }));
                    node.param_child.as_mut().unwrap()
                }
            };
            insert_tokens(&mut param_node.node, rest, method, handler)
        }
        Token::Wildcard(name) => {
            let wild = match &mut node.wildcard_child {
                Some(existing) => {
                    if existing.name != name {
                        return Err(Error::RouteConflict(format!(
                            "conflicting wildcard names '*{existing_name}' and '*{name}'",
                            existing_name = existing.name
                        )));
                    }
                    existing
                }
                None => {
                    node.wildcard_child = Some(Box::new(WildcardNode {
                        name: name.to_owned(),
                        handlers: MethodTable::default(),
                    }));
                    node.wildcard_child.as_mut().unwrap()
                }
            };
            wild.handlers.insert(method, handler)
        }
    }
}

fn insert_static(
    node: &mut Node,
    literal: &str,
    rest: &[Token<'_>],
    method: Method,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    if literal.is_empty() {
        return insert_tokens(node, rest, method, handler);
    }

    let first_byte = literal.as_bytes()[0];
    if let Some(pos) = node
        .static_children
        .iter()
        .position(|c| c.prefix.as_bytes().first() == Some(&first_byte))
    {
        let child = &mut node.static_children[pos];
        let lcp = longest_common_prefix(&child.prefix, literal);
        if lcp < child.prefix.len() {
            // Split existing edge at `lcp`.
            let suffix = child.prefix[lcp..].to_owned();
            let old_child = std::mem::take(child);
            child.prefix = old_child.prefix[..lcp].to_owned();
            let mut moved = old_child;
            moved.prefix = suffix;
            child.static_children.push(moved);
        }
        if lcp == literal.len() {
            insert_tokens(child, rest, method, handler)
        } else {
            insert_static(child, &literal[lcp..], rest, method, handler)
        }
    } else {
        let mut child = Node {
            prefix: literal.to_owned(),
            ..Node::default()
        };
        insert_tokens(&mut child, rest, method, handler)?;
        node.static_children.push(child);
        Ok(())
    }
}

fn match_node<'a>(node: &'a Node, path: &str, params: &mut PathParams) -> Option<&'a MethodTable> {
    if path.is_empty() {
        if !node.handlers.is_empty() {
            return Some(&node.handlers);
        }
        if let Some(wild) = &node.wildcard_child {
            if !wild.handlers.is_empty() {
                params.push(wild.name.clone(), "");
                return Some(&wild.handlers);
            }
        }
        return None;
    }

    // 1. Static edge (highest priority).
    let first = path.as_bytes()[0];
    for child in &node.static_children {
        if child.prefix.as_bytes()[0] == first && path.starts_with(&child.prefix) {
            let saved = params_len(params);
            if let Some(found) = match_node(child, &path[child.prefix.len()..], params) {
                return Some(found);
            }
            truncate_params(params, saved);
            break;
        }
    }

    // 2. Named parameter `:name` matches up to the next '/' (must be non-empty).
    if let Some(param) = &node.param_child {
        let seg_end = path.find('/').unwrap_or(path.len());
        if seg_end > 0 {
            let saved = params_len(params);
            params.push(param.name.clone(), &path[..seg_end]);
            if let Some(found) = match_node(&param.node, &path[seg_end..], params) {
                return Some(found);
            }
            truncate_params(params, saved);
        }
    }

    // 3. Catch-all wildcard `*name`.
    if let Some(wild) = &node.wildcard_child {
        if !wild.handlers.is_empty() {
            params.push(wild.name.clone(), path);
            return Some(&wild.handlers);
        }
    }

    None
}

fn longest_common_prefix(a: &str, b: &str) -> usize {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut i = 0;
    let max = ab.len().min(bb.len());
    while i < max && ab[i] == bb[i] {
        i += 1;
    }
    // Ensure we never split inside a multi-byte UTF-8 codepoint.
    while i > 0 && !a.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn params_len(params: &PathParams) -> usize {
    params.len()
}

fn truncate_params(params: &mut PathParams, len: usize) {
    params.truncate(len);
}

fn collect_methods(node: &Node, mask: &mut u16, custom: &mut Vec<String>) {
    let order = [
        Method::Get,
        Method::Head,
        Method::Post,
        Method::Put,
        Method::Delete,
        Method::Patch,
        Method::Options,
        Method::Trace,
        Method::Connect,
    ];
    for m in &order {
        if node.handlers.standard[m.standard_index().unwrap()].is_some() {
            *mask |= m.bit().unwrap();
        }
    }
    for (name, _) in &node.handlers.custom {
        if !custom.iter().any(|c| c == name) {
            custom.push(name.clone());
        }
    }
    for child in &node.static_children {
        collect_methods(child, mask, custom);
    }
    if let Some(p) = &node.param_child {
        collect_methods(&p.node, mask, custom);
    }
    if let Some(w) = &node.wildcard_child {
        for m in &order {
            if w.handlers.standard[m.standard_index().unwrap()].is_some() {
                *mask |= m.bit().unwrap();
            }
        }
        for (name, _) in &w.handlers.custom {
            if !custom.iter().any(|c| c == name) {
                custom.push(name.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{Request, Response};

    fn h(tag: &'static str) -> Arc<dyn Handler> {
        Arc::new(move |_req: Request| Response::ok().text(tag))
    }

    #[test]
    fn static_beats_param_and_param_beats_wildcard() {
        let mut tree = RadixTree::new();
        tree.insert("/files/*rest", Method::Get, h("wild")).unwrap();
        tree.insert("/files/:name", Method::Get, h("param"))
            .unwrap();
        tree.insert("/files/latest", Method::Get, h("static"))
            .unwrap();

        match tree.lookup(&Method::Get, "/files/latest") {
            RadixLookup::Matched { params, .. } => assert!(params.is_empty()),
            _ => panic!("expected static match"),
        }
        match tree.lookup(&Method::Get, "/files/report%201.pdf") {
            RadixLookup::Matched { params, .. } => {
                assert_eq!(params.get("name"), Some("report 1.pdf"));
                assert_eq!(params.get_raw("name"), Some("report%201.pdf"));
            }
            _ => panic!("expected param match"),
        }
        match tree.lookup(&Method::Get, "/files/a/b/c") {
            RadixLookup::Matched { params, .. } => {
                assert_eq!(params.get("rest"), Some("a/b/c"));
            }
            _ => panic!("expected wildcard match"),
        }
    }

    #[test]
    fn head_falls_back_to_get_and_405_sets_allow() {
        let mut tree = RadixTree::new();
        tree.insert("/items", Method::Get, h("list")).unwrap();
        tree.insert("/items", Method::Post, h("create")).unwrap();

        assert!(matches!(
            tree.lookup(&Method::Head, "/items"),
            RadixLookup::Matched { .. }
        ));
        match tree.lookup(&Method::Delete, "/items") {
            RadixLookup::MethodNotAllowed { allow, .. } => {
                assert!(allow.contains("GET"));
                assert!(allow.contains("HEAD"));
                assert!(allow.contains("POST"));
                assert!(allow.contains("OPTIONS"));
            }
            _ => panic!("expected 405"),
        }
    }

    #[test]
    fn rejects_invalid_and_conflicting_route_patterns() {
        let mut tree = RadixTree::new();
        assert!(tree
            .insert("no-leading-slash", Method::Get, h("x"))
            .is_err());
        assert!(tree.insert("/a/*mid/b", Method::Get, h("x")).is_err());
        tree.insert("/users/:id", Method::Get, h("a")).unwrap();
        assert!(tree.insert("/users/:id", Method::Get, h("b")).is_err());
        assert!(tree.insert("/users/:uid", Method::Post, h("c")).is_err());
    }

    #[test]
    fn extracts_multiple_nested_params() {
        let mut tree = RadixTree::new();
        tree.insert("/orgs/:org/repos/:repo", Method::Get, h("r"))
            .unwrap();
        match tree.lookup(&Method::Get, "/orgs/rust%20lang/repos/ferro+http") {
            RadixLookup::Matched { params, .. } => {
                assert_eq!(params.get("org"), Some("rust lang"));
                assert_eq!(params.get("repo"), Some("ferro+http"));
            }
            _ => panic!("expected multi-param match"),
        }
    }

    #[test]
    fn backtracking_does_not_double_decode_or_corrupt_param_raw() {
        let mut tree = RadixTree::new();
        tree.insert("/:a/:b/end", Method::Get, h("deep")).unwrap();
        tree.insert("/:a/*rest", Method::Get, h("wild")).unwrap();
        match tree.lookup(&Method::Get, "/foo%2520bar/baz/miss") {
            RadixLookup::Matched { params, .. } => {
                assert_eq!(params.get("a"), Some("foo%20bar"));
                assert_eq!(params.get_raw("a"), Some("foo%2520bar"));
                assert_eq!(params.get("rest"), Some("baz/miss"));
            }
            _ => panic!("expected wildcard match after backtrack"),
        }
    }
}
