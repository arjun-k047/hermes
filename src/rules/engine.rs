//! An evaluator for the Realtime Database rules language, as far as
//! `firebase/database.rules.json` uses it. Anything it does not know is a
//! panic when the rules are loaded, never a silent refusal.
//!
//! `.validate` rules are evaluated from the root down to the written location
//! and everywhere below it, where there is data. The documented way to refuse
//! unknown children, `"$other": { ".validate": false }`, depends on that.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};

use serde_json::Value;

/// Points where the documentation allows two readings of what Firebase does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reading {
    /// `$` in a pattern also matches before a line break at the very end.
    pub end_before_newline: bool,
    /// `length` counts characters rather than UTF-16 units.
    pub length_in_characters: bool,
}

impl Reading {
    /// Every combination.
    pub fn all() -> Vec<Reading> {
        (0..4)
            .map(|bits| Reading {
                end_before_newline: bits & 1 != 0,
                length_in_characters: bits & 2 != 0,
            })
            .collect()
    }
}

/// A database location: a value or children, and a priority.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Node {
    pub value: Option<Value>,
    pub children: BTreeMap<String, Node>,
    pub priority: Option<Value>,
}

impl Node {
    /// Reads JSON as the REST API does, with `.value`, `.priority` and the
    /// server timestamp. `None` is an empty location.
    fn from_json(json: &Value, now: u64) -> Option<Node> {
        let mut node = Node::default();
        match json {
            Value::Null => return None,
            Value::Object(map) if map.get(".sv") == Some(&Value::from("timestamp")) => node.value = Some(now.into()),
            Value::Object(map) if map.contains_key(".value") => {
                node = Node::from_json(&map[".value"], now)?;
                node.priority = map.get(".priority").cloned();
            }
            Value::Object(map) => {
                node.priority = map.get(".priority").cloned();
                let children = map.iter().filter(|(key, _)| *key != ".priority");
                node.children =
                    children.filter_map(|(key, child)| Some((key.clone(), Node::from_json(child, now)?))).collect();
            }
            Value::Array(list) => {
                let children = list.iter().enumerate();
                node.children =
                    children.filter_map(|(at, child)| Some((at.to_string(), Node::from_json(child, now)?))).collect();
            }
            scalar => node.value = Some(scalar.clone()),
        }
        (node.value.is_some() || !node.children.is_empty()).then_some(node)
    }

    /// The JSON the REST API answers with; children numbered from 0 are a list.
    pub fn to_json(&self) -> Value {
        if let Some(value) = &self.value {
            return value.clone();
        }
        let count = self.children.len();
        if count > 0 && (0..count).all(|at| self.children.contains_key(&at.to_string())) {
            return (0..count).map(|at| self.children[&at.to_string()].to_json()).collect();
        }
        Value::Object(self.children.iter().map(|(key, child)| (key.clone(), child.to_json())).collect())
    }

    fn at(&self, path: &[String]) -> Option<&Node> {
        path.iter().try_fold(self, |node, key| node.children.get(key))
    }

    fn set(&mut self, path: &[String], node: Option<Node>) {
        let Some((key, rest)) = path.split_first() else {
            *self = node.unwrap_or_default();
            return;
        };
        if node.is_some() {
            self.value = None;
        } else if !self.children.contains_key(key) {
            return;
        }
        let child = self.children.entry(key.clone()).or_default();
        child.set(rest, node);
        if child.value.is_none() && child.children.is_empty() {
            self.children.remove(key);
        }
    }
}

/// The whole database.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Database(Node);

impl Database {
    pub fn from_json(json: &Value, now: u64) -> Self {
        Self(Node::from_json(json, now).unwrap_or_default())
    }

    pub fn at(&self, path: &str) -> Option<&Node> {
        self.0.at(&split(path))
    }
}

fn split(path: &str) -> Vec<String> {
    path.split('/').filter(|part| !part.is_empty()).map(str::to_owned).collect()
}

/// Whether Firebase stores a key at all, whatever the rules say.
fn is_key(key: &str) -> bool {
    key.len() <= 768 && !key.chars().any(|c| c.is_control() || matches!(c, '.' | '$' | '#' | '[' | ']' | '/'))
}

fn keys_are_valid(json: &Value) -> bool {
    match json {
        Value::Object(map) => map.iter().all(|(key, child)| {
            (matches!(key.as_str(), ".value" | ".priority" | ".sv") || is_key(key)) && keys_are_valid(child)
        }),
        Value::Array(list) => list.iter().all(keys_are_valid),
        _ => true,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Null,
    Bool(bool),
    Number(f64),
    Text(String),
    List(Vec<Expr>),
    Pattern(String),
    Name(String),
    Not(Box<Expr>),
    Binary(String, Box<Expr>, Box<Expr>),
    Member(Box<Expr>, String),
    Call(Box<Expr>, String, Vec<Expr>),
}

const NAMES: [&str; 5] = ["auth", "now", "root", "data", "newData"];
const METHODS: [&str; 14] = [
    "val", "child", "parent", "exists", "hasChild", "hasChildren", "isString", "isNumber", "isBoolean", "getPriority",
    "contains", "replace", "toLowerCase", "matches",
];

struct Parser<'t> {
    text: &'t str,
    at: usize,
}

impl<'t> Parser<'t> {
    fn rest(&self) -> &'t str {
        &self.text[self.at..]
    }

    fn fail(&self, what: &str) -> ! {
        panic!("{what} at {:?} in {}", self.rest(), self.text)
    }

    fn take(&mut self, token: &str) -> bool {
        self.at += self.rest().len() - self.rest().trim_start().len();
        let found = self.rest().starts_with(token);
        if found {
            self.at += token.len();
        }
        found
    }

    fn expect(&mut self, token: &str) {
        if !self.take(token) {
            self.fail(&format!("expected {token}"));
        }
    }

    fn binary(&mut self, level: usize) -> Expr {
        const LEVELS: [&[&str]; 4] = [&["||"], &["&&"], &["===", "!==", "==", "!="], &["<=", ">=", "<", ">"]];
        let Some(operators) = LEVELS.get(level) else { return self.unary() };
        let mut left = self.binary(level + 1);
        while let Some(operator) = operators.iter().find(|operator| self.take(operator)) {
            let right = self.binary(level + 1);
            left = Expr::Binary(operator.to_string(), Box::new(left), Box::new(right));
        }
        left
    }

    fn unary(&mut self) -> Expr {
        if self.take("!") {
            return Expr::Not(Box::new(self.unary()));
        }
        let mut expr = self.primary();
        while self.take(".") {
            let name = self.word();
            if self.take("(") {
                assert!(METHODS.contains(&name.as_str()), "unknown function {name} in {}", self.text);
                expr = Expr::Call(Box::new(expr), name, self.list(")"));
            } else {
                expr = Expr::Member(Box::new(expr), name);
            }
        }
        expr
    }

    fn list(&mut self, end: &str) -> Vec<Expr> {
        let mut items = Vec::new();
        while !self.take(end) {
            if !items.is_empty() {
                self.expect(",");
            }
            items.push(self.binary(0));
        }
        items
    }

    fn word(&mut self) -> String {
        self.take("");
        let rest = self.rest();
        let length = rest.find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '$')).unwrap_or(rest.len());
        if length == 0 {
            self.fail("expected a name");
        }
        self.at += length;
        rest[..length].to_owned()
    }

    fn until(&mut self, end: char) -> String {
        let rest = self.rest();
        let length = rest.find(end).unwrap_or_else(|| self.fail("unfinished text"));
        let text = rest[..length].to_owned();
        assert!(!text.ends_with('\\'), "escaped {end} is not supported");
        self.at += length + 1;
        text
    }

    fn primary(&mut self) -> Expr {
        if self.take("(") {
            let expr = self.binary(0);
            self.expect(")");
            return expr;
        }
        if self.take("[") {
            return Expr::List(self.list("]"));
        }
        if self.take("'") {
            let text = self.until('\'');
            assert!(!text.contains('\\'), "escapes in texts are not supported");
            return Expr::Text(text);
        }
        if self.take("/") {
            let pattern = self.until('/');
            regex_lite::Regex::new(&pattern).unwrap();
            return Expr::Pattern(pattern);
        }
        let word = self.word();
        match word.as_str() {
            "null" => Expr::Null,
            "true" => Expr::Bool(true),
            "false" => Expr::Bool(false),
            number if number.starts_with(|c: char| c.is_ascii_digit()) => Expr::Number(number.parse().unwrap()),
            name if name.starts_with('$') || NAMES.contains(&name) => Expr::Name(word),
            _ => self.fail(&format!("unknown name {word}")),
        }
    }
}

impl Expr {
    fn parse(text: &str) -> Expr {
        let mut parser = Parser { text, at: 0 };
        let expr = parser.binary(0);
        parser.take("");
        if !parser.rest().is_empty() {
            parser.fail("unexpected text");
        }
        expr
    }

    fn parts(&self) -> Vec<&Expr> {
        match self {
            Expr::Not(a) | Expr::Member(a, _) => vec![a],
            Expr::Binary(_, a, b) => vec![a, b],
            Expr::Call(a, _, list) => std::iter::once(&**a).chain(list).collect(),
            Expr::List(list) => list.iter().collect(),
            _ => Vec::new(),
        }
    }

    fn part_mut(&mut self, at: usize) -> &mut Expr {
        match self {
            Expr::Not(a) | Expr::Member(a, _) => a,
            Expr::Binary(_, a, b) => [a, b].into_iter().nth(at).unwrap(),
            Expr::Call(a, _, list) => std::iter::once(&mut **a).chain(list).nth(at).unwrap(),
            Expr::List(list) => &mut list[at],
            _ => unreachable!("has no parts"),
        }
    }

    fn visit(&self, look: &mut dyn FnMut(&Expr)) {
        look(self);
        self.parts().into_iter().for_each(|part| part.visit(look));
    }

    /// Conditions that only spare the next one an error, which would refuse
    /// as well. Leaving one out changes nothing a test could see.
    fn is_guard(&self) -> bool {
        match self {
            Expr::Call(_, name, _) => matches!(name.as_str(), "isString" | "isNumber"),
            Expr::Binary(_, left, _) => **left == Expr::Name("auth".into()),
            _ => false,
        }
    }

    /// Copies of the expression, each with one thing changed.
    fn mutants(&self) -> Vec<(String, Expr)> {
        let mut found = Vec::new();
        match self {
            Expr::Binary(operator, a, b) if matches!(operator.as_str(), "&&" | "||") => {
                for (kept, dropped) in [(a, b), (b, a)] {
                    if !dropped.is_guard() {
                        found.push((format!("without {dropped:?}"), (**kept).clone()));
                    }
                }
            }
            Expr::Not(a) => found.push((format!("not negated {a:?}"), (**a).clone())),
            Expr::Number(number) => {
                found.push((format!("{number} + 1"), Expr::Number(number + 1.0)));
                found.push((format!("{number} - 1"), Expr::Number(number - 1.0)));
            }
            Expr::Bool(value) => found.push((format!("{value} flipped"), Expr::Bool(!value))),
            Expr::Pattern(pattern) => {
                for changed in [pattern.strip_prefix('^'), pattern.strip_suffix('$')].into_iter().flatten() {
                    found.push((format!("{pattern} as {changed}"), Expr::Pattern(changed.to_owned())));
                }
            }
            Expr::List(list) => {
                for at in 0..list.len() {
                    let mut fewer = list.clone();
                    let dropped = fewer.remove(at);
                    found.push((format!("without {dropped:?}"), Expr::List(fewer)));
                }
            }
            _ => {}
        }
        for (at, part) in self.parts().into_iter().enumerate() {
            for (what, changed) in part.mutants() {
                let mut copy = self.clone();
                *copy.part_mut(at) = changed;
                found.push((what, copy));
            }
        }
        found
    }
}

/// Whether `pattern` is found in `text`. Compiled patterns are kept, because
/// the tests ask the same few very often.
fn is_match(pattern: String, text: &str) -> bool {
    thread_local!(static COMPILED: RefCell<HashMap<String, regex_lite::Regex>> = RefCell::default());
    COMPILED.with_borrow_mut(|compiled| {
        compiled.entry(pattern).or_insert_with_key(|pattern| regex_lite::Regex::new(pattern).unwrap()).is_match(text)
    })
}

/// What an expression evaluates to.
#[derive(Debug, Clone, PartialEq)]
enum Outcome {
    Plain(Value),
    List(Vec<Value>),
    Pattern(String),
    /// A location, in the new data or the old.
    Place { new: bool, path: Vec<String> },
}

/// An expression that cannot be evaluated; the rule then refuses.
struct Failed;

/// What a rule is evaluated against.
struct Scope<'s> {
    auth: &'s Value,
    now: u64,
    old: &'s Node,
    new: &'s Node,
    path: &'s [String],
    captures: Vec<(String, String)>,
    reading: Reading,
}

impl Scope<'_> {
    fn holds(&self, expr: &Expr) -> bool {
        matches!(self.truth(expr), Ok(true))
    }

    fn truth(&self, expr: &Expr) -> Result<bool, Failed> {
        match self.eval(expr)? {
            Outcome::Plain(Value::Bool(value)) => Ok(value),
            _ => Err(Failed),
        }
    }

    fn eval(&self, expr: &Expr) -> Result<Outcome, Failed> {
        let plain = |value: Value| Ok(Outcome::Plain(value));
        match expr {
            Expr::Null => plain(Value::Null),
            Expr::Bool(value) => plain((*value).into()),
            Expr::Number(value) => plain((*value).into()),
            Expr::Text(text) => plain(text.as_str().into()),
            Expr::Pattern(pattern) => Ok(Outcome::Pattern(pattern.clone())),
            Expr::List(list) => {
                let values = list.iter().map(|item| match self.eval(item)? {
                    Outcome::Plain(value) => Ok(value),
                    _ => Err(Failed),
                });
                Ok(Outcome::List(values.collect::<Result<_, _>>()?))
            }
            Expr::Name(name) => match name.as_str() {
                "auth" => plain(self.auth.clone()),
                "now" => plain((self.now as f64).into()),
                "root" => Ok(Outcome::Place { new: false, path: Vec::new() }),
                "data" => Ok(Outcome::Place { new: false, path: self.path.to_vec() }),
                "newData" => Ok(Outcome::Place { new: true, path: self.path.to_vec() }),
                capture => {
                    let found = self.captures.iter().find(|(name, _)| name == capture);
                    plain(found.unwrap_or_else(|| panic!("{capture} is not in scope")).1.as_str().into())
                }
            },
            Expr::Not(a) => plain((!self.truth(a)?).into()),
            Expr::Binary(operator, a, b) => plain(self.binary(operator, a, b)?.into()),
            Expr::Member(of, name) => match self.eval(of)? {
                Outcome::Plain(Value::Object(map)) => plain(map.get(name).cloned().unwrap_or(Value::Null)),
                Outcome::Plain(Value::String(text)) if name == "length" => {
                    let characters = self.reading.length_in_characters;
                    plain((if characters { text.chars().count() } else { text.encode_utf16().count() } as f64).into())
                }
                _ => Err(Failed),
            },
            Expr::Call(of, name, arguments) => {
                let arguments = arguments.iter().map(|argument| self.eval(argument)).collect::<Result<Vec<_>, _>>()?;
                match self.eval(of)? {
                    Outcome::Place { new, path } => self.ask_place(new, path, name, &arguments),
                    Outcome::Plain(Value::String(text)) => self.ask_text(&text, name, &arguments),
                    _ => Err(Failed),
                }
            }
        }
    }

    fn binary(&self, operator: &str, a: &Expr, b: &Expr) -> Result<bool, Failed> {
        match operator {
            "&&" => return Ok(self.truth(a)? && self.truth(b)?),
            "||" => return Ok(self.truth(a)? || self.truth(b)?),
            _ => {}
        }
        let (Outcome::Plain(a), Outcome::Plain(b)) = (self.eval(a)?, self.eval(b)?) else { return Err(Failed) };
        let numbers = a.as_f64().zip(b.as_f64());
        let same = numbers.map_or(a == b, |(a, b)| a == b);
        match operator {
            "===" | "==" => return Ok(same),
            "!==" | "!=" => return Ok(!same),
            _ => {}
        }
        let (a, b) = numbers.ok_or(Failed)?;
        Ok(match operator {
            "<=" => a <= b,
            ">=" => a >= b,
            "<" => a < b,
            _ => a > b,
        })
    }

    fn ask_place(&self, new: bool, mut path: Vec<String>, name: &str, arguments: &[Outcome]) -> Result<Outcome, Failed> {
        let node = (if new { self.new } else { self.old }).at(&path);
        let value = node.and_then(|node| node.value.as_ref());
        let has = |path: &str| node.is_some_and(|node| node.at(&split(path)).is_some());
        let answer = match (name, arguments) {
            ("child", [Outcome::Plain(Value::String(below))]) => {
                path.extend(split(below));
                return Ok(Outcome::Place { new, path });
            }
            ("parent", []) => {
                path.pop().ok_or(Failed)?;
                return Ok(Outcome::Place { new, path });
            }
            // For a location with children this is an object, equal to nothing used here.
            ("val", []) => node.map_or(Value::Null, Node::to_json),
            ("exists", []) => node.is_some_and(|node| node.value.is_some() || !node.children.is_empty()).into(),
            ("hasChild", [Outcome::Plain(Value::String(below))]) => has(below).into(),
            ("hasChildren", []) => node.is_some_and(|node| !node.children.is_empty()).into(),
            ("hasChildren", [Outcome::List(keys)]) if !keys.is_empty() => {
                keys.iter().all(|key| key.as_str().is_some_and(has)).into()
            }
            ("isString", []) => value.is_some_and(Value::is_string).into(),
            ("isNumber", []) => value.is_some_and(Value::is_number).into(),
            ("isBoolean", []) => value.is_some_and(Value::is_boolean).into(),
            ("getPriority", []) => node.and_then(|node| node.priority.clone()).unwrap_or(Value::Null),
            _ => return Err(Failed),
        };
        Ok(Outcome::Plain(answer))
    }

    fn ask_text(&self, text: &str, name: &str, arguments: &[Outcome]) -> Result<Outcome, Failed> {
        let answer = match (name, arguments) {
            ("contains", [Outcome::Plain(Value::String(part))]) => text.contains(part.as_str()).into(),
            ("toLowerCase", []) => text.to_lowercase().into(),
            ("replace", [Outcome::Plain(Value::String(from)), Outcome::Plain(Value::String(to))]) => {
                text.replace(from.as_str(), to).into()
            }
            ("matches", [Outcome::Pattern(pattern)]) => {
                let pattern = match pattern.strip_suffix('$') {
                    Some(start) if self.reading.end_before_newline => format!("{start}\\n?$"),
                    _ => pattern.clone(),
                };
                is_match(pattern, text).into()
            }
            _ => return Err(Failed),
        };
        Ok(Outcome::Plain(answer))
    }
}

/// The rules of one location and those below it.
#[derive(Debug, Clone, Default)]
pub struct Rules {
    read: Option<Expr>,
    write: Option<Expr>,
    validate: Option<Expr>,
    below: BTreeMap<String, Rules>,
}

impl Rules {
    /// Loads a rules file. Panics on anything this evaluator does not know.
    pub fn parse(file: &str) -> Rules {
        Rules::from_json(&serde_json::from_str::<Value>(file).unwrap()["rules"])
    }

    fn from_json(json: &Value) -> Rules {
        let mut rules = Rules::default();
        for (key, value) in json.as_object().expect("rules are an object") {
            let expr = || match value {
                Value::Bool(value) => Some(Expr::Bool(*value)),
                value => Some(Expr::parse(value.as_str().expect("a rule is a text or a boolean"))),
            };
            match key.as_str() {
                ".read" => rules.read = expr(),
                ".write" => rules.write = expr(),
                ".validate" => rules.validate = expr(),
                key if key.starts_with('.') => panic!("unknown rule {key}"),
                key => {
                    rules.below.insert(key.to_owned(), Rules::from_json(value));
                }
            }
        }
        assert!(rules.below.keys().filter(|key| key.starts_with('$')).count() <= 1, "two captures in one place");
        rules
    }

    fn rule_mut(&mut self, at: usize) -> &mut Option<Expr> {
        [&mut self.read, &mut self.write, &mut self.validate].into_iter().nth(at).unwrap()
    }

    /// Calls `look` with every part of every rule and where it stands.
    pub fn visit(&self, look: &mut dyn FnMut(&str, &Expr)) {
        self.visit_from("", look);
    }

    fn visit_from(&self, place: &str, look: &mut dyn FnMut(&str, &Expr)) {
        for (name, rule) in [(".read", &self.read), (".write", &self.write), (".validate", &self.validate)] {
            if let Some(rule) = rule {
                rule.visit(&mut |expr| look(&format!("{place}/{name}"), expr));
            }
        }
        for (key, rules) in &self.below {
            rules.visit_from(&format!("{place}/{key}"), look);
        }
    }

    /// Copies of the rules, each with one part of one rule changed or one
    /// `.validate` rule missing, and what was changed.
    pub fn mutants(&self) -> Vec<(String, Rules)> {
        let mut found = Vec::new();
        for (at, name) in [".read", ".write", ".validate"].into_iter().enumerate() {
            let mut copy = self.clone();
            let Some(expr) = copy.rule_mut(at).take() else { continue };
            if name == ".validate" {
                found.push((format!("/{name} missing"), copy));
            }
            for (what, changed) in expr.mutants() {
                let mut copy = self.clone();
                *copy.rule_mut(at) = Some(changed);
                found.push((format!("/{name}: {what}"), copy));
            }
        }
        for (key, rules) in &self.below {
            for (what, changed) in rules.mutants() {
                let mut copy = self.clone();
                copy.below.insert(key.clone(), changed);
                found.push((format!("/{key}{what}"), copy));
            }
        }
        found
    }

    /// The rules of the child `key`, and the captures in scope there.
    fn step(&self, key: &str, captures: &[(String, String)]) -> Option<(&Rules, Vec<(String, String)>)> {
        let mut captures = captures.to_vec();
        if let Some(rules) = self.below.get(key) {
            return Some((rules, captures));
        }
        let (name, rules) = self.below.iter().find(|(name, _)| name.starts_with('$'))?;
        captures.push((name.clone(), key.to_owned()));
        Some((rules, captures))
    }

    /// The rules from the root down to `path`, each with its captures.
    /// Shorter than the path where the file says nothing about the rest.
    fn along(&self, path: &[String]) -> Vec<(&Rules, Vec<(String, String)>)> {
        let mut steps = vec![(self, Vec::new())];
        for key in path {
            let (rules, captures) = steps.last().unwrap();
            let Some(next) = rules.step(key, captures) else { break };
            steps.push(next);
        }
        steps
    }

    /// Whether `auth` may read `path`.
    pub fn can_read(&self, database: &Database, auth: &Value, now: u64, path: &str, reading: Reading) -> bool {
        let path = split(path);
        self.along(&path).into_iter().enumerate().any(|(depth, (rules, captures))| {
            let scope = Scope { auth, now, old: &database.0, new: &database.0, path: &path[..depth], captures, reading };
            rules.read.as_ref().is_some_and(|rule| scope.holds(rule))
        })
    }

    /// The database after `writes`, made together as by a multi-path update,
    /// or `None` if the rules refuse any of them.
    pub fn write(
        &self,
        database: &Database,
        auth: &Value,
        now: u64,
        writes: &[(String, Value)],
        reading: Reading,
    ) -> Option<Database> {
        let mut new = database.0.clone();
        for (path, json) in writes {
            let path = split(path);
            if !path.iter().all(|key| is_key(key)) || !keys_are_valid(json) {
                return None;
            }
            new.set(&path, Node::from_json(json, now));
        }
        let allowed = writes.iter().all(|(path, _)| {
            let path = split(path);
            let steps = self.along(&path);
            let holds_at = |depth: usize, rule: &Expr| {
                let captures = steps[depth].1.clone();
                Scope { auth, now, old: &database.0, new: &new, path: &path[..depth], captures, reading }.holds(rule)
            };
            let granted = (0..steps.len()).any(|depth| steps[depth].0.write.as_ref().is_some_and(|rule| holds_at(depth, rule)));
            let above = (0..steps.len().min(path.len())).all(|depth| {
                new.at(&path[..depth]).is_none()
                    || steps[depth].0.validate.as_ref().is_none_or(|rule| holds_at(depth, rule))
            });
            let below = steps.len() <= path.len() || {
                let (rules, captures) = steps.last().unwrap().clone();
                rules.valid_below(&Scope { auth, now, old: &database.0, new: &new, path: &path, captures, reading })
            };
            granted && above && below
        });
        allowed.then_some(Database(new))
    }

    /// Whether the new data at the scope's path and everywhere below meets `.validate`.
    fn valid_below(&self, scope: &Scope<'_>) -> bool {
        let Some(node) = scope.new.at(scope.path) else { return true };
        self.validate.as_ref().is_none_or(|rule| scope.holds(rule))
            && node.children.keys().all(|key| {
                let Some((rules, captures)) = self.step(key, &scope.captures) else { return true };
                let path = [scope.path, std::slice::from_ref(key)].concat();
                rules.valid_below(&Scope { captures, path: &path, ..*scope })
            })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn allows(rule: &str, old: Value, new: Value, reading: Reading) -> bool {
        let rules = Rules::from_json(&json!({ "a": { ".write": true, ".validate": rule } }));
        let auth = json!({ "uid": "u1", "token": { "email": "A.b.C@example.com" } });
        rules.write(&Database::from_json(&json!({ "a": old }), 5), &auth, 5, &[("a".into(), new)], reading).is_some()
    }

    /// Known answers, so a mistake here cannot pass as a property of the rules.
    #[test]
    fn expressions_have_their_documented_values() {
        for (rule, new, expected) in [
            ("true || false && false", json!(1), true),
            ("(true || false) && false", json!(1), false),
            ("!true === false", json!(1), true),
            ("newData.val() === now", json!({ ".sv": "timestamp" }), true),
            ("newData.val() === 5", json!("5"), false),
            ("newData.val() <= 5", json!("5"), false),
            ("newData.val().length <= 3", json!(123), false),
            ("newData.val().length === 3", json!("abc"), true),
            ("newData.val().missing === null", json!("abc"), false),
            ("!newData.val().matches(/x/)", json!(7), false),
            ("data.val() === 'old'", json!("new"), true),
            ("newData.parent().child('a').val() === 'new'", json!("new"), true),
            ("newData.parent().parent().exists()", json!("new"), false),
            ("root.child('a').val() === 'old'", json!("new"), true),
            ("newData.hasChildren(['x', 'y/z'])", json!({ "x": 1, "y": { "z": 1 } }), true),
            ("newData.hasChildren(['x', 'y'])", json!({ "x": 1, "y": null }), false),
            ("newData.hasChildren()", json!("text"), false),
            ("newData.hasChild('1')", json!(["a", "b"]), true),
            ("newData.isString()", json!({ ".value": "x", ".priority": 1 }), true),
            ("newData.isBoolean()", json!("true"), false),
            ("newData.getPriority() === null", json!({ ".value": "x", ".priority": 1 }), false),
            ("newData.getPriority() === null", json!({ "x": 1, ".priority": "p" }), false),
            ("auth.token.email.toLowerCase().replace('.', ',') === 'a,b,c@example,com'", json!(1), true),
            ("auth.token.phone === null", json!(1), true),
            ("auth.token.phone.length === 0 || true", json!(1), false),
            ("newData.val().matches(/b/)", json!("abc"), true),
            ("newData.val().matches(/^b/)", json!("abc"), false),
            ("newData.val().contains('b') && !newData.val().contains('x')", json!("abc"), true),
        ] {
            for reading in Reading::all() {
                assert_eq!(allows(rule, json!("old"), new.clone(), reading), expected, "{rule} for {new}");
            }
        }
    }

    #[test]
    fn readings_differ_only_where_they_say() {
        let strict = Reading::default();
        let newline = Reading { end_before_newline: true, ..strict };
        let characters = Reading { length_in_characters: true, ..strict };
        assert!(!allows("newData.val().matches(/^a$/)", json!(1), json!("a\n"), strict));
        assert!(allows("newData.val().matches(/^a$/)", json!(1), json!("a\n"), newline));
        assert!(!allows("newData.val().matches(/^a$/)", json!(1), json!("a\nb"), newline));
        assert!(allows("newData.val().length === 2", json!(1), json!("\u{1f600}"), strict));
        assert!(allows("newData.val().length === 1", json!(1), json!("\u{1f600}"), characters));
    }

    #[test]
    fn read_and_write_cascade_and_validate_does_not() {
        let rules = Rules::from_json(&json!({
            "open": { ".read": true, ".write": true, "$key": { ".read": false, ".write": false, ".validate": "$key === 'ok'" } },
            "shut": { "$key": { ".read": "$key === 'ok'" } },
        }));
        let database = Database::from_json(&json!({ "open": { "bad": 1 }, "shut": { "ok": 1 } }), 1);
        let reading = Reading::default();
        let read = |path: &str| rules.can_read(&database, &Value::Null, 1, path, reading);
        let write = |path: &str, value: Value| rules.write(&database, &Value::Null, 1, &[(path.into(), value)], reading);
        assert!(read("open/x/deeper"), "granted above");
        assert!(read("shut/ok"));
        assert!(!read("shut"), "a grant below does not open what is above");
        assert!(!read("elsewhere"), "refused by default");
        assert!(write("open/ok", json!(1)).is_some());
        assert!(write("open/no", json!(1)).is_none());
        assert!(write("open", json!({ "ok": 1, "no": 1 })).is_none(), "checked below the written place");
        assert!(write("open", json!("text")).is_some(), "a rule for children says nothing about a plain value");
        assert!(write("open/bad", Value::Null).is_some(), "deleting is not validated");
        assert!(write("open/no/a/b", json!(1)).is_none(), "checked above the written place");
        assert!(write("", json!({ "open": { "ok": 1 } })).is_none(), "a write cannot start above the grant");
    }

    #[test]
    fn several_writes_count_as_one() {
        let rules = Rules::from_json(&json!({ "$key": { ".write": "newData.parent().child('b').exists()" } }));
        let write =
            |writes: &[(String, Value)]| rules.write(&Database::default(), &Value::Null, 1, writes, Reading::default());
        assert!(write(&[("a".into(), json!(1))]).is_none());
        let after = write(&[("a".into(), json!(1)), ("b".into(), json!([1, 2]))]).unwrap();
        assert_eq!(after.0.to_json(), json!({ "a": 1, "b": [1, 2] }));
    }

    #[test]
    fn keys_firebase_cannot_store_are_refused() {
        let rules = Rules::from_json(&json!({ ".write": true }));
        let write = |path: &str, value: Value| {
            rules.write(&Database::default(), &Value::Null, 1, &[(path.into(), value)], Reading::default()).is_some()
        };
        for good in ["a b?c&d,e@f", &"k".repeat(768)] {
            assert!(write(good, json!(1)) && write("x", json!({ good: 1 })), "{good:?}");
        }
        for bad in ["a.b", "$a", "a#", "a[0]", "a\nb", "a\u{7f}", &"k".repeat(769)] {
            assert!(!write(bad, json!(1)) && !write("x", json!({ bad: 1 })), "{bad:?}");
        }
    }

    #[test]
    #[should_panic(expected = "unknown function")]
    fn unknown_functions_are_not_ignored() {
        Rules::from_json(&json!({ ".read": "newData.isSafe()" }));
    }

    #[test]
    #[should_panic(expected = "unknown name")]
    fn unknown_names_are_not_ignored() {
        Rules::from_json(&json!({ ".read": "user.uid === 'x'" }));
    }
}
