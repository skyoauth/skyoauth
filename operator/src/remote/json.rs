//! The JSON of a read's 200 body (`docs/proposals/operator-cli-remote.md`,
//! "JSON: an exact-shape codec"), parsed as the service's writer writes
//! it: compact, with no whitespace anywhere; a string's escapes only `\"`,
//! `\\`, `\b`, `\f`, `\n`, `\r`, `\t` and, for another control character,
//! `\u00` and two lowercase hexadecimal digits, every other character as
//! its own UTF-8; a number in the JSON grammar, kept as its text (a
//! `proof_bounds` number may have a fraction or an exponent); no member
//! name twice in an object; at most [`MAX_DEPTH`] arrays and objects
//! nested; and no byte after the value. Anything else is refused whole: the
//! parse says nothing of where or why, so no error can repeat a byte of
//! the body.
//!
//! The route's shape (the members, in the service's order, and their
//! types) is checked by the caller, [`reads`](super::reads).

use std::{collections::BTreeSet, fmt, str};

/// The most arrays and objects nested in a body: a page and its element
/// take two, and a trust source's `proof_bounds` holds what the service's
/// own JSON reader took (nested at most 128 deep).
pub const MAX_DEPTH: usize = 160;

/// A JSON value of a read's body. `Debug` prints the kind of the value
/// only, never its contents: they are the server's.
#[derive(Clone, PartialEq, Eq)]
pub enum Value {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number, its text as received.
    Number(String),
    /// A string, unescaped.
    String(String),
    /// An array's elements, in order.
    Array(Vec<Value>),
    /// An object's members, names unescaped, in the body's order.
    Object(Vec<(String, Value)>),
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Null => "Null",
            Self::Bool(_) => "Bool(..)",
            Self::Number(_) => "Number(..)",
            Self::String(_) => "String(..)",
            Self::Array(_) => "Array(..)",
            Self::Object(_) => "Object(..)",
        })
    }
}

impl Value {
    /// The string, if the value is one.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(text) => Some(text),
            _ => None,
        }
    }

    /// The member `name`, if the value is an object that has one (the
    /// first of that name: a shape check refuses a name given twice).
    #[must_use]
    pub fn member(&self, name: &str) -> Option<&Self> {
        match self {
            Self::Object(members) => member_in(members, name),
            _ => None,
        }
    }
}

/// The member `name` of an object's `members` ([`Value::member`]'s
/// lookup, for a caller that holds the members alone).
pub(crate) fn member_in<'a>(members: &'a [(String, Value)], name: &str) -> Option<&'a Value> {
    members
        .iter()
        .find(|(member, _)| member == name)
        .map(|(_, value)| value)
}

/// `bytes` as one JSON value of the service's compact form; `None` for
/// anything else.
pub(crate) fn parse(bytes: &[u8]) -> Option<Value> {
    // Every string is then UTF-8 between its escapes, which are ASCII.
    let text = str::from_utf8(bytes).ok()?;
    let mut reader = Reader {
        bytes: text.as_bytes(),
        at: 0,
    };
    let value = reader.value(0)?;
    (reader.at == reader.bytes.len()).then_some(value)
}

/// A position in a body that is UTF-8.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    /// Steps over `byte` when it is next.
    fn eat(&mut self, byte: u8) -> bool {
        let next = self.peek() == Some(byte);
        if next {
            self.at += 1;
        }
        next
    }

    /// Steps over `word` when it is next.
    fn word(&mut self, word: &[u8]) -> bool {
        let next = self.bytes[self.at..].starts_with(word);
        if next {
            self.at += word.len();
        }
        next
    }

    /// A value, inside `depth` arrays and objects.
    fn value(&mut self, depth: usize) -> Option<Value> {
        match self.peek()? {
            b'n' => self.word(b"null").then_some(Value::Null),
            b't' => self.word(b"true").then_some(Value::Bool(true)),
            b'f' => self.word(b"false").then_some(Value::Bool(false)),
            b'"' => self.string().map(Value::String),
            b'-' | b'0'..=b'9' => self.number().map(Value::Number),
            b'[' if depth < MAX_DEPTH => self.array(depth + 1),
            b'{' if depth < MAX_DEPTH => self.object(depth + 1),
            _ => None,
        }
    }

    fn array(&mut self, depth: usize) -> Option<Value> {
        self.at += 1;
        let mut elements = Vec::new();
        if self.eat(b']') {
            return Some(Value::Array(elements));
        }
        loop {
            elements.push(self.value(depth)?);
            if self.eat(b']') {
                return Some(Value::Array(elements));
            }
            if !self.eat(b',') {
                return None;
            }
        }
    }

    fn object(&mut self, depth: usize) -> Option<Value> {
        self.at += 1;
        let mut members = Vec::new();
        if self.eat(b'}') {
            return Some(Value::Object(members));
        }
        let mut names = BTreeSet::new();
        loop {
            let name = self.string()?;
            if !names.insert(name.clone()) || !self.eat(b':') {
                return None;
            }
            members.push((name, self.value(depth)?));
            if self.eat(b'}') {
                return Some(Value::Object(members));
            }
            if !self.eat(b',') {
                return None;
            }
        }
    }

    fn string(&mut self) -> Option<String> {
        if !self.eat(b'"') {
            return None;
        }
        let mut out = Vec::new();
        loop {
            let byte = self.peek()?;
            self.at += 1;
            match byte {
                b'"' => return String::from_utf8(out).ok(),
                b'\\' => {
                    let escape = self.peek()?;
                    self.at += 1;
                    out.push(match escape {
                        b'"' => b'"',
                        b'\\' => b'\\',
                        b'b' => 0x08,
                        b'f' => 0x0c,
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        b'u' => self.control()?,
                        _ => return None,
                    });
                }
                0x00..=0x1f => return None,
                other => out.push(other),
            }
        }
    }

    /// The four digits of a `\u` escape, as the service's writer writes
    /// one: `00` and two lowercase hexadecimal digits, for a control
    /// character that has no short escape.
    fn control(&mut self) -> Option<u8> {
        let [b'0', b'0', high @ (b'0' | b'1'), low] = *self.bytes.get(self.at..self.at + 4)? else {
            return None;
        };
        let low = match low {
            b'0'..=b'9' => low - b'0',
            b'a'..=b'f' => low - b'a' + 10,
            _ => return None,
        };
        let code = (high - b'0') * 16 + low;
        if matches!(code, 0x08 | 0x09 | 0x0a | 0x0c | 0x0d) {
            return None;
        }
        self.at += 4;
        Some(code)
    }

    /// `-`? (`0` | a nonzero digit and digits), then `.` and digits, then
    /// `e` or `E`, a sign and digits, each part but the integer optional.
    fn number(&mut self) -> Option<String> {
        let start = self.at;
        self.eat(b'-');
        match self.peek()? {
            b'0' => self.at += 1,
            b'1'..=b'9' => {
                self.digits();
            }
            _ => return None,
        }
        if self.eat(b'.') && !self.digits() {
            return None;
        }
        if self.eat(b'e') || self.eat(b'E') {
            let _ = self.eat(b'+') || self.eat(b'-');
            if !self.digits() {
                return None;
            }
        }
        // ASCII: the slice is on character boundaries.
        str::from_utf8(&self.bytes[start..self.at])
            .ok()
            .map(str::to_owned)
    }

    /// Steps over the digits next; whether there was one.
    fn digits(&mut self) -> bool {
        let start = self.at;
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.at += 1;
        }
        self.at > start
    }
}

#[cfg(test)]
mod tests;
