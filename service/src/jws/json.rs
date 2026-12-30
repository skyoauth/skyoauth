//! Strict JSON for a JWS protected header and claims set (see the module
//! docs of [`crate::jws`], "Rules"): one JSON value, no member named twice
//! in any object at any depth, no NUL character in a string or a member
//! name, and at most [`MAX_DEPTH`] nested arrays and objects.
//!
//! `serde_json::Value` keeps the last of two members with one name, so the
//! walk is a visitor of its own that builds the value and refuses the
//! second name. Two names that differ only in their escapes (`"a"` and
//! `"\u0061"`) are one name: the visitor sees them decoded.

use std::{cell::Cell, fmt};

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value, map::Entry};

/// The deepest nesting of arrays and objects, the outermost object
/// counting as one (inferred: a bound on claim complexity, design section
/// 5.4; a Kubernetes projected token's claims nest three deep).
pub const MAX_DEPTH: usize = 8;

/// Why bytes are not strict JSON. It names no position and no text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JsonRefusal {
    /// Not one JSON value in UTF-8, or followed by more than whitespace.
    Invalid,
    /// One object names a member twice.
    DuplicateMember,
    /// Arrays and objects nest deeper than [`MAX_DEPTH`].
    TooDeep,
    /// A string or member name holds a NUL character (inferred: such text
    /// could reach neither a `text` nor a `jsonb` column).
    Nul,
}

/// Parses `bytes` as strict JSON (see the module docs).
pub(crate) fn parse(bytes: &[u8]) -> Result<Value, JsonRefusal> {
    let refusal = Cell::new(None);
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let seed = Strict {
        depth: 0,
        refusal: &refusal,
    };
    let value = seed.deserialize(&mut deserializer);
    match (value, deserializer.end()) {
        (Ok(value), Ok(())) => Ok(value),
        _ => Err(refusal.get().unwrap_or(JsonRefusal::Invalid)),
    }
}

/// The visitor of [`parse`]: `depth` is the number of arrays and objects
/// around the value, and `refusal` records why the walk stopped, since a
/// `serde_json` error carries only text.
#[derive(Clone, Copy)]
struct Strict<'a> {
    depth: usize,
    refusal: &'a Cell<Option<JsonRefusal>>,
}

impl Strict<'_> {
    fn refuse<E: de::Error>(self, refusal: JsonRefusal) -> E {
        self.refusal.set(Some(refusal));
        E::custom("not strict JSON")
    }

    fn text<E: de::Error>(self, text: &str) -> Result<(), E> {
        if text.contains('\0') {
            Err(self.refuse(JsonRefusal::Nul))
        } else {
            Ok(())
        }
    }

    /// The seed of a value inside an array or object at this depth, or the
    /// refusal when that array or object is one level too deep.
    fn inner<E: de::Error>(self) -> Result<Self, E> {
        if self.depth >= MAX_DEPTH {
            return Err(self.refuse(JsonRefusal::TooDeep));
        }
        Ok(Self {
            depth: self.depth + 1,
            refusal: self.refusal,
        })
    }
}

impl<'de> DeserializeSeed<'de> for Strict<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strict<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| self.refuse(JsonRefusal::Invalid))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        self.text(value)?;
        Ok(Value::String(value.to_owned()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let inner = self.inner()?;
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(inner)? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let inner = self.inner()?;
        let mut members = Map::new();
        while let Some(name) = map.next_key::<String>()? {
            self.text::<A::Error>(&name)?;
            // Refused before the second value is read.
            match members.entry(name) {
                Entry::Vacant(slot) => {
                    slot.insert(map.next_value_seed(inner)?);
                }
                Entry::Occupied(_) => return Err(self.refuse(JsonRefusal::DuplicateMember)),
            }
        }
        Ok(Value::Object(members))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_ordinary_json() {
        assert_eq!(
            parse(br#" {"a": [1, -2, 1.5, true, null, "x"], "b": {"c": {}}} "#),
            Ok(json!({"a": [1, -2, 1.5, true, null, "x"], "b": {"c": {}}}))
        );
    }

    #[test]
    fn refuses_a_member_named_twice_at_any_depth() {
        for text in [
            r#"{"a": 1, "a": 1}"#,
            r#"{"a": 1, "\u0061": 2}"#,
            r#"{"x": {"a": 1, "a": 2}}"#,
            r#"{"x": [{"y": [{"a": 1, "b": 2, "a": 3}]}]}"#,
        ] {
            assert_eq!(
                parse(text.as_bytes()),
                Err(JsonRefusal::DuplicateMember),
                "{text}"
            );
        }
        // The same name in two objects is no duplicate.
        assert!(parse(br#"{"a": {"a": 1}, "b": {"a": 2}}"#).is_ok());
    }

    #[test]
    fn bounds_the_depth() {
        let nested = |depth: usize| "[".repeat(depth - 1) + "{}" + &"]".repeat(depth - 1);
        assert!(parse(nested(MAX_DEPTH).as_bytes()).is_ok());
        assert_eq!(
            parse(nested(MAX_DEPTH + 1).as_bytes()),
            Err(JsonRefusal::TooDeep)
        );
        // Far beyond serde_json's own limit of 128, still this refusal.
        assert_eq!(parse(nested(200).as_bytes()), Err(JsonRefusal::TooDeep));
    }

    #[test]
    fn refuses_nul_in_strings_and_names() {
        assert_eq!(parse(br#"{"a": "x\u0000"}"#), Err(JsonRefusal::Nul));
        assert_eq!(parse(br#"{"a\u0000": 1}"#), Err(JsonRefusal::Nul));
        assert_eq!(parse(br#"["\u0000"]"#), Err(JsonRefusal::Nul));
    }

    #[test]
    fn refuses_what_is_not_one_json_value() {
        for bytes in [
            &b""[..],
            b"{",
            b"{} {}",
            b"{}x",
            b"{'a': 1}",
            b"{\"a\": 1,}",
            b"\xef\xbb\xbf{}",
            b"{\"a\": \"\xff\"}",
            br#"{"a": "\ud800"}"#,
            b"{\"a\": NaN}",
        ] {
            assert_eq!(parse(bytes), Err(JsonRefusal::Invalid), "{bytes:?}");
        }
    }
}
