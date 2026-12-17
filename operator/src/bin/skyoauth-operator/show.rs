//! Text from an artifact, made safe to print to a terminal.
//!
//! An artifact's strings are the issuer's, and the operator reads them to
//! decide whether to sign: a control character (an ANSI escape that moves
//! the cursor or clears a line, a carriage return) or a bidirectional
//! override could make one value look like another. So a string is printed
//! quoted, with only printable ASCII as is and every other character
//! escaped.
//!
//! A remote read's values are the server's: shown the same way in text,
//! and with `--json` as JSON whose strings escape the same characters.

use std::fmt::Write as _;

#[cfg(unix)]
use skyoauth_operator::remote::Value;

/// `text` in double quotes: printable ASCII but `"` and `\` as is, those
/// two after a backslash, and every other character as `\u{X}` with its
/// code point in lowercase hexadecimal.
pub fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    write_quoted(&mut out, text);
    out
}

/// `text` as [`quoted`] shows it, written to `out`.
fn write_quoted(out: &mut String, text: &str) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(character),
            other => {
                // Writing to a `String` cannot fail.
                let _ = write!(out, "\\u{{{:x}}}", u32::from(other));
            }
        }
    }
    out.push('"');
}

/// A remote read's value, as a line of text shows it: a string
/// [`quoted`], a number as the server wrote it (the parse took only the
/// JSON grammar's ASCII), `null`, `true` or `false`, and an array or an
/// object on one line, compact, its strings and names quoted.
#[cfg(unix)]
pub fn value_text(value: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, value, &write_quoted);
    out
}

/// `text` as a JSON string (`--json`), written to `out`: printable ASCII
/// but `"` and `\` as is, those two after a backslash, and every other
/// character as `\u` and its UTF-16 code units, four lowercase hexadecimal
/// digits each, so that nothing but printable ASCII reaches the terminal.
#[cfg(unix)]
pub fn write_json_string(out: &mut String, text: &str) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(character),
            other => {
                for unit in other.encode_utf16(&mut [0; 2]) {
                    // Writing to a `String` cannot fail.
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
        }
    }
    out.push('"');
}

/// An object of `members` as JSON (`--json`), written to `out`: compact,
/// in order, each string and member name as [`write_json_string`] writes
/// it. A list's elements are written with it.
#[cfg(unix)]
pub fn write_json_object(out: &mut String, members: &[(String, Value)]) {
    out.push('{');
    write_json_members(out, members);
    out.push('}');
}

/// The `members` of [`write_json_object`]'s object, `"name":value` each,
/// comma-separated, without the braces (a get's object adds its
/// `"result":"ok"`), written to `out`.
#[cfg(unix)]
pub fn write_json_members(out: &mut String, members: &[(String, Value)]) {
    write_members(out, members, &write_json_string);
}

/// `members` written to `out` as an object's, without the braces, each
/// string and member name as `string` writes it.
#[cfg(unix)]
fn write_members(
    out: &mut String,
    members: &[(String, Value)],
    string: &dyn Fn(&mut String, &str),
) {
    for (index, (name, member)) in members.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        string(out, name);
        out.push(':');
        write_value(out, member, string);
    }
}

/// `value` written to `out`, each string and member name as `string`
/// writes it.
#[cfg(unix)]
fn write_value(out: &mut String, value: &Value, string: &dyn Fn(&mut String, &str)) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(text) => out.push_str(text),
        Value::String(text) => string(out, text),
        Value::Array(elements) => {
            out.push('[');
            for (index, element) in elements.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_value(out, element, string);
            }
            out.push(']');
        }
        Value::Object(members) => {
            out.push('{');
            write_members(out, members, string);
            out.push('}');
        }
    }
}
