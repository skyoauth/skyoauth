use super::{MAX_DEPTH, Value, parse};

fn text(value: &str) -> Value {
    Value::String(value.to_owned())
}

fn number(value: &str) -> Value {
    Value::Number(value.to_owned())
}

/// The service's compact forms parse to their values, member order and
/// numbers' text kept.
#[test]
fn the_compact_form_parses_to_its_value() {
    assert_eq!(parse(b"null"), Some(Value::Null));
    assert_eq!(parse(b"true"), Some(Value::Bool(true)));
    assert_eq!(parse(b"false"), Some(Value::Bool(false)));
    assert_eq!(parse(b"[]"), Some(Value::Array(Vec::new())));
    assert_eq!(parse(b"{}"), Some(Value::Object(Vec::new())));
    for good in [
        "0",
        "-0",
        "7",
        "-12",
        "9223372036854775808",
        "1000000000000000.0",
        "1.8446744073709552e+19",
        "1.8446744073709552e19",
        "1E-7",
        "-0.5e0",
    ] {
        assert_eq!(parse(good.as_bytes()), Some(number(good)), "{good}");
    }
    assert_eq!(
        parse(br#"{"b":[1,"x",null],"a":{"c":false}}"#),
        Some(Value::Object(vec![
            (
                "b".to_owned(),
                Value::Array(vec![number("1"), text("x"), Value::Null])
            ),
            (
                "a".to_owned(),
                Value::Object(vec![("c".to_owned(), Value::Bool(false))])
            ),
        ]))
    );
    assert_eq!(
        parse(
            b"\"q\\\"b\\\\s\\bf\\fn\\nr\\rt\\tu\\u0000\\u001f\\u000b\x7f\xc3\xa9\xf0\x9f\x92\xa1\""
        ),
        Some(text(
            "q\"b\\s\u{8}f\u{c}n\nr\rt\tu\u{0}\u{1f}\u{b}\u{7f}\u{e9}\u{1f4a1}"
        ))
    );
    assert_eq!(
        parse(br#"{"x\n":1}"#),
        Some(Value::Object(vec![("x\n".to_owned(), number("1"))]))
    );
}

/// Anything the service's writer does not write is refused whole.
// Mutant: whitespace skipped; `\/` or `\u0041` taken; a duplicate name
// taken; a byte after the value ignored; a number's part made optional.
#[test]
fn anything_else_is_refused() {
    let bad: &[&[u8]] = &[
        b"",
        b" null",
        b"null ",
        b"null\n",
        b"nul",
        b"nulls",
        b"True",
        b"[1, 2]",
        b"[1 ,2]",
        b"{\"a\": 1}",
        b"{\"a\" :1}",
        b"{ }",
        b"[1,]",
        b"[,1]",
        b"[1",
        b"{\"a\":1,}",
        b"{\"a\"}",
        b"{\"a\":}",
        b"{a:1}",
        b"{1:1}",
        b"{\"a\":1,\"a\":1}",
        b"{\"a\":1,\"b\":2,\"a\":3}",
        b"{\"a\":1}{}",
        b"[][]",
        b"\"x",
        b"\"\\/\"",
        b"\"\\u0041\"",
        b"\"\\u001F\"",
        b"\"\\u0008\"",
        b"\"\\u0009\"",
        b"\"\\u000a\"",
        b"\"\\u000c\"",
        b"\"\\u000d\"",
        b"\"\\u0020\"",
        b"\"\\u00\"",
        b"\"\\ud83d\\udca1\"",
        b"\"\\x\"",
        b"\"\\\"",
        b"\"a\tb\"",
        b"\"a\nb\"",
        b"\"\x00\"",
        b"\"\xff\"",
        b"\"\xc3\"",
        b"\xef\xbb\xbfnull",
        b"01",
        b"-01",
        b"+1",
        b"-",
        b"1.",
        b".5",
        b"1.e5",
        b"1e",
        b"1e+",
        b"0x10",
        b"NaN",
        b"Infinity",
        b"--1",
    ];
    for body in bad {
        assert_eq!(parse(body), None, "{}", String::from_utf8_lossy(body));
    }
}

/// At most [`MAX_DEPTH`] arrays and objects nested.
// Mutant: the depth compared with `<=`; no depth cap.
#[test]
fn nesting_is_capped() {
    let nested = |depth: usize| {
        let mut body = "[".repeat(depth - 1);
        body.push_str("{\"a\":1}");
        body.push_str(&"]".repeat(depth - 1));
        body
    };
    assert!(parse(nested(MAX_DEPTH).as_bytes()).is_some());
    assert_eq!(parse(nested(MAX_DEPTH + 1).as_bytes()), None);
    // Arrays alone, and objects alone.
    let arrays = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    let objects = |depth: usize| format!("{}1{}", "{\"a\":".repeat(depth), "}".repeat(depth));
    assert!(parse(arrays(MAX_DEPTH).as_bytes()).is_some());
    assert_eq!(parse(arrays(MAX_DEPTH + 1).as_bytes()), None);
    assert!(parse(objects(MAX_DEPTH).as_bytes()).is_some());
    assert_eq!(parse(objects(MAX_DEPTH + 1).as_bytes()), None);
    assert_eq!(parse("[".repeat(100_000).as_bytes()), None);
}

/// `Debug` of a value shows its kind, never its contents.
#[test]
fn a_value_shows_its_kind_only() {
    let value = parse(br#"{"sentinel":["7f3a",7731,true]}"#).unwrap();
    let Value::Object(members) = &value else {
        panic!("an object");
    };
    let Value::Array(elements) = &members[0].1 else {
        panic!("an array");
    };
    let shown = format!("{value:?} {elements:?} {:?}", Value::Null);
    assert_eq!(shown, "Object(..) [String(..), Number(..), Bool(..)] Null");
    assert_eq!(value.as_str(), None);
    assert_eq!(elements[0].as_str(), Some("7f3a"));
}

// Mutants: a member found by another name, the last of a name given twice
// taken, a member read from a value that is not an object.
#[test]
fn a_member_is_the_first_of_its_name_in_an_object() {
    // Built, not parsed: the parser refuses a name given twice.
    let value = Value::Object(vec![
        ("a".to_owned(), number("1")),
        ("b".to_owned(), text("x")),
        ("a".to_owned(), number("2")),
    ]);
    assert_eq!(value.member("a"), Some(&number("1")));
    assert_eq!(value.member("b"), Some(&text("x")));
    assert_eq!(value.member("c"), None);
    assert_eq!(value.member(""), None);
    assert_eq!(parse(br#"[{"a":1}]"#).unwrap().member("a"), None);
    assert_eq!(text("a").member("a"), None);
}
