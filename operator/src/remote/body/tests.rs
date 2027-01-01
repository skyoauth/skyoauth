//! The `--body` check and the flags' members: each syntax fault refused
//! with its kind, the members a flag gives refused at the top level only,
//! the flags' members appended once and in order, the size bound after
//! them. Each test names, in a comment, the mutants it kills.

use super::*;

fn revision(text: &str) -> Option<ExpectedRevision> {
    Some(ExpectedRevision::parse(text).unwrap())
}

fn syntax(file: &[u8]) -> Result<Vec<u8>, BodyError> {
    source_body(file, None, false)
}

/// The keyset create's body of `file`, without the members it copies.
fn keyset(file: &[u8], acknowledge_widening: bool) -> Result<Vec<u8>, BodyError> {
    keyset_body(file, acknowledge_widening).map(|(body, _)| body)
}

/// The members of `file` the service copies, as the scan took them.
fn copied(file: &[u8]) -> Option<Copied> {
    keyset_body(file, false).unwrap().1
}

// Mutants: whitespace refused around a token; an escape, a surrogate pair,
// a number form or a literal refused; a member name inside a nested object
// taken for a top-level one; the file re-encoded (its whitespace dropped).
#[test]
fn a_well_formed_object_is_sent_as_given() {
    for file in [
        "{}",
        " \t\r\n{ } \n",
        r#"{"a":1,"b":[true,false,null,-0,0.5,1e3,2E-2,-1.0e+10],"c":{"d":"x"}}"#,
        "{\n  \"a\" : [ ] ,\n  \"b\" : { }\n}\n",
        r#"{"s":"\" \\ \/ \b \f \n \r \t \u00e9 \uD83D\uDE00 é 😀"}"#,
        // A nested `acknowledge_widening` or `expected_revision` is the
        // schema's, not a flag's.
        r#"{"p":{"acknowledge_widening":true,"expected_revision":1}}"#,
        // The same name in two objects is no duplicate.
        r#"{"a":{"x":1},"b":{"x":1}}"#,
    ] {
        assert_eq!(
            syntax(file.as_bytes()),
            Ok(file.as_bytes().to_vec()),
            "{file}"
        );
    }
}

// Mutants: each syntax check dropped or mapped to another kind; the
// duplicate compared before unescaping; `\u0000` taken; a lone surrogate
// taken; a byte after the object taken; the depth bound off by one.
#[test]
fn each_syntax_fault_is_refused_with_its_kind() {
    assert_eq!(syntax(arrays(MAX_BODY_DEPTH).as_bytes()).map(drop), Ok(()));
    for (file, kind) in [
        (b"\xff{}".to_vec(), Syntax::NotUtf8),
        (b"{\"a\":\"\xc3\"}".to_vec(), Syntax::NotUtf8),
        ("\u{feff}{}".into(), Syntax::ByteOrderMark),
        (b"".to_vec(), Syntax::NotAnObject),
        (b"  ".to_vec(), Syntax::NotAnObject),
        (b"[]".to_vec(), Syntax::NotAnObject),
        (b"\"a\"".to_vec(), Syntax::NotAnObject),
        (b"{".to_vec(), Syntax::NotJson),
        (b"{\"a\"}".to_vec(), Syntax::NotJson),
        (b"{\"a\":}".to_vec(), Syntax::NotJson),
        (b"{\"a\":1,}".to_vec(), Syntax::NotJson),
        (b"{\"a\":[1,]}".to_vec(), Syntax::NotJson),
        (b"{a:1}".to_vec(), Syntax::NotJson),
        (b"{\"a\":01}".to_vec(), Syntax::NotJson),
        (b"{\"a\":1.}".to_vec(), Syntax::NotJson),
        (b"{\"a\":1e}".to_vec(), Syntax::NotJson),
        (b"{\"a\":+1}".to_vec(), Syntax::NotJson),
        (b"{\"a\":tru}".to_vec(), Syntax::NotJson),
        (b"{\"a\":'x'}".to_vec(), Syntax::NotJson),
        (b"{\"a\":\"\\x\"}".to_vec(), Syntax::NotJson),
        (b"{\"a\":\"\\u12\"}".to_vec(), Syntax::NotJson),
        (b"{\"a\":\"\x01\"}".to_vec(), Syntax::NotJson),
        (b"{\"a\":\"\\ud83d\"}".to_vec(), Syntax::NotJson),
        (b"{\"a\":\"\\ud83d\\u0041\"}".to_vec(), Syntax::NotJson),
        (b"{\"a\":\"\\ude00\"}".to_vec(), Syntax::NotJson),
        (b"{\"a\":1,\"a\":2}".to_vec(), Syntax::DuplicateMember),
        (b"{\"a\":1,\"\\u0061\":2}".to_vec(), Syntax::DuplicateMember),
        (
            b"{\"p\":{\"x\":1,\"x\":1}}".to_vec(),
            Syntax::DuplicateMember,
        ),
        (b"{\"a\":\"x\\u0000\"}".to_vec(), Syntax::Nul),
        (b"{\"\\u0000\":1}".to_vec(), Syntax::Nul),
        (b"{\"p\":[\"\\u0000\"]}".to_vec(), Syntax::Nul),
        (b"{} {}".to_vec(), Syntax::AfterValue),
        (b"{}x".to_vec(), Syntax::AfterValue),
        (b"{}\0".to_vec(), Syntax::AfterValue),
        (arrays(MAX_BODY_DEPTH + 1).into_bytes(), Syntax::TooDeep),
        (
            format!("{{\"a\":{}1{}}}", "{\"b\":".repeat(128), "}".repeat(128)).into_bytes(),
            Syntax::TooDeep,
        ),
    ] {
        assert_eq!(
            syntax(&file),
            Err(BodyError::Syntax(kind)),
            "{}",
            String::from_utf8_lossy(&file)
        );
    }
}

// Mutants: the depth bound off by one for objects (the nesting counted
// for arrays only, or an object's level not counted).
#[test]
fn at_most_128_objects_nest() {
    let deepest = objects(MAX_BODY_DEPTH);
    assert_eq!(deepest.matches('{').count(), 128);
    assert_eq!(syntax(deepest.as_bytes()), Ok(deepest.into_bytes()));
    let deeper = objects(MAX_BODY_DEPTH + 1);
    assert_eq!(deeper.matches('{').count(), 129);
    assert_eq!(
        syntax(deeper.as_bytes()),
        Err(BodyError::Syntax(Syntax::TooDeep))
    );
}

/// A file of `depth` objects nested, its top-level one included:
/// `{"b":{"b":...{}...}}`.
fn objects(depth: usize) -> String {
    let mut file = "{\"b\":".repeat(depth - 1);
    file.push_str("{}");
    file.push_str(&"}".repeat(depth - 1));
    file
}

/// A file of `depth` arrays and objects nested, its top-level object and
/// `depth - 1` arrays: `{"a":[[...[]...]]}`.
fn arrays(depth: usize) -> String {
    let mut file = "{\"a\":".to_owned();
    file.push_str(&"[".repeat(depth - 1));
    file.push_str(&"]".repeat(depth - 1));
    file.push('}');
    file
}

/// The stack of the thread [`scanned_on_a_small_stack`] scans on: 256 KiB,
/// an eighth of a test thread's default 2 MiB. Measured: the tests' debug
/// build takes about 496 bytes for an object's level (128 levels about
/// 62 KiB; the smallest stack that passes is 72 KiB), a release build 400
/// to 544 bytes a level depending on inlining, at most 76 KiB, so 256 KiB
/// is at least 3.3 times the worst seen.
const SMALL_STACK: usize = 256 * 1024;

/// `scan`'s result, run on a new thread of [`SMALL_STACK`] bytes: a stack
/// overflow there aborts the test run.
fn scanned_on_a_small_stack<T: Send + 'static>(scan: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(SMALL_STACK)
        .spawn(scan)
        .unwrap()
        .join()
        .unwrap()
}

// Mutants: the depth bound lowered (to the earlier 32) or off by one, for
// arrays or for objects; a scan whose frames per level outgrow a small
// stack (128 levels in 256 KiB, a debug build's frames). A trust source's
// update is scanned whole, its `name` taken from the same scan, the flags'
// members appended to the deepest body.
#[test]
fn a_body_128_deep_is_scanned_on_a_256_kib_stack() {
    assert_eq!(MAX_BODY_DEPTH, 128);
    let results = scanned_on_a_small_stack(|| {
        let mut results = Vec::new();
        for shape in [arrays, objects] {
            for depth in [MAX_BODY_DEPTH, MAX_BODY_DEPTH + 1] {
                let file = shape(depth);
                let named = format!(r#"{{"name":"n",{}"#, &file[1..]);
                results.push((
                    depth,
                    syntax(file.as_bytes()).map(|body| body == file.as_bytes()),
                    update_body(named.as_bytes(), revision("3").unwrap(), true).map(
                        |(body, short, sent)| {
                            let tail = r#","expected_revision":3,"acknowledge_widening":true}"#;
                            (body.ends_with(tail.as_bytes()), short, sent)
                        },
                    ),
                ));
            }
        }
        results
    });
    let too_deep = BodyError::Syntax(Syntax::TooDeep);
    assert_eq!(results.len(), 4);
    for (depth, scanned, updated) in results {
        if depth == MAX_BODY_DEPTH {
            assert_eq!(scanned, Ok(true));
            assert_eq!(updated, Ok((true, false, vec![("name", "n".to_owned())])));
        } else {
            assert_eq!(scanned, Err(too_deep));
            assert_eq!(updated, Err(too_deep));
        }
    }
}

// Mutants: a surrogate pair decoded to another character than its own (the
// high or the low half dropped or misread), so that a member name written
// with the pair and with the character itself are not one duplicate.
#[test]
fn a_surrogate_pair_is_decoded_to_its_character() {
    for file in [
        "{\"\\ud83d\\ude00\":1,\"\u{1f600}\":2}",
        "{\"\u{1f600}\":1,\"\\uD83D\\uDE00\":2}",
        "{\"\\ud83d\\ude00\":1,\"\\uD83D\\uDE00\":2}",
    ] {
        assert_eq!(
            syntax(file.as_bytes()),
            Err(BodyError::Syntax(Syntax::DuplicateMember)),
            "{file}"
        );
    }
    // Another low half, another high half, the pair without its 0x10000
    // offset: other names.
    for file in [
        "{\"\\ud83d\\ude00\":1,\"\\ud83d\\ude01\":2}",
        "{\"\\ud83d\\ude00\":1,\"\\ud83e\\ude00\":2}",
        "{\"\\ud83d\\ude00\":1,\"\u{1f601}\":2}",
        "{\"\\ud83d\\ude00\":1,\"\u{f600}\":2}",
    ] {
        assert_eq!(
            syntax(file.as_bytes()),
            Ok(file.as_bytes().to_vec()),
            "{file}"
        );
    }
}

// Mutants: a top-level `acknowledge_widening` taken (with or without the
// flag, whatever its value); a top-level `expected_revision` taken with
// `--expected-revision`, or refused without it; the names compared before
// unescaping.
#[test]
fn a_member_a_flag_gives_is_refused_in_the_file() {
    let widening = BodyError::FlagMember(FlagMember::AcknowledgeWidening);
    let revised = BodyError::FlagMember(FlagMember::ExpectedRevision);
    for value in ["true", "false", "null", "1", "\"x\""] {
        let file = format!(r#"{{"name":"x","acknowledge_widening":{value}}}"#);
        for (expected_revision, flag) in [
            (None, false),
            (None, true),
            (revision("3"), false),
            (revision("3"), true),
        ] {
            assert_eq!(
                source_body(file.as_bytes(), expected_revision, flag),
                Err(widening),
                "{file} {flag}"
            );
        }
    }
    let escaped = br#"{"acknowledge\u005fwidening":true}"#;
    assert_eq!(source_body(escaped, None, false), Err(widening));
    let file = br#"{"expected_revision":3,"name":"x"}"#;
    for flag in [false, true] {
        assert_eq!(source_body(file, revision("3"), flag), Err(revised));
    }
    assert_eq!(
        source_body(br#"{"expected\u005frevision":3}"#, revision("3"), false),
        Err(revised)
    );
    // Without `--expected-revision` (a create), the file's member is
    // forwarded as given: the server's schema decides.
    assert_eq!(source_body(file, None, false), Ok(file.to_vec()));
    assert_eq!(
        source_body(file, None, true),
        Ok(br#"{"expected_revision":3,"name":"x","acknowledge_widening":true}"#.to_vec())
    );
}

// Mutants: `acknowledge_widening` appended without the flag, or dropped
// with it, or as `false`; `expected_revision` dropped, appended twice, or
// of another value; the two in the other order; a comma after the `{` of
// an empty object, or none after a member; the trailing whitespace kept
// before the appended members.
#[test]
fn the_flags_members_are_appended_once_and_in_order() {
    for (file, expected_revision, flag, body) in [
        (r#"{"a":1}"#, None, false, r#"{"a":1}"#),
        (
            r#"{"a":1}"#,
            None,
            true,
            r#"{"a":1,"acknowledge_widening":true}"#,
        ),
        (
            r#"{"a":1}"#,
            revision("7"),
            false,
            r#"{"a":1,"expected_revision":7}"#,
        ),
        (
            "{\"a\":1} \n",
            revision("9223372036854775807"),
            true,
            r#"{"a":1,"expected_revision":9223372036854775807,"acknowledge_widening":true}"#,
        ),
        ("{}", revision("0"), false, r#"{"expected_revision":0}"#),
        ("{ }\n", None, true, r#"{ "acknowledge_widening":true}"#),
        (
            "{}",
            revision("1"),
            true,
            r#"{"expected_revision":1,"acknowledge_widening":true}"#,
        ),
        (
            "{\n \"a\": {}\n}\n",
            revision("2"),
            false,
            "{\n \"a\": {}\n,\"expected_revision\":2}",
        ),
    ] {
        let sent = source_body(file.as_bytes(), expected_revision, flag).unwrap();
        assert_eq!(String::from_utf8(sent).unwrap(), body, "{file:?}");
    }
}

// Mutants: the bound after the flags' members off by one, or not checked;
// checked on the file alone.
#[test]
fn the_body_with_its_members_is_at_most_64_kib() {
    let member = ",\"acknowledge_widening\":true";
    // A file of `size` bytes: `{"a":"xx..x"}`.
    let file = |size: usize| format!("{{\"a\":\"{}\"}}", "x".repeat(size - 8)).into_bytes();
    let fits = file(MAX_BODY_BYTES - member.len());
    assert_eq!(
        source_body(&fits, None, true).unwrap().len(),
        MAX_BODY_BYTES
    );
    let over = file(MAX_BODY_BYTES - member.len() + 1);
    let too_large = Err(BodyError::TooLarge(MAX_BODY_BYTES));
    assert_eq!(source_body(&over, None, true), too_large);
    // Nothing appended: the file alone, at its cap.
    let whole = file(MAX_BODY_BYTES);
    assert_eq!(source_body(&whole, None, false), Ok(whole.clone()));
    // At its cap, the members push it over.
    assert_eq!(source_body(&whole, None, true), too_large);
    assert_eq!(source_body(&whole, revision("7"), false), too_large);
    assert_eq!(MAX_BODY_BYTES, 65_536);
}

// Mutants: the keyset create's cap off by one, or the trust source's cap
// taken for it (or the other way round); `acknowledge_widening` appended
// without the flag, dropped with it; an `expected_revision` refused or
// added; the scan skipped for a keyset body.
#[test]
fn a_keyset_body_is_at_most_128_kib_with_its_member() {
    let member = ",\"acknowledge_widening\":true";
    let file = |size: usize| format!("{{\"a\":\"{}\"}}", "x".repeat(size - 8)).into_bytes();
    let fits = file(MAX_KEYSET_BODY_BYTES - member.len());
    let sent = keyset(&fits, true).unwrap();
    assert_eq!(sent.len(), MAX_KEYSET_BODY_BYTES);
    assert!(sent.ends_with(br#"x","acknowledge_widening":true}"#));
    let over = file(MAX_KEYSET_BODY_BYTES - member.len() + 1);
    let too_large = Err(BodyError::TooLarge(MAX_KEYSET_BODY_BYTES));
    assert_eq!(keyset(&over, true), too_large);
    let whole = file(MAX_KEYSET_BODY_BYTES);
    assert_eq!(keyset(&whole, false), Ok(whole.clone()));
    assert_eq!(keyset(&whole, true), too_large);
    let mut padded = whole.clone();
    padded.push(b' ');
    for flag in [false, true] {
        assert_eq!(
            keyset(&padded, flag),
            Err(BodyError::FileTooLarge(MAX_KEYSET_BODY_BYTES))
        );
    }
    // Over the trust source's cap, under the keyset create's.
    let between = file(MAX_BODY_BYTES + 1);
    assert_eq!(keyset(&between, false), Ok(between.clone()));
    assert_eq!(
        source_body(&between, None, false),
        Err(BodyError::FileTooLarge(MAX_BODY_BYTES))
    );
    // The members: `expected_revision` is forwarded as any member, the
    // acknowledgement only with the flag, never from the file.
    let named = br#"{"expected_revision":1}"#;
    assert_eq!(keyset(named, false), Ok(named.to_vec()));
    assert_eq!(
        keyset(br#"{"acknowledge_widening":true}"#, true),
        Err(BodyError::FlagMember(FlagMember::AcknowledgeWidening))
    );
    assert_eq!(
        keyset(b"{}", true),
        Ok(br#"{"acknowledge_widening":true}"#.to_vec())
    );
    assert_eq!(
        keyset(br#"{"a":1,"a":2}"#, true),
        Err(BodyError::Syntax(Syntax::DuplicateMember))
    );
    assert_eq!(MAX_KEYSET_BODY_BYTES, 131_072);
}

// Mutants: the file's own cap not checked before the scan, or off by one;
// checked after the members are appended (whose trimming of trailing
// whitespace could bring a larger file under the cap).
#[test]
fn a_file_over_64_kib_is_refused_before_its_scan() {
    let file = |size: usize| format!("{{\"a\":\"{}\"}}", "x".repeat(size - 8)).into_bytes();
    // One byte over, of whitespace the append would trim.
    let mut padded = file(MAX_BODY_BYTES);
    padded.push(b' ');
    // One byte over, not JSON at all: the size is checked first.
    let junk = vec![b'x'; MAX_BODY_BYTES + 1];
    for over in [&padded, &junk] {
        for (expected_revision, flag) in [(None, false), (None, true), (revision("7"), true)] {
            assert_eq!(
                source_body(over, expected_revision, flag),
                Err(BodyError::FileTooLarge(MAX_BODY_BYTES))
            );
        }
    }
    // At the cap, the junk is a syntax fault, not a size.
    assert_eq!(
        source_body(&junk[1..], None, false),
        Err(BodyError::Syntax(Syntax::NotAnObject))
    );
    assert_eq!(
        BodyError::FileTooLarge(MAX_BODY_BYTES).to_string(),
        "--body: the file is larger than 65536 bytes"
    );
}

// Mutant: a message naming a member, a value or an offset of the file.
#[test]
fn each_message_names_the_flag_and_the_kind() {
    for (error, text) in [
        (
            BodyError::Syntax(Syntax::DuplicateMember),
            "--body: the file names a member twice in one object",
        ),
        (
            BodyError::Syntax(Syntax::TooDeep),
            "--body: the file nests more than 128 arrays and objects",
        ),
        (
            BodyError::FlagMember(FlagMember::AcknowledgeWidening),
            "--body: the file names acknowledge_widening, which only --acknowledge-widening \
             gives: take it out of the file",
        ),
        (
            BodyError::FlagMember(FlagMember::ExpectedRevision),
            "--body: the file names expected_revision, which --expected-revision gives: take it \
             out of the file",
        ),
        (
            BodyError::TooLarge(MAX_BODY_BYTES),
            "--body: with the members its flags add, the body is larger than 65536 bytes",
        ),
        (
            BodyError::TooLarge(MAX_KEYSET_BODY_BYTES),
            "--body: with the members its flags add, the body is larger than 131072 bytes",
        ),
        (
            BodyError::FileTooLarge(MAX_KEYSET_BODY_BYTES),
            "--body: the file is larger than 131072 bytes",
        ),
    ] {
        assert_eq!(error.to_string(), text);
    }
    let refused = syntax(br#"{"SENTINEL":1,"SENTINEL":2}"#).unwrap_err();
    assert!(!format!("{refused} {refused:?}").contains("SENTINEL"));
}

// Mutants: a resource server create's or update's body changed or given
// the acknowledgement; the update's revision dropped; `acknowledge_widening`
// or (an update's) `expected_revision` taken from the file; the cap not
// checked; a sent member not taken, its escape not decoded, or one the
// service does not copy as given taken (`audience` of an update); a list
// reordered, its duplicates dropped or its escapes not decoded; the
// versions counted inside an element, or one left uncounted; the short
// disable taken for a body of another member or another status.
#[test]
fn a_resource_server_body_is_sent_as_given_with_its_revision() {
    let members = r#""name":"a\u0070i","allowed_profiles":["wif","human_cli","wif"],"scopes":["w","r\u0021","w"],"constraint_versions":[ {"v":[1,2],"w":{"x":","}} , null,"],"],"status":"enabled""#;
    let file = format!(r#"{{"audience":"https://a.example/x",{members}}}"#);
    let copied = |strings: Sent| {
        WorkloadBody::Copied(WorkloadCopied {
            strings,
            allowed_profiles: ["wif", "human_cli", "wif"].map(str::to_owned).to_vec(),
            scopes: ["w", "r!", "w"].map(str::to_owned).to_vec(),
            versions: 3,
        })
    };
    let (body, read) = server_create_body(file.as_bytes()).unwrap();
    assert_eq!(body, file.as_bytes().to_vec());
    assert_eq!(
        read,
        copied(vec![
            ("audience", "https://a.example/x".to_owned()),
            ("name", "api".to_owned()),
            ("status", "enabled".to_owned()),
        ])
    );
    let file = format!("{{{members}}}");
    let (body, read) = server_update_body(file.as_bytes(), revision("7").unwrap()).unwrap();
    assert_eq!(
        String::from_utf8(body).unwrap(),
        format!(r#"{{{members},"expected_revision":7}}"#)
    );
    assert_eq!(
        read,
        copied(vec![
            ("name", "api".to_owned()),
            ("status", "enabled".to_owned())
        ])
    );
    // The short disable: the file's one member `status`, `disabled`.
    for (file, is_short) in [
        (r#"{"status":"disabled"}"#, true),
        (r#" { "status" : "dis\u0061bled" } "#, true),
        (r#"{"status":"enabled"}"#, false),
        (r#"{"status":"disabled","name":"x"}"#, false),
        (r#"{"status":["disabled"]}"#, false),
        ("{}", false),
    ] {
        let (_, read) = server_update_body(file.as_bytes(), revision("1").unwrap()).unwrap();
        assert_eq!(read == WorkloadBody::ShortDisable, is_short, "{file}");
        if !is_short {
            assert_eq!(read, WorkloadBody::Unaccepted, "{file}");
        }
    }
    let widening = Err(BodyError::FlagMember(FlagMember::AcknowledgeWidening));
    let named = br#"{"acknowledge_widening":false}"#;
    assert_eq!(server_create_body(named).map(|(body, _)| body), widening);
    let revised = Err(BodyError::FlagMember(FlagMember::ExpectedRevision));
    let named = br#"{"expected_revision":3}"#;
    assert_eq!(
        server_update_body(named, revision("3").unwrap()).map(|(body, ..)| body),
        revised
    );
    // A create takes no revision: the file's member is the service's to
    // refuse.
    assert_eq!(server_create_body(named).unwrap().0, named.to_vec());
    let over = format!("{{\"a\":\"{}\"}}", "x".repeat(MAX_BODY_BYTES - 7));
    assert_eq!(
        server_create_body(over.as_bytes()).map(|(body, _)| body),
        Err(BodyError::FileTooLarge(MAX_BODY_BYTES))
    );
    let full = format!("{{\"a\":\"{}\"}}", "x".repeat(MAX_BODY_BYTES - 8));
    assert_eq!(
        server_update_body(full.as_bytes(), revision("1").unwrap()).map(|(body, ..)| body),
        Err(BodyError::TooLarge(MAX_BODY_BYTES))
    );
}

// Mutants: a required member not required (each in turn), a member the
// service does not take accepted (an update's `audience`), a string member
// or a list taken in another form, a status or a profile the service does
// not read taken, a non-array `constraint_versions` taken; or a body the
// service takes refused (an empty list, whitespace inside a list).
#[test]
fn a_resource_server_body_the_service_refuses_is_still_sent() {
    let create = |members: &str| {
        let file = format!("{{{members}}}");
        let (body, read) = server_create_body(file.as_bytes()).unwrap();
        assert_eq!(body, file.as_bytes().to_vec(), "{members}");
        read
    };
    let update = |members: &str| {
        let file = format!("{{{members}}}");
        server_update_body(file.as_bytes(), revision("1").unwrap())
            .unwrap()
            .1
    };
    let audience = r#""audience":"https://a.example/x""#;
    let rest = [
        r#""name":"api""#,
        r#""allowed_profiles":[ "human_session" , "wif" ]"#,
        r#""scopes":[]"#,
        r#""constraint_versions":[]"#,
        r#""status":"disabled""#,
    ];
    let whole = |members: &[&str]| members.join(",");
    assert!(matches!(
        create(&format!("{audience},{}", whole(&rest))),
        WorkloadBody::Copied(WorkloadCopied { ref scopes, ref allowed_profiles, versions, .. })
            if scopes.is_empty() && allowed_profiles == &["human_session", "wif"] && versions == 0
    ));
    assert!(matches!(update(&whole(&rest)), WorkloadBody::Copied(_)));
    // Each member left out.
    for index in 0..rest.len() {
        let mut members = rest.to_vec();
        members.remove(index);
        assert_eq!(
            create(&format!("{audience},{}", whole(&members))),
            WorkloadBody::Unaccepted,
            "{index}"
        );
        assert_eq!(
            update(&whole(&members)),
            WorkloadBody::Unaccepted,
            "{index}"
        );
    }
    assert_eq!(create(&whole(&rest)), WorkloadBody::Unaccepted);
    // A member the service does not take.
    assert_eq!(
        update(&format!("{audience},{}", whole(&rest))),
        WorkloadBody::Unaccepted
    );
    assert_eq!(
        create(&format!(r#"{audience},{},"extra":1"#, whole(&rest))),
        WorkloadBody::Unaccepted
    );
    // Each member in a form the service refuses.
    for (index, refused) in [
        (0, r#""name":1"#),
        (0, r#""name":null"#),
        (1, r#""allowed_profiles":"wif""#),
        (1, r#""allowed_profiles":["wif",1]"#),
        (1, r#""allowed_profiles":["admin"]"#),
        (1, r#""allowed_profiles":["WIF"]"#),
        (1, r#""allowed_profiles":[["wif"]]"#),
        (2, r#""scopes":"read""#),
        (2, r#""scopes":[null]"#),
        (2, r#""scopes":{}"#),
        (3, r#""constraint_versions":{}"#),
        (3, r#""constraint_versions":null"#),
        (4, r#""status":"Enabled""#),
        (4, r#""status":true"#),
    ] {
        let mut members = rest.to_vec();
        members[index] = refused;
        assert_eq!(
            update(&whole(&members)),
            WorkloadBody::Unaccepted,
            "{refused}"
        );
        assert_eq!(
            create(&format!("{audience},{}", whole(&members))),
            WorkloadBody::Unaccepted,
            "{refused}"
        );
    }
    assert_eq!(
        create(&format!(r#""audience":["x"],{}"#, whole(&rest))),
        WorkloadBody::Unaccepted
    );
}

// Mutants: a tenant assignment's body read as a resource server's (its
// `allowed_scopes` not taken, `scopes` or `name` required, `tenant_id` not
// copied, or taken in an update); a required member not required (each in
// turn); a member in a form the service refuses taken; the versions
// miscounted; the short disable not taken, or taken for another body; the
// body changed, or the update's revision dropped.
#[test]
fn a_tenant_assignment_body_is_read_as_the_service_reads_it() {
    let tenant = r#""tenant_id":"ten_\u0061""#;
    let rest = [
        r#""allowed_profiles":["wif","wif","human_session"]"#,
        r#""allowed_scopes":["b","a\u0021","b"]"#,
        r#""constraint_versions":[[1,[2]],{"a":[3,4]}]"#,
        r#""status":"enabled""#,
    ];
    let whole = |members: &[&str]| members.join(",");
    let copied = |strings: Sent| {
        WorkloadBody::Copied(WorkloadCopied {
            strings,
            allowed_profiles: ["wif", "wif", "human_session"].map(str::to_owned).to_vec(),
            scopes: ["b", "a!", "b"].map(str::to_owned).to_vec(),
            versions: 2,
        })
    };
    let create = |members: &str| {
        let file = format!("{{{members}}}");
        let (body, read) = assignment_create_body(file.as_bytes()).unwrap();
        assert_eq!(body, file.as_bytes().to_vec(), "{members}");
        read
    };
    let update = |members: &str| {
        let file = format!("{{{members}}}");
        let (body, read) = assignment_update_body(file.as_bytes(), revision("4").unwrap()).unwrap();
        assert_eq!(
            String::from_utf8(body).unwrap(),
            format!(r#"{{{members},"expected_revision":4}}"#),
            "{members}"
        );
        read
    };
    assert_eq!(
        create(&format!("{tenant},{}", whole(&rest))),
        copied(vec![
            ("tenant_id", "ten_a".to_owned()),
            ("status", "enabled".to_owned()),
        ])
    );
    assert_eq!(
        update(&whole(&rest)),
        copied(vec![("status", "enabled".to_owned())])
    );
    assert_eq!(update(r#""status":"disabled""#), WorkloadBody::ShortDisable);
    assert_eq!(update(r#""status":"enabled""#), WorkloadBody::Unaccepted);
    // The immutable `tenant_id` in an update, a create without it.
    assert_eq!(
        update(&format!("{tenant},{}", whole(&rest))),
        WorkloadBody::Unaccepted
    );
    assert_eq!(create(&whole(&rest)), WorkloadBody::Unaccepted);
    // A resource server's members.
    for (index, refused) in [(1, r#""scopes":["a"]"#), (3, r#""name":"x""#)] {
        let mut members = rest.to_vec();
        members[index] = refused;
        assert_eq!(
            update(&whole(&members)),
            WorkloadBody::Unaccepted,
            "{refused}"
        );
    }
    assert_eq!(
        create(&format!(r#"{tenant},{},"name":"x""#, whole(&rest))),
        WorkloadBody::Unaccepted
    );
    // Each member left out, then each in a form the service refuses.
    for index in 0..rest.len() {
        let mut members = rest.to_vec();
        members.remove(index);
        assert_eq!(
            update(&whole(&members)),
            WorkloadBody::Unaccepted,
            "{index}"
        );
        assert_eq!(
            create(&format!("{tenant},{}", whole(&members))),
            WorkloadBody::Unaccepted,
            "{index}"
        );
    }
    for (index, refused) in [
        (0, r#""allowed_profiles":["admin"]"#),
        (1, r#""allowed_scopes":"read""#),
        (1, r#""allowed_scopes":[1]"#),
        (2, r#""constraint_versions":{}"#),
        (3, r#""status":"Disabled""#),
    ] {
        let mut members = rest.to_vec();
        members[index] = refused;
        assert_eq!(
            update(&whole(&members)),
            WorkloadBody::Unaccepted,
            "{refused}"
        );
    }
    assert_eq!(
        create(&format!(r#""tenant_id":1,{}"#, whole(&rest))),
        WorkloadBody::Unaccepted
    );
    // An empty list of versions is none.
    let mut members = rest.to_vec();
    members[2] = r#""constraint_versions":[ ]"#;
    assert!(matches!(
        update(&whole(&members)),
        WorkloadBody::Copied(WorkloadCopied { versions: 0, .. })
    ));
}

/// An action update's members, a create's after its `action_name`: the
/// lists (with escapes, duplicates and out of order), the booleans, the
/// stream settings (a duration and a lease), then `status`.
const ACTION_REST: [&str; 8] = [
    r#""required_scopes":["b","a\u0021","b"]"#,
    r#""accepted_profiles":["wif","wif","human_session"]"#,
    r#""required_resource_dimensions":["region","t\u0065am"]"#,
    r#""live_check_required" : false"#,
    r#""stream_capable": true"#,
    r#""max_stream_duration_seconds" : 3600"#,
    r#""max_session_lease_seconds":7"#,
    r#""status":"enabled""#,
];

// Mutants: an action's body read as another family's (a tenant
// assignment's or a resource server's members taken, `action_name` not
// copied, or taken in an update); a required member not required (each in
// turn); a member in a form the service refuses taken (a profile not
// stored, a list not of strings, `live_check_required` not a JSON boolean,
// a status not stored); a value the table refuses taken (a scope not a
// scope token, an empty dimension, an action_name empty, over 2048 bytes
// or with whitespace or a control character), or a bound off by one; a
// list's escapes not decoded, its order or
// duplicates not kept; `live_check_required` or a stream setting not taken
// as sent; a short disable taken, which the service does not have for an
// action; the body changed, or the update's revision dropped.
#[test]
fn an_action_body_is_read_as_the_service_reads_it() {
    let name = r#""action_name":"orders.\u0072ead""#;
    let rest = ACTION_REST;
    let whole = |members: &[&str]| members.join(",");
    let copied = |strings: Sent, live_check_required: bool| {
        ActionBody::Copied(ActionCopied {
            strings,
            lists: vec![
                (
                    "required_scopes",
                    ["b", "a!", "b"].map(str::to_owned).to_vec(),
                ),
                (
                    "accepted_profiles",
                    ["wif", "wif", "human_session"].map(str::to_owned).to_vec(),
                ),
                (
                    "required_resource_dimensions",
                    ["region", "team"].map(str::to_owned).to_vec(),
                ),
            ],
            live_check_required,
            stream_capable: true,
            max_stream_duration_seconds: Some(3600),
            max_session_lease_seconds: 7,
        })
    };
    let create = |members: &str| {
        let file = format!("{{{members}}}");
        let (body, read) = action_create_body(file.as_bytes()).unwrap();
        assert_eq!(body, file.as_bytes().to_vec(), "{members}");
        read
    };
    let update = |members: &str| {
        let file = format!("{{{members}}}");
        let (body, read) = action_update_body(file.as_bytes(), revision("4").unwrap()).unwrap();
        assert_eq!(
            String::from_utf8(body).unwrap(),
            format!(r#"{{{members},"expected_revision":4}}"#),
            "{members}"
        );
        read
    };
    assert_eq!(
        create(&format!("{name},{}", whole(&rest))),
        copied(
            vec![
                ("action_name", "orders.read".to_owned()),
                ("status", "enabled".to_owned()),
            ],
            false
        )
    );
    assert_eq!(
        update(&whole(&rest)),
        copied(vec![("status", "enabled".to_owned())], false)
    );
    let mut members = rest.to_vec();
    members[3] = r#""live_check_required":true"#;
    assert_eq!(
        update(&whole(&members)),
        copied(vec![("status", "enabled".to_owned())], true)
    );
    // No short disable: the status alone is a body the service refuses.
    assert_eq!(update(r#""status":"disabled""#), ActionBody::Unaccepted);
    // The immutable `action_name` in an update, a create without it.
    assert_eq!(
        update(&format!("{name},{}", whole(&rest))),
        ActionBody::Unaccepted
    );
    assert_eq!(create(&whole(&rest)), ActionBody::Unaccepted);
    // Another family's members.
    for (index, refused) in [
        (0, r#""allowed_scopes":["a"]"#),
        (0, r#""scopes":["a"]"#),
        (1, r#""allowed_profiles":["wif"]"#),
        (2, r#""constraint_versions":[]"#),
    ] {
        let mut members = rest.to_vec();
        members[index] = refused;
        assert_eq!(
            update(&whole(&members)),
            ActionBody::Unaccepted,
            "{refused}"
        );
    }
    assert_eq!(
        create(&format!(
            r#"{name},{},"resource_server_id":"rsrv_1""#,
            whole(&rest)
        )),
        ActionBody::Unaccepted
    );
    // Each member left out, then each in a form the service refuses.
    for index in 0..rest.len() {
        let mut members = rest.to_vec();
        members.remove(index);
        assert_eq!(update(&whole(&members)), ActionBody::Unaccepted, "{index}");
        assert_eq!(
            create(&format!("{name},{}", whole(&members))),
            ActionBody::Unaccepted,
            "{index}"
        );
    }
    for (index, refused) in [
        (0, r#""required_scopes":"read""#),
        (0, r#""required_scopes":[1]"#),
        (0, r#""required_scopes":null"#),
        (1, r#""accepted_profiles":["admin"]"#),
        (1, r#""accepted_profiles":["WIF"]"#),
        (1, r#""accepted_profiles":[["wif"]]"#),
        (2, r#""required_resource_dimensions":"region""#),
        (2, r#""required_resource_dimensions":[{}]"#),
        (3, r#""live_check_required":"false""#),
        (3, r#""live_check_required":0"#),
        (3, r#""live_check_required":null"#),
        (3, r#""live_check_required":[false]"#),
        (7, r#""status":"Disabled""#),
        (7, r#""status":null"#),
    ] {
        let mut members = rest.to_vec();
        members[index] = refused;
        assert_eq!(
            update(&whole(&members)),
            ActionBody::Unaccepted,
            "{refused}"
        );
    }
    assert_eq!(
        create(&format!(r#""action_name":1,{}"#, whole(&rest))),
        ActionBody::Unaccepted
    );
    // Empty lists are taken: the database, not the schema, has the say on
    // their values.
    let empty = [
        r#""required_scopes":[ ]"#,
        r#""accepted_profiles":[]"#,
        r#""required_resource_dimensions":[]"#,
        r#""live_check_required":true"#,
        r#""stream_capable":false"#,
        r#""max_stream_duration_seconds":null"#,
        r#""max_session_lease_seconds":15"#,
        r#""status":"disabled""#,
    ];
    assert_eq!(
        update(&whole(&empty)),
        ActionBody::Copied(ActionCopied {
            strings: vec![("status", "disabled".to_owned())],
            lists: ACTION_LISTS
                .iter()
                .map(|name| (*name, Vec::new()))
                .collect(),
            live_check_required: true,
            stream_capable: false,
            max_stream_duration_seconds: None,
            max_session_lease_seconds: 15,
        })
    );
    // The values the table refuses (`resource_action` and its list domains,
    // `0003`), which the service answers 400: a scope outside the scope
    // syntax, an empty dimension; for a create also an action_name that is
    // empty, holds whitespace or a control character, or is over 2048
    // bytes. Each bound is taken at its limit.
    for (index, refused) in [
        (0, r#""required_scopes":["read","a b"]"#),
        (0, r#""required_scopes":[""]"#),
        (0, r#""required_scopes":["a\"b"]"#),
        (0, r#""required_scopes":["a\\b"]"#),
        (0, r#""required_scopes":["\u00e9"]"#),
        (2, r#""required_resource_dimensions":["region",""]"#),
    ] {
        let mut members = rest.to_vec();
        members[index] = refused;
        assert_eq!(
            update(&whole(&members)),
            ActionBody::Unaccepted,
            "{refused}"
        );
        assert_eq!(
            create(&format!("{name},{}", whole(&members))),
            ActionBody::Unaccepted,
            "{refused}"
        );
    }
    let longest = "a".repeat(2048);
    let too_long = "a".repeat(2049);
    for (action_name, taken) in [
        (longest.as_str(), true),
        ("x\u{e9}y", true),
        ("~!\\\"", true),
        (too_long.as_str(), false),
        ("", false),
        ("a b", false),
        ("a\\tb", false),
        ("a\\u007fb", false),
        ("a\\u0085b", false),
    ] {
        let read = create(&format!(
            r#""action_name":"{action_name}",{}"#,
            whole(&rest)
        ));
        assert_eq!(
            matches!(read, ActionBody::Copied(_)),
            taken,
            "{action_name}"
        );
    }
}

// Mutants: a stream setting not taken as sent (`stream_capable` the other
// boolean, a duration or a lease another number, a `null` duration taken
// as a number or refused); a value the table refuses taken (a lease of 0,
// 16 or out of every range, a duration of 0, 3601 or negative, a duration
// on an action that is not stream-capable), or a bound off by one (1, 15,
// 3600 refused); a value in a form the service refuses taken (a string, a
// fraction, an exponent, `-0`, a boolean or `null` for an integer, a
// number or `null` for `stream_capable`, a `null` lease); a stream member
// left out taken, on a create as on an update.
#[test]
fn an_action_bodys_stream_settings_are_read_as_its_table_takes_them() {
    let name = r#""action_name":"orders.read""#;
    // The body with `stream_capable`, the duration and the lease as given.
    let read = |stream: [&str; 3]| {
        let mut members = ACTION_REST;
        members[4] = stream[0];
        members[5] = stream[1];
        members[6] = stream[2];
        let members = members.join(",");
        let create = action_create_body(format!("{{{name},{members}}}").as_bytes()).unwrap();
        let file = format!("{{{members}}}");
        let update = action_update_body(file.as_bytes(), revision("2").unwrap()).unwrap();
        let settings = |body: ActionBody| match body {
            ActionBody::Copied(copied) => Some((
                copied.stream_capable,
                copied.max_stream_duration_seconds,
                copied.max_session_lease_seconds,
            )),
            ActionBody::Unaccepted => None,
        };
        let (create, update) = (settings(create.1), settings(update.1));
        assert_eq!(create, update, "{members}");
        create
    };
    let capable = |value: &str| format!(r#""stream_capable":{value}"#);
    let duration = |value: &str| format!(r#""max_stream_duration_seconds":{value}"#);
    let lease = |value: &str| format!(r#""max_session_lease_seconds":{value}"#);
    for (stream, taken) in [
        (["true", "1", "1"], Some((true, Some(1), 1))),
        (["true", "3600", "15"], Some((true, Some(3600), 15))),
        (["true", "null", "15"], Some((true, None, 15))),
        (["false", "null", "1"], Some((false, None, 1))),
        (["false", " null ", " 15 "], Some((false, None, 15))),
        (["true", "60", "7"], Some((true, Some(60), 7))),
        // The lease out of range, or in a form the service refuses.
        (["true", "null", "0"], None),
        (["true", "null", "16"], None),
        (["true", "null", "-1"], None),
        (["true", "null", "-0"], None),
        (["true", "null", "4294967311"], None),
        (["true", "null", "18446744073709551631"], None),
        (["true", "null", "15.0"], None),
        (["true", "null", "1e1"], None),
        (["true", "null", r#""15""#], None),
        (["true", "null", "null"], None),
        (["true", "null", "true"], None),
        // The duration out of range, or in a form the service refuses.
        (["true", "0", "15"], None),
        (["true", "3601", "15"], None),
        (["true", "-1", "15"], None),
        (["true", "4294970896", "15"], None),
        (["true", "60.5", "15"], None),
        (["true", "6e1", "15"], None),
        (["true", r#""60""#, "15"], None),
        (["true", r#""null""#, "15"], None),
        (["true", "false", "15"], None),
        // A duration, even in range, without `stream_capable`.
        (["false", "60", "15"], None),
        (["false", "1", "1"], None),
        (["false", "3600", "15"], None),
        // `stream_capable` in a form the service refuses.
        (["null", "null", "15"], None),
        (["1", "null", "15"], None),
        (["\"true\"", "60", "15"], None),
        (["[true]", "60", "15"], None),
    ] {
        let members = [capable(stream[0]), duration(stream[1]), lease(stream[2])];
        let members = [
            members[0].as_str(),
            members[1].as_str(),
            members[2].as_str(),
        ];
        assert_eq!(read(members), taken, "{stream:?}");
    }
    // Each stream member left out, on a create and on an update.
    for index in 4..7 {
        let mut members = ACTION_REST.to_vec();
        members.remove(index);
        let members = members.join(",");
        let create = action_create_body(format!("{{{name},{members}}}").as_bytes()).unwrap();
        assert_eq!(create.1, ActionBody::Unaccepted, "{index}");
        let file = format!("{{{members}}}");
        let update = action_update_body(file.as_bytes(), revision("2").unwrap()).unwrap();
        assert_eq!(update.1, ActionBody::Unaccepted, "{index}");
    }
}

// Mutants: an action create's or update's cap raised (the keyset create's
// taken for it, or off by one) or not checked; an update's checked on the
// file alone.
#[test]
fn an_action_body_is_at_most_64_kib() {
    // A file of `size` bytes: `{"a":"xx..x"}`.
    let file = |size: usize| format!("{{\"a\":\"{}\"}}", "x".repeat(size - 8)).into_bytes();
    let whole = file(MAX_BODY_BYTES);
    assert_eq!(
        action_create_body(&whole).map(|(body, _)| body),
        Ok(whole.clone())
    );
    let over = file(MAX_BODY_BYTES + 1);
    let file_too_large = Err(BodyError::FileTooLarge(MAX_BODY_BYTES));
    assert_eq!(
        action_create_body(&over).map(|(body, _)| body),
        file_too_large
    );
    let at_7 = revision("7").unwrap();
    assert_eq!(
        action_update_body(&over, at_7).map(|(body, _)| body),
        file_too_large
    );
    // At its cap, the update's `expected_revision` pushes it over.
    assert_eq!(
        action_update_body(&whole, at_7).map(|(body, _)| body),
        Err(BodyError::TooLarge(MAX_BODY_BYTES))
    );
    let member = ",\"expected_revision\":7";
    let fits = file(MAX_BODY_BYTES - member.len());
    assert_eq!(
        action_update_body(&fits, at_7).map(|(body, _)| body.len()),
        Ok(MAX_BODY_BYTES)
    );
}

// Mutants: a copied member not taken, or taken from a nested object; a
// value's span off (its whitespace or the next member's text in it); the
// status's escape not decoded; a `null` `expires_at` not taken, or a
// `null` taken for another member; a number the service does not take as
// an `i64` (a fraction, an exponent, a leading zero or `-0`, out of range)
// taken; a body without one of the three, or with one in another form,
// giving members (a partial or empty set compared); a window the service
// refuses (an `expires_at` not after `effective_at`, a time out of its
// range, either bound off by one) giving members; the file the scan
// refuses giving a body.
#[test]
fn the_members_the_service_copies_are_taken_as_it_takes_them() {
    let number = |text: &str| Value::Number(text.to_owned());
    assert_eq!(
        copied(
            br#"{ "p":{"status":"x"}, "expires_at" : null , "status" : "en\u0061bled" ,
            "effective_at" : -1767225600000000 }"#
        ),
        Some([
            ("status", Value::String("enabled".to_owned())),
            ("effective_at", number("-1767225600000000")),
            ("expires_at", Value::Null),
        ])
    );
    // The window's bounds: the service's earliest and latest times.
    assert_eq!(
        copied(br#"{"status":"dis\u0061bled","effective_at":0,"expires_at":9223372036854775806}"#),
        Some([
            ("status", Value::String("disabled".to_owned())),
            ("effective_at", number("0")),
            ("expires_at", number("9223372036854775806")),
        ])
    );
    assert!(
        copied(br#"{"status":"enabled","effective_at":-210866803200000000,"expires_at":null}"#)
            .is_some()
    );
    assert!(
        copied(br#"{"status":"enabled","effective_at":-210866803200000000,"expires_at":-210866803199999999}"#)
            .is_some()
    );
    let whole = r#""status":"enabled","effective_at":1,"expires_at":null"#;
    for members in [
        r#""effective_at":1,"expires_at":null"#,
        r#""status":"enabled","expires_at":null"#,
        r#""status":"enabled","effective_at":1"#,
        r#""status":1,"effective_at":1,"expires_at":null"#,
        r#""status":"enabled","effective_at":"1","expires_at":null"#,
        r#""status":"enabled","effective_at":1,"expires_at":"null""#,
        r#""status":null,"effective_at":1,"expires_at":null"#,
        r#""status":"x","effective_at":1,"expires_at":null"#,
        r#""status":"Enabled","effective_at":1,"expires_at":null"#,
        r#""status":"enabled ","effective_at":1,"expires_at":null"#,
        r#""status":["enabled"],"effective_at":1,"expires_at":null"#,
        r#""status":"enabled","effective_at":null,"expires_at":null"#,
        r#""status":"enabled","effective_at":1.0,"expires_at":null"#,
        r#""status":"enabled","effective_at":1e3,"expires_at":null"#,
        r#""status":"enabled","effective_at":01,"expires_at":null"#,
        r#""status":"enabled","effective_at":-0,"expires_at":null"#,
        r#""status":"enabled","effective_at":9223372036854775808,"expires_at":null"#,
        r#""status":"enabled","effective_at":-9223372036854775809,"expires_at":null"#,
        r#""status":"enabled","effective_at":1,"expires_at":true"#,
        r#""status":"enabled","effective_at":1,"expires_at":{}"#,
        r#""p":{"status":"enabled","effective_at":1,"expires_at":null}"#,
        // A window the service refuses (`window`): an `expires_at` not
        // after `effective_at`, a time out of its range.
        r#""status":"enabled","effective_at":1,"expires_at":1"#,
        r#""status":"enabled","effective_at":2,"expires_at":1"#,
        r#""status":"enabled","effective_at":-210866803200000001,"expires_at":null"#,
        r#""status":"enabled","effective_at":-9223372036854775808,"expires_at":null"#,
        r#""status":"enabled","effective_at":1,"expires_at":9223372036854775807"#,
        r#""status":"enabled","effective_at":9223372036854775807,"expires_at":null"#,
        "",
    ] {
        assert_ne!(members, whole);
        let file = format!("{{{members}}}");
        let scanned = keyset_body(file.as_bytes(), false);
        if members.contains(":01,") {
            // A leading zero is no JSON number: the scan refuses it.
            assert!(scanned.is_err(), "{file}");
            continue;
        }
        assert_eq!(scanned, Ok((file.clone().into_bytes(), None)), "{file}");
    }
    assert!(copied(format!("{{{whole}}}").as_bytes()).is_some());
    for file in [
        r#"{"status":"enabled","effective_at":1,"expires_at":null"#,
        r#"{"status":"enabled","status":"enabled"}"#,
        "",
    ] {
        assert!(keyset_body(file.as_bytes(), false).is_err(), "{file}");
    }
}

/// A service create's file of `members`, each a `"name":value` text.
fn service_file(members: &[&str]) -> String {
    format!("{{{}}}", members.join(","))
}

/// What the service reads of the service create's `file`.
fn service_create(file: &str) -> ServiceBody {
    let (body, read) = service_create_body(file.as_bytes()).unwrap();
    assert_eq!(body, file.as_bytes());
    read
}

/// What the service reads of the service update's `file` at revision 4.
fn service_update(file: &str) -> ServiceBody {
    service_update_body(file.as_bytes(), revision("4").unwrap())
        .unwrap()
        .1
}

const SERVICE_MEMBERS: [&str; 5] = [
    r#""name":"bill\u0069ng""#,
    r#""max_scopes":["b","a\u0021","b"]"#,
    r#""max_resource_constraints" : {"z":["1","\u0079"],"a":[]}"#,
    r#""resource_server_ids":["rs_b","rs_a","rs_\u0063"]"#,
    r#""status":"enabled""#,
];

// Mutants: a member's value not decoded, its order or duplicates changed
// (the scopes), the audiences not sorted, the constraints' numbers or
// members changed; an update read with its audiences, or a create without
// them; the short disable not taken with whitespace, or taken with a
// member more.
#[test]
fn a_service_body_is_read_as_the_service_reads_it() {
    let strings = |list: &[&str]| list.iter().map(|item| (*item).to_owned()).collect();
    let constraints = Value::Object(vec![
        (
            "z".to_owned(),
            Value::Array(vec![
                Value::String("1".to_owned()),
                Value::String("y".to_owned()),
            ]),
        ),
        ("a".to_owned(), Value::Array(Vec::new())),
    ]);
    let copied = ServiceCopied {
        name: "billing".to_owned(),
        status: "enabled".to_owned(),
        max_scopes: strings(&["b", "a!", "b"]),
        max_resource_constraints: constraints,
        resource_server_ids: Some(strings(&["rs_a", "rs_b", "rs_c"])),
    };
    assert_eq!(
        service_create(&service_file(&SERVICE_MEMBERS)),
        ServiceBody::Copied(copied.clone())
    );
    let update_members = [
        SERVICE_MEMBERS[0],
        SERVICE_MEMBERS[1],
        SERVICE_MEMBERS[2],
        r#""status":"disabled""#,
    ];
    let updated = ServiceCopied {
        status: "disabled".to_owned(),
        resource_server_ids: None,
        ..copied
    };
    assert_eq!(
        service_update(&service_file(&update_members)),
        ServiceBody::Copied(updated)
    );
    for file in [
        r#"{"status":"disabled"}"#,
        " {\n\"status\" : \"dis\\u0061bled\" } ",
    ] {
        assert_eq!(service_update(file), ServiceBody::ShortDisable, "{file}");
    }
    for file in [
        r#"{"status":"enabled"}"#,
        r#"{"status":"disabled","name":"n"}"#,
        r#"{"status":["disabled"]}"#,
        r#"{"p":{"status":"disabled"}}"#,
        // An update with the audiences: a member its body does not take.
        &service_file(&SERVICE_MEMBERS),
    ] {
        assert_eq!(service_update(file), ServiceBody::Unaccepted, "{file}");
    }
    // A create without the audiences, or with the members of the short
    // disable, is no create the service takes.
    assert_eq!(
        service_create(&service_file(&update_members)),
        ServiceBody::Unaccepted
    );
    assert_eq!(
        service_create(r#"{"status":"disabled"}"#),
        ServiceBody::Unaccepted
    );
}

// Mutants: a value the service or its tables refuse taken (a name the
// column refuses, a status, a scope that is no token, constraints that
// are no object or that the reader cannot read, an audience twice, empty,
// over its column's bound or over the list-set bound, a member left out or
// added); a value they take refused.
#[test]
fn a_service_body_the_service_refuses_is_still_sent() {
    let with = |index: usize, member: &str| {
        let mut members = SERVICE_MEMBERS;
        members[index] = member;
        service_file(&members)
    };
    let long_name = format!(r#""name":"{}""#, "n".repeat(2048));
    let longer_name = format!(r#""name":"{}""#, "n".repeat(2049));
    let long_id = format!(r#""resource_server_ids":["{}"]"#, "r".repeat(255));
    let longer_id = format!(r#""resource_server_ids":["{}"]"#, "r".repeat(256));
    let ids = |count: usize| {
        let ids: Vec<String> = (0..count).map(|n| format!(r#""rs_{n:04}""#)).collect();
        format!(r#""resource_server_ids":[{}]"#, ids.join(","))
    };
    let (most, more) = (ids(1_024), ids(1_025));
    for (file, taken) in [
        (with(0, &long_name), true),
        (with(0, &longer_name), false),
        (with(0, r#""name":"""#), false),
        (with(0, r#""name":"a b""#), false),
        (with(0, r#""name":"a\tb""#), false),
        (with(0, r#""name":"a\u007fb""#), false),
        (with(0, r#""name":"\u00e9""#), true),
        (with(0, r#""name":7"#), false),
        (with(1, r#""max_scopes":[]"#), true),
        (with(1, r#""max_scopes":["a b"]"#), false),
        (with(1, r#""max_scopes":[""]"#), false),
        (with(1, r#""max_scopes":[1]"#), false),
        (with(1, r#""max_scopes":"read""#), false),
        (with(2, r#""max_resource_constraints":{}"#), true),
        (with(2, r#""max_resource_constraints":[]"#), false),
        (with(2, r#""max_resource_constraints":null"#), false),
        (with(2, r#""max_resource_constraints":"{}""#), false),
        // A member that is not a list of strings.
        (
            with(2, r#""max_resource_constraints":{"n":["a"],"m":[]}"#),
            true,
        ),
        (with(2, r#""max_resource_constraints":{"n":100}"#), false),
        (with(2, r#""max_resource_constraints":{"n":"a"}"#), false),
        (
            with(2, r#""max_resource_constraints":{"n":["a",1]}"#),
            false,
        ),
        (
            with(2, r#""max_resource_constraints":{"n":[["a"]]}"#),
            false,
        ),
        (with(3, r#""resource_server_ids":[]"#), true),
        (with(3, &long_id), true),
        (with(3, &longer_id), false),
        (with(3, r#""resource_server_ids":[""]"#), false),
        (with(3, r#""resource_server_ids":["rs_a","rs_a"]"#), false),
        (
            with(3, r#""resource_server_ids":["rs_a","rs_\u0061"]"#),
            false,
        ),
        (with(3, r#""resource_server_ids":[1]"#), false),
        (with(3, &most), true),
        (with(3, &more), false),
        (with(4, r#""status":"disabled""#), true),
        (with(4, r#""status":"Enabled""#), false),
        (with(4, r#""status":null"#), false),
        (service_file(&SERVICE_MEMBERS[..4]), false),
        (
            format!(
                "{},\"tenant_id\":\"ten_1\"}}",
                service_file(&SERVICE_MEMBERS).trim_end_matches('}')
            ),
            false,
        ),
    ] {
        let read = service_create(&file);
        assert_eq!(
            matches!(read, ServiceBody::Copied(_)),
            taken,
            "{file}: {read:?}"
        );
    }
}

// Mutants: a number the service does not read taken, or one it reads
// refused; a replace that sends `disabled` held to lists of strings; a
// create that sends `disabled`, or a replace that sends `enabled`, not.
#[test]
fn a_disabling_replace_may_hold_any_constraint_value() {
    let update = |constraints: &str, status: &str| {
        service_update(&format!(
            r#"{{"name":"n","max_scopes":[],"max_resource_constraints":{constraints},"status":"{status}"}}"#
        ))
    };
    for (constraints, taken) in [
        (r#"{"n":1.7976931348623157e308}"#, true),
        (r#"{"n":-1e308}"#, true),
        (r#"{"n":1e309}"#, false),
        (r#"{"n":[-1e400]}"#, false),
        (r#"{"n":1e-400}"#, true),
        (r#"{"n":18446744073709551616}"#, true),
        (r#"{"n":"a","m":{"x":[null,true]}}"#, true),
        ("[]", false),
    ] {
        let read = update(constraints, "disabled");
        assert_eq!(
            matches!(read, ServiceBody::Copied(_)),
            taken,
            "{constraints}: {read:?}"
        );
        assert_eq!(update(constraints, "enabled"), ServiceBody::Unaccepted);
        let create = service_create(&format!(
            r#"{{"name":"n","max_scopes":[],"max_resource_constraints":{constraints},"resource_server_ids":[],"status":"disabled"}}"#
        ));
        assert_eq!(create, ServiceBody::Unaccepted, "{constraints}");
    }
}

/// A disabling service update's file whose constraints nest `depth` arrays
/// and objects (the constraints object included), so `depth + 1` in all.
fn service_nested(depth: usize) -> String {
    let mut constraints = "{\"a\":".to_owned();
    constraints.push_str(&"[".repeat(depth - 1));
    constraints.push_str(&"]".repeat(depth - 1));
    constraints.push('}');
    format!(
        r#"{{"name":"n","max_scopes":[],"max_resource_constraints":{constraints},"status":"disabled"}}"#
    )
}

// Mutants: the reader's depth bound off by one (a body of 127 nested
// refused, or one of 128 taken); a value scan whose frames outgrow a small
// stack.
#[test]
fn a_service_body_127_deep_is_read_on_a_256_kib_stack() {
    let results = scanned_on_a_small_stack(|| {
        [126, 127].map(|depth| {
            let file = service_nested(depth);
            service_update_body(file.as_bytes(), revision("4").unwrap()).map(|(_, read)| read)
        })
    });
    let [deepest, deeper] = results;
    assert!(matches!(deepest, Ok(ServiceBody::Copied(_))), "{deepest:?}");
    assert_eq!(deeper, Ok(ServiceBody::Unaccepted));
    // 128 nested (with the empty array beside them, 129 opened) is still
    // sent: the service's 400 is its answer.
    assert_eq!(service_nested(127).matches(['{', '[']).count(), 129);
}

/// A service create's file of the scopes `["read"]`, the constraints
/// `{"p":["<pad>"]}`, no audiences and `status`, `bytes` long in all.
fn service_padded(bytes: usize, status: &str) -> String {
    let frame = |pad: usize| {
        format!(
            r#"{{"name":"n","max_scopes":["read"],"max_resource_constraints":{{"p":["{}"]}},"resource_server_ids":[],"status":"{status}"}}"#,
            "x".repeat(pad)
        )
    };
    frame(bytes - frame(0).len())
}

// Mutants: a service body held to another bound than the route's 64 KiB
// (off by one, or the update's appended revision not counted), or a body
// the service takes refused under it.
#[test]
fn a_service_body_is_held_to_the_routes_bound_only() {
    let fits = service_padded(MAX_BODY_BYTES, "disabled");
    assert!(matches!(
        service_create_body(fits.as_bytes()),
        Ok((body, ServiceBody::Copied(_))) if body == fits.as_bytes()
    ));
    let over = service_padded(MAX_BODY_BYTES + 1, "disabled");
    assert_eq!(
        service_create_body(over.as_bytes()),
        Err(BodyError::FileTooLarge(MAX_BODY_BYTES))
    );
    // An update, `,"expected_revision":4` appended: 22 bytes.
    let update = |bytes: usize, status: &str| {
        service_padded(bytes + 25, status).replace(r#","resource_server_ids":[]"#, "")
    };
    let revision = revision("4").unwrap();
    for status in ["enabled", "disabled"] {
        let fits = update(MAX_BODY_BYTES - 22, status);
        let (body, read) = service_update_body(fits.as_bytes(), revision).unwrap();
        assert_eq!(body.len(), MAX_BODY_BYTES, "{status}");
        assert!(matches!(read, ServiceBody::Copied(_)), "{status}");
        let over = update(MAX_BODY_BYTES - 21, status);
        assert_eq!(
            service_update_body(over.as_bytes(), revision).map(|_| ()),
            Err(BodyError::TooLarge(MAX_BODY_BYTES)),
            "{status}"
        );
    }
}
