//! The form of the `constraint_versions` of a resource server and of an
//! audience tenant assignment, and the dimension names a resource server's
//! schema defines (identity-registry IR-141; the lead's decision of
//! 2026-12-29, `docs/proposals/m2-decision-record.md`, "For the lead",
//! item 1). Pure functions of the values, without a database: the writers
//! of [`super::workload`] call them (see the module docs of [`super`],
//! "Constraint schemas").
//!
//! A resource server's `constraint_versions` is a nonempty list of schemas,
//! each exactly `{"version":<positive integer>,"dimensions":{...}}`, their
//! versions strictly increasing and including `1`. `dimensions` maps each
//! dimension name to exactly `{"required":<bool>}`, and may be empty. A
//! dimension name is nonempty, at most [`MAX_DIMENSION_NAME_BYTES`] bytes,
//! and neither `version` nor `authorization`, the two members of the v1
//! envelope.
//!
//! An assignment's `constraint_versions` lists the versions it admits:
//! positive integers, strictly increasing, including `1`. Whether its
//! server defines them is not checked here.
//!
//! A positive integer is a JSON number that `serde_json` reads as an
//! unsigned integer above zero: `1.0` and `1e0` are not one, though
//! PostgreSQL's `jsonb` equality takes them for `1`.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

/// The longest dimension name, in bytes (as an ID's bound, 255).
pub(super) const MAX_DIMENSION_NAME_BYTES: usize = 255;

/// The members of the v1 envelope, which no dimension may be named
/// (identity-registry IR-141).
const ENVELOPE_MEMBERS: [&str; 2] = ["version", "authorization"];

/// `value` as a list of strings, or `None` when it is not one: the rule for
/// every member of a grant's `resource_constraints` and of a service
/// identity's `max_resource_constraints`. The exchange's authority read
/// (`persistence::registry`'s `authority` module) takes a row with another
/// member for one the core cannot hold; the writers refuse to write one
/// ([`is_constraint_values`]).
pub(crate) fn string_list(value: &Value) -> Option<Vec<&str>> {
    value.as_array()?.iter().map(Value::as_str).collect()
}

/// Whether every member of `constraints` is a list of strings
/// ([`string_list`]). Member names are not checked against a schema.
pub(super) fn is_constraint_values(constraints: &Map<String, Value>) -> bool {
    constraints
        .values()
        .all(|values| string_list(values).is_some())
}

/// Whether `versions` is a resource server's `constraint_versions` in the
/// form of the module docs.
pub(super) fn is_server_schema(versions: &[Value]) -> bool {
    version_one_names(versions).is_some()
}

/// Whether `versions` is an assignment's `constraint_versions` in the form
/// of the module docs. Also read by the exchange's authority read
/// (`persistence::registry`'s `authority` module), which takes a value of
/// another form for one the core cannot hold.
pub(crate) fn is_assignment_versions(versions: &[Value]) -> bool {
    let Some(numbers) = versions.iter().map(positive).collect::<Option<Vec<u64>>>() else {
        return false;
    };
    is_versions(&numbers)
}

/// The dimension names version 1 of the resource server schema `versions`
/// defines, or `None` when `versions` is not in the form of the module
/// docs (it then defines no names).
pub(super) fn version_one_names(versions: &[Value]) -> Option<BTreeSet<&str>> {
    let schemas = versions
        .iter()
        .map(schema)
        .collect::<Option<Vec<(u64, &Map<String, Value>)>>>()?;
    let numbers: Vec<u64> = schemas.iter().map(|(version, _)| *version).collect();
    if !is_versions(&numbers) {
        return None;
    }
    // `is_versions` holds: the first schema is version 1.
    let (_, dimensions) = schemas.first()?;
    Some(dimensions.keys().map(String::as_str).collect())
}

/// The dimensions version 1 of the resource server schema `versions`
/// defines, each with whether it is required, sorted by name byte-wise, or
/// `None` when `versions` is not in the form of the module docs. Read by
/// the exchange's authority read, as [`is_assignment_versions`] is.
pub(crate) fn version_one_dimensions(versions: &[Value]) -> Option<Vec<(&str, bool)>> {
    let names = version_one_names(versions)?;
    // `version_one_names` holds: the first element is a schema of the form,
    // each of its rules exactly `{"required":<bool>}`.
    let dimensions = versions.first()?.get("dimensions")?;
    names
        .into_iter()
        .map(|name| {
            let required = dimensions.get(name)?.get("required")?.as_bool()?;
            Some((name, required))
        })
        .collect()
}

/// Whether version 1 of the stored resource server schema whose `jsonb`
/// text is `stored` defines every name of `required`. A stored value that
/// does not parse as a list (nested to `serde_json`'s recursion limit, say)
/// or is not in the form of the module docs defines no names, so only an
/// empty `required` passes then. A `required` holding an empty name, which
/// no schema defines, passes whole: the column's domain refuses it when the
/// action is written, as a value the database refuses, whatever its other
/// names.
pub(super) fn defines_all(stored: &str, required: &[String]) -> bool {
    if required.is_empty() || required.iter().any(String::is_empty) {
        return true;
    }
    let Ok(versions) = serde_json::from_str::<Vec<Value>>(stored) else {
        return false;
    };
    let Some(names) = version_one_names(&versions) else {
        return false;
    };
    required.iter().all(|name| names.contains(name.as_str()))
}

/// Whether `numbers` is nonempty, strictly increasing and starts at `1`:
/// with every number positive, strictly increasing numbers include `1`
/// exactly when the first is `1`.
fn is_versions(numbers: &[u64]) -> bool {
    numbers.first() == Some(&1) && numbers.windows(2).all(|pair| pair[0] < pair[1])
}

/// The version and the dimensions of one schema, exactly
/// `{"version","dimensions"}`, or `None`.
fn schema(element: &Value) -> Option<(u64, &Map<String, Value>)> {
    let object = element.as_object()?;
    if object.len() != 2 {
        return None;
    }
    let version = positive(object.get("version")?)?;
    let dimensions = object.get("dimensions")?.as_object()?;
    dimensions
        .iter()
        .all(|(name, rule)| is_dimension_name(name) && is_rule(rule))
        .then_some((version, dimensions))
}

/// Whether `name` may name a dimension.
fn is_dimension_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_DIMENSION_NAME_BYTES && !ENVELOPE_MEMBERS.contains(&name)
}

/// Whether `rule` is exactly `{"required":<bool>}`.
fn is_rule(rule: &Value) -> bool {
    rule.as_object()
        .is_some_and(|rule| rule.len() == 1 && rule.get("required").is_some_and(Value::is_boolean))
}

/// `value` as a positive integer, or `None`.
fn positive(value: &Value) -> Option<u64> {
    value.as_u64().filter(|number| *number > 0)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn constraint_values_are_lists_of_strings() {
        let is = |value: Value| is_constraint_values(value.as_object().unwrap());
        for taken in [
            json!({}),
            json!({"env": []}),
            json!({"projects": ["b", "a", "a"], "": [""]}),
        ] {
            assert!(is(taken.clone()), "{taken}");
        }
        for refused in [
            json!({"env": "prod"}),
            json!({"env": null}),
            json!({"env": 1}),
            json!({"env": {}}),
            json!({"env": [1]}),
            json!({"env": [null]}),
            json!({"env": [["prod"]]}),
            json!({"env": ["prod"], "version": 1}),
        ] {
            assert!(!is(refused.clone()), "{refused}");
        }
    }

    fn list(value: Value) -> Vec<Value> {
        match value {
            Value::Array(elements) => elements,
            other => panic!("not a list: {other}"),
        }
    }

    #[test]
    fn a_server_schema_takes_only_its_form() {
        let long = "d".repeat(MAX_DIMENSION_NAME_BYTES);
        let too_long = "d".repeat(MAX_DIMENSION_NAME_BYTES + 1);
        // A name of 255 bytes, counted in bytes: 85 three-byte characters.
        let long_utf8 = "\u{20ac}".repeat(85);
        let too_long_utf8 = format!("{long_utf8}x");
        let accepted = [
            json!([{"version": 1, "dimensions": {}}]),
            json!([{"version": 1, "dimensions": {"project": {"required": true}}}]),
            json!([{"dimensions": {"env": {"required": false}}, "version": 1}]),
            json!([
                {"version": 1, "dimensions": {"project": {"required": true}}},
                {"version": 2, "dimensions": {}},
                {"version": 7, "dimensions": {"env": {"required": false}}},
            ]),
            json!([{"version": 1, "dimensions": {long.clone(): {"required": true}}}]),
            json!([{"version": 1, "dimensions": {long_utf8: {"required": true}}}]),
            json!([{"version": 1, "dimensions": {"Version": {"required": true}}}]),
            json!([{"version": 1, "dimensions": {" ": {"required": true}}}]),
        ];
        for versions in accepted {
            assert!(is_server_schema(&list(versions.clone())), "{versions}");
        }
        let refused = [
            // Empty, or not schemas.
            json!([]),
            json!([1]),
            json!([1, 2]),
            json!(["1"]),
            json!([null]),
            json!([[]]),
            json!([{"v": 1}]),
            // Missing or extra members.
            json!([{"version": 1}]),
            json!([{"dimensions": {}}]),
            json!([{}]),
            json!([{"version": 1, "dimensions": {}, "extra": true}]),
            // Versions: positive integers, strictly increasing, from 1.
            json!([{"version": 0, "dimensions": {}}]),
            json!([{"version": -1, "dimensions": {}}]),
            json!([{"version": 1.0, "dimensions": {}}]),
            json!([{"version": 1.5, "dimensions": {}}]),
            json!([{"version": "1", "dimensions": {}}]),
            json!([{"version": null, "dimensions": {}}]),
            json!([{"version": true, "dimensions": {}}]),
            json!([{"version": 2, "dimensions": {}}]),
            json!([{"version": 2, "dimensions": {}}, {"version": 1, "dimensions": {}}]),
            json!([{"version": 1, "dimensions": {}}, {"version": 1, "dimensions": {}}]),
            json!([
                {"version": 1, "dimensions": {}},
                {"version": 3, "dimensions": {}},
                {"version": 2, "dimensions": {}},
            ]),
            // A later schema of a bad form refuses the list.
            json!([{"version": 1, "dimensions": {}}, {"version": 2}]),
            // Dimensions: an object of rules.
            json!([{"version": 1, "dimensions": null}]),
            json!([{"version": 1, "dimensions": []}]),
            json!([{"version": 1, "dimensions": ["project"]}]),
            json!([{"version": 1, "dimensions": {"project": true}}]),
            json!([{"version": 1, "dimensions": {"project": {}}}]),
            json!([{"version": 1, "dimensions": {"project": {"required": "true"}}}]),
            json!([{"version": 1, "dimensions": {"project": {"required": 1}}}]),
            json!([{"version": 1, "dimensions": {"project": {"required": null}}}]),
            json!([{"version": 1, "dimensions": {"project": {"optional": true}}}]),
            json!([{"version": 1, "dimensions": {"project": {"required": true, "x": 1}}}]),
            // Names.
            json!([{"version": 1, "dimensions": {"": {"required": true}}}]),
            json!([{"version": 1, "dimensions": {"version": {"required": true}}}]),
            json!([{"version": 1, "dimensions": {"authorization": {"required": false}}}]),
            json!([{"version": 1, "dimensions": {too_long: {"required": true}}}]),
            json!([{"version": 1, "dimensions": {too_long_utf8: {"required": true}}}]),
            json!([
                {"version": 1, "dimensions": {}},
                {"version": 2, "dimensions": {"version": {"required": true}}},
            ]),
        ];
        for versions in refused {
            assert!(!is_server_schema(&list(versions.clone())), "{versions}");
            assert_eq!(
                version_one_names(&list(versions.clone())),
                None,
                "{versions}"
            );
        }
    }

    #[test]
    fn assignment_versions_take_only_their_form() {
        for versions in [
            json!([1]),
            json!([1, 2]),
            json!([1, 3, 10]),
            json!([1, u64::MAX]),
        ] {
            assert!(
                is_assignment_versions(&list(versions.clone())),
                "{versions}"
            );
        }
        for versions in [
            json!([]),
            json!([2]),
            json!([0]),
            json!([0, 1]),
            json!([-1, 1]),
            json!([1.0]),
            json!([1, 2.0]),
            json!([1.5]),
            json!(["1"]),
            json!([null]),
            json!([true]),
            json!([1, 1]),
            json!([2, 1]),
            json!([1, 3, 2]),
            json!([[1]]),
            json!([{"version": 1, "dimensions": {}}]),
        ] {
            assert!(
                !is_assignment_versions(&list(versions.clone())),
                "{versions}"
            );
        }
    }

    #[test]
    fn version_one_defines_the_names() {
        let versions = list(json!([
            {"version": 1, "dimensions": {"project": {"required": true}, "env": {"required": false}}},
            {"version": 2, "dimensions": {"team": {"required": true}}},
        ]));
        let names = version_one_names(&versions).unwrap();
        assert_eq!(names.into_iter().collect::<Vec<_>>(), ["env", "project"]);
        let empty = list(json!([{"version": 1, "dimensions": {}}]));
        assert!(version_one_names(&empty).unwrap().is_empty());
        // Only version 1 counts.
        let only_later = list(json!([
            {"version": 1, "dimensions": {}},
            {"version": 2, "dimensions": {"team": {"required": true}}},
        ]));
        assert!(version_one_names(&only_later).unwrap().is_empty());
    }

    #[test]
    fn version_one_gives_its_dimensions_with_their_rules() {
        let versions = list(json!([
            {"version": 1, "dimensions": {"project": {"required": true}, "env": {"required": false}}},
            {"version": 2, "dimensions": {"team": {"required": true}}},
        ]));
        assert_eq!(
            version_one_dimensions(&versions).unwrap(),
            [("env", false), ("project", true)]
        );
        let empty = list(json!([{"version": 1, "dimensions": {}}]));
        assert_eq!(version_one_dimensions(&empty).unwrap(), []);
        for refused in [
            json!([]),
            json!([1]),
            json!([{"version": 2, "dimensions": {}}]),
            json!([{"version": 1, "dimensions": {"project": {"required": "yes"}}}]),
            json!([{"version": 1, "dimensions": {"version": {"required": true}}}]),
        ] {
            assert_eq!(
                version_one_dimensions(&list(refused.clone())),
                None,
                "{refused}"
            );
        }
    }

    #[test]
    fn a_stored_schema_defines_what_its_version_one_names() {
        let stored = r#"[{"version": 1, "dimensions": {"project": {"required": true}, "env": {"required": false}}}, {"version": 2, "dimensions": {"team": {"required": false}}}]"#;
        let strings = |names: &[&str]| {
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>()
        };
        let cases: [(&str, &[&str], bool); 19] = [
            (stored, &[], true),
            // An empty name is the column domain's refusal, not this one's.
            (stored, &[""], true),
            (stored, &["", "project"], true),
            (stored, &["", "team"], true),
            ("[1]", &[""], true),
            (stored, &["project"], true),
            (stored, &["env", "project"], true),
            (stored, &["project", "project"], true),
            (stored, &["team"], false),
            (stored, &["project", "team"], false),
            (stored, &["Project"], false),
            // A malformed stored value defines no names; an empty list
            // still passes.
            ("[1]", &["project"], false),
            ("[1]", &[], true),
            ("[]", &["project"], false),
            (r#"[{"v": 1}]"#, &["project"], false),
            (
                r#"[{"version": 1.0, "dimensions": {"project": {"required": true}}}]"#,
                &["project"],
                false,
            ),
            (r#"{"version": 1}"#, &["project"], false),
            ("not json", &["project"], false),
            ("not json", &[], true),
        ];
        for (stored, required, expected) in cases {
            assert_eq!(
                defines_all(stored, &strings(required)),
                expected,
                "{stored} {required:?}"
            );
        }
        // Nested past `serde_json`'s recursion limit (written outside the
        // service only): it does not parse, so it defines no names.
        let deep = format!(
            "[{{\"version\": 1, \"dimensions\": {{\"project\": {{\"required\": true}}}}, \"x\": {}{}}}]",
            "[".repeat(200),
            "]".repeat(200)
        );
        assert!(!defines_all(&deep, &strings(&["project"])));
    }
}
