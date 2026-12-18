//! A validator for the subset of JSON Schema draft 2020-12 that the committed schemas use.
//!
//! The validator refuses a keyword or a pattern that it does not implement, so a schema can never
//! pass a document because a constraint was skipped. Each pattern is checked by a small function
//! with the same meaning, because the workspace has no regular expression crate.

use serde_json::Value;
use std::path::Path;

/// The directory of the committed schemas.
pub fn schemas_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas")
}

/// Reads one committed schema.
pub fn load(name: &str) -> Value {
    let path = schemas_dir().join(name);
    serde_json::from_slice(&std::fs::read(&path).expect("the schema reads"))
        .expect("the schema is JSON")
}

const KNOWN: [&str; 21] = [
    "oneOf",
    "$schema",
    "$id",
    "$defs",
    "$ref",
    "title",
    "description",
    "type",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "enum",
    "const",
    "pattern",
    "minimum",
    "maximum",
    "minLength",
    "maxLength",
    "minItems",
    "maxItems",
];

fn lower_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

fn fixed_digits(text: &str, length: usize) -> bool {
    text.len() == length && digits(text)
}

fn digest(text: &str) -> bool {
    text.strip_prefix("sha-256:")
        .is_some_and(|hex| lower_hex(hex, 64))
}

fn identifier(text: &str) -> bool {
    text.split_once('_').is_some_and(|(prefix, hex)| {
        !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_lowercase()) && lower_hex(hex, 32)
    })
}

fn instant(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() == 29
        && fixed_digits(&text[0..4], 4)
        && b[4] == b'-'
        && fixed_digits(&text[5..7], 2)
        && b[7] == b'-'
        && fixed_digits(&text[8..10], 2)
        && b[10] == b'T'
        && fixed_digits(&text[11..13], 2)
        && b[13] == b':'
        && fixed_digits(&text[14..16], 2)
        && b[16] == b':'
        && fixed_digits(&text[17..19], 2)
        && b[19] == b'.'
        && fixed_digits(&text[20..23], 3)
        && (b[23] == b'+' || b[23] == b'-')
        && fixed_digits(&text[24..26], 2)
        && b[26] == b':'
        && fixed_digits(&text[27..29], 2)
}

fn schema_major_one(text: &str) -> bool {
    text.strip_prefix("1.")
        .is_some_and(|minor| digits(minor) && (minor == "0" || !minor.starts_with('0')))
}

fn record_path(text: &str) -> bool {
    let parts: Vec<&str> = text.split('/').collect();
    parts.len() == 3
        && parts[0] == "records"
        && kind(parts[1])
        && parts[2]
            .strip_suffix(".json")
            .is_some_and(|number| fixed_digits(number, 6))
}

fn kind(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

fn pointer(text: &str) -> bool {
    text.starts_with('/') && text[1..].split('/').all(|segment| !segment.contains('/'))
}

fn reason_code(text: &str) -> bool {
    text.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
        && text
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn anchor(text: &str) -> bool {
    text.split_once(':')
        .is_some_and(|(seq, hash)| digits(seq) && digest(hash))
}

fn version_pair(text: &str) -> bool {
    text.split_once('.')
        .is_some_and(|(major, minor)| digits(major) && digits(minor))
}

/// Returns the check for a pattern that a committed schema uses, or `None` for any other.
fn pattern_check(pattern: &str) -> Option<fn(&str) -> bool> {
    let check: fn(&str) -> bool = match pattern {
        "^sha-256:[0-9a-f]{64}$" => digest,
        "^[a-z]+_[0-9a-f]{32}$" => identifier,
        "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}[+-][0-9]{2}:[0-9]{2}$" => {
            instant
        }
        "^1\\.(0|[1-9][0-9]*)$" => schema_major_one,
        "^[0-9a-f]{128}$" => |text| lower_hex(text, 128),
        "^records/[a-z_]+/[0-9]{6}\\.json$" => record_path,
        "^[a-z_]+$" => kind,
        "^(/[^/]*)+$" => pointer,
        "^[A-Z][A-Z0-9_]*$" => reason_code,
        "^[0-9]+:sha-256:[0-9a-f]{64}$" => anchor,
        "^[0-9]+\\.[0-9]+$" => version_pair,
        _ => return None,
    };
    Some(check)
}

fn type_matches(name: &str, value: &Value) -> Result<bool, String> {
    Ok(match name {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "integer" => value.is_u64() || value.is_i64(),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        other => return Err(format!("unknown type {other}")),
    })
}

fn resolve<'a>(root: &'a Value, reference: &str) -> Result<&'a Value, String> {
    let name = reference
        .strip_prefix("#/$defs/")
        .ok_or_else(|| format!("unsupported reference {reference}"))?;
    root["$defs"]
        .get(name)
        .ok_or_else(|| format!("missing definition {name}"))
}

/// Checks that every keyword and pattern of `schema` is one the validator implements.
pub fn check_schema(schema: &Value) -> Result<(), String> {
    fn walk(node: &Value, at: &str) -> Result<(), String> {
        let Some(object) = node.as_object() else {
            return Err(format!("{at}: a schema node is an object"));
        };
        for (keyword, value) in object {
            if !KNOWN.contains(&keyword.as_str()) {
                return Err(format!("{at}: unsupported keyword {keyword}"));
            }
            match keyword.as_str() {
                "pattern" => {
                    let text = value.as_str().ok_or("a pattern is text")?;
                    if pattern_check(text).is_none() {
                        return Err(format!("{at}: unsupported pattern {text}"));
                    }
                }
                "properties" | "$defs" => {
                    for (name, child) in value.as_object().ok_or("a map of schemas")? {
                        walk(child, &format!("{at}/{keyword}/{name}"))?;
                    }
                }
                "oneOf" => {
                    for item in value.as_array().ok_or("expected branches")? {
                        walk(item, at)?;
                    }
                }
                "items" => walk(value, &format!("{at}/items"))?,
                "additionalProperties" if value != &Value::Bool(false) => {
                    return Err(format!("{at}: additionalProperties must be false"));
                }
                _ => {}
            }
        }
        if object.contains_key("properties") && !object.contains_key("additionalProperties") {
            return Err(format!("{at}: an object schema closes its members"));
        }
        Ok(())
    }
    walk(schema, "#")
}

/// Validates `instance` against `schema`, and returns every failure with its location.
pub fn validate(schema: &Value, instance: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    if let Err(problem) = check_schema(schema) {
        errors.push(problem);
        return errors;
    }
    node(schema, schema, instance, "", &mut errors);
    errors
}

fn node(root: &Value, schema: &Value, value: &Value, at: &str, errors: &mut Vec<String>) {
    if let Some(branches) = schema.get("oneOf").and_then(Value::as_array) {
        if branches
            .iter()
            .filter(|s| {
                let mut e = Vec::new();
                node(root, s, value, at, &mut e);
                e.is_empty()
            })
            .count()
            != 1
        {
            errors.push(format!("{at}: expected one matching branch"))
        }
    }
    let fail = |text: String| format!("{at}: {text}");
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        match resolve(root, reference) {
            Ok(target) => node(root, target, value, at, errors),
            Err(problem) => errors.push(format!("{at}: {problem}")),
        }
        return;
    }
    if let Some(types) = schema.get("type") {
        let names: Vec<&str> = match types {
            Value::String(name) => vec![name.as_str()],
            Value::Array(list) => list.iter().filter_map(Value::as_str).collect(),
            _ => vec![],
        };
        let mut any = false;
        for name in &names {
            match type_matches(name, value) {
                Ok(true) => any = true,
                Ok(false) => {}
                Err(problem) => errors.push(fail(problem)),
            }
        }
        if !any {
            errors.push(fail(format!("{value} is not of type {names:?}")));
            return;
        }
    }
    if let Some(allowed) = schema.get("enum").and_then(Value::as_array) {
        if !allowed.contains(value) {
            errors.push(fail(format!("{value} is not one of {allowed:?}")));
        }
    }
    if let Some(expected) = schema.get("const") {
        if expected != value {
            errors.push(fail(format!("{value} is not {expected}")));
        }
    }
    if let Some(text) = value.as_str() {
        let length = text.chars().count() as u64;
        if let Some(pattern) = schema.get("pattern").and_then(Value::as_str) {
            if !pattern_check(pattern).is_some_and(|check| check(text)) {
                errors.push(fail(format!("{text:?} does not match {pattern}")));
            }
        }
        if schema
            .get("minLength")
            .and_then(Value::as_u64)
            .is_some_and(|min| length < min)
        {
            errors.push(fail(format!("{text:?} is too short")));
        }
        if schema
            .get("maxLength")
            .and_then(Value::as_u64)
            .is_some_and(|max| length > max)
        {
            errors.push(fail(format!("{text:?} is too long")));
        }
    }
    if let Some(number) = value
        .as_i64()
        .map(i128::from)
        .or(value.as_u64().map(i128::from))
    {
        if schema
            .get("minimum")
            .and_then(Value::as_i64)
            .is_some_and(|min| number < i128::from(min))
        {
            errors.push(fail(format!("{number} is below the minimum")));
        }
        if schema
            .get("maximum")
            .and_then(Value::as_i64)
            .is_some_and(|max| number > i128::from(max))
        {
            errors.push(fail(format!("{number} is above the maximum")));
        }
    }
    if let Some(list) = value.as_array() {
        let length = list.len() as u64;
        if schema
            .get("minItems")
            .and_then(Value::as_u64)
            .is_some_and(|min| length < min)
        {
            errors.push(fail(format!("{length} items are too few")));
        }
        if schema
            .get("maxItems")
            .and_then(Value::as_u64)
            .is_some_and(|max| length > max)
        {
            errors.push(fail(format!("{length} items are too many")));
        }
        if let Some(items) = schema.get("items") {
            for (index, item) in list.iter().enumerate() {
                node(root, items, item, &format!("{at}/{index}"), errors);
            }
        }
    }
    if let Some(object) = value.as_object() {
        let properties = schema.get("properties").and_then(Value::as_object);
        for name in schema
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(name) = name.as_str() {
                if !object.contains_key(name) {
                    errors.push(format!("{at}: the member {name} is missing"));
                }
            }
        }
        for (name, member) in object {
            match properties.and_then(|map| map.get(name)) {
                Some(child) => node(root, child, member, &format!("{at}/{name}"), errors),
                None if schema.get("additionalProperties") == Some(&Value::Bool(false)) => {
                    errors.push(format!("{at}: the member {name} is not allowed"));
                }
                None => {}
            }
        }
    }
}
