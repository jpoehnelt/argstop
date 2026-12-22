use clap::ValueEnum;
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

#[derive(Clone, Copy, ValueEnum)]
pub enum SchemaName {
    Contract,
    Intent,
    Attestation,
    Dsse,
    Webhook,
}

impl SchemaName {
    pub fn as_str(self) -> &'static str {
        match self {
            SchemaName::Contract => "contract",
            SchemaName::Intent => "intent",
            SchemaName::Attestation => "attestation",
            SchemaName::Dsse => "dsse",
            SchemaName::Webhook => "webhook",
        }
    }
}

#[derive(Serialize)]
pub struct SchemaValidationReport {
    pub schema: &'static str,
    pub path: String,
    pub status: &'static str,
}

pub fn schema_str(name: SchemaName) -> &'static str {
    match name {
        SchemaName::Contract => include_str!("../schemas/contract.schema.json"),
        SchemaName::Intent => include_str!("../schemas/intent.schema.json"),
        SchemaName::Attestation => include_str!("../schemas/attestation.schema.json"),
        SchemaName::Dsse => include_str!("../schemas/dsse.schema.json"),
        SchemaName::Webhook => include_str!("../schemas/webhook.schema.json"),
    }
}

pub fn validate_path(name: SchemaName, path: &Path) -> anyhow::Result<SchemaValidationReport> {
    let schema: Value = serde_json::from_str(schema_str(name))?;
    let contents = std::fs::read_to_string(path)?;
    let value: Value = if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
        serde_json::from_str(&contents)?
    } else {
        serde_yaml_ng::from_str(&contents)?
    };
    validate_value(&schema, &value)?;
    Ok(SchemaValidationReport {
        schema: name.as_str(),
        path: path.display().to_string(),
        status: "ok",
    })
}

pub fn validate_value(schema: &Value, value: &Value) -> anyhow::Result<()> {
    let mut errors = Vec::new();
    validate_node(schema, schema, value, "$", &mut errors);
    if errors.is_empty() {
        Ok(())
    } else {
        anyhow::bail!("{}", errors.join("; "))
    }
}

fn resolve_ref<'a>(root: &'a Value, ref_str: &str) -> Option<&'a Value> {
    let rel = ref_str.strip_prefix("#/")?;
    let mut cur = root;
    for part in rel.split('/') {
        cur = cur.get(part)?;
    }
    Some(cur)
}

fn validate_node(
    root: &Value,
    schema: &Value,
    value: &Value,
    path: &str,
    errors: &mut Vec<String>,
) {
    if let Some(ref_str) = schema.get("$ref").and_then(Value::as_str) {
        if let Some(target) = resolve_ref(root, ref_str) {
            validate_node(root, target, value, path, errors);
        } else {
            errors.push(format!("{path} unresolved $ref {ref_str}"));
        }
        return;
    }

    if schema.as_object().is_some_and(|object| object.is_empty()) {
        return;
    }

    if let Some(options) = schema.get("oneOf").and_then(Value::as_array) {
        let matches = options
            .iter()
            .filter(|option| {
                let mut option_errors = Vec::new();
                validate_node(root, option, value, path, &mut option_errors);
                option_errors.is_empty()
            })
            .count();
        if matches != 1 {
            errors.push(format!(
                "{path} matched {matches} oneOf schemas, expected 1"
            ));
        }
    }

    if let Some(expected) = schema.get("const")
        && value != expected
    {
        errors.push(format!("{path} expected const {}", display_json(expected)));
    }

    if let Some(enum_val) = schema.get("enum")
        && let Some(values) = enum_val.as_array()
        && !values.iter().any(|expected| expected == value)
    {
        errors.push(format!("{path} expected one of {}", display_json(enum_val)));
    }

    if let Some(expected_type) = schema.get("type").and_then(Value::as_str) {
        validate_type(expected_type, value, path, errors);
    }

    if let Some(min_length) = schema.get("minLength").and_then(Value::as_u64)
        && value
            .as_str()
            .is_some_and(|string| string.len() < min_length as usize)
    {
        errors.push(format!("{path} shorter than minLength {min_length}"));
    }

    if let Some(pattern) = schema.get("pattern").and_then(Value::as_str)
        && let Some(string) = value.as_str()
    {
        match Regex::new(pattern) {
            Ok(regex) if !regex.is_match(string) => {
                errors.push(format!("{path} does not match pattern {pattern}"));
            }
            Err(err) => {
                errors.push(format!("{path} schema pattern {pattern} is invalid: {err}"));
            }
            _ => {}
        }
    }

    if schema.get("type").and_then(Value::as_str) == Some("object") {
        validate_object(root, schema, value, path, errors);
    }

    if schema.get("type").and_then(Value::as_str) == Some("array") {
        validate_array(root, schema, value, path, errors);
    }
}

fn validate_type(expected_type: &str, value: &Value, path: &str, errors: &mut Vec<String>) {
    let ok = match expected_type {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "number" => value.is_number(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        _ => true,
    };
    if !ok {
        errors.push(format!("{path} expected type {expected_type}"));
    }
}

fn validate_object(
    root: &Value,
    schema: &Value,
    value: &Value,
    path: &str,
    errors: &mut Vec<String>,
) {
    let Some(object) = value.as_object() else {
        return;
    };

    if let Some(required) = schema.get("required").and_then(Value::as_array) {
        for key in required.iter().filter_map(Value::as_str) {
            if !object.contains_key(key) {
                errors.push(format!("{path}.{key} is required"));
            }
        }
    }

    let properties = schema.get("properties").and_then(Value::as_object);
    if let Some(properties) = properties {
        for (key, child_schema) in properties {
            if let Some(child) = object.get(key) {
                validate_node(root, child_schema, child, &child_path(path, key), errors);
            }
        }
    }

    let additional = schema.get("additionalProperties");
    for (key, child) in object {
        if properties.is_some_and(|map| map.contains_key(key)) {
            continue;
        }
        match additional {
            Some(Value::Bool(false)) => {
                errors.push(format!("{path}.{key} is not an allowed property"));
            }
            Some(Value::Object(_)) => {
                if let Some(child_schema) = additional {
                    validate_node(root, child_schema, child, &child_path(path, key), errors);
                }
            }
            _ => {}
        }
    }
}

fn validate_array(
    root: &Value,
    schema: &Value,
    value: &Value,
    path: &str,
    errors: &mut Vec<String>,
) {
    let Some(items) = value.as_array() else {
        return;
    };

    if let Some(min_items) = schema.get("minItems").and_then(Value::as_u64)
        && items.len() < min_items as usize
    {
        errors.push(format!("{path} must contain at least {min_items} items"));
    }

    if let Some(item_schema) = schema.get("items") {
        for (index, item) in items.iter().enumerate() {
            validate_node(root, item_schema, item, &format!("{path}[{index}]"), errors);
        }
    }
}

fn child_path(path: &str, key: &str) -> String {
    format!("{path}.{key}")
}

fn display_json(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "<json>".to_string())
}
