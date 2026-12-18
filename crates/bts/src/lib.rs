//! BTS value type expressions.
//!
//! This crate owns the closed grammar from BTS T-1..T-7. BENC canonicalisation lives in
//! `blockies-benc`; validator/runtime logic lives in later A1 crates.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Primitive {
    Null,
    Boolean,
    Integer,
    Number,
    Decimal,
    String,
    Bytes,
    Date,
    Time,
    Datetime,
    Duration,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BtsType {
    Primitive {
        name: Primitive,
    },
    Array {
        items: Box<BtsType>,
    },
    Tuple {
        items: Vec<BtsType>,
    },
    Record {
        properties: BTreeMap<String, BtsType>,
        additional_properties: bool,
    },
    Map {
        values: Box<BtsType>,
    },
    Union {
        variants: Vec<BtsType>,
    },
    Literal {
        value: Value,
    },
    Enum {
        values: Vec<String>,
    },
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtsTypeError(pub String);

impl std::fmt::Display for BtsTypeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BtsTypeError {}

impl BtsType {
    /// Parse and validate a type expression from JSON text.
    pub fn parse_str(text: &str) -> Result<Self, BtsTypeError> {
        let value: Value =
            serde_json::from_str(text).map_err(|e| BtsTypeError(format!("invalid JSON: {e}")))?;
        Self::from_value(value)
    }

    /// Parse and validate a type expression from a JSON value.
    pub fn from_value(value: Value) -> Result<Self, BtsTypeError> {
        check_type_shape(&value)?;
        let ty: BtsType = serde_json::from_value(value)
            .map_err(|e| BtsTypeError(format!("invalid BTS type expression: {e}")))?;
        ty.validate()?;
        Ok(ty)
    }

    pub fn validate(&self) -> Result<(), BtsTypeError> {
        match self {
            BtsType::Primitive { .. } | BtsType::Unknown | BtsType::Literal { .. } => Ok(()),
            BtsType::Array { items } => items.validate(),
            BtsType::Tuple { items } => {
                for item in items {
                    item.validate()?;
                }
                Ok(())
            }
            BtsType::Record { properties, .. } => {
                for prop in properties.values() {
                    prop.validate()?;
                }
                Ok(())
            }
            BtsType::Map { values } => values.validate(),
            BtsType::Union { variants } => {
                if variants.is_empty() {
                    return Err(BtsTypeError("union must have one or more variants".into()));
                }
                for variant in variants {
                    variant.validate()?;
                }
                Ok(())
            }
            BtsType::Enum { values } => {
                if values.is_empty() {
                    return Err(BtsTypeError("enum must list at least one value".into()));
                }
                let mut seen = std::collections::BTreeSet::new();
                for value in values {
                    if !seen.insert(value) {
                        return Err(BtsTypeError("enum values must be unique".into()));
                    }
                }
                Ok(())
            }
        }
    }
}

fn check_keys(
    object: &serde_json::Map<String, Value>,
    allowed: &[&str],
) -> Result<(), BtsTypeError> {
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(BtsTypeError(format!(
                "unknown field {key} on type expression"
            )));
        }
    }
    Ok(())
}

fn check_type_shape(value: &Value) -> Result<(), BtsTypeError> {
    let Some(object) = value.as_object() else {
        return Err(BtsTypeError("type expression must be an object".into()));
    };
    let Some(kind) = object.get("kind").and_then(Value::as_str) else {
        return Err(BtsTypeError("type expression missing kind".into()));
    };
    match kind {
        "primitive" => check_keys(object, &["kind", "name"]),
        "array" => {
            check_keys(object, &["kind", "items"])?;
            check_type_shape(
                object
                    .get("items")
                    .ok_or_else(|| BtsTypeError("array missing items".into()))?,
            )
        }
        "tuple" => {
            check_keys(object, &["kind", "items"])?;
            let items = object
                .get("items")
                .and_then(Value::as_array)
                .ok_or_else(|| BtsTypeError("tuple items must be an array".into()))?;
            for item in items {
                check_type_shape(item)?;
            }
            Ok(())
        }
        "record" => {
            check_keys(object, &["kind", "properties", "additional_properties"])?;
            let props = object
                .get("properties")
                .and_then(Value::as_object)
                .ok_or_else(|| BtsTypeError("record properties must be an object".into()))?;
            for prop in props.values() {
                check_type_shape(prop)?;
            }
            if !object
                .get("additional_properties")
                .map(Value::is_boolean)
                .unwrap_or(false)
            {
                return Err(BtsTypeError(
                    "record additional_properties must be boolean".into(),
                ));
            }
            Ok(())
        }
        "map" => {
            check_keys(object, &["kind", "values"])?;
            check_type_shape(
                object
                    .get("values")
                    .ok_or_else(|| BtsTypeError("map missing values".into()))?,
            )
        }
        "union" => {
            check_keys(object, &["kind", "variants"])?;
            let variants = object
                .get("variants")
                .and_then(Value::as_array)
                .ok_or_else(|| BtsTypeError("union variants must be an array".into()))?;
            if variants.is_empty() {
                return Err(BtsTypeError("union must have one or more variants".into()));
            }
            for variant in variants {
                check_type_shape(variant)?;
            }
            Ok(())
        }
        "literal" => {
            check_keys(object, &["kind", "value"])?;
            if !object.contains_key("value") {
                return Err(BtsTypeError("literal missing value".into()));
            }
            Ok(())
        }
        "enum" => {
            check_keys(object, &["kind", "values"])?;
            let values = object
                .get("values")
                .and_then(Value::as_array)
                .ok_or_else(|| BtsTypeError("enum values must be an array".into()))?;
            let mut seen = std::collections::BTreeSet::new();
            for value in values {
                let Some(text) = value.as_str() else {
                    return Err(BtsTypeError("enum values must be strings".into()));
                };
                if !seen.insert(text) {
                    return Err(BtsTypeError("enum values must be unique".into()));
                }
            }
            if values.is_empty() {
                return Err(BtsTypeError("enum must list at least one value".into()));
            }
            Ok(())
        }
        "unknown" => check_keys(object, &["kind"]),
        other => Err(BtsTypeError(format!("unknown type kind {other}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_primitives_and_recursive_types() {
        let t =
            BtsType::parse_str(r#"{"kind":"array","items":{"kind":"primitive","name":"integer"}}"#)
                .unwrap();
        assert!(matches!(t, BtsType::Array { .. }));
    }

    #[test]
    fn rejects_duplicate_enum_values() {
        let err = BtsType::parse_str(r#"{"kind":"enum","values":["a","a"]}"#).unwrap_err();
        assert!(err.0.contains("unique"));
    }

    #[test]
    fn rejects_extra_fields_at_any_depth() {
        assert!(BtsType::parse_str(r#"{"kind":"primitive","name":"string","extra":1}"#).is_err());
        assert!(
            BtsType::parse_str(r#"{"kind":"array","items":{"kind":"unknown","extra":0}}"#).is_err()
        );
    }
}
