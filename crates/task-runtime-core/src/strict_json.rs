//! Strict JSON input checks for security-sensitive records.

use crate::reason::ReasonCode;
use serde::de::{
    DeserializeOwned, DeserializeSeed, EnumAccess, MapAccess, SeqAccess, Unexpected, VariantAccess,
    Visitor,
};
use serde::{Deserializer, Serialize};
use serde_json::{Map, Number, Value};
use std::collections::HashSet;
use std::fmt;

const MAX_INTEGER: u64 = crate::canonical::MAX_INTEGER;

/// Selects whether a JSON input can contain floating-point numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StrictMode {
    /// Reject every floating-point number.
    NoFloats,
    /// Accept finite floating-point numbers supported by JSON.
    FloatsAllowed,
}

/// Reads JSON after rejecting ambiguous or disallowed lexical forms.
pub fn from_slice<T: DeserializeOwned>(bytes: &[u8], mode: StrictMode) -> Result<T, ReasonCode> {
    validate_number_ranges(bytes)?;
    decode(
        bytes,
        StrictValueSeed {
            mode,
            check_integer_range: true,
        },
    )
}

/// Check object shapes and duplicate keys throughout a batch. The typed envelope
/// and each individual item must enforce their own numeric ranges.
pub(crate) fn from_batch_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ReasonCode> {
    decode(
        bytes,
        StrictValueSeed {
            mode: StrictMode::FloatsAllowed,
            check_integer_range: false,
        },
    )
}

fn decode<T: DeserializeOwned>(bytes: &[u8], seed: StrictValueSeed) -> Result<T, ReasonCode> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = seed
        .deserialize(&mut deserializer)
        .map_err(|_| ReasonCode::InputAmbiguous)?;
    deserializer.end().map_err(|_| ReasonCode::InputAmbiguous)?;
    from_value(value).map_err(|error| {
        let message = error.to_string();
        if message.starts_with("unknown field") {
            ReasonCode::UnknownSecurityField
        } else if message == ReasonCode::ApprovalDigestMismatch.to_string() {
            ReasonCode::ApprovalDigestMismatch
        } else if message == ReasonCode::PolicyChanged.to_string() {
            ReasonCode::PolicyChanged
        } else {
            ReasonCode::InputAmbiguous
        }
    })
}

/// Decodes a value in which every struct position must be a JSON object.
///
/// A derived struct also decodes from a positional array, and `deny_unknown_fields` does not
/// apply to that form, so every struct position at every depth refuses an array here.
pub(crate) fn from_value<T: DeserializeOwned>(value: Value) -> Result<T, serde_json::Error> {
    T::deserialize(ObjectStructs(value))
}

fn validate_number_ranges(bytes: &[u8]) -> Result<(), ReasonCode> {
    let mut index = 0;
    let mut in_string = false;
    let mut escaped = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            index += 1;
            continue;
        }
        if byte == b'"' {
            in_string = true;
            index += 1;
            continue;
        }
        if byte == b'-' || byte.is_ascii_digit() {
            let start = index;
            index += 1;
            while index < bytes.len()
                && (bytes[index].is_ascii_digit()
                    || matches!(bytes[index], b'.' | b'e' | b'E' | b'+' | b'-'))
            {
                index += 1;
            }
            let token = std::str::from_utf8(&bytes[start..index])
                .map_err(|_| ReasonCode::InputAmbiguous)?;
            if !token.bytes().any(|part| matches!(part, b'.' | b'e' | b'E')) {
                let valid = if token.starts_with('-') {
                    token
                        .parse::<i128>()
                        .is_ok_and(|value| value >= -(MAX_INTEGER as i128))
                } else {
                    token
                        .parse::<u128>()
                        .is_ok_and(|value| value <= u128::from(MAX_INTEGER))
                };
                if !valid {
                    return Err(ReasonCode::InputAmbiguous);
                }
            }
            continue;
        }
        index += 1;
    }
    Ok(())
}

/// Writes compact JSON without applying canonicalization.
pub fn to_vec<T: Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).expect("serializing to an in-memory JSON vector cannot perform I/O")
}

#[derive(Clone, Copy)]
struct StrictValueSeed {
    mode: StrictMode,
    check_integer_range: bool,
}

impl<'de> DeserializeSeed<'de> for StrictValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictValueSeed {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value with unique object keys")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
        if !self.check_integer_range || value.unsigned_abs() <= MAX_INTEGER {
            Ok(Value::Number(Number::from(value)))
        } else {
            Err(E::custom(ReasonCode::InputAmbiguous))
        }
    }

    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
        if !self.check_integer_range || value <= MAX_INTEGER {
            Ok(Value::Number(Number::from(value)))
        } else {
            Err(E::custom(ReasonCode::InputAmbiguous))
        }
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        if self.mode == StrictMode::NoFloats {
            return Err(E::custom("floating-point numbers are not allowed"));
        }
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite numbers are not allowed"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(Value::String(value))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(self)? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A>(self, mut object: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut values = Map::new();
        let mut keys = HashSet::new();
        while let Some(key) = object.next_key::<String>()? {
            if !keys.insert(key.clone()) {
                return Err(serde::de::Error::custom("repeated object key"));
            }
            let value = object.next_value_seed(self)?;
            values.insert(key, value);
        }
        Ok(Value::Object(values))
    }
}

/// A value deserializer that refuses an array at a struct position and wraps every nested value.
struct ObjectStructs(Value);

macro_rules! forward_to_value {
    ($($method:ident)*) => {
        $(
            fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
                self.0.$method(visitor)
            }
        )*
    };
}

impl<'de> Deserializer<'de> for ObjectStructs {
    type Error = serde_json::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.0 {
            Value::Array(values) => visit_sequence(values, visitor),
            Value::Object(values) => visit_object(values, visitor),
            value => value.deserialize_any(visitor),
        }
    }

    forward_to_value! {
        deserialize_bool deserialize_i8 deserialize_i16 deserialize_i32 deserialize_i64
        deserialize_i128 deserialize_u8 deserialize_u16 deserialize_u32 deserialize_u64
        deserialize_u128 deserialize_f32 deserialize_f64 deserialize_char deserialize_str
        deserialize_string deserialize_unit deserialize_identifier deserialize_ignored_any
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_byte_buf(visitor)
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.0 {
            Value::Array(values) => visit_sequence(values, visitor),
            value => value.deserialize_byte_buf(visitor),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.0 {
            Value::Null => visitor.visit_none(),
            value => visitor.visit_some(ObjectStructs(value)),
        }
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.0.deserialize_unit_struct(name, visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.0 {
            Value::Array(values) => visit_sequence(values, visitor),
            value => value.deserialize_seq(visitor),
        }
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.0 {
            Value::Object(values) => visit_object(values, visitor),
            value => value.deserialize_map(visitor),
        }
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        match self.0 {
            Value::Object(values) => visit_object(values, visitor),
            Value::Array(_) => Err(serde::de::Error::custom(format!(
                "struct `{name}` requires a JSON object"
            ))),
            value => value.deserialize_struct(name, fields, visitor),
        }
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        match self.0 {
            Value::String(variant) => visitor.visit_enum(ObjectStructsEnum {
                variant,
                value: None,
            }),
            Value::Object(values) if values.len() == 1 => {
                let mut entries = values.into_iter();
                match entries.next() {
                    Some((variant, value)) => visitor.visit_enum(ObjectStructsEnum {
                        variant,
                        value: Some(value),
                    }),
                    None => Err(serde::de::Error::invalid_length(0, &"a single key")),
                }
            }
            value => value.deserialize_enum(name, variants, visitor),
        }
    }
}

fn visit_sequence<'de, V: Visitor<'de>>(
    values: Vec<Value>,
    visitor: V,
) -> Result<V::Value, serde_json::Error> {
    let length = values.len();
    let mut sequence = ObjectStructsSeq(values.into_iter());
    let result = visitor.visit_seq(&mut sequence)?;
    if sequence.0.len() == 0 {
        Ok(result)
    } else {
        Err(serde::de::Error::invalid_length(
            length,
            &"fewer elements in array",
        ))
    }
}

fn visit_object<'de, V: Visitor<'de>>(
    values: Map<String, Value>,
    visitor: V,
) -> Result<V::Value, serde_json::Error> {
    let length = values.len();
    let mut object = ObjectStructsMap {
        entries: values.into_iter(),
        value: None,
    };
    let result = visitor.visit_map(&mut object)?;
    if object.entries.len() == 0 {
        Ok(result)
    } else {
        Err(serde::de::Error::invalid_length(
            length,
            &"fewer elements in map",
        ))
    }
}

struct ObjectStructsSeq(std::vec::IntoIter<Value>);

impl<'de> SeqAccess<'de> for ObjectStructsSeq {
    type Error = serde_json::Error;

    fn next_element_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<Option<S::Value>, Self::Error> {
        self.0
            .next()
            .map(|value| seed.deserialize(ObjectStructs(value)))
            .transpose()
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.0.len())
    }
}

struct ObjectStructsMap {
    entries: serde_json::map::IntoIter,
    value: Option<Value>,
}

impl<'de> MapAccess<'de> for ObjectStructsMap {
    type Error = serde_json::Error;

    fn next_key_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<Option<S::Value>, Self::Error> {
        match self.entries.next() {
            Some((key, value)) => {
                self.value = Some(value);
                seed.deserialize(Value::String(key)).map(Some)
            }
            None => Ok(None),
        }
    }

    fn next_value_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<S::Value, Self::Error> {
        match self.value.take() {
            Some(value) => seed.deserialize(ObjectStructs(value)),
            None => Err(serde::de::Error::custom("value is missing")),
        }
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.entries.len())
    }
}

struct ObjectStructsEnum {
    variant: String,
    value: Option<Value>,
}

impl<'de> EnumAccess<'de> for ObjectStructsEnum {
    type Error = serde_json::Error;
    type Variant = ObjectStructsVariant;

    fn variant_seed<S: DeserializeSeed<'de>>(
        self,
        seed: S,
    ) -> Result<(S::Value, Self::Variant), Self::Error> {
        let variant = seed.deserialize(Value::String(self.variant))?;
        Ok((variant, ObjectStructsVariant(self.value)))
    }
}

struct ObjectStructsVariant(Option<Value>);

impl<'de> VariantAccess<'de> for ObjectStructsVariant {
    type Error = serde_json::Error;

    /// A unit variant decodes only from its string, so `{"<variant>": null}` is refused.
    fn unit_variant(self) -> Result<(), Self::Error> {
        match self.0 {
            Some(_) => Err(serde::de::Error::invalid_type(
                Unexpected::Map,
                &"unit variant",
            )),
            None => Ok(()),
        }
    }

    fn newtype_variant_seed<S: DeserializeSeed<'de>>(
        self,
        seed: S,
    ) -> Result<S::Value, Self::Error> {
        match self.0 {
            Some(value) => seed.deserialize(ObjectStructs(value)),
            None => Err(serde::de::Error::invalid_type(
                Unexpected::UnitVariant,
                &"newtype variant",
            )),
        }
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        match self.0 {
            Some(value) => ObjectStructs(value).deserialize_tuple(len, visitor),
            None => Err(serde::de::Error::invalid_type(
                Unexpected::UnitVariant,
                &"tuple variant",
            )),
        }
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        match self.0 {
            Some(value) => ObjectStructs(value).deserialize_struct("", fields, visitor),
            None => Err(serde::de::Error::invalid_type(
                Unexpected::UnitVariant,
                &"struct variant",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reason::ReasonCode;
    use serde::Deserialize;

    #[derive(Debug, Deserialize, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    struct Known {
        a: u64,
    }

    #[test]
    fn repeated_keys_fail_at_every_depth() {
        for input in [
            br#"{"a":1,"a":2}"#.as_slice(),
            br#"{"outer":{"a":1,"a":2}}"#.as_slice(),
        ] {
            assert_eq!(
                from_slice::<serde_json::Value>(input, StrictMode::NoFloats),
                Err(ReasonCode::InputAmbiguous)
            );
        }
    }

    #[test]
    fn float_policy_is_explicit() {
        let input = br#"{"a":1.5}"#;
        assert_eq!(
            from_slice::<serde_json::Value>(input, StrictMode::NoFloats),
            Err(ReasonCode::InputAmbiguous)
        );
        assert!(from_slice::<serde_json::Value>(input, StrictMode::FloatsAllowed).is_ok());
    }

    #[test]
    fn typed_and_lexical_failures_have_stable_reasons() {
        assert_eq!(
            from_slice::<Known>(br#"{"a":1,"b":2}"#, StrictMode::NoFloats),
            Err(ReasonCode::UnknownSecurityField)
        );
        assert_eq!(
            from_slice::<serde_json::Value>(&[0xff], StrictMode::NoFloats),
            Err(ReasonCode::InputAmbiguous)
        );
        assert_eq!(
            from_slice::<serde_json::Value>(b"18446744073709551616", StrictMode::NoFloats),
            Err(ReasonCode::InputAmbiguous)
        );
        assert_eq!(
            from_slice::<serde_json::Value>(b"18446744073709551616", StrictMode::FloatsAllowed),
            Err(ReasonCode::InputAmbiguous)
        );
        for input in [b"9007199254740992".as_slice(), b"-9007199254740992"] {
            assert_eq!(
                from_slice::<serde_json::Value>(input, StrictMode::NoFloats),
                Err(ReasonCode::InputAmbiguous)
            );
        }
    }

    #[test]
    fn plain_json_output_is_compact() {
        assert_eq!(to_vec(&Known { a: 1 }), br#"{"a":1}"#);
    }
}
