//! RFC 8785 canonical JSON for typed runtime values.
//!
//! Run `cargo test -p task-runtime-core --test golden_canonical` to verify the
//! independent fixtures and rejection rules.

use crate::reason::ReasonCode;
use serde::ser::{
    Impossible, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant,
    SerializeTuple, SerializeTupleStruct, SerializeTupleVariant,
};
use serde::{Serialize, Serializer};
use std::fmt;

/// Largest integer that RFC 8785 can preserve through its binary64 number model.
pub(crate) const MAX_INTEGER: u64 = 9_007_199_254_740_991;

/// Produces RFC 8785 bytes for a typed digest preimage.
///
/// Every digest preimage in the workspace passes through this function, so the number bounds and
/// the key rules apply once rather than per caller. A caller outside this crate uses it for the
/// same reason: a second canonicalizer would produce bytes that skip those checks.
pub fn bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, ReasonCode> {
    value
        .serialize(&mut ValueValidator)
        .map_err(|_| ReasonCode::InputAmbiguous)?;
    serde_jcs::to_vec(value).map_err(|_| ReasonCode::InputAmbiguous)
}

#[derive(Debug)]
struct ValidationError;

impl fmt::Display for ValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("value cannot be represented by the canonical runtime profile")
    }
}

impl std::error::Error for ValidationError {}

impl serde::ser::Error for ValidationError {
    fn custom<T: fmt::Display>(_message: T) -> Self {
        Self
    }
}

struct ValueValidator;

struct Compound<'a>(&'a mut ValueValidator);

impl<'a> SerializeSeq for Compound<'a> {
    type Ok = ();
    type Error = ValidationError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        value.serialize(&mut *self.0)
    }

    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl SerializeTuple for Compound<'_> {
    type Ok = ();
    type Error = ValidationError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        value.serialize(&mut *self.0)
    }

    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl SerializeTupleStruct for Compound<'_> {
    type Ok = ();
    type Error = ValidationError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        value.serialize(&mut *self.0)
    }

    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl SerializeTupleVariant for Compound<'_> {
    type Ok = ();
    type Error = ValidationError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        value.serialize(&mut *self.0)
    }

    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl SerializeMap for Compound<'_> {
    type Ok = ();
    type Error = ValidationError;

    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), Self::Error> {
        key.serialize(StringKeyValidator)
    }

    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        value.serialize(&mut *self.0)
    }

    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl SerializeStruct for Compound<'_> {
    type Ok = ();
    type Error = ValidationError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        _key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        value.serialize(&mut *self.0)
    }

    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl SerializeStructVariant for Compound<'_> {
    type Ok = ();
    type Error = ValidationError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        _key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        value.serialize(&mut *self.0)
    }

    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl<'a> Serializer for &'a mut ValueValidator {
    type Ok = ();
    type Error = ValidationError;
    type SerializeSeq = Compound<'a>;
    type SerializeTuple = Compound<'a>;
    type SerializeTupleStruct = Compound<'a>;
    type SerializeTupleVariant = Compound<'a>;
    type SerializeMap = Compound<'a>;
    type SerializeStruct = Compound<'a>;
    type SerializeStructVariant = Compound<'a>;

    fn serialize_bool(self, _value: bool) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_i8(self, _value: i8) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_i16(self, _value: i16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_i32(self, _value: i32) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_i64(self, value: i64) -> Result<(), Self::Error> {
        if value.unsigned_abs() <= MAX_INTEGER {
            Ok(())
        } else {
            Err(ValidationError)
        }
    }
    fn serialize_i128(self, value: i128) -> Result<(), Self::Error> {
        if value >= -(MAX_INTEGER as i128) && value <= MAX_INTEGER as i128 {
            Ok(())
        } else {
            Err(ValidationError)
        }
    }
    fn serialize_u8(self, _value: u8) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_u16(self, _value: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_u32(self, _value: u32) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_u64(self, value: u64) -> Result<(), Self::Error> {
        if value <= MAX_INTEGER {
            Ok(())
        } else {
            Err(ValidationError)
        }
    }
    fn serialize_u128(self, value: u128) -> Result<(), Self::Error> {
        if value <= u128::from(MAX_INTEGER) {
            Ok(())
        } else {
            Err(ValidationError)
        }
    }
    fn serialize_f32(self, _value: f32) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_f64(self, _value: f64) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_char(self, _value: char) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_str(self, _value: &str) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_bytes(self, _value: &[u8]) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_none(self) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_unit(self) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), Self::Error> {
        value.serialize(self)
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        value.serialize(self)
    }

    fn serialize_seq(self, _length: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Ok(Compound(self))
    }
    fn serialize_tuple(self, _length: usize) -> Result<Self::SerializeTuple, Self::Error> {
        Ok(Compound(self))
    }
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _length: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Ok(Compound(self))
    }
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _length: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Ok(Compound(self))
    }
    fn serialize_map(self, _length: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Ok(Compound(self))
    }
    fn serialize_struct(
        self,
        _name: &'static str,
        _length: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Ok(Compound(self))
    }
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _length: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Ok(Compound(self))
    }
}

struct StringKeyValidator;

impl Serializer for StringKeyValidator {
    type Ok = ();
    type Error = ValidationError;
    type SerializeSeq = Impossible<(), ValidationError>;
    type SerializeTuple = Impossible<(), ValidationError>;
    type SerializeTupleStruct = Impossible<(), ValidationError>;
    type SerializeTupleVariant = Impossible<(), ValidationError>;
    type SerializeMap = Impossible<(), ValidationError>;
    type SerializeStruct = Impossible<(), ValidationError>;
    type SerializeStructVariant = Impossible<(), ValidationError>;

    fn serialize_str(self, _value: &str) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_bool(self, _value: bool) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_i8(self, _value: i8) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_i16(self, _value: i16) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_i32(self, _value: i32) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_i64(self, _value: i64) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_i128(self, _value: i128) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_u8(self, _value: u8) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_u16(self, _value: u16) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_u32(self, _value: u32) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_u64(self, _value: u64) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_u128(self, _value: u128) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_f32(self, _value: f32) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_f64(self, _value: f64) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_char(self, _value: char) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_bytes(self, _value: &[u8]) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_none(self) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_some<T: ?Sized + Serialize>(self, _value: &T) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_unit(self) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _index: u32,
        _variant: &'static str,
    ) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _value: &T,
    ) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _index: u32,
        _variant: &'static str,
        _value: &T,
    ) -> Result<(), Self::Error> {
        Err(ValidationError)
    }
    fn serialize_seq(self, _length: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Err(ValidationError)
    }
    fn serialize_tuple(self, _length: usize) -> Result<Self::SerializeTuple, Self::Error> {
        Err(ValidationError)
    }
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _length: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Err(ValidationError)
    }
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _index: u32,
        _variant: &'static str,
        _length: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(ValidationError)
    }
    fn serialize_map(self, _length: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Err(ValidationError)
    }
    fn serialize_struct(
        self,
        _name: &'static str,
        _length: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Err(ValidationError)
    }
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _index: u32,
        _variant: &'static str,
        _length: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(ValidationError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use serde_json::Value;
    use std::collections::BTreeMap;

    #[derive(Deserialize)]
    struct AppendixFixture {
        version: u64,
        cases: Vec<AppendixCase>,
    }

    #[derive(Deserialize)]
    struct AppendixCase {
        name: String,
        value: Value,
        canonical: String,
    }

    #[test]
    fn rejects_floats_non_string_keys_and_unsafe_integers() {
        assert!(bytes(&serde_json::json!({"value": 1.5})).is_err());
        assert!(bytes(&BTreeMap::from([(7_u64, "value")])).is_err());
        for value in [
            serde_json::json!(9_007_199_254_740_992_u64),
            serde_json::json!(-9_007_199_254_740_992_i64),
        ] {
            assert_eq!(bytes(&value), Err(ReasonCode::InputAmbiguous));
        }
    }

    #[test]
    fn rfc_8785_appendix_cases_match() {
        let fixture: AppendixFixture = serde_json::from_str(include_str!(
            "../../../fixtures/canonical/rfc8785-appendix.json"
        ))
        .unwrap();
        assert_eq!(fixture.version, 1);
        for case in fixture.cases {
            assert_eq!(
                bytes(&case.value).unwrap(),
                case.canonical.as_bytes(),
                "{}",
                case.name
            );
        }
    }
}
