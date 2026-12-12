//! The HTTP compatibility boundary preserves the order and explicit nulls of
//! older CBOR maps. Flower stores the named fields in the domain collections.
use base64::{Engine, engine::general_purpose::STANDARD};
use ciborium::Value as Cbor;
use flower_sdk::{FlowerType, Result, Value, fail, schema::Schema};
use std::collections::BTreeMap;

pub type Orders = Vec<(u32, Vec<i16>)>;
#[derive(Default)]
pub struct Layout {
    pub orders: BTreeMap<u32, Vec<i16>>,
    next: u32,
}
impl Layout {
    pub fn node(&mut self) -> u32 {
        let index = self.next;
        self.next += 1;
        index
    }
}
pub fn invalid() -> flower_sdk::Failure {
    fail(
        "invalid_record",
        "Record does not match its collection schema",
    )
}
pub fn decode(bytes: &[u8]) -> Result<Cbor> {
    let mut rest = bytes;
    let value = ciborium::from_reader(&mut rest).map_err(|_| invalid())?;
    if !rest.is_empty() {
        return Err(invalid());
    }
    Ok(value)
}
pub fn encode(value: &Cbor) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).map_err(|_| invalid())?;
    Ok(bytes)
}
pub trait Wire: FlowerType + Sized {
    fn unpack(value: &Cbor, layout: &mut Layout) -> Result<Self>;
    fn pack(&self, layout: &mut Layout) -> Result<Cbor>;
}
macro_rules! primitive {
    ($ty:ty, $read:expr) => {
        impl Wire for $ty {
            fn unpack(v: &Cbor, _: &mut Layout) -> Result<Self> {
                ($read)(v).ok_or_else(invalid)
            }
            fn pack(&self, _: &mut Layout) -> Result<Cbor> {
                Ok(self.clone().into())
            }
        }
    };
}
primitive!(String, |v: &Cbor| v.as_text().map(str::to_owned));
primitive!(u64, |v: &Cbor| v
    .as_integer()
    .and_then(|i| i.try_into().ok()));
primitive!(bool, |v: &Cbor| v.as_bool());

pub struct Binary(pub String);
impl FlowerType for Binary {
    const SCHEMA: Schema = String::SCHEMA;
    fn encode(&self) -> Result<Value> {
        self.0.encode()
    }
    fn decode(value: Value) -> Result<Self> {
        Ok(Self(String::decode(value)?))
    }
}
impl Wire for Binary {
    fn unpack(v: &Cbor, _: &mut Layout) -> Result<Self> {
        Ok(Self(STANDARD.encode(v.as_bytes().ok_or_else(invalid)?)))
    }
    fn pack(&self, _: &mut Layout) -> Result<Cbor> {
        Ok(Cbor::Bytes(
            STANDARD.decode(&self.0).map_err(|_| invalid())?,
        ))
    }
}
impl<T: Wire> Wire for Vec<T> {
    fn unpack(v: &Cbor, l: &mut Layout) -> Result<Self> {
        v.as_array()
            .ok_or_else(invalid)?
            .iter()
            .map(|x| T::unpack(x, l))
            .collect()
    }
    fn pack(&self, l: &mut Layout) -> Result<Cbor> {
        Ok(Cbor::Array(
            self.iter().map(|x| x.pack(l)).collect::<Result<_>>()?,
        ))
    }
}
pub struct Set<T>(pub Vec<T>);
impl<T: Wire> FlowerType for Set<T> {
    const SCHEMA: Schema = Vec::<T>::SCHEMA;
    fn encode(&self) -> Result<Value> {
        self.0.encode()
    }
    fn decode(value: Value) -> Result<Self> {
        Ok(Self(Vec::<T>::decode(value)?))
    }
}
impl<T: Wire> Wire for Set<T> {
    fn unpack(v: &Cbor, l: &mut Layout) -> Result<Self> {
        Ok(Self(
            v.as_map()
                .ok_or_else(invalid)?
                .iter()
                .map(|(k, v)| {
                    if !v.as_map().is_some_and(Vec::is_empty) {
                        return Err(invalid());
                    }
                    T::unpack(k, l)
                })
                .collect::<Result<_>>()?,
        ))
    }
    fn pack(&self, l: &mut Layout) -> Result<Cbor> {
        Ok(Cbor::Map(
            self.0
                .iter()
                .map(|k| Ok((k.pack(l)?, Cbor::Map(vec![]))))
                .collect::<Result<_>>()?,
        ))
    }
}
pub struct Entries<K, V>(pub Vec<(K, V)>);
impl<K: Wire, V: Wire> FlowerType for Entries<K, V> {
    const SCHEMA: Schema = Vec::<(K, V)>::SCHEMA;
    fn encode(&self) -> Result<Value> {
        self.0.encode()
    }
    fn decode(value: Value) -> Result<Self> {
        Ok(Self(Vec::<(K, V)>::decode(value)?))
    }
}
impl<K: Wire, V: Wire> Wire for Entries<K, V> {
    fn unpack(v: &Cbor, l: &mut Layout) -> Result<Self> {
        Ok(Self(
            v.as_map()
                .ok_or_else(invalid)?
                .iter()
                .map(|(k, v)| Ok((K::unpack(k, l)?, V::unpack(v, l)?)))
                .collect::<Result<_>>()?,
        ))
    }
    fn pack(&self, l: &mut Layout) -> Result<Cbor> {
        Ok(Cbor::Map(
            self.0
                .iter()
                .map(|(k, v)| Ok((k.pack(l)?, v.pack(l)?)))
                .collect::<Result<_>>()?,
        ))
    }
}

pub fn fields(value: &Cbor, known: &[i16], layout: &mut Layout) -> Result<BTreeMap<i16, Cbor>> {
    let node = layout.node();
    let mut fields = BTreeMap::new();
    let mut original = vec![];
    for (k, v) in value.as_map().ok_or_else(invalid)? {
        let i: i16 = k
            .as_integer()
            .and_then(|n| n.try_into().ok())
            .ok_or_else(invalid)?;
        if !known.contains(&i) || original.iter().any(|n: &i16| n.abs() == i) {
            return Err(invalid());
        }
        original.push(if v.is_null() { -i } else { i });
        if !v.is_null() {
            fields.insert(i, v.clone());
        }
    }
    if !original.iter().copied().eq(fields.keys().copied()) {
        layout.orders.insert(node, original);
    }
    Ok(fields)
}
pub fn ordered(fields: BTreeMap<i16, Cbor>, order: Option<Vec<i16>>) -> Result<Cbor> {
    let Some(order) = order else {
        return Ok(Cbor::Map(
            fields.into_iter().map(|(k, v)| (k.into(), v)).collect(),
        ));
    };
    let mut fields = fields;
    let mut map = vec![];
    for i in order {
        let v = if i < 0 {
            Cbor::Null
        } else {
            fields.remove(&i).ok_or_else(invalid)?
        };
        map.push((i.abs().into(), v));
    }
    if !fields.is_empty() {
        return Err(invalid());
    }
    Ok(Cbor::Map(map))
}
