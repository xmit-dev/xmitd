use anyhow::{Context, Result, ensure};
use ciborium::Value;

pub fn decode(bytes: &[u8]) -> Result<Value> {
    let mut rest = bytes;
    let value = ciborium::from_reader(&mut rest).context("Invalid legacy CBOR")?;
    ensure!(rest.is_empty(), "Trailing legacy CBOR data");
    Ok(value)
}

pub fn encode(value: &Value) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes)?;
    Ok(bytes)
}

pub fn object(items: impl IntoIterator<Item = (u64, Value)>) -> Value {
    Value::Map(
        items
            .into_iter()
            .map(|(key, value)| (Value::from(key), value))
            .collect(),
    )
}

pub fn field(value: &Value, key: u64) -> Option<&Value> {
    value
        .as_map()?
        .iter()
        .find_map(|(k, v)| (number(k) == Some(key)).then_some(v))
}

pub fn number(value: &Value) -> Option<u64> {
    value.as_integer()?.try_into().ok()
}

pub fn id(value: &Value, key: u64) -> u64 {
    field(value, key).and_then(number).unwrap_or_default()
}

pub fn text(value: &Value, key: u64) -> &str {
    field(value, key)
        .and_then(Value::as_text)
        .unwrap_or_default()
}

pub fn hash(value: &Value, key: u64) -> Option<[u8; 32]> {
    field(value, key)?.as_bytes()?.as_slice().try_into().ok()
}

pub fn ids(value: &Value, key: u64) -> impl Iterator<Item = u64> {
    field(value, key)
        .and_then(Value::as_map)
        .into_iter()
        .flatten()
        .filter_map(|(key, _)| number(key))
}

pub fn insert_id(value: &mut Value, field_id: u64, entry: u64) -> Result<()> {
    let map = value.as_map_mut().context("Legacy record is not a map")?;
    let set = if let Some((_, set)) = map
        .iter_mut()
        .find(|(key, _)| number(key) == Some(field_id))
    {
        set.as_map_mut()
            .context("Legacy record ID set is not a map")?
    } else {
        map.push((field_id.into(), Value::Map(Vec::new())));
        map.last_mut().unwrap().1.as_map_mut().unwrap()
    };
    if !set.iter().any(|(key, _)| number(key) == Some(entry)) {
        set.push((entry.into(), Value::Map(Vec::new())));
    }
    Ok(())
}

pub fn insert_field(value: &mut Value, key: u64, item: Value) -> Result<()> {
    let map = value.as_map_mut().context("Legacy record is not a map")?;
    if let Some((_, existing)) = map.iter_mut().find(|(k, _)| number(k) == Some(key)) {
        *existing = item;
    } else {
        map.push((key.into(), item));
    }
    Ok(())
}

pub fn insert_label(value: &mut Value, key: u64, label: String, item: Value) -> Result<()> {
    let map = value.as_map_mut().context("Legacy record is not a map")?;
    let labels = if let Some((_, existing)) = map.iter_mut().find(|(k, _)| number(k) == Some(key)) {
        existing
            .as_map_mut()
            .context("Legacy label set is not a map")?
    } else {
        map.push((key.into(), Value::Map(Vec::new())));
        map.last_mut().unwrap().1.as_map_mut().unwrap()
    };
    labels.push((label.into(), item));
    Ok(())
}

pub fn remove_member(value: &mut Value, field_id: u64, member: &Value) -> Result<()> {
    let map = value.as_map_mut().context("Legacy record is not a map")?;
    if let Some((_, collection)) = map
        .iter_mut()
        .find(|(key, _)| number(key) == Some(field_id))
    {
        collection
            .as_map_mut()
            .context("Legacy collection is not a map")?
            .retain(|(key, _)| key != member);
    }
    Ok(())
}
