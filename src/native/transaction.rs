use super::{Native, Row, admin};
use crate::{
    ApiError,
    catalog::{Change, Guard},
};
use ciborium::Value;
use std::collections::BTreeMap;

// Version every observed row so authorization and related records commit together.
#[derive(Default)]
pub(super) struct Mutation {
    pub(super) observed: BTreeMap<String, Option<String>>,
    pub(super) changes: BTreeMap<String, Option<Vec<u8>>>,
}
impl Mutation {
    pub(super) fn observe(&mut self, key: &str, row: Option<&Row>) {
        self.observed
            .insert(key.to_owned(), row.map(|r| r.version.clone()));
    }
    pub(super) fn put(&mut self, key: &str, value: &Value) -> Result<(), ApiError> {
        self.changes
            .insert(key.to_owned(), Some(admin::encode(value)?));
        Ok(())
    }
    pub(super) fn delete(&mut self, key: &str) {
        self.changes.insert(key.to_owned(), None);
    }
    pub(super) async fn read(&mut self, app: &Native, key: &str) -> Result<Option<Row>, ApiError> {
        let row = app.record(key).await.map_err(ApiError::backend)?;
        if self
            .observed
            .get(key)
            .is_some_and(|seen| seen.as_deref() != row.as_ref().map(|r| r.version.as_str()))
        {
            return Err(admin::conflict());
        }
        self.observe(key, row.as_ref());
        Ok(row)
    }
    pub(super) async fn commit(&self, app: &Native) -> Result<(), ApiError> {
        if !self.apply(&app.catalog).await.map_err(ApiError::backend)? {
            return Err(admin::conflict());
        }
        Ok(())
    }
    pub(super) async fn apply(&self, catalog: &crate::catalog::Catalog) -> anyhow::Result<bool> {
        let guards: Vec<_> = self
            .observed
            .iter()
            .map(|(key, version)| Guard {
                key,
                version: version.as_deref(),
            })
            .collect();
        let changes: Vec<_> = self
            .changes
            .iter()
            .map(|(key, data)| match data {
                Some(b) => Change::put(key, b),
                None => Change::delete(key),
            })
            .collect();
        catalog.change(&guards, &changes).await
    }
}
