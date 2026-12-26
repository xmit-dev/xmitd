use crate::wire::{self, Binary, Entries, Layout, Set, Wire, invalid};
use base64::{Engine, engine::general_purpose::STANDARD};
use ciborium::Value as Cbor;
use flower_sdk::{FlowerType, Result, Value};
use std::collections::BTreeMap;

// Fields which older gateway versions omitted stay nullable. Field numbers only
// cross the CBOR boundary; the database schema exposes these Rust field names.
macro_rules! entity {
    ($name:ident { $($number:literal => $field:ident: $ty:ty),* $(,)? }) => {
        #[derive(FlowerType)]
        pub struct $name { $(pub $field: Option<$ty>),* }
        impl Wire for $name {
            fn unpack(value: &Cbor, l: &mut Layout) -> Result<Self> {
                let fields = wire::fields(value, &[$($number),*], l)?;
                Ok(Self { $($field: fields.get(&$number).map(|v| <$ty>::unpack(v,l)).transpose()?),* })
            }
            fn pack(&self, l: &mut Layout) -> Result<Cbor> {
                let node = l.node();
                let mut fields = BTreeMap::new();
                $(if let Some(v) = &self.$field { fields.insert($number,v.pack(l)?); })*
                wire::ordered(fields,l.orders.remove(&node))
            }
        }
    };
}
entity!(Settings {
    1 => publish_instantly: bool,
    2 => password: String,
});
entity!(Credential {
    1 => name: String,
    2 => created_at: u64,
    3 => created_by: u64,
    4 => session_hash: Binary,
});
entity!(User {
    1 => id: u64,
    2 => name: String,
    3 => team_ids: Set<u64>,
    4 => api_keys: Entries<Binary, Credential>,
    5 => passkeys: Entries<String, Credential>,
    6 => phone: String,
    7 => email: String,
});
entity!(Team {
    1 => id: u64,
    2 => name: String,
    3 => site_ids: Set<u64>,
    4 => member_ids: Set<u64>,
    5 => api_keys: Entries<Binary, Credential>,
    6 => defaults: Settings,
    7 => invite_ids: Set<String>,
});
entity!(Site {
    1 => id: u64,
    2 => team_id: u64,
    3 => name: String,
    4 => settings: Settings,
    5 => domains: Set<String>,
    6 => upload_ids: Set<u64>,
    7 => launch_ids: Set<u64>,
});
impl Site {
    pub fn has_public_launch(&self) -> bool {
        self.launch_ids
            .as_ref()
            .is_some_and(|ids| !ids.0.is_empty())
            && self
                .settings
                .as_ref()
                .and_then(|settings| settings.password.as_ref())
                .is_none_or(String::is_empty)
    }
}
entity!(Upload {
    1 => id: u64,
    2 => bundle_hash: Binary,
    3 => created_at: u64,
    4 => created_by: u64,
    5 => site_id: u64,
});
entity!(Launch {
    1 => id: u64,
    2 => upload_id: u64,
    3 => created_at: u64,
    4 => created_by: u64,
    5 => site_id: u64,
    6 => secret: String,
});
entity!(CertificateStatus {
    1 => failures: u64,
    2 => last_failure_at: u64,
    3 => error: String,
    4 => paused: bool,
});
entity!(Domain {
    1 => hostname: String,
    3 => site_id: u64,
    4 => preview_bundle: Binary,
    5 => certificate: CertificateStatus,
    6 => found_page: String,
});
impl Domain {
    pub fn hosted_site(&self) -> Option<u64> {
        self.site_id.filter(|_| {
            self.preview_bundle.is_none() && self.found_page.as_ref().is_none_or(String::is_empty)
        })
    }
}
entity!(FeaturedDomain {
    1 => hostname: String,
    2 => site_id: u64,
    3 => url: String,
    4 => description: String,
});
entity!(Session {
    1 => user_id: u64,
    2 => created_api_keys: Entries<Binary, String>,
    3 => created_at: u64,
    4 => support: bool,
});
entity!(ApiKey {
    1 => owner_type: u64,
    2 => owner_id: u64,
});
entity!(Attestation {
    1 => credential_id: String,
    2 => attestation: Binary,
});
entity!(Passkey {
    1 => user_id: u64,
    2 => credential: Attestation,
    3 => sign_count: u64,
});
entity!(Invite {
    1 => id: String,
    2 => team_id: u64,
    3 => created_at: u64,
    4 => created_by: u64,
});
entity!(AnalyticsView {
    1 => name: String,
    2 => range: String,
    3 => granularity: String,
    4 => group_by: Vec<String>,
    5 => filters: String,
    6 => limit: u64,
    7 => stacked: bool,
    8 => sort_by_count: bool,
    9 => site_ids: Vec<u64>,
});
entity!(Preferences {
    1 => analytics_views: Entries<String, AnalyticsView>,
});
entity!(Ticket {
    1 => id: u64,
    2 => team_id: u64,
    3 => title: String,
    4 => created_at: u64,
    5 => updated_at: u64,
    6 => status: u64,
    7 => message_count: u64,
    8 => created_by: u64,
});
entity!(Message {
    1 => id: u64,
    2 => ticket_id: u64,
    3 => user_id: u64,
    4 => from_staff: bool,
    5 => content_hash: Binary,
    6 => created_at: u64,
});
entity!(TicketList {
    1 => ticket_ids: Set<u64>,
});
entity!(LegacyKeyRequest {
    1 => id: String,
    2 => created_at: u64,
    3 => key: String,
    4 => name: String,
    5 => secret_hash: Binary,
});
entity!(KeyRequest {
    1 => expires_at: u64,
    2 => name: String,
    3 => secret_hash: Binary,
    4 => approved: bool,
});
entity!(Recovery {
    1 => expires_at: u64,
    2 => user_id: u64,
});
entity!(StorageFence {
    1 => pinned_until: u64,
    2 => sweep_token: String,
});
entity!(AcmeChallenge {
    1 => expires_at: u64,
    2 => value: String,
});
entity!(FoundPage {
    1 => owner_key: Binary,
    2 => private_hash: Binary,
    3 => public_hash: Binary,
});
entity!(AuthorizationCode {
    1 => subject: String,
    2 => client_id: String,
    3 => redirect_uri: String,
    4 => challenge: String,
    5 => method: String,
    6 => scope: String,
    7 => page: String,
    8 => site_id: u64,
    9 => expires_at: u64,
    10 => owner_key: Binary,
});
entity!(Token {
    1 => subject: String,
    2 => client_id: String,
    3 => scope: String,
    4 => created_at: u64,
    5 => expires_at: u64,
    6 => site_id: u64,
    7 => page: String,
    8 => owner_key: Binary,
});
entity!(TokenIndex {
    1 => tokens: Entries<String, Token>,
});
entity!(DnsRecord {
    1 => addresses: Vec<String>,
    2 => password: String,
});
#[derive(FlowerType)]
pub struct FastDns {
    pub record: Option<DnsRecord>,
}
impl Wire for FastDns {
    fn unpack(v: &Cbor, l: &mut Layout) -> Result<Self> {
        Ok(Self {
            record: if v.is_null() {
                None
            } else {
                Some(DnsRecord::unpack(v, l)?)
            },
        })
    }
    fn pack(&self, l: &mut Layout) -> Result<Cbor> {
        self.record
            .as_ref()
            .map(|r| r.pack(l))
            .unwrap_or(Ok(Cbor::Null))
    }
}
entity!(FoundCode {
    1 => subject: String,
    2 => client_id: String,
    3 => redirect_uri: String,
    4 => challenge: String,
    5 => method: String,
    6 => scope: String,
    7 => page: String,
    8 => owner_key: Binary,
    9 => expires_at: u64,
});
entity!(DeletedSite {
    1 => domains: Vec<String>,
});
entity!(DeletedTeam {
    1 => members: Vec<u64>,
    2 => api_keys: Vec<String>,
    3 => invitations: Vec<String>,
});

pub trait Payload: FlowerType + Sized {
    fn read(bytes: &[u8], layout: &mut Layout) -> Result<Self>;
    fn write(&self, layout: &mut Layout) -> Result<Vec<u8>>;
}
impl<T: Wire> Payload for T {
    fn read(bytes: &[u8], layout: &mut Layout) -> Result<Self> {
        Self::unpack(&wire::decode(bytes)?, layout)
    }
    fn write(&self, layout: &mut Layout) -> Result<Vec<u8>> {
        wire::encode(&self.pack(layout)?)
    }
}
#[derive(FlowerType)]
pub struct Certificate {
    pub chain_pem: Option<String>,
    pub private_key_pem: Option<String>,
}
impl Payload for Certificate {
    fn read(bytes: &[u8], _: &mut Layout) -> Result<Self> {
        if bytes.is_empty() {
            return Ok(Self {
                chain_pem: None,
                private_key_pem: None,
            });
        }
        let value = wire::decode(bytes)?;
        let [chain, key] = value.as_array().map(Vec::as_slice).ok_or_else(invalid)? else {
            return Err(invalid());
        };
        let pem = |v: &Cbor| {
            String::from_utf8(v.as_bytes().ok_or_else(invalid)?.clone()).map_err(|_| invalid())
        };
        Ok(Self {
            chain_pem: Some(pem(chain)?),
            private_key_pem: Some(pem(key)?),
        })
    }
    fn write(&self, _: &mut Layout) -> Result<Vec<u8>> {
        match (&self.chain_pem, &self.private_key_pem) {
            (None, None) => Ok(vec![]),
            (Some(c), Some(k)) => wire::encode(&Cbor::Array(vec![
                Cbor::Bytes(c.as_bytes().to_vec()),
                Cbor::Bytes(k.as_bytes().to_vec()),
            ])),
            _ => Err(invalid()),
        }
    }
}
#[derive(FlowerType, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeAccount {
    pub id: String,
    pub key_pkcs8: String,
    pub directory: Option<String>,
}
impl Payload for AcmeAccount {
    fn read(bytes: &[u8], _: &mut Layout) -> Result<Self> {
        serde_json::from_slice(bytes).map_err(|_| invalid())
    }
    fn write(&self, _: &mut Layout) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|_| invalid())
    }
}
#[derive(FlowerType)]
pub struct LegacyAcmeAccount {
    pub key: Binary,
    pub registration_fields: Vec<(String, String)>,
}
impl Wire for LegacyAcmeAccount {
    fn unpack(v: &Cbor, l: &mut Layout) -> Result<Self> {
        let mut key = None;
        let mut extras = vec![];
        let mut order = vec![];
        for (k, v) in v.as_map().ok_or_else(invalid)? {
            let k = k.as_text().ok_or_else(invalid)?;
            if k == "Key" {
                key = Some(Binary::unpack(v, l)?);
                order.push(0);
            } else {
                extras.push((k.to_owned(), STANDARD.encode(wire::encode(v)?)));
                order.push(extras.len() as i16);
            }
        }
        let node = l.node();
        if order.first() != Some(&0) {
            l.orders.insert(node, order);
        }
        Ok(Self {
            key: key.ok_or_else(invalid)?,
            registration_fields: extras,
        })
    }
    fn pack(&self, l: &mut Layout) -> Result<Cbor> {
        let mut map = vec![("Key".into(), self.key.pack(l)?)];
        for (k, v) in &self.registration_fields {
            map.push((
                k.clone().into(),
                wire::decode(&STANDARD.decode(v).map_err(|_| invalid())?)?,
            ));
        }
        let node = l.node();
        if let Some(order) = l.orders.remove(&node) {
            map = order
                .into_iter()
                .map(|i| map.get(i as usize).cloned().ok_or_else(invalid))
                .collect::<Result<_>>()?;
        }
        Ok(Cbor::Map(map))
    }
}
macro_rules! text_record {
    ($name:ident,$field:ident) => {
        #[derive(FlowerType)]
        pub struct $name {
            pub $field: String,
        }
        impl Payload for $name {
            fn read(bytes: &[u8], _: &mut Layout) -> Result<Self> {
                Ok(Self {
                    $field: String::from_utf8(bytes.to_vec()).map_err(|_| invalid())?,
                })
            }
            fn write(&self, _: &mut Layout) -> Result<Vec<u8>> {
                Ok(self.$field.as_bytes().to_vec())
            }
        }
    };
}
text_record!(HttpChallenge, key_authorization);
text_record!(StorageMarker, marker);
#[derive(FlowerType)]
pub struct FileReceipt {
    pub fingerprint: String,
    pub upload_id: u64,
}
impl Payload for FileReceipt {
    fn read(bytes: &[u8], _: &mut Layout) -> Result<Self> {
        let (h, id) = std::str::from_utf8(bytes)
            .ok()
            .and_then(|s| s.split_once(':'))
            .ok_or_else(invalid)?;
        Ok(Self {
            fingerprint: h.to_owned(),
            upload_id: id.parse().map_err(|_| invalid())?,
        })
    }
    fn write(&self, _: &mut Layout) -> Result<Vec<u8>> {
        Ok(format!("{}:{}", self.fingerprint, self.upload_id).into_bytes())
    }
}
pub fn to_fields<T: Payload>(bytes: &[u8], l: &mut Layout) -> Result<Value> {
    T::read(bytes, l)?.encode()
}
pub fn from_fields<T: Payload>(value: Value, l: &mut Layout) -> Result<Vec<u8>> {
    T::decode(value)?.write(l)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn featured_domains_keep_display_order_and_site_ids() {
        let address = crate::routing::address("/native/featured-domains").unwrap();
        assert_eq!(address.collection, "featured_domains");
        assert_eq!(String::decode(address.key).unwrap(), "home");
        let entry = |name: &str, site: u64| {
            Cbor::Map(vec![
                (1.into(), name.into()),
                (2.into(), site.into()),
                (3.into(), format!("https://{name}/blog").into()),
                (4.into(), "A blog".into()),
            ])
        };
        let raw = wire::encode(&Cbor::Array(vec![
            entry("z.example", 42),
            entry("a.example", 7),
        ]))
        .unwrap();
        let fields = (address.unpack)(&raw, &mut Layout::default()).unwrap();
        assert_eq!((address.pack)(fields, &mut Layout::default()).unwrap(), raw);
    }

    #[test]
    fn featured_sites_require_a_public_launch_and_regular_mapping() {
        let mut layout = Layout::default();
        let mut domain =
            Domain::unpack(&Cbor::Map(vec![(3.into(), 42.into())]), &mut layout).unwrap();
        assert_eq!(domain.hosted_site(), Some(42));
        domain.preview_bundle = Some(Binary("preview".into()));
        assert_eq!(domain.hosted_site(), None);
        domain.preview_bundle = None;
        domain.found_page = Some("found".into());
        assert_eq!(domain.hosted_site(), None);

        let mut site = Site::unpack(&Cbor::Map(vec![]), &mut layout).unwrap();
        assert!(!site.has_public_launch());
        site.launch_ids = Some(Set(vec![]));
        assert!(!site.has_public_launch());
        site.launch_ids = Some(Set(vec![1]));
        assert!(site.has_public_launch());
        site.settings = Some(Settings {
            publish_instantly: None,
            password: Some("private".into()),
        });
        assert!(!site.has_public_launch());
        site.settings.as_mut().unwrap().password = Some(String::new());
        assert!(site.has_public_launch());
    }

    #[test]
    fn retains_field_order_and_explicit_nulls_in_nested_records() {
        let historical = Cbor::Map(vec![
            (
                4.into(),
                Cbor::Map(vec![(2.into(), Cbor::Null), (1.into(), true.into())]),
            ),
            (3.into(), "example.xmit.dev".into()),
            (2.into(), 0.into()),
        ]);
        let bytes = wire::encode(&historical).unwrap();
        let mut layout = Layout::default();
        let fields = to_fields::<Site>(&bytes, &mut layout).unwrap();
        let mut restored = Layout::default();
        restored.orders = layout.orders;
        assert_eq!(from_fields::<Site>(fields, &mut restored).unwrap(), bytes);
        assert!(restored.orders.is_empty());
    }

    #[test]
    fn rejects_unknown_fields_before_a_partial_import() {
        let data = wire::encode(&Cbor::Map(vec![(99.into(), true.into())])).unwrap();
        assert!(to_fields::<Site>(&data, &mut Layout::default()).is_err());
    }
}
