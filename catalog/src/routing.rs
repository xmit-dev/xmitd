//! Compatibility addresses resolve to natural keys in the domain collections.
use crate::{model, wire};
use flower_sdk::{FlowerType, Result, Value, fail};
pub struct Address {
    pub collection: &'static str,
    pub key: Value,
    pub unpack: fn(&[u8], &mut wire::Layout) -> Result<Value>,
    pub pack: fn(Value, &mut wire::Layout) -> Result<Vec<u8>>,
}
fn num(s: &str) -> Result<u64> {
    let id: u64 = s.parse().map_err(|_| wire::invalid())?;
    if s != id.to_string() {
        return Err(wire::invalid());
    }
    Ok(id)
}
pub fn address(path: &str) -> Result<Address> {
    let parts: Vec<_> = path
        .strip_prefix('/')
        .ok_or_else(wire::invalid)?
        .split('/')
        .collect();
    macro_rules! address {
        ($collection:literal,$model:ty,$key:expr) => {
            Address {
                collection: $collection,
                key: ($key).encode()?,
                unpack: model::to_fields::<$model>,
                pack: model::from_fields::<$model>,
            }
        };
    }
    Ok(match parts.as_slice() {
        ["u", id] => address!("users", model::User, num(id)?),
        ["t", id] => address!("teams", model::Team, num(id)?),
        ["s", id] => address!("sites", model::Site, num(id)?),
        ["s", site, "u", id] => address!("uploads", model::Upload, (num(site)?, num(id)?)),
        ["s", site, "l", id] => address!("launches", model::Launch, (num(site)?, num(id)?)),
        ["d", host] => address!("domains", model::Domain, host.to_string()),
        ["native", "featured-domains"] => {
            address!(
                "featured_domains",
                Vec<model::FeaturedDomain>,
                "home".to_string()
            )
        }
        ["c", host] => address!("certificates", model::Certificate, host.to_string()),
        ["fastdns", host] => address!("fastdns", model::FastDns, host.to_string()),
        ["S", hash] => address!("sessions", model::Session, hash.to_string()),
        ["a", hash] => address!("api_keys", model::ApiKey, hash.to_string()),
        ["e", id] => address!("passkeys", model::Passkey, id.to_string()),
        ["U", id] => address!("preferences", model::Preferences, num(id)?),
        ["i", id] => address!("invites", model::Invite, id.to_string()),
        ["T", id] if *id != "open" => address!("tickets", model::Ticket, num(id)?),
        ["T", ticket, "m", message] => address!(
            "ticket_messages",
            model::Message,
            (num(ticket)?, num(message)?)
        ),
        ["T", "t", id] => address!("team_tickets", model::TicketList, num(id)?),
        ["T", "open"] => address!("ticket_queues", model::TicketList, "open".to_string()),
        ["C", tail @ ..] => address!("counters", u64, tail.join("/")),
        ["A", tail @ ..] => address!(
            "verification_challenges",
            model::HttpChallenge,
            tail.join("/")
        ),
        ["R", host] => address!(
            "archived_acme_accounts",
            model::LegacyAcmeAccount,
            host.to_string()
        ),
        ["native", "acme", "account", id] => {
            address!("acme_accounts", model::AcmeAccount, id.to_string())
        }
        ["native", "acme", tail @ ..] => {
            address!("acme_challenges", model::AcmeChallenge, tail.join("/"))
        }
        ["fd", key] => address!("found_domains", Vec<String>, key.to_string()),
        ["native", "found", key] => address!("found_pages", model::FoundPage, key.to_string()),
        ["native", "key-request", key] => {
            address!("key_requests", model::KeyRequest, key.to_string())
        }
        ["r", key] => address!(
            "archived_key_requests",
            model::LegacyKeyRequest,
            key.to_string()
        ),
        ["native", "recovery", key] => address!("recovery_links", model::Recovery, key.to_string()),
        ["webauthn-used", key] => address!("used_challenges", u64, key.to_string()),
        ["files-receipts", site, actor, op] => address!(
            "file_receipts",
            model::FileReceipt,
            (num(site)?, num(actor)?, op.to_string())
        ),
        ["native", "storage-fence", tail @ ..] => {
            address!("storage_fences", model::StorageFence, tail.join("/"))
        }
        ["storage-gc", tail @ ..] => {
            address!("legacy_gc_markers", model::StorageMarker, tail.join("/"))
        }
        ["storage-fallback", tail @ ..] => address!(
            "legacy_storage_markers",
            model::StorageMarker,
            tail.join("/")
        ),
        ["native", "indieauth-code", k] if !k.starts_with("found-") => address!(
            "site_authorizations",
            model::AuthorizationCode,
            k.to_string()
        ),
        ["native", "indieauth-code", k] => {
            address!("found_authorizations", model::FoundCode, k.to_string())
        }
        ["native", "indieauth-token", k] => address!("access_tokens", model::Token, k.to_string()),
        ["native", "indieauth-site", id] => address!("site_tokens", model::TokenIndex, num(id)?),
        ["IAS", id] => address!("archived_site_tokens", model::TokenIndex, num(id)?),
        ["native", "deleted-site", id] => address!("deleted_sites", model::DeletedSite, num(id)?),
        ["native", "deleted-team", id] => address!("deleted_teams", model::DeletedTeam, num(id)?),
        ["native", "deleted-ticket", id] => address!("deleted_tickets", u64, num(id)?),
        _ => return Err(fail("unknown_family", "Unsupported catalog key family")),
    })
}
