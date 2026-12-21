//! An unused xmit.co address belongs to the team currently publishing the apex.
//! Existing mappings continue to use normal site authorization.
use anyhow::Result;
use ciborium::Value;

use super::{Native, Row, admin};
use crate::{ApiError, legacy};

pub(super) const ROOT: &str = "xmit.co";
pub(super) const RESTRICTED: &str = "Only the team that owns xmit.co can use this address.";
const DOMAIN_KEY: &str = "/d/xmit.co";

pub(super) fn contains(host: &str) -> bool {
    host == ROOT || host.ends_with(".xmit.co")
}

// The Go encoder omitted zero IDs. An explicitly malformed ID is never zero.
fn id(value: &Value, field: u64) -> Option<u64> {
    value.as_map()?;
    match legacy::field(value, field) {
        None => Some(0),
        Some(value) => legacy::number(value),
    }
}

fn apex_site(domain: &Row) -> Option<u64> {
    let site = id(&domain.value, 3)?;
    (legacy::text(&domain.value, 1) == ROOT && admin::owned_by_site(domain, site)).then_some(site)
}

fn site_team(site: &Row, site_id: u64) -> Option<u64> {
    if id(&site.value, 1)? != site_id || !admin::site_domains(&site.value).any(|host| host == ROOT)
    {
        return None;
    }
    id(&site.value, 2)
}

fn team_has_site(team: &Row, team_id: u64, site_id: u64) -> bool {
    id(&team.value, 1) == Some(team_id) && legacy::ids(&team.value, 3).any(|s| s == site_id)
}

pub(super) struct Owner {
    pub(super) team: u64,
    records: [(String, Row); 3],
}

impl Owner {
    // All reads establishing ownership must still hold when we add the mapping.
    // The team and sometimes the apex site are already guarded by the caller.
    pub(super) fn guard<'a>(&'a self, guards: &mut Vec<(&'a str, Option<&'a Row>)>) -> bool {
        for (key, row) in &self.records {
            if let Some((_, observed)) = guards.iter().find(|(k, _)| *k == key) {
                if observed.is_none_or(|other| other.version != row.version) {
                    return false;
                }
            } else {
                guards.push((key, Some(row)));
            }
        }
        true
    }
}

pub(super) async fn owner(app: &Native) -> Result<Option<Owner>> {
    let Some(domain) = app.record(DOMAIN_KEY).await? else {
        return Ok(None);
    };
    let Some(site_id) = apex_site(&domain) else {
        return Ok(None);
    };
    let site_key = format!("/s/{site_id}");
    let Some(site) = app.record(&site_key).await? else {
        return Ok(None);
    };
    let Some(team_id) = site_team(&site, site_id) else {
        return Ok(None);
    };
    let team_key = format!("/t/{team_id}");
    let Some(team) = app.record(&team_key).await? else {
        return Ok(None);
    };
    if !team_has_site(&team, team_id, site_id) {
        return Ok(None);
    }
    Ok(Some(Owner {
        team: team_id,
        records: [
            (DOMAIN_KEY.into(), domain),
            (site_key, site),
            (team_key, team),
        ],
    }))
}

pub(super) async fn claim(
    app: &Native,
    host: &str,
    team: Option<u64>,
) -> Result<Option<Owner>, ApiError> {
    if !contains(host) {
        return Ok(None);
    }
    let owner = owner(app)
        .await
        .map_err(ApiError::backend)?
        .filter(|owner| team.is_none_or(|id| id == owner.team))
        .ok_or(ApiError(axum::http::StatusCode::FORBIDDEN, RESTRICTED))?;
    Ok(Some(owner))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(fields: impl IntoIterator<Item = (u64, Value)>) -> Row {
        Row {
            value: legacy::object(fields),
            version: "v1".into(),
            created: 0,
        }
    }

    fn domains() -> Value {
        Value::Map(vec![(ROOT.into(), legacy::object([]))])
    }

    #[test]
    fn exact_namespace_boundary() {
        for host in ["xmit.co", "foo.xmit.co", "42.xmit.co", "a.b.xmit.co"] {
            assert!(contains(host));
        }
        for host in [
            "notxmit.co",
            "xmit.co.example.org",
            "foo.xmit.dev",
            "demo.madethis.site",
        ] {
            assert!(!contains(host));
        }
    }

    #[test]
    fn apex_can_map_to_legacy_site_zero_with_any_team() {
        let domain = row([(1, ROOT.into())]);
        let site_id = apex_site(&domain).unwrap();
        assert_eq!(site_id, 0);
        let site = row([(2, 15.into()), (3, "renamed".into()), (5, domains())]);
        assert_eq!(site_team(&site, site_id), Some(15));
        let sites = legacy::object([(site_id, legacy::object([]))]);
        let team = row([(1, 15.into()), (3, sites.clone())]);
        assert!(team_has_site(&team, 15, site_id));
        assert_eq!(site_team(&row([(5, domains())]), site_id), Some(0));
        assert!(team_has_site(&row([(3, sites)]), 0, site_id));
        assert_eq!(apex_site(&row([(1, ROOT.into()), (3, 0.into())])), Some(0));
    }

    #[test]
    fn rejects_inconsistent_and_non_site_owners() {
        for domain in [
            row([]),
            row([(1, "other.example".into())]),
            row([(1, ROOT.into()), (3, "invalid".into())]),
            row([(1, ROOT.into()), (4, Value::Bytes(vec![0; 32]))]),
            row([(1, ROOT.into()), (6, "found".into())]),
        ] {
            assert_eq!(apex_site(&domain), None);
        }
        let site_id = apex_site(&row([(1, ROOT.into()), (3, 7.into())])).unwrap();
        assert_eq!(site_id, 7);
        let site = row([(1, 7.into()), (2, 8.into()), (5, domains())]);
        assert_eq!(site_team(&site, site_id), Some(8));
        assert_eq!(site_team(&site, 0), None);
        assert_eq!(
            site_team(&row([(1, 7.into()), (3, ROOT.into())]), site_id),
            None
        );
        assert_eq!(site_team(&row([(2, Value::Null), (5, domains())]), 0), None);
        assert!(!team_has_site(&row([(1, 8.into())]), 8, site_id));
    }

    #[test]
    fn guard_merges_shared_rows_and_rejects_stale_reads() {
        let owner = Owner {
            team: 15,
            records: [
                (DOMAIN_KEY.into(), row([])),
                ("/s/0".into(), row([])),
                ("/t/15".into(), row([])),
            ],
        };
        let site = row([]);
        let team = row([]);
        let mut guards = vec![("/s/0", Some(&site)), ("/t/15", Some(&team))];
        assert!(owner.guard(&mut guards));
        assert_eq!(guards.len(), 3);
        assert_eq!(guards[2].0, DOMAIN_KEY);
        let stale = Row {
            version: "old".into(),
            ..row([])
        };
        assert!(!owner.guard(&mut vec![("/s/0", Some(&stale))]));
        assert!(!owner.guard(&mut vec![("/t/15", Some(&stale))]));
        assert!(!owner.guard(&mut vec![(DOMAIN_KEY, None)]));
    }
}
