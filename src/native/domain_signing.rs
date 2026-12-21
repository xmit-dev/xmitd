use std::{env, sync::LazyLock};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use rustls::{
    SignatureScheme,
    crypto::aws_lc_rs::sign::any_supported_type,
    pki_types::{PrivateKeyDer, SubjectPublicKeyInfoDer, pem::PemObject},
    sign::Signer,
};
use x509_parser::{
    prelude::{FromDer, SubjectPublicKeyInfo},
    public_key::PublicKey,
};

const KEY_LABEL: &str = "_dck1";
const KEY_ZONE: &str = "domainconnect.xmit.co.";
const SERVICES: &str = "v2/domainTemplates/providers/xmit.co/services";
pub(super) const CLOUDFLARE_SYNC: &str = "https://dash.cloudflare.com/domainconnect";
pub(super) const VERCEL_SYNC: &str = "https://vercel.com/domain-connect";

pub(super) fn supports_apex(sync_base: &str) -> bool {
    matches!(sync_base, CLOUDFLARE_SYNC | VERCEL_SYNC)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Service {
    Hosting,
    Apex,
    Wildcard,
}

impl Service {
    pub(super) fn id(self) -> &'static str {
        match self {
            Self::Hosting => "hosting",
            Self::Apex => "apex",
            Self::Wildcard => "wildcard",
        }
    }
}

const QUERY: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

struct Keys {
    signer: Option<Box<dyn Signer>>,
    txt: Vec<String>,
}

// DNS-only processes can publish the public key without access to the private key.
static KEYS: LazyLock<Option<Keys>> = LazyLock::new(|| {
    let private = env::var_os("XMIT_DOMAIN_CONNECT_KEY");
    let public = env::var_os("XMIT_DOMAIN_CONNECT_PUBLIC_KEY");
    if private.is_none() && public.is_none() {
        return None;
    }
    let load = || {
        Keys::new(
            private.map(PrivateKeyDer::from_pem_file).transpose()?,
            public
                .map(SubjectPublicKeyInfoDer::from_pem_file)
                .transpose()?,
        )
    };
    load()
        .inspect_err(|err| eprintln!("Domain Connect disabled: {err:#}"))
        .ok()
});

impl Keys {
    fn new(
        private: Option<PrivateKeyDer<'_>>,
        public: Option<SubjectPublicKeyInfoDer<'_>>,
    ) -> Result<Self> {
        let key = private.as_ref().map(any_supported_type).transpose()?;
        let derived = key.as_ref().and_then(|key| key.public_key());
        if let (Some(a), Some(b)) = (&derived, &public) {
            ensure!(a == b, "Domain Connect public and private keys differ");
        }
        let spki = derived
            .or(public)
            .context("Missing Domain Connect public key")?;
        let (rest, parsed) = SubjectPublicKeyInfo::from_der(&spki)
            .map_err(|_| anyhow::anyhow!("Invalid Domain Connect public key"))?;
        ensure!(
            rest.is_empty()
                && matches!(parsed.parsed()?, PublicKey::RSA(key) if key.key_size() >= 2048),
            "Domain Connect requires an RSA key of at least 2048 bits"
        );
        let signer = key
            .as_ref()
            .map(|key| {
                key.choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256])
                    .context("Domain Connect requires RS256 signing")
            })
            .transpose()?;
        // Each numbered fragment must fit a single 255-byte DNS character-string.
        let txt = STANDARD
            .encode(spki)
            .as_bytes()
            .chunks(240)
            .enumerate()
            .map(|(i, data)| format!("p={},a=RS256,d={}", i + 1, str::from_utf8(data).unwrap()))
            .collect();
        Ok(Self { signer, txt })
    }
}

pub(super) fn configured() -> bool {
    KEYS.as_ref().is_some_and(|keys| keys.signer.is_some())
}

pub(super) fn public_key_txt(name: &str) -> Option<Vec<String>> {
    if name.split_once('.') != Some((KEY_LABEL, KEY_ZONE)) {
        return None;
    }
    Some(KEYS.as_ref()?.txt.clone())
}

pub(super) fn apply_url(
    sync_base: &str,
    service: Service,
    domain: &str,
    host: &str,
    team: u64,
    return_url: &str,
) -> Result<String> {
    let signer = KEYS
        .as_ref()
        .and_then(|keys| keys.signer.as_deref())
        .context("Domain Connect signing is disabled")?;
    signed_url(signer, sync_base, service, domain, host, team, return_url)
}

fn signed_url(
    signer: &dyn Signer,
    sync_base: &str,
    service: Service,
    domain: &str,
    host: &str,
    team: u64,
    return_url: &str,
) -> Result<String> {
    let sync_base = sync_base.trim_end_matches('/');
    if service == Service::Apex {
        ensure!(
            host.is_empty() && supports_apex(sync_base),
            "Provider does not support apex aliases"
        );
    }
    let name = if host.is_empty() {
        ensure!(service != Service::Hosting, "Subdomain required");
        domain.to_owned()
    } else {
        format!("{host}.{domain}")
    };
    ensure!(
        domain.contains('.')
            && !name.ends_with('.')
            && idna::domain_to_ascii_strict(&name)? == name,
        "Expected a DNS name"
    );
    ensure!(
        return_url.starts_with("https://xmit.co/"),
        "Invalid Domain Connect return URL"
    );
    // Sign the exact RFC 3986 query bytes in lexical order, excluding key and sig.
    let mut query = format!("domain={domain}");
    if service == Service::Hosting {
        let groups = if host == "www" || host.starts_with("www.") {
            "site"
        } else {
            "site,www"
        };
        query.push_str(&format!("&groupId={}", utf8_percent_encode(groups, QUERY)));
    }
    if !host.is_empty() {
        query.push_str(&format!("&host={host}"));
    }
    // Domain Connect signs the query alone. Wildcard consent uses its own
    // required variable so an ordinary site's query cannot select this scope.
    let team_key = if service == Service::Wildcard {
        "wildcardTeam"
    } else {
        "team"
    };
    query.push_str(&format!(
        "&redirect_uri={}&{team_key}={team}",
        utf8_percent_encode(return_url, QUERY),
    ));
    let signature = STANDARD.encode(signer.sign(query.as_bytes())?);
    let service = service.id();
    // Cloudflare requires sig last. The provider may use a path prefix.
    Ok(format!(
        "{sync_base}/{SERVICES}/{service}/apply?{query}&key={KEY_LABEL}&sig={}",
        utf8_percent_encode(&signature, QUERY),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::{
        encoding::AsDer,
        rsa::{KeyPair, KeySize},
    };
    use ring::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
    use rustls::pki_types::PrivatePkcs8KeyDer;

    #[test]
    fn published_key_verifies_exact_apply_query() {
        let pair = KeyPair::generate(KeySize::Rsa2048).unwrap();
        let der = pair.as_der().unwrap();
        let keys = Keys::new(Some(PrivatePkcs8KeyDer::from(der.as_ref()).into()), None).unwrap();
        let signer = keys.signer.as_deref().unwrap();

        let mut encoded = String::new();
        assert_eq!(keys.txt.len(), 2);
        for (i, txt) in keys.txt.iter().enumerate() {
            assert!(txt.len() <= 255);
            encoded.push_str(
                txt.strip_prefix(&format!("p={},a=RS256,d=", i + 1))
                    .unwrap(),
            );
        }
        let public = STANDARD.decode(encoded).unwrap();
        let dns = Keys::new(None, Some(public.as_slice().into())).unwrap();
        assert!(dns.signer.is_none());
        assert_eq!(dns.txt, keys.txt);
        let (_, spki) = SubjectPublicKeyInfo::from_der(&public).unwrap();
        let verifier =
            UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, spki.subject_public_key.data);

        let base = "https://provider.test/domain-connect/";
        let callback = "https://xmit.co/admin/new?domain=blog.example.com&team=42&dns=return";
        let sign = |host, target| {
            signed_url(
                signer,
                base,
                Service::Hosting,
                "example.com",
                host,
                42,
                target,
            )
        };
        for (host, group) in [
            ("blog", "site%2Cwww"),
            ("www", "site"),
            ("www.blog", "site"),
        ] {
            let url = sign(host, callback).unwrap();
            let (endpoint, query) = url.split_once('?').unwrap();
            assert_eq!(endpoint, format!("{base}{SERVICES}/hosting/apply"));
            let (query, signature) = query.split_once("&key=_dck1&sig=").unwrap();
            assert_eq!(
                query,
                format!(
                    "domain=example.com&groupId={group}&host={host}&redirect_uri=https%3A%2F%2Fxmit.co%2Fadmin%2Fnew%3Fdomain%3Dblog.example.com%26team%3D42%26dns%3Dreturn&team=42"
                )
            );
            let sig = STANDARD
                .decode(percent_encoding::percent_decode_str(signature).collect::<Vec<_>>())
                .unwrap();
            verifier.verify(query.as_bytes(), &sig).unwrap();
            assert!(
                verifier
                    .verify(query.replace("team=42", "team=43").as_bytes(), &sig)
                    .is_err()
            );
        }
        for host in ["", "@", "*", "x..y", "x&team=99"] {
            assert!(sign(host, callback).is_err());
        }
        assert!(sign("www", "https://xmit.co.evil.example/").is_err());

        for host in ["", "blog", "branch.blog"] {
            let url = signed_url(
                signer,
                base,
                Service::Wildcard,
                "example.com",
                host,
                42,
                "https://xmit.co/docs#dns",
            )
            .unwrap();
            let (endpoint, query) = url.split_once('?').unwrap();
            assert_eq!(endpoint, format!("{base}{SERVICES}/wildcard/apply"));
            let (query, signature) = query.split_once("&key=_dck1&sig=").unwrap();
            let scope = if host.is_empty() {
                String::new()
            } else {
                format!("&host={host}")
            };
            assert_eq!(
                query,
                format!(
                    "domain=example.com{scope}&redirect_uri=https%3A%2F%2Fxmit.co%2Fdocs%23dns&wildcardTeam=42"
                )
            );
            let sig = STANDARD
                .decode(percent_encoding::percent_decode_str(signature).collect::<Vec<_>>())
                .unwrap();
            verifier.verify(query.as_bytes(), &sig).unwrap();
        }
        assert!(
            signed_url(
                signer,
                base,
                Service::Wildcard,
                "example.com",
                "*",
                42,
                callback
            )
            .is_err()
        );
        assert!(signed_url(signer, base, Service::Apex, "example.com", "", 42, callback).is_err());
        for sync in [CLOUDFLARE_SYNC, VERCEL_SYNC] {
            let url = signed_url(
                signer,
                sync,
                Service::Apex,
                "example.com",
                "",
                42,
                "https://xmit.co/admin/new?domain=example.com",
            )
            .unwrap();
            let (endpoint, query) = url.split_once('?').unwrap();
            assert_eq!(endpoint, format!("{sync}/{SERVICES}/apex/apply"));
            let (query, signature) = query.split_once("&key=_dck1&sig=").unwrap();
            assert_eq!(
                query,
                "domain=example.com&redirect_uri=https%3A%2F%2Fxmit.co%2Fadmin%2Fnew%3Fdomain%3Dexample.com&team=42"
            );
            let sig = STANDARD
                .decode(percent_encoding::percent_decode_str(signature).collect::<Vec<_>>())
                .unwrap();
            verifier.verify(query.as_bytes(), &sig).unwrap();
            for invalid in ["", "com", ".", "example.com.", "example.com&team=7"] {
                assert!(
                    signed_url(signer, sync, Service::Apex, invalid, "", 42, callback).is_err()
                );
            }
        }
    }

    #[test]
    fn rejects_non_rsa_keys_and_unrelated_dns_names() {
        let key = rcgen::KeyPair::generate().unwrap().serialize_der();
        assert!(Keys::new(Some(PrivatePkcs8KeyDer::from(key).into()), None).is_err());
        assert!(Keys::new(None, Some(b"bad".as_slice().into())).is_err());
        assert!(public_key_txt("_dck1.domainconnect.example.com.").is_none());
        assert!(public_key_txt("_dck2.domainconnect.xmit.co.").is_none());
    }
}
