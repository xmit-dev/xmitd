use axum::{
    body::Body,
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
};

pub(super) const REPORTING_HOST: &str = "preview.xmit.co";

pub(super) fn reporting_page(method: &Method, path: &str) -> Response {
    let (content_type, text) = match path {
        "/" | "/abuse" | "/abuse/" => (
            "text/html; charset=utf-8",
            include_str!("preview-abuse.html"),
        ),
        "/.well-known/security.txt" => (
            "text/plain; charset=utf-8",
            "Contact: mailto:contact@ipsomachina.com\n\
             Expires: 2027-12-01T00:00:00Z\n\
             Canonical: https://preview.xmit.co/.well-known/security.txt\n",
        ),
        _ => return super::public::not_found(method),
    };
    if !matches!(*method, Method::GET | Method::HEAD) {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "GET, HEAD")],
        )
            .into_response();
    }
    let mut response = ([(header::CONTENT_TYPE, content_type)], text).into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_LENGTH, text.len().into());
    if method == Method::HEAD {
        *response.body_mut() = Body::empty();
    }
    response
}

pub(super) fn hostname(site: u64, upload: u64, platform: &str) -> String {
    format!("{site}-{upload}.preview.{platform}")
}

pub(super) fn in_zone(host: &str, platform: &str) -> bool {
    host == format!("preview.{platform}") || host.ends_with(&format!(".preview.{platform}"))
}

pub(super) fn parse(host: &str, platform: &str) -> Option<(u64, u64)> {
    let (site, upload) = host
        .strip_suffix(&format!(".preview.{platform}"))?
        .split_once('-')?;
    preview_ids(site, upload)
}

pub(super) fn parse_legacy(host: &str, platform: &str) -> Option<(u64, u64)> {
    let (upload, site) = host
        .strip_suffix(&format!(".{platform}"))?
        .split_once('.')?;
    preview_ids(site, upload)
}

pub(super) fn is_retired(host: &str, platform: &str) -> bool {
    let host = host.trim_end_matches('.');
    parse_legacy(host.strip_prefix("www.").unwrap_or(host), platform).is_some()
}

fn canonical(raw: &str) -> Option<u64> {
    let id: u64 = raw.parse().ok()?;
    (id.to_string() == raw).then_some(id)
}

fn preview_ids(site: &str, upload: &str) -> Option<(u64, u64)> {
    let upload = canonical(upload)?;
    (upload != 0).then_some((canonical(site)?, upload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reporting_has_public_contacts_and_supports_head() {
        for (path, contact) in [
            ("/", "href=\"/abuse\">Report abuse</a>"),
            ("/abuse", "mailto:abuse@preview.xmit.co"),
            (
                "/.well-known/security.txt",
                "Contact: mailto:contact@ipsomachina.com",
            ),
        ] {
            let get = reporting_page(&Method::GET, path);
            assert_eq!(get.status(), StatusCode::OK);
            let head = reporting_page(&Method::HEAD, path);
            assert_eq!(get.headers(), head.headers());
            let body = axum::body::to_bytes(get.into_body(), 8192).await.unwrap();
            assert!(std::str::from_utf8(&body).unwrap().contains(contact));
            assert_eq!(
                head.headers()[header::CONTENT_LENGTH],
                body.len().to_string()
            );
            assert!(
                axum::body::to_bytes(head.into_body(), 0)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
        assert_eq!(
            reporting_page(&Method::POST, "/").status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
    }

    #[tokio::test]
    async fn missing_pages_are_displayable_text() {
        let get = reporting_page(&Method::GET, "/unknown");
        let head = reporting_page(&Method::HEAD, "/unknown");
        assert_eq!(get.status(), StatusCode::NOT_FOUND);
        assert_eq!(head.status(), get.status());
        assert_eq!(head.headers(), get.headers());
        assert_eq!(
            get.headers()[header::CONTENT_TYPE],
            "text/plain; charset=utf-8"
        );
        assert!(!get.headers().contains_key(header::CONTENT_DISPOSITION));
        let body = axum::body::to_bytes(get.into_body(), 1024).await.unwrap();
        assert_eq!(body, "404 Not Found\n");
        assert_eq!(
            head.headers()[header::CONTENT_LENGTH],
            body.len().to_string()
        );
        assert!(
            axum::body::to_bytes(head.into_body(), 0)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn platform_preview_names() {
        assert_eq!(parse("0-17.preview.xmit.co", "xmit.co"), Some((0, 17)));
        assert_eq!(parse("00-17.preview.xmit.co", "xmit.co"), None);
        assert_eq!(parse("0-0.preview.xmit.co", "xmit.co"), None);
        assert!(is_retired("17.0.xmit.co", "xmit.co"));
    }
}
