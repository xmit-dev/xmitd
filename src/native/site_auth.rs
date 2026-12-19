use axum::{
    Form,
    body::Body,
    extract::{DefaultBodyLimit, FromRequest, Request},
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::{Html, IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::hmac;
use serde::Deserialize;
use subtle::ConstantTimeEq;

use super::{now, public};

pub(super) const UNLOCK: &str = "/.xmit/unlock";
const COOKIE: &str = "__Host-xmit-site";
const LIFETIME: u64 = 24 * 60 * 60;
// Permit only the fragment-preserving script in site-auth.html. Browsers
// also enforce form-action on subsequent redirects, including preview sign-in.
const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; \
    frame-ancestors 'none'; script-src 'sha256-qZLnRB+JWoEw+wv9oAy+xymN7ahIeMz/rgIM/zoog2U='";

pub(super) struct SiteAuth<'a> {
    pub key: &'a hmac::Key,
    pub host: &'a str,
    pub site: u64,
    pub password: &'a str,
}

#[derive(Deserialize)]
struct Login {
    password: String,
    next: String,
}

impl SiteAuth<'_> {
    // Bind the signature to the current password so changing it immediately
    // invalidates existing cookies without a session store.
    fn token(&self, expires: u64) -> String {
        let mut signer = hmac::Context::with_key(self.key);
        signer.update(b"xmit/0 site password\0");
        signer.update(&self.site.to_be_bytes());
        signer.update(&expires.to_be_bytes());
        signer.update(self.host.as_bytes());
        signer.update(b"\0");
        signer.update(self.password.as_bytes());
        format!("{expires}.{}", URL_SAFE_NO_PAD.encode(signer.sign()))
    }

    pub fn authorized(&self, headers: &HeaderMap) -> bool {
        let Some(token) = public::cookie(headers, COOKIE) else {
            return false;
        };
        let Some(expires) = token
            .split_once('.')
            .and_then(|(s, _)| s.parse::<u64>().ok())
        else {
            return false;
        };
        expires > now() && bool::from(token.as_bytes().ct_eq(self.token(expires).as_bytes()))
    }

    pub fn prompt(&self, method: &Method, uri: &Uri) -> Response {
        let next = uri.path_and_query().map_or("/", |path| path.as_str());
        self.page(method, next, false)
    }

    fn page(&self, method: &Method, next: &str, invalid: bool) -> Response {
        // hostname() only accepts ASCII letters, digits, dots and hyphens.
        // Escape the raw path and query for the quoted hidden input.
        let next = next
            .replace('&', "&amp;")
            .replace('"', "&quot;")
            .replace('<', "&lt;");
        let html = include_str!("site-auth.html")
            .replace("{{host}}", self.host)
            .replace("{{action}}", UNLOCK)
            .replace("{{invalid}}", if invalid { "true" } else { "false" })
            .replace(
                "{{error}}",
                if invalid {
                    "Incorrect password. Try again."
                } else {
                    ""
                },
            )
            .replace("{{satellite}}", include_str!("satellite.svg"))
            .replace("{{next}}", &next);
        let len = html.len();
        let mut response = (
            StatusCode::UNAUTHORIZED,
            [
                (header::CONTENT_SECURITY_POLICY, CSP),
                (header::REFERRER_POLICY, "same-origin"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            Html(html),
        )
            .into_response();
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, len.into());
        if method == Method::HEAD {
            *response.body_mut() = Body::empty();
        }
        response
    }

    pub async fn unlock(&self, origin: &str, headers: &HeaderMap, body: Body) -> Response {
        if headers.get(header::ORIGIN).is_some_and(|v| v != origin)
            || headers
                .get("sec-fetch-site")
                .is_some_and(|v| v != "same-origin")
        {
            return StatusCode::FORBIDDEN.into_response();
        }
        let mut request = Request::new(body);
        *request.method_mut() = Method::POST;
        *request.headers_mut() = headers.clone();
        DefaultBodyLimit::max(64 * 1024).apply(&mut request);
        let Ok(Form(login)) = Form::<Login>::from_request(request, &()).await else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let next = login.next.as_str();
        if !next.starts_with('/')
            || next.starts_with("//")
            || next.starts_with("/\\")
            || next.chars().any(char::is_control)
        {
            return StatusCode::BAD_REQUEST.into_response();
        }
        if self.password.is_empty() {
            return public::redirect(StatusCode::SEE_OTHER, next);
        }
        if !bool::from(login.password.as_bytes().ct_eq(self.password.as_bytes())) {
            return self.page(&Method::POST, next, true);
        }
        let cookie = format!(
            "{COOKIE}={}; Path=/; Max-Age={LIFETIME}; Secure; HttpOnly; SameSite=Lax",
            self.token(now() + LIFETIME),
        );
        (
            StatusCode::SEE_OTHER,
            [(header::LOCATION, next), (header::SET_COOKIE, &cookie)],
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    fn auth(key: &hmac::Key) -> SiteAuth<'_> {
        SiteAuth {
            key,
            host: "example.org",
            site: 42,
            password: "p+a&ss 🔑",
        }
    }

    fn cookies(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("other=1; {COOKIE}={token}").parse().unwrap(),
        );
        headers
    }

    #[test]
    fn cookies_require_the_same_site_host_password_and_valid_deadline() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &[0; 32]);
        let auth = auth(&key);
        let token = auth.token(now() + LIFETIME);
        let headers = cookies(&token);
        assert!(auth.authorized(&headers));
        assert!(!SiteAuth { site: 43, ..auth }.authorized(&headers));
        assert!(
            !SiteAuth {
                host: "other.example.org",
                ..auth
            }
            .authorized(&headers)
        );
        assert!(
            !SiteAuth {
                password: "changed",
                ..auth
            }
            .authorized(&headers)
        );
        assert!(!auth.authorized(&cookies(&auth.token(now()))));
        assert!(!auth.authorized(&cookies(&format!("{token}x"))));
        assert!(!auth.authorized(&cookies("malformed")));
    }

    async fn html(response: Response) -> String {
        String::from_utf8(
            to_bytes(response.into_body(), 32 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn prompt_escapes_the_destination_and_head_has_no_body() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &[0; 32]);
        let auth = auth(&key);
        let uri = "/a%20b?key=a+b&key=%2f".parse().unwrap();
        let get = auth.prompt(&Method::GET, &uri);
        let head = auth.prompt(&Method::HEAD, &uri);
        assert_eq!(get.status(), StatusCode::UNAUTHORIZED);
        assert!(!get.headers().contains_key(header::WWW_AUTHENTICATE));
        assert_eq!(get.headers(), head.headers());
        let form = html(get).await;
        assert!(form.contains(r#"value="/a%20b?key=a+b&amp;key=%2f""#));
        assert!(!form.contains(auth.password));
        assert!(!form.contains("Incorrect password"));
        assert_eq!(
            head.headers()[header::CONTENT_LENGTH],
            form.len().to_string()
        );
        assert!(html(head).await.is_empty());
    }

    #[tokio::test]
    async fn login_retries_locally_and_returns_to_the_requested_page() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &[0; 32]);
        let auth = auth(&key);
        let origin = "https://example.org";
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            "application/x-www-form-urlencoded".parse().unwrap(),
        );
        headers.insert(header::ORIGIN, origin.parse().unwrap());
        let submit = |password: &str, next: &str| {
            let body = form_urlencoded::Serializer::new(String::new())
                .append_pair("password", password)
                .append_pair("next", next)
                .finish();
            auth.unlock(origin, &headers, Body::from(body))
        };
        let next = "/nested/page?q=%2f&flag&a=b+c";
        let wrong = submit("wrong", next).await;
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
        assert!(!wrong.headers().contains_key(header::SET_COOKIE));
        let form = html(wrong).await;
        assert!(form.contains("Incorrect password"));
        assert!(form.contains("/nested/page?q=%2f&amp;flag&amp;a=b+c"));
        let valid = submit(auth.password, next).await;
        assert_eq!(valid.status(), StatusCode::SEE_OTHER);
        assert_eq!(valid.headers()[header::LOCATION], next);
        let cookie = valid.headers()[header::SET_COOKIE].to_str().unwrap();
        assert!(cookie.contains("Path=/; Max-Age=86400; Secure; HttpOnly; SameSite=Lax"));
        let mut signed_in = HeaderMap::new();
        signed_in.insert(
            header::COOKIE,
            cookie.split(';').next().unwrap().parse().unwrap(),
        );
        assert!(auth.authorized(&signed_in));

        for bad in [
            "https://other.example/",
            "//other.example/",
            "/\\other.example/",
            "/\n/other.example/",
        ] {
            assert_eq!(
                submit(auth.password, bad).await.status(),
                StatusCode::BAD_REQUEST
            );
        }
        headers.insert(header::ORIGIN, "https://other.example".parse().unwrap());
        assert_eq!(
            auth.unlock(origin, &headers, Body::empty()).await.status(),
            StatusCode::FORBIDDEN
        );
    }
}
