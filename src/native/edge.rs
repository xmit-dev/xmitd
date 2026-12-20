//! Public listeners on the IP dedicated to xmit. All protocols use the same router.
use std::{
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, SystemTime},
};

use anyhow::{Result, ensure};
use axum::{
    Router,
    body::{Body, Bytes, HttpBody},
    extract::Request,
    http::{HeaderValue, Method, StatusCode, Uri, header, uri::Authority},
    response::{IntoResponse, Response},
};
use bytes::Buf;
use futures_util::{StreamExt, stream};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder,
};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::ServerConfig;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::Semaphore,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

use super::{certificates, found::PublishedPage, preview, public};

const HANDSHAKE: Duration = Duration::from_secs(10);
const HEADERS: Duration = Duration::from_secs(20);
const MAX_CONNECTIONS: usize = 8192;

// A handler may respond without reading the request, e.g. a configured redirect.
// Quinn otherwise drops the receive half with a non-HTTP/3 error code.
struct Upload(h3::server::RequestStream<h3_quinn::RecvStream, Bytes>);

impl Upload {
    fn into_stream(
        self,
        remaining: Option<u64>,
    ) -> impl futures_util::Stream<Item = Result<Bytes>> {
        stream::try_unfold((self, remaining), |(mut recv, remaining)| async move {
            let chunk = recv
                .0
                .recv_data()
                .await?
                .map(|mut buf| buf.copy_to_bytes(buf.remaining()));
            let Some(bytes) = chunk else {
                ensure!(remaining.unwrap_or(0) == 0, "Incomplete HTTP/3 body");
                return Ok::<_, anyhow::Error>(None);
            };
            let remaining = remaining
                .map(|n| {
                    n.checked_sub(bytes.len() as u64)
                        .ok_or_else(|| anyhow::anyhow!("HTTP/3 body exceeds Content-Length"))
                })
                .transpose()?;
            Ok(Some((bytes, (recv, remaining))))
        })
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        self.0.stop_sending(h3::error::Code::H3_NO_ERROR);
    }
}

#[derive(Clone)]
struct Edge {
    routes: Router,
    platform: Arc<str>,
}

pub(super) async fn serve(ip: IpAddr, platform: String, routes: Router) -> Result<()> {
    ensure!(!ip.is_unspecified(), "Bind xmitd to a dedicated IP");
    let resolver = certificates::Resolver::new(platform.clone())?;
    let tls = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(resolver));
    let edge = Edge {
        routes,
        platform: platform.into(),
    };
    let http = TcpListener::bind((ip, 80)).await?;
    let https = TcpListener::bind((ip, 443)).await?;
    edge.listen(http, https, tls).await
}

impl Edge {
    async fn listen(
        self,
        http: TcpListener,
        https: TcpListener,
        mut tls: ServerConfig,
    ) -> Result<()> {
        let addr = https.local_addr()?;
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = QuicServerConfig::try_from(tls.clone())?;
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_bidi_streams(100u32.into());
        config.transport_config(Arc::new(transport));
        let quic = quinn::Endpoint::server(config, addr)?;
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        eprintln!(
            "xmitd HTTP on {}, HTTPS and HTTP/3 on {addr}",
            http.local_addr()?
        );
        tokio::try_join!(
            self.tcp(http, None),
            self.tcp(https, Some(acceptor)),
            self.quic(quic),
        )?;
        Ok(())
    }

    async fn tcp(&self, listener: TcpListener, tls: Option<TlsAcceptor>) -> Result<()> {
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        loop {
            let slot = slots.clone().acquire_owned().await?;
            let (socket, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(err) => {
                    eprintln!("xmitd accept: {err}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let _ = socket.set_nodelay(true);
            let edge = self.clone();
            let tls = tls.clone();
            tokio::spawn(async move {
                let _slot = slot;
                if let Some(tls) = tls {
                    if let Ok(Ok(stream)) = timeout(HANDSHAKE, tls.accept(socket)).await {
                        let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                        edge.connection(stream, peer, true, h2).await;
                    }
                } else {
                    edge.connection(socket, peer, false, false).await;
                }
            });
        }
    }

    async fn connection(
        self,
        io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        peer: SocketAddr,
        secure: bool,
        h2: bool,
    ) {
        let service = service_fn(move |request: Request<Incoming>| {
            let edge = self.clone();
            async move {
                Ok::<_, Infallible>(edge.handle(request.map(Body::new), peer.ip(), secure).await)
            }
        });
        let mut builder = Builder::new(TokioExecutor::new());
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADERS);
        builder
            .http2()
            .timer(TokioTimer::new())
            .max_concurrent_streams(100)
            .keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(HANDSHAKE);
        let builder = if h2 {
            builder.http2_only()
        } else {
            builder.http1_only()
        };
        let _ = builder.serve_connection(TokioIo::new(io), service).await;
    }

    async fn quic(&self, endpoint: quinn::Endpoint) -> Result<()> {
        while let Some(incoming) = endpoint.accept().await {
            if endpoint.open_connections() >= MAX_CONNECTIONS {
                incoming.refuse();
                continue;
            }
            if !incoming.remote_address_validated() && incoming.may_retry() {
                let _ = incoming.retry();
                continue;
            }
            let edge = self.clone();
            tokio::spawn(async move {
                if let Ok(Ok(connection)) = timeout(HANDSHAKE, incoming).await {
                    let _ = edge.http3(connection).await;
                }
            });
        }
        anyhow::bail!("QUIC endpoint stopped")
    }

    async fn http3(&self, connection: quinn::Connection) -> Result<()> {
        let mut server = h3::server::builder()
            .max_field_section_size(64 * 1024)
            .build(h3_quinn::Connection::new(connection.clone()))
            .await?;
        while let Some(resolver) = server.accept().await? {
            let edge = self.clone();
            let peer = connection.remote_address().ip();
            tokio::spawn(async move {
                let _ = edge.h3_request(resolver, peer).await;
            });
        }
        Ok(())
    }

    async fn h3_request(
        &self,
        resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
        peer: IpAddr,
    ) -> Result<()> {
        let (request, stream) = timeout(HEADERS, resolver.resolve_request()).await??;
        let (mut send, recv) = stream.split();
        let head = request.method() == Method::HEAD;
        // Stream uploads through the same limits and backpressure as Hyper.
        let remaining = request
            .headers()
            .get(header::CONTENT_LENGTH)
            .map(|length| -> Result<u64> { Ok(length.to_str()?.parse()?) })
            .transpose()?;
        // Leave the receive half available until the handler actually polls the
        // body. A GET without Content-Length can still carry request data.
        let upload = Upload(recv);
        let mut unread = None;
        let body = if matches!(*request.method(), Method::GET | Method::HEAD)
            && remaining.unwrap_or(0) == 0
        {
            let slot = Arc::new(std::sync::Mutex::new(Some(upload)));
            unread = Some(slot.clone());
            Body::from_stream(
                stream::once(
                    async move { slot.lock().unwrap().take().unwrap().into_stream(remaining) },
                )
                .flatten(),
            )
        } else {
            Body::from_stream(upload.into_stream(remaining))
        };
        let response = self.handle(request.map(|_| body), peer, true).await;
        let (mut parts, body) = response.into_parts();
        parts
            .headers
            .entry(header::DATE)
            .or_insert_with(|| httpdate::fmt_http_date(SystemTime::now()).parse().unwrap());
        for name in [
            "connection",
            "keep-alive",
            "proxy-connection",
            "transfer-encoding",
            "upgrade",
        ] {
            parts.headers.remove(name);
        }
        if !head
            && parts.status != StatusCode::NO_CONTENT
            && parts.status != StatusCode::NOT_MODIFIED
            && let Some(size) = body.size_hint().exact()
        {
            parts
                .headers
                .entry(header::CONTENT_LENGTH)
                .or_insert(size.into());
        }
        send.send_response(axum::http::Response::from_parts(parts, ()))
            .await?;
        if !head {
            let mut chunks = body.into_data_stream();
            while let Some(chunk) = chunks.next().await {
                send.send_data(chunk?).await?;
            }
        }
        send.finish().await?;
        // Observe the client's FIN before dropping an unused receive half.
        // Respond first, even if FIN is late. Never drain an unexpected upload.
        if let Some(slot) = unread.and_then(Arc::into_inner)
            && let Some(mut recv) = slot.into_inner().unwrap()
        {
            let _ = timeout(HEADERS, recv.0.recv_data()).await;
        }
        Ok(())
    }

    async fn handle(&self, mut request: Request, peer: IpAddr, secure: bool) -> Response {
        let Some(host) = normalize(&mut request, peer) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        if !secure {
            if preview::is_retired(&host, &self.platform) {
                return public::not_found(request.method());
            }
            if !request
                .uri()
                .path()
                .starts_with("/.well-known/acme-challenge/")
            {
                return public::redirect(
                    StatusCode::PERMANENT_REDIRECT,
                    &format!("https://{host}{}", request.uri()),
                );
            }
        }
        let mut response = self.routes.clone().oneshot(request).await.unwrap();
        // Axum infers zero from the empty 304 body. A length here would have
        // to describe the corresponding 200 representation (RFC 9110 §8.6).
        if response.status() == StatusCode::NOT_MODIFIED {
            response.headers_mut().remove(header::CONTENT_LENGTH);
        }
        if secure {
            if response.extensions().get::<PublishedPage>().is_none() {
                response
                    .headers_mut()
                    .entry(header::X_FRAME_OPTIONS)
                    .or_insert(HeaderValue::from_static("SAMEORIGIN"));
            }
            let headers = response.headers_mut();
            for (name, value) in [
                (
                    header::STRICT_TRANSPORT_SECURITY,
                    "max-age=31536000; includeSubDomains; preload",
                ),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                (header::REFERRER_POLICY, "no-referrer"),
            ] {
                headers
                    .entry(name)
                    .or_insert(HeaderValue::from_static(value));
            }
            headers.insert(
                header::ALT_SVC,
                HeaderValue::from_static("h3=\":443\"; ma=2592000"),
            );
        }
        response
    }
}

// HTTP/2 and HTTP/3 use :authority. Present a single Host and an origin-form
// URI to the router, including the original (possibly encoded) query string.
fn normalize(request: &mut Request, peer: IpAddr) -> Option<String> {
    let mut hosts = request.headers().get_all(header::HOST).iter();
    let host = hosts.next().map(|value| value.to_str()).transpose().ok()?;
    if hosts.next().is_some() || request.method() == Method::CONNECT {
        return None;
    }
    let authority = request.uri().authority().map(Authority::as_str);
    if let (Some(a), Some(h)) = (authority, host)
        && !a.eq_ignore_ascii_case(h)
    {
        return None;
    }
    let authority = authority.or(host)?.parse::<Authority>().ok()?;
    if authority.as_str().contains('@')
        || (authority.as_str().contains(':') && authority.port_u16().is_none())
    {
        return None;
    }
    let host = authority.host().to_ascii_lowercase();
    let path = request.uri().path_and_query()?.clone();
    if !path.path().starts_with('/') {
        return None;
    }
    *request.uri_mut() = Uri::from(path);
    request
        .headers_mut()
        .insert(header::HOST, host.parse().ok()?);
    public::hostname(request.headers())?;
    request
        .headers_mut()
        .insert("x-real-ip", peer.to_string().parse().ok()?);
    Some(host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::{content::Content, found};
    use axum::http::{HeaderMap, Version};
    use axum::routing::any;
    use std::{net::Ipv4Addr, sync::LazyLock};

    const ETAG: &str = "\"gzip-asset\"";
    const FEED_CASES: [(Method, bool); 4] = [
        (Method::GET, false),
        (Method::HEAD, false),
        (Method::GET, true),
        (Method::HEAD, true),
    ];

    static GZIP_FEED: LazyLock<Bytes> = LazyLock::new(|| {
        use flate2::{Compression, read::GzEncoder};
        use std::io::Read;
        let mut bytes = Vec::new();
        GzEncoder::new(&b"<feed/>"[..], Compression::default())
            .read_to_end(&mut bytes)
            .unwrap();
        bytes.into()
    });

    fn check_feed(
        method: Method,
        cached: bool,
        status: StatusCode,
        headers: &HeaderMap,
        body: &[u8],
    ) {
        assert_eq!(headers[header::ETAG], ETAG);
        assert_eq!(headers[header::VARY], "Accept-Encoding");
        if cached {
            assert_eq!(status, 304);
            assert!(!headers.contains_key(header::CONTENT_LENGTH));
        } else {
            assert_eq!(status, 200);
            assert_eq!(headers[header::CONTENT_ENCODING], "gzip");
            assert_eq!(headers[header::CONTENT_LENGTH], GZIP_FEED.len().to_string());
        }
        if cached || method == Method::HEAD {
            assert!(body.is_empty());
        } else {
            assert_eq!(body, GZIP_FEED.as_ref());
        }
    }

    fn fixture() -> Edge {
        Edge {
            platform: "xmit.test".into(),
            routes: Router::new().fallback(any(|request: Request| async move {
                assert_eq!(request.headers()[header::HOST], "site.test");
                assert_eq!(request.headers()["x-real-ip"], "127.0.0.1");
                assert!(request.uri().authority().is_none());
                if request.uri().path() == "/.well-known/acme-challenge/xmit" {
                    return "xmit.test".into_response();
                }
                if matches!(request.uri().path(), "/page" | "/asset") {
                    return found::respond(
                        request.method(),
                        request.headers(),
                        HeaderMap::new(),
                        Bytes::from_static(b"example"),
                        request.uri().path() == "/page",
                    )
                    .await
                    .unwrap();
                }
                if request.uri().path() == "/feed.xml" {
                    let out = HeaderMap::from_iter([
                        (header::ETAG, HeaderValue::from_static(ETAG)),
                        (header::CONTENT_ENCODING, HeaderValue::from_static("gzip")),
                        (header::VARY, HeaderValue::from_static("Accept-Encoding")),
                    ]);
                    return Content::Compressed(
                        GZIP_FEED.len() as u64,
                        Body::from(GZIP_FEED.clone()),
                    )
                    .respond(request.method(), request.headers(), out, StatusCode::OK)
                    .await
                    .unwrap();
                }
                if request.uri().path() == "/echo" {
                    return Response::new(request.into_body());
                }
                let mut response = public::site_redirect(
                    request.uri().path(),
                    request.uri().query(),
                    StatusCode::MOVED_PERMANENTLY,
                    "/hello",
                );
                response
                    .headers_mut()
                    .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
                response
            })),
        }
    }

    #[tokio::test]
    async fn cleartext_preserves_uri_and_only_serves_challenges() {
        for (host, path, status) in [
            ("site.test:80", "/old%20path?tag=a%2Fb&tag=b+c", 308),
            ("site.test", "/.well-known/acme-challenge/xmit", 200),
            ("1.42.xmit.test", "/.well-known/acme-challenge/xmit", 404),
            ("invalid@site.test", "/", 400),
        ] {
            let request = Request::builder()
                .uri(path)
                .header(header::HOST, host)
                .body(Body::empty())
                .unwrap();
            let response = fixture()
                .handle(request, Ipv4Addr::LOCALHOST.into(), false)
                .await;
            assert_eq!(response.status(), status);
            if status == 308 {
                assert_eq!(
                    response.headers()[header::LOCATION],
                    format!("https://site.test{path}")
                );
            }
        }
    }

    #[tokio::test]
    async fn only_published_found_pages_skip_default_frame_options() {
        let edge = fixture();
        let get = |path: &str, tag: Option<&HeaderValue>| {
            let mut request = Request::builder()
                .uri(path)
                .header(header::HOST, "site.test");
            if let Some(tag) = tag {
                request = request.header(header::IF_NONE_MATCH, tag);
            }
            edge.handle(
                request.body(Body::empty()).unwrap(),
                Ipv4Addr::LOCALHOST.into(),
                true,
            )
        };
        let ordinary = get("/echo", None).await;
        assert_eq!(ordinary.headers()[header::X_FRAME_OPTIONS], "SAMEORIGIN");
        let asset = get("/asset", None).await;
        assert_eq!(asset.headers()[header::X_FRAME_OPTIONS], "SAMEORIGIN");

        // The same bytes used to have the asset's unprefixed ETag.
        let page = get("/page", Some(&asset.headers()[header::ETAG])).await;
        assert_eq!(page.status(), StatusCode::OK);
        let cached = get("/page", Some(&page.headers()[header::ETAG])).await;
        assert_eq!(cached.status(), StatusCode::NOT_MODIFIED);
        for response in [page, cached] {
            let headers = response.headers();
            assert!(!headers.contains_key(header::X_FRAME_OPTIONS));
            assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
            assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
            assert!(headers.contains_key(header::STRICT_TRANSPORT_SECURITY));
        }
    }

    #[tokio::test]
    async fn head_redirect_keeps_query_and_custom_headers() {
        let request = Request::builder()
            .method(Method::HEAD)
            .version(Version::HTTP_2)
            .uri("https://site.test/superman/hello?utm_source=test")
            .header("x-real-ip", "192.0.2.1")
            .body(Body::empty())
            .unwrap();
        let response = fixture()
            .handle(request, Ipv4Addr::LOCALHOST.into(), true)
            .await;
        assert_eq!(response.status(), 301);
        assert_eq!(
            response.headers()[header::LOCATION],
            "/hello?utm_source=test"
        );
        assert_eq!(response.headers()[header::X_FRAME_OPTIONS], "DENY");
        assert!(
            response
                .headers()
                .contains_key(header::STRICT_TRANSPORT_SECURITY)
        );
        assert!(response.headers().contains_key(header::ALT_SVC));
    }

    #[tokio::test]
    async fn https_and_quic_share_the_router() -> Result<()> {
        timeout(Duration::from_secs(10), roundtrip()).await?
    }

    async fn roundtrip() -> Result<()> {
        use rustls::pki_types::PrivatePkcs8KeyDer;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let pair = rcgen::generate_simple_self_signed(vec!["site.test".into()])?;
        let cert = pair.cert.der().clone();
        let tls = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.clone()],
                PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der()).into(),
            )?;
        let http = TcpListener::bind("127.0.0.1:0").await?;
        let https = TcpListener::bind("127.0.0.1:0").await?;
        let addr = https.local_addr()?;
        let task = tokio::spawn(fixture().listen(http, https, tls));
        let url = format!(
            "https://site.test:{}/superman/hello?utm_source=test",
            addr.port()
        );
        let feed = format!("https://site.test:{}/feed.xml", addr.port());
        for version in [Version::HTTP_11, Version::HTTP_2] {
            let client = reqwest::Client::builder()
                .no_proxy()
                .resolve("site.test", addr)
                .redirect(reqwest::redirect::Policy::none())
                .add_root_certificate(reqwest::Certificate::from_der(cert.as_ref())?);
            let client = if version == Version::HTTP_11 {
                client.http1_only()
            } else {
                client
            };
            let client = client.build()?;
            let response = client.head(&url).send().await?;
            assert_eq!(response.version(), version);
            assert_eq!(response.status(), 301);
            assert_eq!(
                response.headers()[header::LOCATION],
                "/hello?utm_source=test"
            );
            for (method, cached) in FEED_CASES {
                let mut request = client
                    .request(method.clone(), &feed)
                    .header(header::ACCEPT_ENCODING, "gzip");
                if cached {
                    request = request.header(header::IF_NONE_MATCH, ETAG);
                }
                let response = request.send().await?;
                assert_eq!(response.version(), version);
                let status = response.status();
                let headers = response.headers().clone();
                check_feed(method, cached, status, &headers, &response.bytes().await?);
            }
        }

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert)?;
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        let connection = endpoint.connect(addr, "site.test")?.await?;
        // A GREASE stream can independently elicit STOP_SENDING.
        let (mut driver, mut client) = h3::client::builder()
            .send_grease(false)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(connection.clone()))
            .await?;
        tokio::spawn(async move { driver.wait_idle().await });
        let mut get = client
            .send_request(Request::builder().uri(&url).body(())?)
            .await?;
        // A late request FIN must not hold up an early response.
        let response = get.recv_response().await?;
        assert_eq!(response.status(), 301);
        assert_eq!(
            response.headers()[header::LOCATION],
            "/hello?utm_source=test"
        );
        assert!(get.recv_data().await?.is_none());
        get.finish().await?;
        for (method, cached) in FEED_CASES {
            let mut request = Request::builder()
                .method(method.clone())
                .uri(&feed)
                .header(header::ACCEPT_ENCODING, "gzip");
            if cached {
                request = request.header(header::IF_NONE_MATCH, ETAG);
            }
            let mut stream = client.send_request(request.body(())?).await?;
            stream.finish().await?;
            let response = stream.recv_response().await?;
            let mut bytes = Vec::new();
            while let Some(mut buf) = stream.recv_data().await? {
                bytes.extend_from_slice(&buf.copy_to_bytes(buf.remaining()));
            }
            check_feed(
                method,
                cached,
                response.status(),
                response.headers(),
                &bytes,
            );
        }
        assert_eq!(connection.stats().frame_rx.stop_sending, 0);
        // A body without a declared length still streams to a handler that reads it.
        let echo = format!("https://site.test:{}/echo", addr.port());
        for method in [Method::GET, Method::POST] {
            let mut stream = client
                .send_request(Request::builder().method(method).uri(&echo).body(())?)
                .await?;
            stream.send_data(Bytes::from_static(b"body")).await?;
            stream.finish().await?;
            assert_eq!(stream.recv_response().await?.status(), 200);
            let mut bytes = Vec::new();
            while let Some(mut buf) = stream.recv_data().await? {
                bytes.extend_from_slice(&buf.copy_to_bytes(buf.remaining()));
            }
            assert_eq!(bytes, b"body");
        }
        assert_eq!(connection.stats().frame_rx.stop_sending, 0);
        // An early redirect can still tell the client to stop a real upload.
        let mut post = client
            .send_request(Request::builder().method("POST").uri(&url).body(())?)
            .await?;
        assert_eq!(post.recv_response().await?.status(), 301);
        assert!(post.recv_data().await?.is_none());
        assert_eq!(connection.stats().frame_rx.stop_sending, 1);
        task.abort();
        Ok(())
    }
}
