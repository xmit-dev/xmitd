//! Subscribe to the same views that the browser reads. Only a change to the
//! authorized response is observable, even for reads spanning other teams
//! (e.g. the shared support queue). Catalog keys never cross the HTTP boundary.
use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    extract::{RawQuery, Request, State},
    http::{HeaderMap, Method, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{
        IntoResponse, Response, Sse,
        sse::{Event, KeepAlive},
    },
    routing::get,
};
use futures_util::{StreamExt, stream};
use tower::ServiceExt;

use super::{
    Native, account, admin, analytics, auth, featured, files, indieauth, key_requests, membership,
    now, tickets,
};
use crate::{ApiError, catalog::Reads, response_headers};

const VERSION: &str = "x-xmit-version";
const MAX_PATHS: usize = 64;

pub(super) fn routes(app: &Native) -> Router<Native> {
    // Only replay ordinary web GETs. In particular, keep the static fallback,
    // previews, downloads, challenges and the event stream itself out of here.
    let web = Router::new()
        .merge(account::routes())
        .merge(tickets::routes())
        .merge(analytics::routes())
        .merge(admin::routes())
        .merge(featured::admin_routes())
        .merge(membership::routes())
        .merge(indieauth::admin_routes())
        .merge(key_requests::routes())
        .merge(files::metadata_routes())
        .route_layer(middleware::from_fn(version));
    let reads = web.clone().with_state::<()>(app.clone());
    web.route(
        "/api/web/events",
        get(events)
            .layer(Extension(reads))
            .layer(middleware::from_fn(response_headers)),
    )
}

async fn version(request: Request, next: Next) -> Result<Response, ApiError> {
    if request.method() != Method::GET || !request.uri().path().starts_with("/api/web/") {
        return Ok(next.run(request).await);
    }
    let response = next.run(request).await;
    if response.status().is_server_error() || response.status() == StatusCode::UNAUTHORIZED {
        return Ok(response);
    }
    let (mut parts, body) = response.into_parts();
    let bytes = to_bytes(body, usize::MAX)
        .await
        .map_err(ApiError::backend)?;
    let mut hash = blake3::Hasher::new();
    hash.update(parts.status.as_str().as_bytes());
    hash.update(&bytes);
    parts
        .headers
        .insert(VERSION, hash.finalize().to_hex().as_str().parse().unwrap());
    Ok(Response::from_parts(parts, Body::from(bytes)))
}

fn paths(query: &str) -> Result<Vec<Uri>, StatusCode> {
    let mut paths = Vec::new();
    for (name, value) in form_urlencoded::parse(query.as_bytes()) {
        let uri: Uri = value.parse().map_err(|_| StatusCode::BAD_REQUEST)?;
        if name != "path"
            || paths.len() >= MAX_PATHS
            || paths.contains(&uri)
            || uri.authority().is_some()
            || uri.scheme().is_some()
            || !uri.path().starts_with("/api/web/")
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        paths.push(uri);
    }
    if paths.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(paths)
}

struct Page {
    router: Router,
    headers: HeaderMap,
    paths: Vec<Uri>,
    versions: Vec<String>,
    reads: Vec<Reads>,
}

// Keep failures local to the individual view. For example, an unavailable
// message body in object storage must not block a change in permissions.
async fn read(router: Router, request: Request) -> Option<String> {
    let response = router.oneshot(request).await.unwrap();
    if response.status().is_server_error() {
        Reads::expires_at(now() + 5);
        return None;
    }
    Some(
        response
            .headers()
            .get(VERSION)
            .map_or(response.status().as_str(), |v| v.to_str().unwrap())
            .to_owned(),
    )
}

impl Page {
    async fn refresh(&mut self, indices: Vec<usize>) -> Vec<(usize, String)> {
        let guest = auth::existing_session(&self.headers).is_none();
        let results = stream::iter(indices)
            .map(|index| {
                let mut request = Request::new(Body::empty());
                *request.uri_mut() = self.paths[index].clone();
                *request.headers_mut() = self.headers.clone();
                let router = self.router.clone();
                async move {
                    if guest
                        && !matches!(
                            request.uri().path(),
                            "/api/web/status" | "/api/web/indieauth/resolve"
                        )
                    {
                        return (index, (Some("401".to_owned()), Reads::default()));
                    }
                    (index, Reads::capture(read(router, request)).await)
                }
            })
            .buffer_unordered(8);
        futures_util::pin_mut!(results);
        let mut updates = Vec::new();
        while let Some((index, (version, reads))) = results.next().await {
            self.reads[index] = reads;
            if let Some(version) = version
                && self.versions[index] != version
            {
                self.versions[index] = version.clone();
                updates.push((index, version));
            }
        }
        updates
    }
}

async fn events(
    State(app): State<Native>,
    Extension(router): Extension<Router>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<impl IntoResponse, StatusCode> {
    if headers
        .get(header::ORIGIN)
        .is_some_and(|origin| origin != app.origin.as_str())
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let paths = paths(query.as_deref().unwrap_or_default())?;
    let mut forwarded = HeaderMap::new();
    for name in [header::HOST, header::COOKIE] {
        for value in headers.get_all(&name) {
            forwarded.append(name.clone(), value.clone());
        }
    }
    let page = Page {
        router,
        headers: forwarded,
        versions: vec![String::new(); paths.len()],
        reads: paths.iter().map(|_| Reads::default()).collect(),
        paths,
    };
    // EventSource reconnects after a broken upstream watch. Always send the
    // current versions on connect to cover changes in the gap.
    let initial = Some((0..page.paths.len()).collect());
    let events = stream::try_unfold(
        (page, app.catalog, initial),
        |(mut page, catalog, mut first)| async move {
            loop {
                let indices = match first.take() {
                    Some(initial) => initial,
                    None => Reads::changed(&catalog, &page.reads).await?,
                };
                let updates = page.refresh(indices).await;
                if !updates.is_empty() {
                    let event = Event::default().json_data(updates)?;
                    return Ok::<_, anyhow::Error>(Some((event, (page, catalog, None))));
                }
            }
        },
    );
    Ok(Sse::new(events).keep_alive(KeepAlive::default()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_distinct_local_web_paths() {
        for query in [
            "",
            "path=https://example.com/api/web/account",
            "path=/api/await-key/id",
            "path=/api/web/account&path=/api/web/account",
        ] {
            assert_eq!(paths(query), Err(StatusCode::BAD_REQUEST));
        }
        let query = "path=%2Fapi%2Fweb%2Fhelpdesk%3Fbefore%3D7%26closed%3Dtrue";
        assert_eq!(
            paths(query).unwrap()[0],
            "/api/web/helpdesk?before=7&closed=true"
        );
    }

    #[tokio::test]
    async fn notify_only_changed_views_even_when_another_is_unavailable() {
        let router = Router::new()
            .route("/api/web/status", get(|| async { "Available" }))
            .route(
                "/api/web/indieauth/resolve",
                get(|| async { StatusCode::BAD_GATEWAY }),
            )
            .route_layer(middleware::from_fn(version));
        let mut page = Page {
            router,
            headers: HeaderMap::new(),
            paths: paths("path=/api/web/indieauth/resolve&path=/api/web/status").unwrap(),
            versions: vec!["previous".into(), String::new()],
            reads: vec![Reads::default(), Reads::default()],
        };
        let initial = page.refresh(vec![0, 1]).await;
        assert_eq!(initial, [(1, page.versions[1].clone())]);
        assert_eq!(page.versions[0], "previous");
        assert!(page.refresh(vec![0, 1]).await.is_empty());
    }
}
