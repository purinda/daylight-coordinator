//! Owner-only, loopback admin UI. The metrics channel carries aggregates only.
use crate::rendezvous::Stats;
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header, uri::Authority},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{net::Ipv4Addr, sync::Arc};
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, oneshot};

pub type Queries = mpsc::Sender<oneshot::Sender<Stats>>;

pub fn router(queries: Queries, token: String) -> Router {
    // Only constructed when main has validated the token and bound loopback.
    let expected: Arc<str> = STANDARD.encode(format!("owner:{token}")).into();
    Router::new()
        .route("/", get(async || Html(include_str!("../web/index.html"))))
        .route(
            "/dashboard.css",
            get(async || {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    include_str!("../web/dashboard.css"),
                )
            }),
        )
        .route(
            "/dashboard.js",
            get(async || {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/dashboard.js"),
                )
            }),
        )
        .route(
            "/daylight.png",
            get(async || {
                (
                    [(header::CONTENT_TYPE, "image/png")],
                    include_bytes!("../web/daylight.png").as_slice(),
                )
            }),
        )
        .route("/api/stats", get(stats))
        .layer(middleware::from_fn_with_state(expected, owner_only))
        .with_state(queries)
}

async fn stats(State(queries): State<Queries>) -> Result<Json<Stats>, StatusCode> {
    let (send, receive) = oneshot::channel();
    queries
        .try_send(send)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    receive
        .await
        .map(Json)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

// Reject DNS rebinding and cross-site requests before issuing a challenge.
fn check_origin(headers: &HeaderMap) -> Result<(), StatusCode> {
    let mut hosts = headers.get_all(header::HOST).iter();
    let authority = hosts
        .next()
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.parse::<Authority>().ok())
        .ok_or(StatusCode::BAD_REQUEST)?;
    let local = authority.host().eq_ignore_ascii_case("localhost")
        || authority
            .host()
            .parse::<Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback());
    let foreign = headers
        .get_all("sec-fetch-site")
        .iter()
        .any(|s| s != "none" && s != "same-origin")
        || headers
            .get_all(header::ORIGIN)
            .iter()
            .any(|origin| origin != format!("http://{authority}").as_str());
    if !local || foreign || hosts.next().is_some() || authority.as_str().contains('@') {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

fn authenticated(headers: &HeaderMap, expected: &str) -> bool {
    let mut fields = headers.get_all(header::AUTHORIZATION).iter();
    let Some((scheme, credentials)) = fields
        .next()
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.split_once(' '))
    else {
        return false;
    };
    // Compare the full, fixed-size encoded owner credential without a
    // secret-dependent early exit. No submitted credentials are logged.
    fields.next().is_none()
        && scheme.eq_ignore_ascii_case("Basic")
        && bool::from(
            credentials
                .trim_start_matches(' ')
                .as_bytes()
                .ct_eq(expected.as_bytes()),
        )
}

async fn owner_only(State(expected): State<Arc<str>>, request: Request, next: Next) -> Response {
    let mut response = if let Err(status) = check_origin(request.headers()) {
        status.into_response()
    } else if !authenticated(request.headers(), &expected) {
        (
            StatusCode::UNAUTHORIZED,
            [(
                header::WWW_AUTHENTICATE,
                "Basic realm=\"Daylight Coordinator\"",
            )],
        )
            .into_response()
    } else {
        next.run(request).await
    };
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
        ),
    );
    response
}
