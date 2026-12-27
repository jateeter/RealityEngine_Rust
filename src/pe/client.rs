//! The PE's outbound calls: to its Reality Engine and to the integrations,
//! over HTTP/1.1, plain or TLS by the URL's scheme. HTTPS verifies the peer
//! against the system's roots, as C++ verifies against OpenSSL's defaults.

use axum::body::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use std::sync::OnceLock;
use std::time::Duration;

/// Long enough for the full corpus's `GET /api/machines`.
const TIMEOUT: Duration = Duration::from_secs(120);

/// The connector, built once: loading the system's roots is not free. Each
/// call builds its own client over it, so no pooled connection outlives the
/// runtime that opened it. With no roots to verify a peer with, the store is
/// empty: plain HTTP still works, and HTTPS fails at its handshake.
fn connector() -> HttpsConnector<HttpConnector> {
    static CONNECTOR: OnceLock<HttpsConnector<HttpConnector>> = OnceLock::new();
    CONNECTOR
        .get_or_init(|| {
            let builder = hyper_rustls::HttpsConnectorBuilder::new();
            // The provider is named, not implied: hyper-rustls 0.27.11
            // deprecates implicit CryptoProvider selection. aws-lc-rs is the
            // only provider this crate enables, so the choice is unchanged.
            let builder = match builder
                .with_provider_and_native_roots(rustls::crypto::aws_lc_rs::default_provider())
            {
                Ok(builder) => builder,
                Err(_) => hyper_rustls::HttpsConnectorBuilder::new().with_tls_config(
                    rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                        rustls::crypto::aws_lc_rs::default_provider(),
                    ))
                    .with_safe_default_protocol_versions()
                    .expect("aws-lc-rs supports default protocol versions")
                    .with_root_certificates(rustls::RootCertStore::empty())
                    .with_no_client_auth(),
                ),
            };
            builder.https_or_http().enable_http1().build()
        })
        .clone()
}

/// Lane TLS (RealityEngine_CI#668, #72): with the lane on (`RE_TLS_CA` set),
/// an https call to an internal peer verifies against the lane CA alone (and
/// its CRL) and presents this instance's certificate; any other host gets the
/// system's roots; both held to the profile (TLS 1.3, its suites and groups).
/// Built once each; a configuration that cannot be loaded is an error on the
/// call, never an unverified one. With the lane off: `None`, and the
/// connector above stands.
fn lane_connector(internal: bool) -> Option<Result<HttpsConnector<HttpConnector>, String>> {
    static INTERNAL: OnceLock<Result<HttpsConnector<HttpConnector>, String>> = OnceLock::new();
    static EXTERNAL: OnceLock<Result<HttpsConnector<HttpConnector>, String>> = OnceLock::new();
    if !crate::tls::lane_on() {
        return None;
    }
    let build = |config: Result<rustls::ClientConfig, String>| {
        config.map(|c| {
            hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config(c)
                .https_or_http()
                .enable_http1()
                .build()
        })
    };
    let slot = if internal { &INTERNAL } else { &EXTERNAL };
    Some(
        slot.get_or_init(|| {
            if internal {
                let ca = std::env::var("RE_TLS_CA").unwrap_or_default();
                let crl = std::env::var("RE_TLS_CRL")
                    .ok()
                    .filter(|v| !v.trim().is_empty());
                let own = crate::tls::Settings::serving().ok().flatten();
                build(crate::tls::internal_client_config(
                    ca.trim(),
                    &crl,
                    own.as_ref(),
                ))
            } else {
                build(crate::tls::external_client_config())
            }
        })
        .clone(),
    )
}

/// Send `request`: the status and the body, or why nothing answered.
async fn send(
    mut request: axum::http::Request<Full<Bytes>>,
) -> Result<(axum::http::StatusCode, Bytes), String> {
    let what = format!("{} {}", request.method(), request.uri());
    let https = request.uri().scheme_str() == Some("https");
    let host = request.uri().host().unwrap_or_default().to_owned();
    // A call to an internal peer is a send under the PE's clock, and its
    // response a receive; an external party is never stamped (#600).
    let clock = super::participant_clock();
    let clocked = match crate::participant_clock::stamp(clock, &host) {
        Some(header) => {
            if let Ok(value) = axum::http::HeaderValue::from_str(&header) {
                request
                    .headers_mut()
                    .insert(crate::participant_clock::HEADER, value);
            }
            true
        }
        None => false,
    };
    // Each call still builds its own client over the connector (see
    // `connector`): rustls resumes the TLS 1.3 session, so a repeated call to the
    // same peer is an abbreviated handshake rather than a full one.
    let connector = match (https, lane_connector(crate::tls::is_internal_host(&host))) {
        (true, Some(lane)) => lane.map_err(|e| format!("{what}: {e}"))?,
        _ => connector(),
    };
    let client = Client::builder(TokioExecutor::new()).build::<_, Full<Bytes>>(connector);
    let response = tokio::time::timeout(TIMEOUT, client.request(request))
        .await
        .map_err(|_| format!("{what}: timed out"))?
        .map_err(|error| format!("{what}: {error}"))?;
    let status = response.status();
    if clocked {
        crate::participant_clock::receive_response(clock, response.headers());
    }
    let body = response
        .into_body()
        .collect()
        .await
        .map_err(|error| format!("{what}: {error}"))?
        .to_bytes();
    Ok((status, body))
}

/// `GET url`: the body of a 2xx answer, or why there is none.
pub(crate) async fn get(url: &str) -> Result<Bytes, String> {
    let request = axum::http::Request::get(url)
        .body(Full::default())
        .map_err(|error| format!("GET {url}: {error}"))?;
    let (status, body) = send(request).await?;
    if !status.is_success() {
        return Err(format!("GET {url}: HTTP {status}"));
    }
    Ok(body)
}

/// `POST url` with a JSON body: the body of a 2xx answer, or why there is none.
pub(crate) async fn post_json(url: &str, body: &serde_json::Value) -> Result<Bytes, String> {
    let request = axum::http::Request::post(url)
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .map_err(|error| format!("POST {url}: {error}"))?;
    let (status, body) = send(request).await?;
    if !status.is_success() {
        return Err(format!(
            "POST {url}: HTTP {status}: {}",
            String::from_utf8_lossy(&body)
        ));
    }
    Ok(body)
}

/// A request as C++ `http::request_json` makes it: the body whatever the
/// status, failing only when nothing answers. For the integrations, whose
/// services answer their own errors in JSON.
pub(crate) async fn request(
    method: axum::http::Method,
    url: &str,
    headers: &[(&str, String)],
    body: Option<String>,
) -> Result<Bytes, String> {
    let mut builder = axum::http::Request::builder()
        .method(method.clone())
        .uri(url);
    for (name, value) in headers {
        builder = builder.header(*name, value);
    }
    if body.is_some() {
        builder = builder.header(axum::http::header::CONTENT_TYPE, "application/json");
    }
    let request = builder
        .body(Full::new(Bytes::from(body.unwrap_or_default())))
        .map_err(|error| format!("{method} {url}: {error}"))?;
    Ok(send(request).await?.1)
}
