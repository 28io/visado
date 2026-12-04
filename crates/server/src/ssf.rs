//! Shared Signals streams: fetch each Transmitter's keys, take pushed SETs
//! on the HTTP listener (RFC 8935), poll for SETs (RFC 8936), and ask for
//! Verification events (SSF 1.0 §8.1.4.2). What the SETs revoke goes to the
//! store the gate reads through [`Signals`].

use std::fmt::Write as _;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde_json::json;
use visado_ssf::{
    MAX_SET_LEN, Receiver, RevocationStore, SetError, Signals, TransmitterMetadata, poll_request,
};

/// The largest metadata or JWKS document read, in bytes.
const MAX_DOCUMENT: usize = 1024 * 1024;

/// The largest poll response read, in bytes.
const MAX_POLL_RESPONSE: usize = 4 * 1024 * 1024;

/// The shortest time between two key fetches asked for by a SET that
/// names an unknown key, so a stream of such SETs cannot make visado
/// hammer the Transmitter.
const MIN_KEY_REFETCH: Duration = Duration::from_secs(30);

/// How a stream's SETs arrive.
#[derive(Debug, Clone)]
pub enum Delivery {
    /// RFC 8935: the Transmitter POSTs to `path` on the HTTP listener.
    Push { path: String },
    /// RFC 8936: visado POSTs to `endpoint` every `interval`.
    Poll {
        endpoint: String,
        interval: Duration,
        max_events: u32,
    },
}

/// One configured stream.
pub struct Stream {
    pub receiver: Receiver,
    pub metadata_url: String,
    pub delivery: Delivery,
    /// The access token for poll and verification requests.
    pub bearer: Option<String>,
    /// The stream's `stream_id` (SSF 1.0 §8.1.1), for verification requests.
    pub id: Option<String>,
    pub verify_interval: Option<Duration>,
    pub key_refresh: Duration,
    pub timeout: Duration,
    verification_endpoint: RwLock<Option<String>>,
    last_key_fetch: tokio::sync::Mutex<Option<Instant>>,
}

impl Stream {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        receiver: Receiver,
        metadata_url: String,
        delivery: Delivery,
        bearer: Option<String>,
        stream_id: Option<String>,
        verify_interval: Option<Duration>,
        key_refresh: Duration,
        timeout: Duration,
    ) -> Self {
        Self {
            receiver,
            metadata_url,
            delivery,
            bearer,
            id: stream_id,
            verify_interval,
            key_refresh,
            timeout,
            verification_endpoint: RwLock::new(None),
            last_key_fetch: tokio::sync::Mutex::new(None),
        }
    }

    fn issuer(&self) -> &str {
        &self.receiver.config().issuer
    }
}

/// Every configured stream and the store they fill.
pub struct SsfRuntime {
    pub store: Arc<RevocationStore>,
    pub streams: Vec<Arc<Stream>>,
}

impl SsfRuntime {
    /// What the gate reads.
    pub fn signals(&self) -> Arc<Signals> {
        Arc::new(Signals::new(
            Arc::clone(&self.store),
            self.streams.iter().map(|s| s.receiver.health()).collect(),
        ))
    }

    /// The push endpoints, one route per push stream.
    pub fn router(&self) -> Result<Router, String> {
        let client = client(Duration::from_secs(5))?;
        let mut router = Router::new();
        for stream in &self.streams {
            if let Delivery::Push { path } = &stream.delivery {
                router = router.route(
                    path,
                    post(push)
                        .with_state((Arc::clone(stream), client.clone()))
                        .layer(DefaultBodyLimit::max(MAX_SET_LEN + 1024)),
                );
            }
        }
        Ok(router)
    }

    /// Starts the background tasks: per stream, key refresh, polling and
    /// verification requests; and one that drops expired revocations. Must
    /// be called inside the Tokio runtime.
    pub fn spawn(&self) -> Result<(), String> {
        for stream in &self.streams {
            let client = client(stream.timeout)?;
            let keys = (Arc::clone(stream), client.clone());
            tokio::spawn(async move {
                let (stream, client) = keys;
                loop {
                    let wait = match refresh_keys(&stream, &client).await {
                        Ok(()) => stream.key_refresh,
                        Err(e) => {
                            tracing::warn!(issuer = stream.issuer(), error = %e, "SSF transmitter keys not refreshed");
                            Duration::from_secs(10).min(stream.key_refresh)
                        }
                    };
                    tokio::time::sleep(wait).await;
                }
            });
            if let Delivery::Poll { .. } = &stream.delivery {
                let (stream, client) = (Arc::clone(stream), client.clone());
                tokio::spawn(async move { poll_loop(&stream, &client).await });
            }
            if stream.verify_interval.is_some() {
                let (stream, client) = (Arc::clone(stream), client.clone());
                tokio::spawn(async move { verify_loop(&stream, &client).await });
            }
        }
        let store = Arc::clone(&self.store);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                store.purge(now());
            }
        });
        Ok(())
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A client that follows no redirects, like the status list client: every
/// URL is configured or comes from the Transmitter's own metadata.
fn client(timeout: Duration) -> Result<reqwest::Client, String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("SSF client: {e}"))
}

/// Reads at most `limit` bytes of a 2xx response.
async fn body(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>, String> {
    if !response.status().is_success() {
        return Err(format!("status {}", response.status().as_u16()));
    }
    if response
        .content_length()
        .is_some_and(|len| len > limit as u64)
    {
        return Err("response too large".into());
    }
    let mut out = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        out.extend_from_slice(&chunk);
        if out.len() > limit {
            return Err("response too large".into());
        }
    }
    Ok(out)
}

async fn get(client: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    let response = client
        .get(url)
        .header(header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    body(response, MAX_DOCUMENT).await
}

/// Fetches the Transmitter Configuration Metadata (SSF §7.2), then the
/// JWKS at its `jwks_uri`, and hands both to the receiver. Nothing of a
/// configuration that fails is used (§7.2.4).
pub async fn refresh_keys(stream: &Stream, client: &reqwest::Client) -> Result<(), String> {
    *stream.last_key_fetch.lock().await = Some(Instant::now());
    let metadata = get(client, &stream.metadata_url).await?;
    let metadata = TransmitterMetadata::from_json(&metadata, stream.issuer())
        .map_err(|e| format!("transmitter configuration: {e}"))?;
    // §7.1: jwks_uri and verification_endpoint "MUST use HTTP over TLS".
    // A loopback http address is allowed, as for every other URL.
    if !crate::config::is_https_or_loopback(&metadata.jwks_uri) {
        return Err("jwks_uri is not https".into());
    }
    let verification_endpoint = match metadata.verification_endpoint {
        Some(url) if crate::config::is_https_or_loopback(&url) => Some(url),
        Some(_) => return Err("verification_endpoint is not https".into()),
        None => None,
    };
    let jwks = get(client, &metadata.jwks_uri).await?;
    let jwks: jsonwebtoken::jwk::JwkSet =
        serde_json::from_slice(&jwks).map_err(|e| format!("jwks: {e}"))?;
    if jwks.keys.is_empty() {
        return Err("jwks has no keys".into());
    }
    stream.receiver.set_keys(jwks);
    stream
        .receiver
        .set_critical_subject_members(&metadata.critical_subject_members);
    *stream
        .verification_endpoint
        .write()
        .unwrap_or_else(PoisonError::into_inner) = verification_endpoint;
    tracing::debug!(issuer = stream.issuer(), "SSF transmitter keys refreshed");
    Ok(())
}

/// Refetches the keys, unless that was done in the last
/// [`MIN_KEY_REFETCH`]. Returns whether it did and succeeded.
async fn refetch_keys(stream: &Stream, client: &reqwest::Client) -> bool {
    {
        let last = stream.last_key_fetch.lock().await;
        if last.is_some_and(|t| t.elapsed() < MIN_KEY_REFETCH) {
            return false;
        }
    }
    match refresh_keys(stream, client).await {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(issuer = stream.issuer(), error = %e, "SSF transmitter keys not refreshed");
            false
        }
    }
}

/// RFC 8935: one pushed SET. A SET naming a key not held yet gets one key
/// refetch and a second try before the answer.
async fn push(
    State((stream, client)): State<(Arc<Stream>, reqwest::Client)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let header = |name| {
        headers
            .get(name)
            .and_then(|v: &HeaderValue| v.to_str().ok())
    };
    let content_type = header(header::CONTENT_TYPE);
    let authorization = header(header::AUTHORIZATION);
    let mut response = stream
        .receiver
        .push(content_type, authorization, &body, now());
    if matches!(
        response.error,
        Some(SetError::NoKeys | SetError::UnknownKey)
    ) && refetch_keys(&stream, &client).await
    {
        response = stream
            .receiver
            .push(content_type, authorization, &body, now());
    }
    match (&response.error, &response.receipt) {
        (Some(e), _) => {
            tracing::warn!(issuer = stream.issuer(), err = e.code(), error = %e, "SSF push refused");
        }
        (None, Some(receipt)) => {
            if receipt.uncovered > 0 {
                tracing::warn!(
                    issuer = stream.issuer(),
                    jti = %receipt.jti,
                    uncovered = receipt.uncovered,
                    "SSF revocation names an issuer the stream does not cover; check subject_issuers"
                );
            }
            tracing::info!(
                issuer = stream.issuer(),
                jti = %receipt.jti,
                revoked = receipt.revoked,
                ignored = receipt.ignored,
                "SSF push accepted"
            );
        }
        (None, None) => {}
    }
    let status = StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    match response.body {
        // RFC 8935 §2.3: JSON, with the language of the description.
        Some(body) => (
            status,
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CONTENT_LANGUAGE, "en"),
            ],
            body,
        )
            .into_response(),
        None => status.into_response(),
    }
}

/// RFC 8936: poll, acknowledge what verified, report what failed, and
/// leave what may verify later for redelivery.
async fn poll_loop(stream: &Stream, client: &reqwest::Client) {
    let Delivery::Poll {
        endpoint,
        interval,
        max_events,
    } = &stream.delivery
    else {
        return;
    };
    let mut acks = Vec::new();
    let mut errors = Vec::new();
    loop {
        let request = poll_request(&acks, &errors, Some(*max_events));
        let mut builder = client
            .post(endpoint)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json")
            .body(request);
        if let Some(token) = &stream.bearer {
            builder = builder.bearer_auth(token);
        }
        let result = match builder.send().await {
            Ok(response) => body(response, MAX_POLL_RESPONSE).await,
            Err(e) => Err(e.without_url().to_string()),
        };
        let mut more = false;
        match result.map(|bytes| stream.receiver.poll_response(&bytes, now())) {
            Ok(Ok(outcome)) => {
                if !(outcome.acks.is_empty()
                    && outcome.errors.is_empty()
                    && outcome.retry.is_empty())
                {
                    tracing::info!(
                        issuer = stream.issuer(),
                        accepted = outcome.acks.len(),
                        refused = outcome.errors.len(),
                        retry = outcome.retry.len(),
                        "SSF poll"
                    );
                }
                if outcome.uncovered > 0 {
                    tracing::warn!(
                        issuer = stream.issuer(),
                        uncovered = outcome.uncovered,
                        "SSF revocation names an issuer the stream does not cover; check subject_issuers"
                    );
                }
                for (jti, e) in &outcome.errors {
                    tracing::warn!(issuer = stream.issuer(), jti = %jti, err = e.code(), error = %e, "SSF SET refused");
                }
                if outcome.refetch_keys {
                    refetch_keys(stream, client).await;
                }
                more = outcome.more_available;
                acks = outcome.acks;
                errors = outcome.errors;
            }
            Ok(Err(e)) => {
                tracing::warn!(issuer = stream.issuer(), error = %e, "SSF poll response refused");
            }
            // The acknowledgements are kept for the next request.
            Err(e) => tracing::warn!(issuer = stream.issuer(), error = %e, "SSF poll failed"),
        }
        if !more {
            tokio::time::sleep(*interval).await;
        }
    }
}

/// SSF §8.1.4.2: asks for a Verification event every `verify_interval`,
/// with a fresh `state` the receiver then expects.
async fn verify_loop(stream: &Stream, client: &reqwest::Client) {
    let (Some(interval), Some(stream_id)) = (stream.verify_interval, &stream.id) else {
        return;
    };
    // Give the key task a moment to fetch the endpoint first.
    tokio::time::sleep(Duration::from_secs(5)).await;
    loop {
        if let Err(e) = request_verification(stream, client, stream_id).await {
            tracing::warn!(issuer = stream.issuer(), error = %e, "SSF verification request failed");
        }
        tokio::time::sleep(interval).await;
    }
}

async fn request_verification(
    stream: &Stream,
    client: &reqwest::Client,
    stream_id: &str,
) -> Result<(), String> {
    let endpoint = stream
        .verification_endpoint
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .ok_or("the transmitter has no verification_endpoint")?;
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|e| e.to_string())?;
    let state = random.iter().fold(String::with_capacity(32), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    });
    stream.receiver.expect_state(&state);
    let mut builder = client
        .post(&endpoint)
        .json(&json!({ "stream_id": stream_id, "state": state }));
    if let Some(token) = &stream.bearer {
        builder = builder.bearer_auth(token);
    }
    let response = builder
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    if response.status().is_success() {
        Ok(())
    } else {
        Err(format!("status {}", response.status().as_u16()))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::{get, post};
    use serde_json::{Value, json};
    use visado_ssf::{Key, Receiver, RevocationStore, StreamConfig, event_type};
    use visado_testkit::{OAUTH_ISSUER, SSF_AUDIENCE, ssf_header, ssf_jwks, ssf_sign};

    use super::{Delivery, SsfRuntime, Stream, now, poll_loop, refresh_keys, request_verification};

    const AUTH: &str = "Bearer push-secret";

    async fn serve(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        format!("http://{addr}")
    }

    /// A Transmitter whose metadata names `metadata_issuer`: its metadata,
    /// keys and verification endpoint, which records each request's `state`.
    fn transmitter(issuer: &str, metadata_issuer: &str, states: Arc<Mutex<Vec<String>>>) -> Router {
        let metadata = json!({
            "spec_version": "1_0",
            "issuer": metadata_issuer,
            "jwks_uri": format!("{issuer}/jwks"),
            "verification_endpoint": format!("{issuer}/verify"),
            "delivery_methods_supported": ["urn:ietf:rfc:8935", "urn:ietf:rfc:8936"],
        });
        Router::new()
            .route(
                "/.well-known/ssf-configuration",
                get(move || {
                    let metadata = metadata.clone();
                    async move { axum::Json(metadata) }
                }),
            )
            .route("/jwks", get(|| async { axum::Json(ssf_jwks()) }))
            .route(
                "/verify",
                post(
                    move |headers: axum::http::HeaderMap, axum::Json(body): axum::Json<Value>| {
                        let states = Arc::clone(&states);
                        async move {
                            assert_eq!(headers["authorization"], "Bearer access-token");
                            assert_eq!(body["stream_id"], "stream-1");
                            states
                                .lock()
                                .unwrap()
                                .push(body["state"].as_str().unwrap().to_owned());
                            StatusCode::NO_CONTENT
                        }
                    },
                ),
            )
    }

    /// A stream from `issuer`, and a runtime holding it and its store.
    fn stream(issuer: &str, delivery: Delivery) -> (Arc<Stream>, SsfRuntime) {
        let store = Arc::new(RevocationStore::new(100, 3600));
        let receiver = Receiver::new(
            StreamConfig {
                issuer: issuer.into(),
                audiences: vec![SSF_AUDIENCE.into()],
                subject_issuers: vec![OAUTH_ISSUER.into()],
                stream_id: Some("stream-1".into()),
                critical_subject_members: Vec::new(),
                leeway: 30,
                max_staleness: Some(60),
                push_authorization: Some(AUTH.into()),
            },
            Arc::clone(&store),
        );
        let stream = Arc::new(Stream::new(
            receiver,
            visado_ssf::metadata_url(issuer).unwrap(),
            delivery,
            Some("access-token".into()),
            Some("stream-1".into()),
            Some(Duration::from_secs(60)),
            Duration::from_secs(300),
            Duration::from_secs(2),
        ));
        let runtime = SsfRuntime {
            store,
            streams: vec![Arc::clone(&stream)],
        };
        (stream, runtime)
    }

    fn set(issuer: &str, jti: &str, kind: &str, sub_id: &Value, event: &Value) -> String {
        ssf_sign(
            &ssf_header(),
            &json!({
                "iss": issuer, "jti": jti, "iat": now(), "aud": SSF_AUDIENCE,
                "sub_id": sub_id, "events": { kind: event },
            }),
        )
    }

    fn revoke(issuer: &str, jti: &str, sub: &str) -> String {
        set(
            issuer,
            jti,
            event_type::SESSION_REVOKED,
            &json!({"format": "iss_sub", "iss": OAUTH_ISSUER, "sub": sub}),
            &json!({}),
        )
    }

    fn revoked(runtime: &SsfRuntime, sub: &str) -> bool {
        runtime
            .store
            .lookup(
                Key::Subject {
                    issuer: OAUTH_ISSUER,
                    subject: sub,
                },
                now(),
            )
            .is_some()
    }

    async fn push(
        client: &reqwest::Client,
        url: &str,
        body: String,
        content_type: &str,
        auth: Option<&str>,
    ) -> reqwest::Response {
        let mut request = client
            .post(url)
            .header("content-type", content_type)
            .body(body);
        if let Some(auth) = auth {
            request = request.header("authorization", auth);
        }
        request.send().await.unwrap()
    }

    #[tokio::test]
    async fn keys_come_from_the_metadata_and_pushes_are_answered() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let states = Arc::new(Mutex::new(Vec::new()));
        let router = transmitter(&issuer, &issuer, Arc::clone(&states));
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let (stream, runtime) = stream(
            &issuer,
            Delivery::Push {
                path: "/ssf/push".into(),
            },
        );
        let client = super::client(Duration::from_secs(2)).unwrap();
        refresh_keys(&stream, &client).await.unwrap();
        assert!(stream.receiver.has_keys());

        let url = format!("{}/ssf/push", serve(runtime.router().unwrap()).await);
        let set_type = "application/secevent+jwt";
        let accepted = push(
            &client,
            &url,
            revoke(&issuer, "j1", "alice"),
            set_type,
            Some(AUTH),
        )
        .await;
        assert_eq!(accepted.status(), 202);
        assert!(accepted.bytes().await.unwrap().is_empty());
        assert!(revoked(&runtime, "alice"));

        // RFC 8935 §2.3: 400, JSON, with Content-Language.
        let refused = push(&client, &url, revoke(&issuer, "j2", "bob"), set_type, None).await;
        assert_eq!(refused.status(), 400);
        assert_eq!(refused.headers()["content-language"], "en");
        assert_eq!(refused.headers()["content-type"], "application/json");
        let body: Value = refused.json().await.unwrap();
        assert_eq!(body["err"], "authentication_failed");
        assert!(!revoked(&runtime, "bob"));
        let wrong_type = push(
            &client,
            &url,
            revoke(&issuer, "j3", "bob"),
            "application/jwt",
            Some(AUTH),
        )
        .await;
        assert_eq!(wrong_type.status(), 415);
        let big = "a".repeat(visado_ssf::MAX_SET_LEN + 2048);
        assert_eq!(
            push(&client, &url, big, set_type, Some(AUTH))
                .await
                .status(),
            413
        );

        // SSF §8.1.4.2: the state sent is the one the event must echo.
        request_verification(&stream, &client, "stream-1")
            .await
            .unwrap();
        let state = states.lock().unwrap().pop().unwrap();
        let verification = set(
            &issuer,
            "v1",
            event_type::VERIFICATION,
            &json!({"format": "opaque", "id": "stream-1"}),
            &json!({ "state": state }),
        );
        let ok = push(&client, &url, verification, set_type, Some(AUTH)).await;
        assert_eq!(ok.status(), 202);
        assert!(!stream.receiver.health().is_stale(now()));
    }

    #[tokio::test]
    async fn metadata_for_another_issuer_is_not_used() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let router = transmitter(&issuer, "https://impostor.example", Arc::default());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let (stream, _) = stream(
            &issuer,
            Delivery::Push {
                path: "/ssf/push".into(),
            },
        );
        let client = super::client(Duration::from_secs(2)).unwrap();
        let err = refresh_keys(&stream, &client).await.unwrap_err();
        assert!(err.contains("issuer"), "{err}");
        assert!(!stream.receiver.has_keys());
    }

    #[tokio::test]
    async fn polling_acknowledges_what_verified() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let requests: Arc<Mutex<Vec<Value>>> = Arc::default();
        let seen = Arc::clone(&requests);
        let first = json!({
            "sets": {
                "j1": revoke(&issuer, "j1", "alice"),
                "j2": revoke("https://someone-else.example", "j2", "bob"),
            },
            "moreAvailable": false,
        });
        let router = transmitter(&issuer, &issuer, Arc::default()).route(
            "/poll",
            post(
                move |headers: axum::http::HeaderMap, axum::Json(body): axum::Json<Value>| {
                    let seen = Arc::clone(&seen);
                    let first = first.clone();
                    async move {
                        assert_eq!(headers["authorization"], "Bearer access-token");
                        let mut seen = seen.lock().unwrap();
                        seen.push(body);
                        axum::Json(if seen.len() == 1 {
                            first
                        } else {
                            json!({ "sets": {} })
                        })
                    }
                },
            ),
        );
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let (stream, runtime) = stream(
            &issuer,
            Delivery::Poll {
                endpoint: format!("{issuer}/poll"),
                interval: Duration::from_millis(20),
                max_events: 10,
            },
        );
        let client = super::client(Duration::from_secs(2)).unwrap();
        refresh_keys(&stream, &client).await.unwrap();
        let task = {
            let stream = Arc::clone(&stream);
            tokio::spawn(async move { poll_loop(&stream, &client).await })
        };
        for _ in 0..200 {
            if requests.lock().unwrap().len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        task.abort();
        let requests = requests.lock().unwrap().clone();
        assert_eq!(
            requests[0],
            json!({ "maxEvents": 10, "returnImmediately": true })
        );
        // RFC 8936 §2.4.4: the next request acknowledges and reports.
        assert_eq!(requests[1]["ack"], json!(["j1"]));
        assert_eq!(requests[1]["setErrs"]["j2"]["err"], "invalid_issuer");
        assert!(revoked(&runtime, "alice"));
        assert!(!stream.receiver.health().is_stale(now()));
    }
}
