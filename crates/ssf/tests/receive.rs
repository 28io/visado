//! Push and poll delivery, repeats, stream health and a full store.

use std::sync::Arc;

use serde_json::{Value, json};
use visado_ssf::{
    Key, MAX_PENDING_STATES, Receiver, RevocationStore, SET_MEDIA_TYPE, SetError, Signals,
    StreamConfig, TokenSubject, event_type,
};
use visado_testkit::{
    NOW, OAUTH_ISSUER, SSF_AUDIENCE, SSF_ISSUER, ssf_claims, ssf_header, ssf_jwks, ssf_sign,
};

const AUTH: &str = "Bearer push-secret";
const STREAM: &str = "stream-1";

fn receiver_with(capacity: usize, max_staleness: Option<u64>) -> (Receiver, Arc<RevocationStore>) {
    let store = Arc::new(RevocationStore::new(capacity, 3600));
    let receiver = Receiver::new(
        StreamConfig {
            issuer: SSF_ISSUER.into(),
            audiences: vec![SSF_AUDIENCE.into()],
            subject_issuers: vec![OAUTH_ISSUER.into()],
            stream_id: Some(STREAM.into()),
            critical_subject_members: Vec::new(),
            leeway: 30,
            max_staleness,
            push_authorization: Some(AUTH.into()),
        },
        Arc::clone(&store),
    );
    receiver.set_keys(serde_json::from_value(ssf_jwks()).unwrap());
    (receiver, store)
}

fn receiver() -> (Receiver, Arc<RevocationStore>) {
    receiver_with(100, None)
}

fn revoke(jti: &str, sub: &str) -> String {
    ssf_sign(
        &ssf_header(),
        &ssf_claims(
            jti,
            NOW - 5,
            &json!({"format": "iss_sub", "iss": OAUTH_ISSUER, "sub": sub}),
            event_type::SESSION_REVOKED,
            &json!({"event_timestamp": NOW - 20}),
        ),
    )
}

fn verification(jti: &str, state: Option<&str>) -> String {
    let event = state.map_or_else(|| json!({}), |s| json!({ "state": s }));
    ssf_sign(
        &ssf_header(),
        &ssf_claims(
            jti,
            NOW - 5,
            &json!({"format": "opaque", "id": STREAM}),
            event_type::VERIFICATION,
            &event,
        ),
    )
}

fn alice<'a>() -> Key<'a> {
    Key::Subject {
        issuer: OAUTH_ISSUER,
        subject: "alice",
    }
}

#[test]
fn push_accepts_a_valid_set_with_202_and_no_body() {
    let (receiver, store) = receiver();
    let set = revoke("j1", "alice");
    let response = receiver.push(Some(SET_MEDIA_TYPE), Some(AUTH), set.as_bytes(), NOW);
    assert_eq!(response.status, 202);
    assert_eq!(response.body, None);
    assert_eq!(response.receipt.unwrap().revoked, 1);
    assert_eq!(store.lookup(alice(), NOW).unwrap().0, NOW - 20);
    // Parameters on the media type, and surrounding whitespace, are fine.
    let response = receiver.push(
        Some("application/secevent+jwt; charset=utf-8"),
        Some(AUTH),
        format!("\n{set}\n").as_bytes(),
        NOW,
    );
    assert_eq!(response.status, 202);
}

#[test]
fn push_failures_answer_rfc_8935_errors() {
    let (receiver, store) = receiver();
    let set = revoke("j1", "alice");
    let error = |status: u16, body: Option<String>| -> Value {
        assert_eq!(status, 400);
        serde_json::from_str(&body.unwrap()).unwrap()
    };
    for authorization in [None, Some("Bearer wrong"), Some("bearer push-secret")] {
        let r = receiver.push(Some(SET_MEDIA_TYPE), authorization, set.as_bytes(), NOW);
        let body = error(r.status, r.body);
        assert_eq!(body["err"], "authentication_failed");
        assert!(body["description"].is_string());
    }
    let r = receiver.push(Some("application/jwt"), Some(AUTH), set.as_bytes(), NOW);
    assert_eq!((r.status, r.body), (415, None));
    let r = receiver.push(None, Some(AUTH), set.as_bytes(), NOW);
    assert_eq!(r.status, 415);
    let r = receiver.push(Some(SET_MEDIA_TYPE), Some(AUTH), &[0xff, 0xfe], NOW);
    assert_eq!(error(r.status, r.body)["err"], "invalid_request");
    // One character in the middle of the signature changed.
    let at = set.len() - 40;
    let mut tampered = set.clone();
    let flipped = if &set[at..=at] == "A" { "B" } else { "A" };
    tampered.replace_range(at..=at, flipped);
    let r = receiver.push(Some(SET_MEDIA_TYPE), Some(AUTH), tampered.as_bytes(), NOW);
    assert_eq!(error(r.status, r.body)["err"], "invalid_key");
    assert!(store.is_empty(), "nothing from a rejected SET is applied");
}

#[test]
fn a_repeated_set_is_answered_as_new_and_changes_nothing() {
    let (receiver, store) = receiver();
    let set = revoke("j1", "alice");
    for _ in 0..3 {
        let r = receiver.push(Some(SET_MEDIA_TYPE), Some(AUTH), set.as_bytes(), NOW);
        assert_eq!(r.status, 202);
    }
    assert_eq!(store.len(), 1);
    assert_eq!(store.lookup(alice(), NOW).unwrap().0, NOW - 20);
}

#[test]
fn push_answers_503_when_the_store_is_full() {
    let (receiver, store) = receiver_with(1, None);
    let first = revoke("j1", "alice");
    assert_eq!(
        receiver
            .push(Some(SET_MEDIA_TYPE), Some(AUTH), first.as_bytes(), NOW)
            .status,
        202
    );
    let second = revoke("j2", "bob");
    let r = receiver.push(Some(SET_MEDIA_TYPE), Some(AUTH), second.as_bytes(), NOW);
    assert_eq!(
        (r.status, r.body, r.error),
        (503, None, Some(SetError::StoreFull))
    );
    assert!(store.lost_until() > NOW);
}

#[test]
fn a_poll_response_is_acknowledged_reported_or_left_for_redelivery() {
    let (receiver, store) = receiver();
    let good = revoke("j1", "alice");
    let wrong_aud = ssf_sign(&ssf_header(), &{
        let mut c: Value = ssf_claims(
            "j2",
            NOW - 5,
            &json!({"format": "iss_sub", "iss": OAUTH_ISSUER, "sub": "bob"}),
            event_type::SESSION_REVOKED,
            &json!({}),
        );
        c["aud"] = json!("https://someone-else.example");
        c
    });
    let rotated = ssf_sign(
        &json!({"typ": "secevent+jwt", "alg": "RS256", "kid": "ssf-2"}),
        &ssf_claims(
            "j3",
            NOW - 5,
            &json!({"format": "opaque", "id": "s"}),
            event_type::SESSION_REVOKED,
            &json!({}),
        ),
    );
    let body = json!({
        "sets": {
            "j1": good,
            "j2": wrong_aud,
            "j3": rotated,
            "j4": 5,
            "j5-mismatch": revoke("j5", "carol"),
            "j6": ssf_sign(
                &ssf_header(),
                &ssf_claims(
                    "j6",
                    NOW - 5,
                    &json!({"format": "iss_sub", "iss": "https://other.example", "sub": "dave"}),
                    event_type::SESSION_REVOKED,
                    &json!({}),
                ),
            ),
        },
        "moreAvailable": true,
    });
    let outcome = receiver
        .poll_response(body.to_string().as_bytes(), NOW)
        .unwrap();
    assert_eq!(outcome.acks, vec!["j1".to_owned(), "j6".to_owned()]);
    assert_eq!(outcome.retry, vec!["j3".to_owned()]);
    // j6 names an issuer the stream does not cover: acknowledged, counted.
    assert_eq!(outcome.uncovered, 1);
    // j5's member name is not its jti: refused before it was applied.
    assert!(
        store
            .lookup(
                Key::Subject {
                    issuer: OAUTH_ISSUER,
                    subject: "carol",
                },
                NOW,
            )
            .is_none()
    );
    assert!(outcome.refetch_keys);
    assert!(outcome.more_available);
    let errors: Vec<(&str, &str)> = outcome
        .errors
        .iter()
        .map(|(jti, e)| (jti.as_str(), e.code()))
        .collect();
    assert_eq!(
        errors,
        vec![
            ("j2", "invalid_audience"),
            ("j4", "invalid_request"),
            ("j5-mismatch", "invalid_request"),
        ]
    );
    assert!(store.lookup(alice(), NOW).is_some());
    // j3 may be a revocation not yet applied: the stream has not shown it
    // is delivering, even though j1 verified.
    assert!(receiver.health().is_stale(NOW));
    receiver.poll_response(br#"{"sets":{}}"#, NOW).unwrap();
    assert!(!receiver.health().is_stale(NOW));
    // The next request acknowledges and reports them (RFC 8936 §2.4.4).
    let next: Value = serde_json::from_str(&visado_ssf::poll_request(
        &outcome.acks,
        &outcome.errors,
        None,
    ))
    .unwrap();
    assert_eq!(next["ack"], json!(["j1", "j6"]));
    assert_eq!(next["setErrs"]["j2"]["err"], "invalid_audience");
    assert_eq!(next["returnImmediately"], true);
}

#[test]
fn a_malformed_poll_response_is_an_error_and_applies_nothing() {
    let (receiver, store) = receiver_with(10, Some(60));
    for body in [
        &b"not json"[..],
        b"[]",
        b"{}",
        br#"{"sets": []}"#,
        br#"{"sets": {}, "moreAvailable": "yes"}"#,
    ] {
        assert!(receiver.poll_response(body, NOW).is_err());
    }
    assert!(store.is_empty());
    assert!(
        receiver.health().is_stale(NOW),
        "a bad response is not healthy"
    );
    let outcome = receiver.poll_response(br#"{"sets": {}}"#, NOW).unwrap();
    assert!(outcome.acks.is_empty() && !outcome.more_available);
    assert!(!receiver.health().is_stale(NOW), "an empty response is");
}

#[test]
fn verification_states_are_matched_once() {
    let (receiver, _) = receiver_with(10, Some(60));
    receiver.expect_state("s1");
    assert_eq!(
        receiver.receive(&verification("v0", Some("s2")), NOW),
        Err(SetError::State)
    );
    assert!(
        receiver.health().is_stale(NOW),
        "a refused SET is not healthy"
    );
    assert!(
        receiver
            .receive(&verification("v1", Some("s1")), NOW)
            .unwrap()
            .verification
    );
    assert!(!receiver.health().is_stale(NOW));
    // Used up.
    assert_eq!(
        receiver.receive(&verification("v2", Some("s1")), NOW),
        Err(SetError::State)
    );
    // Only the most recent states are remembered.
    for i in 0..=MAX_PENDING_STATES {
        receiver.expect_state(&format!("n{i}"));
    }
    assert_eq!(
        receiver.receive(&verification("v3", Some("n0")), NOW),
        Err(SetError::State)
    );
    receiver
        .receive(
            &verification("v4", Some(&format!("n{MAX_PENDING_STATES}"))),
            NOW,
        )
        .unwrap();
    // A Transmitter may verify unasked.
    receiver.receive(&verification("v5", None), NOW).unwrap();
}

#[test]
fn stream_updated_stops_and_restarts_the_stream() {
    let (receiver, store) = receiver_with(10, Some(60));
    let signals = Signals::new(Arc::clone(&store), vec![receiver.health()]);
    let token = TokenSubject {
        issuer: OAUTH_ISSUER,
        subject: "zed",
        session_id: None,
        email: None,
        issued_at: Some(NOW),
    };
    assert_eq!(
        signals.check(&token, NOW).unwrap_err().code,
        "ssf.stream_stale"
    );
    let updated = |jti: &str, status: &str| {
        ssf_sign(
            &ssf_header(),
            &ssf_claims(
                jti,
                NOW - 5,
                &json!({"format": "opaque", "id": STREAM}),
                event_type::STREAM_UPDATED,
                &json!({ "status": status }),
            ),
        )
    };
    receiver.receive(&updated("u1", "enabled"), NOW).unwrap();
    signals.check(&token, NOW).unwrap();
    receiver.receive(&updated("u2", "paused"), NOW).unwrap();
    assert_eq!(
        signals.check(&token, NOW).unwrap_err().code,
        "ssf.stream_stale"
    );
    receiver.receive(&verification("u3", None), NOW).unwrap();
    signals.check(&token, NOW).unwrap();
    assert!(signals.check(&token, NOW + 61).is_err());
}

#[test]
fn without_keys_a_set_waits() {
    let store = Arc::new(RevocationStore::new(10, 3600));
    let receiver = Receiver::new(
        StreamConfig {
            issuer: SSF_ISSUER.into(),
            audiences: vec![SSF_AUDIENCE.into()],
            subject_issuers: vec![OAUTH_ISSUER.into()],
            stream_id: None,
            critical_subject_members: Vec::new(),
            leeway: 30,
            max_staleness: None,
            push_authorization: None,
        },
        store,
    );
    assert!(!receiver.has_keys());
    let err = receiver.receive(&revoke("j1", "alice"), NOW).unwrap_err();
    assert_eq!(err, SetError::NoKeys);
    assert!(err.retryable());
    // No push authorization configured: none is checked.
    let r = receiver.push(
        Some(SET_MEDIA_TYPE),
        None,
        revoke("j1", "alice").as_bytes(),
        NOW,
    );
    assert_eq!(r.status, 400);
    assert_eq!(r.error, Some(SetError::NoKeys));
}

#[test]
fn the_metadata_can_mark_more_members_critical() {
    let (receiver, store) = receiver();
    let set = |jti: &str| {
        ssf_sign(
            &ssf_header(),
            &ssf_claims(
                jti,
                NOW - 5,
                &json!({
                    "format": "complex",
                    "user": {"format": "iss_sub", "iss": OAUTH_ISSUER, "sub": "alice"},
                    "tenant": {"format": "opaque", "id": "t1"},
                }),
                event_type::SESSION_REVOKED,
                &json!({}),
            ),
        )
    };
    receiver.receive(&set("c1"), NOW).unwrap();
    store.purge(NOW + 7200);
    receiver.set_critical_subject_members(&["tenant".to_owned()]);
    assert_eq!(
        receiver.receive(&set("c2"), NOW),
        Err(SetError::CriticalMember("tenant".into()))
    );
    assert!(store.is_empty());
}
