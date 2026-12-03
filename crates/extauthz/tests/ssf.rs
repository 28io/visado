//! Requests whose subject a Shared Signals event revoked.

#![allow(clippy::unused_async_trait_impl)]

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::{Value, json};
use visado_authzen::{Decision, EvaluationRequest, Pdp, PdpError};
use visado_credentials::{Authenticator, OAuthIssuer, WitIssuer};
use visado_extauthz::{CheckInput, Gate, GateConfig, Outcome};
use visado_ssf::{Receiver, RevocationStore, Signals, StreamConfig, event_type};
use visado_testkit::{
    NOW, OAUTH_ISSUER, SSF_AUDIENCE, SSF_ISSUER, TRUST_DOMAIN, oauth_jwks, pop_key,
    signed_access_token, ssf_claims, ssf_header, ssf_jwks, ssf_sign, wit, wit_issuer_verifying_key,
    wpt,
};
use visado_txn_token::Scope;
use wimsey_jose::SigningKey;

const HOST: &str = "tools.td.example";
const AUDIENCE: &str = "https://tools.td.example/tickets";

struct Allow;

impl Pdp for Allow {
    async fn evaluate(&self, _: &EvaluationRequest, _: &str) -> Result<Decision, PdpError> {
        Ok(Decision {
            allowed: true,
            context: None,
        })
    }
}

fn config() -> GateConfig {
    GateConfig {
        trust_domain: TRUST_DOMAIN.into(),
        signing_key: SigningKey::from_ed25519_seed(&[0x51; 32]).into(),
        kid: "txn-1".into(),
        txn_lifetime: 60,
        default_scope: Scope::parse("tickets.read"),
        internal_callers: BTreeSet::new(),
        allowed_authorities: BTreeSet::from([HOST.to_owned()]),
        aat: None,
        asor: None,
        act: None,
        require_chain: false,
    }
}

/// A gate with one stream from the test Transmitter, covering the test
/// OAuth issuer, and its receiver.
fn gate(max_staleness: Option<u64>) -> (Gate<Allow>, Receiver) {
    let authenticator = Authenticator::new()
        .with_wit_issuer(WitIssuer::new(TRUST_DOMAIN).with_key("wit-1", wit_issuer_verifying_key()))
        .with_oauth_issuer(OAuthIssuer::new(
            OAUTH_ISSUER,
            AUDIENCE,
            serde_json::from_value(oauth_jwks()).unwrap(),
        ));
    let store = Arc::new(RevocationStore::new(100, 3600));
    let receiver = Receiver::new(
        StreamConfig {
            issuer: SSF_ISSUER.into(),
            audiences: vec![SSF_AUDIENCE.into()],
            subject_issuers: vec![OAUTH_ISSUER.into()],
            stream_id: None,
            critical_subject_members: Vec::new(),
            leeway: 30,
            max_staleness,
            push_authorization: None,
        },
        Arc::clone(&store),
    );
    receiver.set_keys(serde_json::from_value(ssf_jwks()).unwrap());
    // A stream that has never delivered is stale. Without a bound the tests
    // start from one that has; with one they start from a fresh stream.
    if max_staleness.is_none() {
        receiver.health().mark(NOW - 600);
    }
    let signals = Arc::new(Signals::new(store, vec![receiver.health()]));
    let gate = Gate::new(config(), authenticator, Allow).with_signals(signals);
    (gate, receiver)
}

/// An access token for alice issued at `iat`, with `extra` claims.
fn token(iat: u64, extra: &Value) -> String {
    let mut claims = json!({
        "iss": OAUTH_ISSUER, "sub": "alice", "aud": AUDIENCE, "client_id": "c1",
        "scope": "tickets.read", "iat": iat, "exp": NOW + 300,
    });
    for (k, v) in extra.as_object().unwrap() {
        claims[k] = v.clone();
    }
    signed_access_token(&claims)
}

fn bearer(token: &str) -> CheckInput {
    CheckInput {
        method: "GET".into(),
        scheme: "https".into(),
        authority: HOST.into(),
        path: "/tickets".into(),
        headers: vec![("authorization".into(), format!("Bearer {token}"))],
        body: None,
        peer_certificate: None,
    }
}

fn receive(receiver: &Receiver, jti: &str, kind: &str, sub_id: &Value, event: &Value) {
    let set = ssf_sign(
        &ssf_header(),
        &ssf_claims(jti, NOW - 1, sub_id, kind, event),
    );
    receiver.receive(&set, NOW).unwrap();
}

fn alice() -> Value {
    json!({"format": "iss_sub", "iss": OAUTH_ISSUER, "sub": "alice"})
}

fn outcome(outcome: &Outcome) -> (u16, &str, Option<&str>) {
    match outcome {
        Outcome::Allow { .. } => (200, "allow", None),
        Outcome::Deny {
            status,
            code,
            challenge,
            ..
        } => (*status, code, challenge.as_deref()),
    }
}

#[tokio::test]
async fn a_token_issued_before_a_session_revocation_is_refused() {
    let (gate, receiver) = gate(None);
    let before = token(NOW - 60, &json!({}));
    let after = token(NOW - 5, &json!({}));
    assert_eq!(
        outcome(&gate.check(&bearer(&before), NOW, "t1").await).0,
        200
    );
    receive(
        &receiver,
        "s1",
        event_type::SESSION_REVOKED,
        &alice(),
        &json!({"event_timestamp": NOW - 30}),
    );
    let refused = gate.check(&bearer(&before), NOW, "t2").await;
    let (status, code, challenge) = outcome(&refused);
    assert_eq!((status, code), (401, "ssf.session_revoked"));
    assert!(challenge.unwrap().starts_with("Bearer"));
    // Signed in again after the event.
    assert_eq!(
        outcome(&gate.check(&bearer(&after), NOW, "t3").await).0,
        200
    );
}

#[tokio::test]
async fn a_revoked_session_id_refuses_only_that_session() {
    let (gate, receiver) = gate(None);
    receive(
        &receiver,
        "s1",
        event_type::SESSION_REVOKED,
        &json!({"format": "opaque", "id": "sess-1"}),
        &json!({"event_timestamp": NOW - 30}),
    );
    let in_session = token(NOW - 60, &json!({"sid": "sess-1"}));
    let other_session = token(NOW - 60, &json!({"sid": "sess-2"}));
    assert_eq!(
        outcome(&gate.check(&bearer(&in_session), NOW, "t1").await).1,
        "ssf.session_revoked"
    );
    assert_eq!(
        outcome(&gate.check(&bearer(&other_session), NOW, "t2").await).0,
        200
    );
}

#[tokio::test]
async fn credential_change_and_account_disabled() {
    let (gate, receiver) = gate(None);
    let at = token(NOW - 60, &json!({"email": "alice@example.com"}));
    receive(
        &receiver,
        "c1",
        event_type::CREDENTIAL_CHANGE,
        &json!({"format": "email", "email": "ALICE@example.com"}),
        &json!({"credential_type": "password", "change_type": "update", "event_timestamp": NOW - 30}),
    );
    assert_eq!(
        outcome(&gate.check(&bearer(&at), NOW, "t1").await),
        (
            401,
            "ssf.credential_changed",
            Some("Bearer, DPoP algs=\"ES256 EdDSA Ed25519\"")
        )
    );
    receive(
        &receiver,
        "d1",
        event_type::ACCOUNT_DISABLED,
        &alice(),
        &json!({}),
    );
    assert_eq!(
        outcome(&gate.check(&bearer(&at), NOW, "t2").await),
        (403, "ssf.account_disabled", None)
    );
}

#[tokio::test]
async fn a_stale_stream_refuses_its_issuers_tokens_but_not_workloads() {
    let (gate, receiver) = gate(Some(60));
    let at = token(NOW - 60, &json!({}));
    assert_eq!(
        outcome(&gate.check(&bearer(&at), NOW, "t1").await),
        (503, "ssf.stream_stale", None)
    );
    // A workload calling on its own behalf carries no subject to check.
    let pop = pop_key(1);
    let w = wit("agent-a", &pop);
    let p = wpt(
        &w,
        &pop,
        "https://tools.td.example/tickets",
        "j1",
        None,
        None,
    );
    let workload = CheckInput {
        headers: vec![
            ("workload-identity-token".into(), w),
            ("authorization".into(), format!("WPT {p}")),
        ],
        ..bearer("")
    };
    assert_eq!(outcome(&gate.check(&workload, NOW, "t2").await).0, 200);
    // Healthy again once the stream delivers.
    receive(
        &receiver,
        "v1",
        event_type::VERIFICATION,
        &json!({"format": "opaque", "id": "stream"}),
        &json!({}),
    );
    assert_eq!(outcome(&gate.check(&bearer(&at), NOW, "t3").await).0, 200);
    assert_eq!(
        outcome(&gate.check(&bearer(&at), NOW + 61, "t4").await).1,
        "ssf.stream_stale"
    );
}

#[tokio::test]
async fn a_token_without_iat_is_refused_once_its_subject_is_revoked() {
    let (gate, receiver) = gate(None);
    let no_iat = signed_access_token(&json!({
        "iss": OAUTH_ISSUER, "sub": "alice", "aud": AUDIENCE, "client_id": "c1",
        "scope": "tickets.read", "exp": NOW + 300,
    }));
    assert_eq!(
        outcome(&gate.check(&bearer(&no_iat), NOW, "t1").await).0,
        200
    );
    receive(
        &receiver,
        "s1",
        event_type::SESSIONS_REVOKED,
        &alice(),
        &json!({}),
    );
    assert_eq!(
        outcome(&gate.check(&bearer(&no_iat), NOW, "t2").await).1,
        "ssf.session_revoked"
    );
}
