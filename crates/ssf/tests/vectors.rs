//! Generates `conformance/ssf/vectors.json`, checks that the committed file
//! is current, and runs every case from the file. Set `VISADO_REGENERATE=1`
//! to rewrite the file after an intended change.

#![allow(clippy::needless_pass_by_value)]

use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use visado_ssf::{Key, Reason, Receiver, RevocationStore, SetError, StreamConfig, event_type};
use visado_testkit::{
    NOW, OAUTH_ISSUER, SSF_AUDIENCE, SSF_ISSUER, ssf_claims, ssf_header, ssf_jwks, ssf_other_jwk,
    ssf_sign,
};

const IAT: u64 = NOW - 10;
const HORIZON: u64 = 3600;
const LEEWAY: u64 = 30;
const STREAM_ID: &str = "f67e39a0a4d34d56b3aa1bc4cff0069f";
const STATE: &str = "VGhpcyBpcyBhbiBleGFtcGxlIHN0YXRlIHZhbHVlLgo=";
/// The session id of CAEP 1.0 §3.1.2 Figures 3 and 4.
const SESSION: &str = "dMTlD|1600802906337.16|16008.16";

fn path() -> PathBuf {
    PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../conformance/ssf/vectors.json"
    ))
}

fn iss_sub(sub: &str) -> Value {
    json!({ "format": "iss_sub", "iss": OAUTH_ISSUER, "sub": sub })
}

fn opaque(id: &str) -> Value {
    json!({ "format": "opaque", "id": id })
}

fn revokes(kind: &str, value: &str, time: u64, reason: Reason) -> Value {
    json!({ "kind": kind, "issuer": OAUTH_ISSUER, "value": value, "time": time, "reason": reason.code() })
}

struct Builder {
    cases: Vec<Value>,
}

impl Builder {
    fn accept(
        &mut self,
        name: &str,
        source: &str,
        set: String,
        revoked: Vec<Value>,
        ignored: usize,
    ) {
        self.cases.push(json!({
            "name": name, "source": source, "set": set, "expect": "accept",
            "revokes": revoked, "ignored": ignored,
        }));
    }

    fn reject(&mut self, name: &str, source: &str, set: String, error: &SetError) {
        self.cases.push(json!({
            "name": name, "source": source, "set": set,
            "expect": error.code(), "description": error.to_string(),
        }));
    }
}

fn signed(claims: &Value) -> String {
    ssf_sign(&ssf_header(), claims)
}

fn event(kind: &str, sub_id: &Value, body: &Value) -> Value {
    ssf_claims(
        &format!(
            "jti-{}",
            hash(&(kind.to_owned() + &sub_id.to_string() + &body.to_string()))
        ),
        IAT,
        sub_id,
        kind,
        body,
    )
}

/// A short stable name for a jti.
fn hash(s: &str) -> String {
    use std::fmt::Write as _;
    let digest = <sha2::Sha256 as sha2::Digest>::digest(s.as_bytes());
    digest[..6].iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

#[allow(clippy::too_many_lines)]
fn build() -> Value {
    let mut b = Builder { cases: Vec::new() };
    let ts = NOW - 100;

    // Accepted.
    b.accept(
        "caep-session-revoked-opaque",
        "CAEP 1.0 §3.1.2 Figure 3 (iss, aud and times changed)",
        signed(&event(
            event_type::SESSION_REVOKED,
            &opaque(SESSION),
            &json!({"event_timestamp": ts}),
        )),
        vec![revokes("session", SESSION, ts, Reason::SessionRevoked)],
        0,
    );
    b.accept(
        "caep-session-revoked-complex-session-and-user",
        "CAEP 1.0 §3.1.2 Figure 4 (iss, aud and times changed): the session is revoked, not the user",
        signed(&event(
            event_type::SESSION_REVOKED,
            &json!({"format": "complex", "session": opaque(SESSION), "user": iss_sub("99beb27c"), "tenant": opaque("123456789")}),
            &json!({"initiating_entity": "policy", "reason_admin": {"en": "Landspeed Policy Violation: C076E82F"}, "event_timestamp": ts}),
        )),
        vec![revokes("session", SESSION, ts, Reason::SessionRevoked)],
        0,
    );
    b.accept(
        "caep-session-revoked-complex-user-and-device",
        "CAEP 1.0 §3.1.2 Figure 5: without a session, every session of the user",
        signed(&event(
            event_type::SESSION_REVOKED,
            &json!({"format": "complex", "user": iss_sub("jane.smith@example.com"), "tenant": opaque("123456789")}),
            &json!({"event_timestamp": ts}),
        )),
        vec![revokes("subject", "jane.smith@example.com", ts, Reason::SessionRevoked)],
        0,
    );
    b.accept(
        "caep-session-revoked-iss-sub",
        "visado",
        signed(&event(
            event_type::SESSION_REVOKED,
            &iss_sub("alice"),
            &json!({"event_timestamp": ts}),
        )),
        vec![revokes("subject", "alice", ts, Reason::SessionRevoked)],
        0,
    );
    b.accept(
        "caep-credential-change-update-email",
        "CAEP 1.0 §3.3; RFC 9493 §3.2.2 email, compared without ASCII case",
        signed(&event(
            event_type::CREDENTIAL_CHANGE,
            &json!({"format": "email", "email": "Alice@Example.com"}),
            &json!({"credential_type": "password", "change_type": "update", "reason_admin": {"en": "reset"}, "event_timestamp": ts}),
        )),
        vec![revokes("email", "alice@example.com", ts, Reason::CredentialChanged)],
        0,
    );
    b.accept(
        "caep-credential-change-create-revokes-nothing",
        "CAEP 1.0 §3.3.2 Figure 9 (iss, aud and subject changed): a new credential does not invalidate tokens",
        signed(&event(
            event_type::CREDENTIAL_CHANGE,
            &iss_sub("jane.smith@example.com"),
            &json!({"credential_type": "fido2-roaming", "change_type": "create", "fido2_aaguid": "accced6a-63f5-490a-9eea-e59bc1896cfc", "event_timestamp": ts}),
        )),
        vec![],
        1,
    );
    b.accept(
        "risc-account-disabled-time-is-iat",
        "RISC 1.0 §2.3 Figure 2: no event_timestamp, so the SET's iat",
        signed(&event(
            event_type::ACCOUNT_DISABLED,
            &iss_sub("7375626A656374"),
            &json!({"reason": "hijacking"}),
        )),
        vec![revokes(
            "subject",
            "7375626A656374",
            IAT,
            Reason::AccountDisabled,
        )],
        0,
    );
    b.accept(
        "risc-account-purged",
        "RISC 1.0 §2.2",
        signed(&event(
            event_type::ACCOUNT_PURGED,
            &iss_sub("bob"),
            &json!({}),
        )),
        vec![revokes("subject", "bob", IAT, Reason::AccountDisabled)],
        0,
    );
    b.accept(
        "risc-sessions-revoked-opaque-is-the-user",
        "RISC 1.0 §2.11: every session of the account; an opaque subject is the user's sub",
        signed(&event(
            event_type::SESSIONS_REVOKED,
            &opaque("carol"),
            &json!({}),
        )),
        vec![revokes("subject", "carol", IAT, Reason::SessionRevoked)],
        0,
    );
    let mut legacy = event(
        event_type::ACCOUNT_DISABLED,
        &json!(null),
        &json!({"subject": iss_sub("dave")}),
    );
    legacy.as_object_mut().unwrap().remove("sub_id");
    b.accept(
        "subject-in-the-event",
        "SSF 1.0 §3.1.1: a CAEP or RISC event may carry its subject in the event",
        signed(&legacy),
        vec![revokes("subject", "dave", IAT, Reason::AccountDisabled)],
        0,
    );
    b.accept(
        "iss-sub-of-an-issuer-not-covered",
        "visado: a Transmitter revokes only tokens from the issuers its stream covers",
        signed(&event(
            event_type::ACCOUNT_DISABLED,
            &json!({"format": "iss_sub", "iss": "https://elsewhere.example", "sub": "alice"}),
            &json!({}),
        )),
        vec![],
        1,
    );
    b.accept(
        "event-timestamp-after-iat-is-clamped",
        "visado: a revocation never reaches past the SET's iat",
        signed(&event(
            event_type::SESSION_REVOKED,
            &iss_sub("erin"),
            &json!({"event_timestamp": NOW + 3000}),
        )),
        vec![revokes("subject", "erin", IAT, Reason::SessionRevoked)],
        0,
    );
    b.accept(
        "toe-without-event-timestamp",
        "RFC 8417 §2.2 toe",
        signed(&{
            let mut c = event(event_type::ACCOUNT_DISABLED, &iss_sub("frank"), &json!({}));
            c["toe"] = json!(NOW - 500);
            c
        }),
        vec![revokes(
            "subject",
            "frank",
            NOW - 500,
            Reason::AccountDisabled,
        )],
        0,
    );
    b.accept(
        "unknown-event-type-is-ignored",
        "SSF 1.0 §4.2.3",
        signed(&event(
            "https://schemas.openid.net/secevent/caep/event-type/assurance-level-change",
            &iss_sub("alice"),
            &json!({"namespace": "NIST-AAL", "current_level": "nist-aal2", "change_direction": "increase"}),
        )),
        vec![],
        1,
    );
    b.accept(
        "aud-array",
        "SSF 1.0 §4.1.8 Figure 7 (iss and aud changed)",
        signed(&{
            let mut c = event(
                event_type::VERIFICATION,
                &opaque(STREAM_ID),
                &json!({"state": STATE}),
            );
            c["aud"] = json!(["https://receiver.example.com/web", SSF_AUDIENCE]);
            c["txn"] = json!("8675309");
            c
        }),
        vec![],
        0,
    );
    b.accept(
        "verification-unasked",
        "SSF 1.0 §8.1.4.2: a Transmitter-initiated Verification event has no state",
        signed(&event(
            event_type::VERIFICATION,
            &opaque(STREAM_ID),
            &json!({}),
        )),
        vec![],
        0,
    );
    b.accept(
        "stream-updated-paused",
        "SSF 1.0 §8.1.5 (iss, aud and times changed)",
        signed(&event(
            event_type::STREAM_UPDATED,
            &opaque(STREAM_ID),
            &json!({"status": "paused", "reason": "Internal error"}),
        )),
        vec![],
        0,
    );
    b.accept(
        "typ-with-media-type-prefix",
        "RFC 7515 §4.1.9: application/ may be written out; case is ignored",
        ssf_sign(
            &json!({"typ": "Application/SECEVENT+JWT", "alg": "RS256", "kid": "ssf-1"}),
            &event(
                event_type::SESSION_REVOKED,
                &iss_sub("grace"),
                &json!({"event_timestamp": ts}),
            ),
        ),
        vec![revokes("subject", "grace", ts, Reason::SessionRevoked)],
        0,
    );

    // Rejected: the token.
    let good = event(
        event_type::SESSION_REVOKED,
        &iss_sub("alice"),
        &json!({"event_timestamp": ts}),
    );
    b.reject(
        "not-a-jws",
        "RFC 8417 §2",
        "not a token".into(),
        &SetError::Malformed("not a compact JWS"),
    );
    b.reject(
        "encrypted",
        "visado: encrypted SETs are not supported",
        "a.b.c.d.e".into(),
        &SetError::Malformed("not a compact JWS"),
    );
    b.reject(
        "typ-missing",
        "RFC 8417 §2.3, SSF 1.0 §4.1.1",
        ssf_sign(&json!({"alg": "RS256", "kid": "ssf-1"}), &good),
        &SetError::Typ,
    );
    b.reject(
        "typ-jwt",
        "SSF 1.0 §4.1.3",
        ssf_sign(
            &json!({"typ": "JWT", "alg": "RS256", "kid": "ssf-1"}),
            &good,
        ),
        &SetError::Typ,
    );
    let unsigned = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(json!({"typ": "secevent+jwt", "alg": "none"}).to_string()),
        URL_SAFE_NO_PAD.encode(good.to_string())
    );
    b.reject(
        "alg-none",
        "visado: unsigned SETs are refused",
        unsigned,
        &SetError::Algorithm,
    );
    b.reject(
        "alg-hs256",
        "visado: a Receiver holds no shared secret",
        ssf_sign(
            &json!({"typ": "secevent+jwt", "alg": "HS256", "kid": "ssf-1"}),
            &good,
        ),
        &SetError::Algorithm,
    );
    b.reject(
        "crit",
        "RFC 7515 §4.1.11",
        ssf_sign(
            &json!({"typ": "secevent+jwt", "alg": "RS256", "kid": "ssf-1", "crit": ["exp"]}),
            &good,
        ),
        &SetError::Critical,
    );
    b.reject(
        "unknown-kid",
        "SSF 1.0 §4.1.4: keys come from the Transmitter's jwks_uri",
        ssf_sign(
            &json!({"typ": "secevent+jwt", "alg": "RS256", "kid": "rotated"}),
            &good,
        ),
        &SetError::UnknownKey,
    );
    b.reject(
        "no-kid-with-several-keys",
        "visado: without a kid the Transmitter must have exactly one key",
        ssf_sign(&json!({"typ": "secevent+jwt", "alg": "RS256"}), &good),
        &SetError::UnknownKey,
    );
    b.reject(
        "kid-names-an-rsa-1024-key",
        "CAEP Interoperability Profile draft 01 §2.6: 2048-bit keys at least",
        ssf_sign(
            &json!({"typ": "secevent+jwt", "alg": "RS256", "kid": "small"}),
            &good,
        ),
        &SetError::UnknownKey,
    );
    b.reject(
        "kid-names-another-key",
        "visado: the signature is checked with the key the kid names",
        ssf_sign(
            &json!({"typ": "secevent+jwt", "alg": "RS256", "kid": "other"}),
            &good,
        ),
        &SetError::Signature,
    );
    let mut altered = signed(&good);
    let payload = URL_SAFE_NO_PAD.encode({
        let mut c = good.clone();
        c["sub_id"] = iss_sub("mallory");
        c.to_string()
    });
    let parts: Vec<&str> = altered.split('.').collect();
    altered = format!("{}.{payload}.{}", parts[0], parts[2]);
    b.reject(
        "payload-altered",
        "RFC 8935 §2: the SET is authentic",
        altered,
        &SetError::Signature,
    );

    // Rejected: the claims.
    let with = |f: &dyn Fn(&mut Value)| {
        let mut c = good.clone();
        f(&mut c);
        signed(&c)
    };
    b.reject(
        "iss-other",
        "SSF 1.0 §4.1.6",
        with(&|c| c["iss"] = json!("https://other.example")),
        &SetError::Issuer,
    );
    b.reject(
        "aud-other",
        "SSF 1.0 §4.1.8",
        with(&|c| c["aud"] = json!("https://other.example")),
        &SetError::Audience,
    );
    b.reject(
        "aud-missing",
        "visado: a SET must name this receiver",
        with(&|c| {
            c.as_object_mut().unwrap().remove("aud");
        }),
        &SetError::Audience,
    );
    b.reject(
        "sub-present",
        "SSF 1.0 §4.1.2",
        with(&|c| c["sub"] = json!("alice")),
        &SetError::ForbiddenClaim("sub"),
    );
    b.reject(
        "exp-present",
        "SSF 1.0 §4.1.7",
        with(&|c| c["exp"] = json!(NOW + 60)),
        &SetError::ForbiddenClaim("exp"),
    );
    b.reject(
        "jti-missing",
        "RFC 8417 §2.2",
        with(&|c| {
            c.as_object_mut().unwrap().remove("jti");
        }),
        &SetError::Claim("jti"),
    );
    b.reject(
        "iat-string",
        "RFC 8417 §2.2",
        with(&|c| c["iat"] = json!("now")),
        &SetError::Claim("iat"),
    );
    b.reject(
        "iat-future",
        "visado: iat ahead of the clock",
        with(&|c| c["iat"] = json!(NOW + LEEWAY + 1)),
        &SetError::IssuedInFuture,
    );
    b.reject(
        "iat-past-the-horizon",
        "visado: no token the SET could revoke is still valid",
        with(&|c| c["iat"] = json!(NOW - HORIZON)),
        &SetError::TooOld,
    );
    b.reject(
        "events-empty",
        "RFC 8417 §2.2",
        with(&|c| c["events"] = json!({})),
        &SetError::Claim("events"),
    );
    b.reject(
        "event-not-an-object",
        "RFC 8417 §2.2",
        with(&|c| c["events"] = json!({event_type::SESSION_REVOKED: true})),
        &SetError::Event("an event is not a JSON object"),
    );

    // Rejected: the events.
    b.reject(
        "subject-format-unsupported",
        "RFC 9493 §3.2.5 phone_number is not applied",
        signed(&event(
            event_type::SESSION_REVOKED,
            &json!({"format": "phone_number", "phone_number": "+12065550100"}),
            &json!({}),
        )),
        &SetError::Subject(visado_ssf::SubjectError::UnsupportedFormat(
            "phone_number".into(),
        )),
    );
    b.reject(
        "subject-iss-sub-empty-sub",
        "RFC 9493 §3.2.3",
        signed(&event(
            event_type::SESSION_REVOKED,
            &json!({"format": "iss_sub", "iss": OAUTH_ISSUER, "sub": ""}),
            &json!({}),
        )),
        &SetError::Subject(visado_ssf::SubjectError::Member("sub")),
    );
    b.reject(
        "subject-missing",
        "SSF 1.0 §3.1",
        signed(&{
            let mut c = event(event_type::SESSION_REVOKED, &json!(null), &json!({}));
            c.as_object_mut().unwrap().remove("sub_id");
            c
        }),
        &SetError::Event("the event has no subject"),
    );
    b.reject(
        "complex-critical-member-not-processed",
        "SSF 1.0 §3.6: critical_subject_members names device",
        signed(&event(
            event_type::SESSION_REVOKED,
            &json!({"format": "complex", "user": iss_sub("alice"), "device": iss_sub("e9297990")}),
            &json!({}),
        )),
        &SetError::CriticalMember("device".into()),
    );
    b.reject(
        "complex-without-user-or-session",
        "visado: nothing a token carries to match",
        signed(&event(
            event_type::ACCOUNT_DISABLED,
            &json!({"format": "complex", "tenant": opaque("t")}),
            &json!({}),
        )),
        &SetError::Event("the subject names neither a user nor a session this receiver can match"),
    );
    b.reject(
        "credential-change-without-change-type",
        "CAEP 1.0 §3.3.1",
        signed(&event(
            event_type::CREDENTIAL_CHANGE,
            &iss_sub("alice"),
            &json!({"credential_type": "password"}),
        )),
        &SetError::Event("change_type is missing or unknown"),
    );
    b.reject(
        "verification-state-not-asked-for",
        "SSF 1.0 §8.1.4.1",
        signed(&event(
            event_type::VERIFICATION,
            &opaque(STREAM_ID),
            &json!({"state": "other"}),
        )),
        &SetError::State,
    );
    b.reject(
        "verification-other-stream",
        "SSF 1.0 §8.1.4.1",
        signed(&event(
            event_type::VERIFICATION,
            &opaque("another-stream"),
            &json!({"state": STATE}),
        )),
        &SetError::StreamId,
    );
    b.reject(
        "verification-subject-not-opaque",
        "SSF 1.0 §8.1.4.1",
        signed(&event(
            event_type::VERIFICATION,
            &iss_sub("alice"),
            &json!({}),
        )),
        &SetError::Event("sub_id is not an opaque stream id"),
    );
    b.reject(
        "stream-updated-unknown-status",
        "SSF 1.0 §8.1.5",
        signed(&event(
            event_type::STREAM_UPDATED,
            &opaque(STREAM_ID),
            &json!({"status": "broken"}),
        )),
        &SetError::Event("status is missing or unknown"),
    );

    let mut keys = ssf_jwks();
    let list = keys["keys"].as_array_mut().unwrap();
    list.push(ssf_other_jwk("small", true));
    list.push(ssf_other_jwk("other", false));
    json!({
        "format": "visado-ssf-vectors/v1",
        "suite": "ssf-receiver",
        "spec": "OpenID SSF 1.0 final, CAEP 1.0 final, RISC 1.0 final, RFC 8417, RFC 9493",
        "receiver": {
            "issuer": SSF_ISSUER,
            "audiences": [SSF_AUDIENCE],
            "subject_issuers": [OAUTH_ISSUER],
            "stream_id": STREAM_ID,
            "critical_subject_members": ["device"],
            "pending_states": [STATE],
            "now": NOW,
            "leeway": LEEWAY,
            "horizon": HORIZON,
        },
        "keys": keys,
        "cases": b.cases,
    })
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect()
}

fn receiver(suite: &Value) -> (Receiver, Arc<RevocationStore>) {
    let r = &suite["receiver"];
    let store = Arc::new(RevocationStore::new(100, r["horizon"].as_u64().unwrap()));
    let receiver = Receiver::new(
        StreamConfig {
            issuer: r["issuer"].as_str().unwrap().into(),
            audiences: strings(&r["audiences"]),
            subject_issuers: strings(&r["subject_issuers"]),
            stream_id: r["stream_id"].as_str().map(Into::into),
            critical_subject_members: strings(&r["critical_subject_members"]),
            leeway: r["leeway"].as_u64().unwrap(),
            max_staleness: None,
            push_authorization: None,
        },
        Arc::clone(&store),
    );
    receiver.set_keys(serde_json::from_value(suite["keys"].clone()).unwrap());
    for state in strings(&r["pending_states"]) {
        receiver.expect_state(&state);
    }
    (receiver, store)
}

fn key<'a>(kind: &str, issuer: &'a str, value: &'a str) -> Key<'a> {
    match kind {
        "subject" => Key::Subject {
            issuer,
            subject: value,
        },
        "session" => Key::Session {
            issuer,
            session: value,
        },
        "email" => Key::Email {
            issuer,
            email: value,
        },
        other => panic!("{other}"),
    }
}

#[test]
fn vectors_are_fresh_and_pass() {
    let rendered = serde_json::to_string_pretty(&build()).unwrap() + "\n";
    if std::env::var_os("VISADO_REGENERATE").is_some() {
        std::fs::write(path(), &rendered).unwrap();
    }
    let on_disk = std::fs::read_to_string(path()).expect("run with VISADO_REGENERATE=1 once");
    assert_eq!(
        on_disk, rendered,
        "vectors are stale; rerun with VISADO_REGENERATE=1"
    );
    let suite: Value = serde_json::from_str(&on_disk).unwrap();
    let now = suite["receiver"]["now"].as_u64().unwrap();
    let cases = suite["cases"].as_array().unwrap();
    let (mut accepted, mut rejected) = (0, 0);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let (receiver, store) = receiver(&suite);
        let result = receiver.receive(case["set"].as_str().unwrap(), now);
        match (case["expect"].as_str().unwrap(), result) {
            ("accept", Ok(receipt)) => {
                accepted += 1;
                let revokes = case["revokes"].as_array().unwrap();
                assert_eq!(receipt.revoked, revokes.len(), "{name}");
                assert_eq!(
                    receipt.ignored,
                    usize::try_from(case["ignored"].as_u64().unwrap()).unwrap(),
                    "{name}"
                );
                assert_eq!(store.len(), revokes.len(), "{name}");
                for r in revokes {
                    let k = key(
                        r["kind"].as_str().unwrap(),
                        r["issuer"].as_str().unwrap(),
                        r["value"].as_str().unwrap(),
                    );
                    let (time, reason) = store
                        .lookup(k, now)
                        .unwrap_or_else(|| panic!("{name}: {r}"));
                    assert_eq!(time, r["time"].as_u64().unwrap(), "{name}");
                    assert_eq!(reason.code(), r["reason"], "{name}");
                }
            }
            ("accept", Err(e)) => panic!("{name}: {e}"),
            (expect, Ok(_)) => panic!("{name}: accepted, expected {expect}"),
            (expect, Err(e)) => {
                rejected += 1;
                assert_eq!(e.code(), expect, "{name}: {e}");
                assert_eq!(
                    e.to_string(),
                    case["description"].as_str().unwrap(),
                    "{name}"
                );
                assert!(store.is_empty(), "{name}: a rejected SET applied something");
            }
        }
    }
    assert_eq!((accepted, rejected), (18, 33));
}
