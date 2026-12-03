//! A Security Event Token arrives from a Shared Signals Transmitter as an
//! untrusted compact JWS (RFC 8417, RFC 8935 §2), either pushed to visado or
//! returned in a poll response.
//!
//! The receiver is the conformance suite's: its keys, issuer, audience,
//! stream, pending verification state and clock. Seeds taken from
//! `conformance/ssf/vectors.json` verify, so the fuzzer starts in the claim,
//! subject and event checks. What is being tested is that every rejection is
//! a returned error rather than a panic, an overflow or a hang.
#![no_main]

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use visado_ssf::{Receiver, RevocationStore, SET_MEDIA_TYPE, StreamConfig};
use visado_testkit::{NOW, OAUTH_ISSUER, SSF_AUDIENCE, SSF_ISSUER, ssf_jwks};

fuzz_target!(|data: &str| {
    let receiver = Receiver::new(
        StreamConfig {
            issuer: SSF_ISSUER.into(),
            audiences: vec![SSF_AUDIENCE.into()],
            subject_issuers: vec![OAUTH_ISSUER.into()],
            stream_id: Some("f67e39a0a4d34d56b3aa1bc4cff0069f".into()),
            critical_subject_members: vec!["device".into()],
            leeway: 30,
            max_staleness: Some(60),
            push_authorization: None,
        },
        Arc::new(RevocationStore::new(4, 3600)),
    );
    receiver.set_keys(serde_json::from_value(ssf_jwks()).expect("the testkit JWKS"));
    receiver.expect_state("VGhpcyBpcyBhbiBleGFtcGxlIHN0YXRlIHZhbHVlLgo=");

    let _ = receiver.receive(data, NOW);
    let _ = receiver.receive(data, u64::MAX);
    let _ = receiver.push(Some(SET_MEDIA_TYPE), None, data.as_bytes(), NOW);
});
