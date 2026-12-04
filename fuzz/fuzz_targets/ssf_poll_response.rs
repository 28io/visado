//! An RFC 8936 §2.4 poll response is a JSON body from the Transmitter: a
//! `sets` object of `jti` to SET, and `moreAvailable`.
//!
//! The receiver is the conformance suite's, as in `ssf_set`. What is being
//! tested is that a body of any shape, and any SET inside it, gives a
//! returned outcome or error rather than a panic, an overflow or a hang.
#![no_main]

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use visado_ssf::{Receiver, RevocationStore, StreamConfig};
use visado_testkit::{NOW, OAUTH_ISSUER, SSF_AUDIENCE, SSF_ISSUER, ssf_jwks};

fuzz_target!(|data: &[u8]| {
    let receiver = Receiver::new(
        StreamConfig {
            issuer: SSF_ISSUER.into(),
            audiences: vec![SSF_AUDIENCE.into()],
            subject_issuers: vec![OAUTH_ISSUER.into()],
            stream_id: Some("f67e39a0a4d34d56b3aa1bc4cff0069f".into()),
            critical_subject_members: vec!["device".into()],
            leeway: 30,
            max_staleness: None,
            push_authorization: None,
        },
        Arc::new(RevocationStore::new(4, 3600)),
    );
    receiver.set_keys(serde_json::from_value(ssf_jwks()).expect("the testkit JWKS"));

    let _ = receiver.poll_response(data, NOW);
});
