//! A Status List Token fetched from a remote `uri`: a compact JWS whose claims
//! carry `status_list.bits` and a ZLIB-compressed `lst`.
//!
//! The input is the claims as JSON text. The header, issuer and signature are
//! supplied here, so the fuzzer spends its time in the claim checks, the ZLIB
//! inflate and the bit unpacking rather than guessing a valid signature.
//!
//! Two verifiers are exercised: one with the default size limits and one with
//! small ones, so the `TooLarge` branches are reachable from short inputs too.
#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};
use visado_chain_asor::StatusListVerifier;
use visado_chain_asor::TrustAnchor;
use visado_testkit::{STATUS_LIST_ISSUER, STATUS_LIST_URI, status_list_key, status_list_token};

const NOW: i64 = 1_704_067_500;

fuzz_target!(|data: &str| {
    let claims: Value = match serde_json::from_str(data) {
        Ok(value) => value,
        // Not JSON at all: nothing for `verify` to look at, and the fuzzer
        // should not spend a cycle on it.
        Err(_) => return,
    };
    if !claims.is_object() {
        return;
    }

    let header = json!({
        "alg": "Ed25519",
        "kid": "status-1",
        "typ": "statuslist+jwt",
    });
    let token = status_list_token(&header, &claims);

    let anchors = || {
        vec![TrustAnchor::new(
            STATUS_LIST_ISSUER,
            status_list_key().verifying_key(),
        )]
    };
    for verifier in [
        StatusListVerifier::new(anchors()),
        StatusListVerifier::new(anchors()).with_max_sizes(64, 32),
    ] {
        let Ok(list) = verifier.verify(&token, STATUS_LIST_URI, NOW) else {
            continue;
        };
        // The unpacked list is what callers index into, so read a spread of
        // indices plus the ends of the range.
        for idx in [0u64, 1, 7, 8, 255, 65_535, u64::MAX] {
            let _ = list.status(idx);
        }
    }
});
