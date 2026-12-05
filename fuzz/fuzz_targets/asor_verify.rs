//! The Delegation Token chain from the request: a list of compact JWS, root
//! first, checked by `Verifier::check`.
//!
//! Input layout, one token per line:
//!
//! ```text
//! <root token>
//! <child token>
//! ...
//! ```
//!
//! The anchor and audience are the conformance suite's, so seeds taken from the
//! published vectors pass the signature checks and the fuzzer spends its time
//! in the parse rules, the attenuation steps and the audience check.
#![no_main]

use libfuzzer_sys::fuzz_target;
use visado_chain_asor::{TrustAnchor, Verifier};
use visado_testkit::{ASOR_ISSUER, asor_anchor_key};

const NOW: i64 = 1_704_067_500;
const AUDIENCE: &str = "https://tools.example.com";

fuzz_target!(|data: &str| {
    let tokens: Vec<String> = data.lines().map(ToOwned::to_owned).collect();

    let anchors = || {
        vec![TrustAnchor::new(
            ASOR_ISSUER,
            asor_anchor_key().verifying_key(),
        )]
    };
    let audiences = || vec![AUDIENCE.to_owned()];

    for verifier in [
        Verifier::new(anchors(), audiences()),
        // Tight limits, so the size and depth branches are reachable from
        // short inputs too.
        Verifier::new(anchors(), audiences()).with_limits(visado_chain_asor::Limits {
            max_tokens: 2,
            max_token_size: 4096,
            max_chain_size: 8192,
            ..visado_chain_asor::Limits::default()
        }),
    ] {
        let _ = verifier.check(&tokens, NOW);
    }
});
