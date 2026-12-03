//! How long [`Signals::check`] takes on the request path, with a store of
//! 100 000 revocations: a token whose subject is not revoked (the common
//! case), one that is, and a token from an issuer no stream covers.
//!
//! `cargo bench -p visado-ssf`. No benchmark framework: each case runs a
//! fixed number of iterations and prints the mean, which is enough to see
//! that the lookup is a hash and a map probe.

use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use visado_ssf::{Key, Reason, RevocationStore, Signals, StreamHealth, TokenSubject};

const ISSUER: &str = "https://idp.example";
const ENTRIES: usize = 100_000;
const ITERATIONS: u32 = 1_000_000;

fn main() {
    let store = Arc::new(RevocationStore::new(ENTRIES, 3600));
    for i in 0..ENTRIES {
        let subject = format!("user-{i}");
        store
            .insert(
                Key::Subject {
                    issuer: ISSUER,
                    subject: &subject,
                },
                1000,
                Reason::SessionRevoked,
                1000,
            )
            .expect("room");
    }
    let health = Arc::new(StreamHealth::new(vec![ISSUER.into()], Some(60)));
    health.mark(1000);
    let signals = Signals::new(store, vec![health]);
    let token = |subject, issuer| TokenSubject {
        issuer,
        subject,
        session_id: Some("session-1"),
        email: Some("someone@example.com"),
        issued_at: Some(900),
    };
    for (name, token) in [
        ("not revoked", token("someone", ISSUER)),
        ("revoked", token("user-4242", ISSUER)),
        (
            "issuer not covered",
            token("user-4242", "https://other.example"),
        ),
    ] {
        let start = Instant::now();
        for _ in 0..ITERATIONS {
            let _ = black_box(signals.check(black_box(&token), black_box(1010)));
        }
        let per = start.elapsed() / ITERATIONS;
        println!("Signals::check, {name}: {per:?} per call ({ENTRIES} entries)");
    }
}
