//! Transmitter Configuration Metadata (SSF 1.0 §7.1) is a JSON document
//! fetched from the Transmitter's well-known URL. It names the keys visado
//! verifies SETs with, so it is parsed before anything in it is trusted.
//!
//! What is being tested is that every rejection, including an `issuer` that
//! does not match the configured one (§7.2.4), is a returned error rather
//! than a panic, an overflow or a hang.
#![no_main]

use libfuzzer_sys::fuzz_target;
use visado_ssf::TransmitterMetadata;
use visado_testkit::SSF_ISSUER;

fuzz_target!(|data: &[u8]| {
    let _ = TransmitterMetadata::from_json(data, SSF_ISSUER);
});
