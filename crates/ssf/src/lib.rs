//! Receive OpenID Shared Signals and keep the revocations they carry.
//!
//! A Shared Signals Transmitter (an identity provider, usually) sends
//! Security Event Tokens (SETs, RFC 8417) when something happens to a
//! subject: a session was revoked, a credential changed, an account was
//! disabled. This crate verifies those SETs as the OpenID Shared Signals
//! Framework profiles them, and records what each one revokes so that a
//! token issued before the event can be refused.
//!
//! Specifications, with the revisions this crate follows:
//!
//! - RFC 8417, Security Event Token (SET)
//! - RFC 8935, Push-Based SET Delivery Using HTTP
//! - RFC 8936, Poll-Based SET Delivery Using HTTP
//! - RFC 9493, Subject Identifiers for Security Event Tokens
//! - OpenID Shared Signals Framework Specification 1.0, final, 29 August
//!   2025 (`openid-sharedsignals-framework-1_0-final`)
//! - OpenID Continuous Access Evaluation Profile 1.0, final, 29 August 2025
//!   (`openid-caep-1_0-final`)
//! - OpenID RISC Profile Specification 1.0, final, 29 August 2025
//!   (`openid-risc-1_0-final`)
//! - CAEP Interoperability Profile 1.0, draft 01, 21 July 2026
//!   (`openid-caep-interoperability-profile-1_0`)
//!
//! The parts:
//!
//! - [`TransmitterMetadata`]: the Transmitter Configuration Metadata (SSF
//!   §7.1) a receiver reads `jwks_uri`, `verification_endpoint` and
//!   `critical_subject_members` from, at [`metadata_url`].
//! - [`SubjectId`]: RFC 9493 Subject Identifiers (`iss_sub`, `email`,
//!   `opaque`) and SSF §3.3 Complex Subjects (`user`, `session`).
//! - [`Receiver`]: one stream from one Transmitter. It verifies a SET
//!   ([`Receiver::receive`]), answers an RFC 8935 push
//!   ([`Receiver::push`]), reads an RFC 8936 poll response
//!   ([`Receiver::poll_response`]) and builds the next poll request
//!   ([`poll_request`]). It does no I/O: fetching keys and polling are the
//!   caller's.
//! - [`RevocationStore`]: what the verified events revoked, keyed by issuer
//!   and subject, session or email, with the time of the event. Bounded,
//!   and each entry expires after a configured horizon.
//! - [`Signals`]: what the request path asks. [`Signals::check`] refuses a
//!   token issued at or before a revocation of its subject, session or
//!   email, and refuses everything from a stream that has not been healthy
//!   within its configured staleness bound.
//!
//! Every failure to parse or verify a SET is an error: an unverified SET is
//! never applied. Event types this crate does not know are ignored, as SSF
//! §4.2.3 asks of unknown fields.

mod error;
mod metadata;
mod receiver;
mod set;
mod signals;
mod store;
mod subject;

pub use error::SetError;
pub use metadata::{MetadataError, TransmitterMetadata};
pub use receiver::{
    MAX_PENDING_STATES, PollOutcome, PushResponse, Receipt, Receiver, StreamConfig, poll_request,
};
pub use set::{ChangeType, Event, VerifiedSet};
pub use signals::{Denial, Signals, StreamHealth, TokenSubject};
pub use store::{Key, Reason, RevocationStore, StoreFull};
pub use subject::{Complex, SubjectError, SubjectId};

/// The media type of a SET (RFC 8417 §7.3), the `Content-Type` of an
/// RFC 8935 push request.
pub const SET_MEDIA_TYPE: &str = "application/secevent+jwt";

/// The JOSE `typ` of a SET (RFC 8417 §2.3, SSF §4.1.1).
pub const SET_TYP: &str = "secevent+jwt";

/// The RFC 8935 push delivery method URI (SSF §6.1.1).
pub const PUSH_METHOD: &str = "urn:ietf:rfc:8935";

/// The RFC 8936 poll delivery method URI (SSF §6.1.2).
pub const POLL_METHOD: &str = "urn:ietf:rfc:8936";

/// The largest SET accepted, in bytes. Larger ones are rejected before they
/// are decoded.
pub const MAX_SET_LEN: usize = 64 * 1024;

/// Event type URIs this crate acts on.
pub mod event_type {
    /// CAEP 1.0 §3.1 Session Revoked.
    pub const SESSION_REVOKED: &str =
        "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
    /// CAEP 1.0 §3.3 Credential Change.
    pub const CREDENTIAL_CHANGE: &str =
        "https://schemas.openid.net/secevent/caep/event-type/credential-change";
    /// RISC 1.0 §2.3 Account Disabled.
    pub const ACCOUNT_DISABLED: &str =
        "https://schemas.openid.net/secevent/risc/event-type/account-disabled";
    /// RISC 1.0 §2.2 Account Purged.
    pub const ACCOUNT_PURGED: &str =
        "https://schemas.openid.net/secevent/risc/event-type/account-purged";
    /// RISC 1.0 §2.11 Sessions Revoked, deprecated in favour of CAEP
    /// `session-revoked` but still accepted.
    pub const SESSIONS_REVOKED: &str =
        "https://schemas.openid.net/secevent/risc/event-type/sessions-revoked";
    /// SSF 1.0 §8.1.4.1 Verification.
    pub const VERIFICATION: &str =
        "https://schemas.openid.net/secevent/ssf/event-type/verification";
    /// SSF 1.0 §8.1.5 Stream Updated.
    pub const STREAM_UPDATED: &str =
        "https://schemas.openid.net/secevent/ssf/event-type/stream-updated";
}

/// The Transmitter Configuration Metadata URL for `issuer` (SSF §7.2):
/// `/.well-known/ssf-configuration` inserted between the host and the path,
/// with any terminating `/` of the path removed first (§7.2.1). `None` when
/// `issuer` is not an absolute `https` or `http` URL without query or
/// fragment.
#[must_use]
pub fn metadata_url(issuer: &str) -> Option<String> {
    let (scheme, rest) = issuer.split_once("://")?;
    if !matches!(scheme, "https" | "http") || issuer.contains(['?', '#']) {
        return None;
    }
    let (host, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    if host.is_empty() {
        return None;
    }
    let path = path.trim_end_matches('/');
    Some(format!(
        "{scheme}://{host}/.well-known/ssf-configuration{path}"
    ))
}

#[cfg(test)]
mod tests {
    use super::metadata_url;

    /// SSF §7.2.1 Figures 16 and 17.
    #[test]
    fn metadata_url_follows_section_7_2_1() {
        assert_eq!(
            metadata_url("https://tr.example.com").as_deref(),
            Some("https://tr.example.com/.well-known/ssf-configuration")
        );
        assert_eq!(
            metadata_url("https://tr.example.com/issuer1").as_deref(),
            Some("https://tr.example.com/.well-known/ssf-configuration/issuer1")
        );
        assert_eq!(
            metadata_url("https://tr.example.com/issuer1/").as_deref(),
            Some("https://tr.example.com/.well-known/ssf-configuration/issuer1")
        );
        assert_eq!(metadata_url("https://tr.example.com/?a=b"), None);
        assert_eq!(metadata_url("ftp://tr.example.com"), None);
        assert_eq!(metadata_url("https://"), None);
    }
}
