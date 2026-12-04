//! Why a SET was rejected.

use crate::subject::SubjectError;

/// Why a SET was not accepted. Nothing from a rejected SET is applied.
///
/// [`SetError::code`] is the Security Event Token Error Code of RFC 8935
/// §2.4 (and SSF §8.1.4.1 `invalid_state`) that goes back to the
/// Transmitter, in a push response or in a poll request's `setErrs`. The
/// `Display` text is the `description`; it never repeats the SET.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SetError {
    /// The push request did not carry the configured `Authorization`.
    #[error("the request is not authorized to deliver SETs")]
    AuthenticationFailed,
    /// Longer than [`crate::MAX_SET_LEN`].
    #[error("the SET is too large")]
    TooLarge,
    /// Not a compact JWS with a JSON header and a JSON object payload.
    #[error("the SET is not a compact JWS with a JSON object payload: {0}")]
    Malformed(&'static str),
    /// The JOSE header `typ` is not `secevent+jwt` (RFC 8417 §2.3, SSF
    /// §4.1.1).
    #[error("typ is not secevent+jwt")]
    Typ,
    /// The JOSE header `alg` is not one this receiver accepts.
    #[error("alg is not accepted")]
    Algorithm,
    /// The JOSE header has a `crit` member. No extension is understood, so
    /// any is refused (RFC 7515 §4.1.11).
    #[error("crit names an extension that is not understood")]
    Critical,
    /// No key of the Transmitter is held yet: its JWKS has not been fetched.
    #[error("no key of the transmitter is held yet")]
    NoKeys,
    /// No held key matches the header's `kid` (or, without a `kid`, the
    /// Transmitter has more than one key), or the key does not allow `alg`.
    #[error("no key of the transmitter matches the SET")]
    UnknownKey,
    /// The signature does not verify with the selected key.
    #[error("the signature does not verify")]
    Signature,
    /// `iss` is not the stream's Transmitter (SSF §4.1.6).
    #[error("iss is not the stream's transmitter")]
    Issuer,
    /// `aud` does not name this receiver (RFC 8417 §2.2, SSF §4.1.8).
    #[error("aud does not name this receiver")]
    Audience,
    /// A claim SSF forbids in a SET is present: `sub` (§4.1.2) or `exp`
    /// (§4.1.7).
    #[error("{0} must not be present in an SSF SET")]
    ForbiddenClaim(&'static str),
    /// A required claim is missing or has the wrong type (RFC 8417 §2.2).
    #[error("{0} is missing or invalid")]
    Claim(&'static str),
    /// `iat` is later than the clock allows.
    #[error("iat is in the future")]
    IssuedInFuture,
    /// `iat` is older than the revocation horizon: no token the SET could
    /// revoke is still valid.
    #[error("iat is older than the revocation horizon")]
    TooOld,
    /// The subject of an event this receiver acts on is not one it can
    /// apply (RFC 9493, SSF §3).
    #[error("subject: {0}")]
    Subject(#[from] SubjectError),
    /// A Complex Subject has a member the Transmitter marks critical that
    /// this receiver does not process (SSF §3.6).
    #[error("critical subject member {0} is not processed")]
    CriticalMember(String),
    /// An event this receiver acts on does not follow its definition.
    #[error("event: {0}")]
    Event(&'static str),
    /// A Verification event's `state` is not one this receiver asked for
    /// (SSF §8.1.4.1).
    #[error("verification state does not match a request")]
    State,
    /// A Verification or Stream Updated event names another stream.
    #[error("the event names another stream")]
    StreamId,
    /// The revocation store is full; the SET is not applied and should be
    /// delivered again.
    #[error("the revocation store is full")]
    StoreFull,
}

impl SetError {
    /// The Security Event Token Error Code: RFC 8935 §2.4 Table 1, and
    /// `invalid_state` from SSF §8.1.4.1. [`SetError::StoreFull`] has none:
    /// it is not an error in the SET, and is answered as a general HTTP
    /// error (503) instead.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::AuthenticationFailed => "authentication_failed",
            Self::Algorithm | Self::NoKeys | Self::UnknownKey | Self::Signature => "invalid_key",
            Self::Issuer => "invalid_issuer",
            Self::Audience => "invalid_audience",
            Self::State => "invalid_state",
            Self::StoreFull => "temporarily_unavailable",
            Self::TooLarge
            | Self::Malformed(_)
            | Self::Typ
            | Self::Critical
            | Self::ForbiddenClaim(_)
            | Self::Claim(_)
            | Self::IssuedInFuture
            | Self::TooOld
            | Self::Subject(_)
            | Self::CriticalMember(_)
            | Self::Event(_)
            | Self::StreamId => "invalid_request",
        }
    }

    /// Whether the same SET may succeed later without the Transmitter
    /// changing it: once the Transmitter's keys are (re)fetched, or once
    /// the store has room. A poll receiver leaves such a SET unacknowledged
    /// so it is delivered again, rather than reporting it in `setErrs`.
    #[must_use]
    pub const fn retryable(&self) -> bool {
        matches!(self, Self::NoKeys | Self::UnknownKey | Self::StoreFull)
    }
}
