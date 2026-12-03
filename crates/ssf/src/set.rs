//! Parsing and verifying one Security Event Token.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, JwkSet, KeyOperations, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey};
use serde_json::{Map, Value};

use crate::error::SetError;
use crate::event_type;
use crate::subject::SubjectId;

/// The `alg` values accepted. The CAEP Interoperability Profile (draft 01,
/// §2.6) has Transmitters sign with `RS256`; `PS256`, `ES256` and `EdDSA` are also
/// taken. `none` and the HMAC algorithms never are: a Receiver holds no
/// shared secret, and the key comes from the Transmitter's JWKS.
pub const ALGORITHMS: [&str; 4] = ["RS256", "PS256", "ES256", "EdDSA"];

/// The smallest RSA modulus accepted, in bits (CAEP Interoperability
/// Profile draft 01 §2.6).
pub const MIN_RSA_BITS: usize = 2048;

/// The longest `jti` accepted, in bytes.
pub const MAX_JTI_LEN: usize = 256;

/// A CAEP `credential-change` `change_type` (CAEP 1.0 §3.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeType {
    /// `create`: a credential was added. Tokens issued before are not
    /// affected, so nothing is revoked.
    Create,
    /// `revoke`.
    Revoke,
    /// `update`.
    Update,
    /// `delete`.
    Delete,
}

/// One event of a verified SET.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// CAEP 1.0 §3.1 `session-revoked`.
    SessionRevoked {
        /// The subject (SSF §3.1: `sub_id`).
        subject: SubjectId,
        /// When the session was revoked (see [`VerifiedSet::events`]).
        time: u64,
    },
    /// CAEP 1.0 §3.3 `credential-change`.
    CredentialChange {
        /// The subject.
        subject: SubjectId,
        /// When the credential changed.
        time: u64,
        /// `change_type`.
        change_type: ChangeType,
        /// `credential_type`, as received: CAEP lists ten values and allows
        /// others agreed between the parties, and every one is treated the
        /// same.
        credential_type: String,
    },
    /// RISC 1.0 §2.3 `account-disabled` or §2.2 `account-purged`.
    AccountDisabled {
        /// The subject.
        subject: SubjectId,
        /// When the account was disabled or purged.
        time: u64,
    },
    /// RISC 1.0 §2.11 `sessions-revoked` (deprecated in favour of CAEP
    /// `session-revoked`): every session of the account.
    SessionsRevoked {
        /// The subject.
        subject: SubjectId,
        /// When the sessions were revoked.
        time: u64,
    },
    /// SSF 1.0 §8.1.4.1 Verification.
    Verification {
        /// The stream: `sub_id.id`, which must be an `opaque` identifier.
        stream_id: String,
        /// `state`, absent when the Transmitter sent the event unasked.
        state: Option<String>,
    },
    /// SSF 1.0 §8.1.5 Stream Updated.
    StreamUpdated {
        /// The stream: `sub_id.id`.
        stream_id: String,
        /// `status`: `enabled`, `paused` or `disabled`.
        status: String,
    },
    /// An event type this crate does not act on. It is accepted and
    /// ignored (SSF §4.2.3).
    Ignored {
        /// The event type URI.
        event_type: String,
    },
}

/// A SET whose signature, issuer, audience, time and events were checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSet {
    /// `iss`.
    pub iss: String,
    /// `jti`.
    pub jti: String,
    /// `iat`.
    pub iat: u64,
    /// `txn` (RFC 8417 §2.2, SSF §4.1.9), when present.
    pub txn: Option<String>,
    /// The events, in no particular order. A revocation's time is the
    /// event's `event_timestamp` (CAEP 1.0 §2), else the SET's `toe`
    /// (RFC 8417 §2.2), else its `iat`; and never later than `iat`, so a
    /// Transmitter cannot revoke tokens that will be issued after it sent
    /// the SET.
    pub events: Vec<Event>,
}

/// What a SET is checked against.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Expected<'a> {
    pub issuer: &'a str,
    pub audiences: &'a [String],
    pub keys: &'a JwkSet,
    pub critical: &'a [String],
    pub now: u64,
    pub leeway: u64,
    pub horizon: u64,
}

/// Verifies `token` in this order, stopping at the first failure: size,
/// structure, `typ`, `alg`, `crit`, key selection, signature, payload,
/// `iss`, `aud`, forbidden claims (`sub`, `exp`), `jti`, `iat`, `events`,
/// then each event.
pub(crate) fn verify(token: &str, expected: &Expected<'_>) -> Result<VerifiedSet, SetError> {
    if token.len() > crate::MAX_SET_LEN {
        return Err(SetError::TooLarge);
    }
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(SetError::Malformed("not a compact JWS"));
    };
    let header = json_object(header_b64).ok_or(SetError::Malformed("header"))?;
    // RFC 8417 §2.3: `typ` is `secevent+jwt`; RFC 7515 §4.1.9 lets the
    // `application/` prefix be written out, and media types ignore case.
    let typ = header
        .get("typ")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase);
    let typ = typ
        .as_deref()
        .map(|t| t.strip_prefix("application/").unwrap_or(t));
    if typ != Some(crate::SET_TYP) {
        return Err(SetError::Typ);
    }
    let alg_name = header
        .get("alg")
        .and_then(Value::as_str)
        .filter(|a| ALGORITHMS.contains(a))
        .ok_or(SetError::Algorithm)?;
    let alg: Algorithm = alg_name.parse().map_err(|_| SetError::Algorithm)?;
    if header.contains_key("crit") {
        return Err(SetError::Critical);
    }
    let kid = match header.get("kid") {
        None => None,
        Some(Value::String(kid)) => Some(kid.as_str()),
        Some(_) => return Err(SetError::Malformed("kid is not a string")),
    };
    let jwk = select_key(expected.keys, kid, alg)?;
    let key = DecodingKey::from_jwk(jwk).map_err(|_| SetError::UnknownKey)?;
    let signing_input_len = header_b64.len() + 1 + payload_b64.len();
    let signing_input = &token.as_bytes()[..signing_input_len];
    match jsonwebtoken::crypto::verify(signature, signing_input, &key, alg) {
        Ok(true) => {}
        Ok(false) | Err(_) => return Err(SetError::Signature),
    }
    let claims = json_object(payload_b64).ok_or(SetError::Malformed("payload"))?;
    check_claims(&claims, expected)
}

fn check_claims(
    claims: &Map<String, Value>,
    expected: &Expected<'_>,
) -> Result<VerifiedSet, SetError> {
    let iss = claims
        .get("iss")
        .and_then(Value::as_str)
        .ok_or(SetError::Claim("iss"))?;
    if iss != expected.issuer {
        return Err(SetError::Issuer);
    }
    let names_us = |aud: &str| expected.audiences.iter().any(|a| a == aud);
    let aud_ok = match claims.get("aud") {
        Some(Value::String(aud)) => names_us(aud),
        Some(Value::Array(auds)) => auds.iter().filter_map(Value::as_str).any(names_us),
        _ => false,
    };
    if !aud_ok {
        return Err(SetError::Audience);
    }
    for forbidden in ["sub", "exp"] {
        if claims.contains_key(forbidden) {
            return Err(SetError::ForbiddenClaim(forbidden));
        }
    }
    let jti = claims
        .get("jti")
        .and_then(Value::as_str)
        .filter(|j| !j.is_empty() && j.len() <= MAX_JTI_LEN)
        .ok_or(SetError::Claim("jti"))?;
    let iat = claims
        .get("iat")
        .and_then(numeric_date)
        .ok_or(SetError::Claim("iat"))?;
    if iat > expected.now.saturating_add(expected.leeway) {
        return Err(SetError::IssuedInFuture);
    }
    if iat.saturating_add(expected.horizon) <= expected.now {
        return Err(SetError::TooOld);
    }
    let txn = match claims.get("txn") {
        None => None,
        Some(Value::String(txn)) => Some(txn.clone()),
        Some(_) => return Err(SetError::Claim("txn")),
    };
    let toe = match claims.get("toe") {
        None => None,
        Some(v) => Some(numeric_date(v).ok_or(SetError::Claim("toe"))?),
    };
    let events = claims
        .get("events")
        .and_then(Value::as_object)
        .filter(|e| !e.is_empty())
        .ok_or(SetError::Claim("events"))?;
    let sub_id = claims.get("sub_id");
    let mut parsed = Vec::with_capacity(events.len());
    for (event_type, body) in events {
        let body = body
            .as_object()
            .ok_or(SetError::Event("an event is not a JSON object"))?;
        let context = EventContext {
            sub_id,
            body,
            iat,
            toe,
            critical: expected.critical,
        };
        parsed.push(context.parse(event_type)?);
    }
    Ok(VerifiedSet {
        iss: iss.to_owned(),
        jti: jti.to_owned(),
        iat,
        txn,
        events: parsed,
    })
}

struct EventContext<'a> {
    sub_id: Option<&'a Value>,
    body: &'a Map<String, Value>,
    iat: u64,
    toe: Option<u64>,
    critical: &'a [String],
}

impl EventContext<'_> {
    fn parse(&self, event_type: &str) -> Result<Event, SetError> {
        Ok(match event_type {
            event_type::SESSION_REVOKED => Event::SessionRevoked {
                subject: self.subject()?,
                time: self.time()?,
            },
            event_type::CREDENTIAL_CHANGE => {
                let change_type = match self.body.get("change_type").and_then(Value::as_str) {
                    Some("create") => ChangeType::Create,
                    Some("revoke") => ChangeType::Revoke,
                    Some("update") => ChangeType::Update,
                    Some("delete") => ChangeType::Delete,
                    _ => return Err(SetError::Event("change_type is missing or unknown")),
                };
                let credential_type = self
                    .body
                    .get("credential_type")
                    .and_then(Value::as_str)
                    .filter(|t| !t.is_empty())
                    .ok_or(SetError::Event("credential_type is missing"))?;
                Event::CredentialChange {
                    subject: self.subject()?,
                    time: self.time()?,
                    change_type,
                    credential_type: credential_type.chars().take(64).collect(),
                }
            }
            event_type::ACCOUNT_DISABLED | event_type::ACCOUNT_PURGED => Event::AccountDisabled {
                subject: self.subject()?,
                time: self.time()?,
            },
            event_type::SESSIONS_REVOKED => Event::SessionsRevoked {
                subject: self.subject()?,
                time: self.time()?,
            },
            event_type::VERIFICATION => {
                let state = match self.body.get("state") {
                    None => None,
                    Some(Value::String(s)) => Some(s.clone()),
                    Some(_) => return Err(SetError::Event("state is not a string")),
                };
                Event::Verification {
                    stream_id: self.stream_id()?,
                    state,
                }
            }
            event_type::STREAM_UPDATED => {
                let status = self
                    .body
                    .get("status")
                    .and_then(Value::as_str)
                    .filter(|s| matches!(*s, "enabled" | "paused" | "disabled"))
                    .ok_or(SetError::Event("status is missing or unknown"))?;
                Event::StreamUpdated {
                    stream_id: self.stream_id()?,
                    status: status.to_owned(),
                }
            }
            other => Event::Ignored {
                event_type: other.chars().take(256).collect(),
            },
        })
    }

    /// The top-level `sub_id` (SSF §3.1), or for the CAEP and RISC events
    /// that predate it the event's `subject` member (SSF §3.1.1).
    fn subject(&self) -> Result<SubjectId, SetError> {
        let value = self
            .sub_id
            .or_else(|| self.body.get("subject"))
            .ok_or(SetError::Event("the event has no subject"))?;
        let subject = SubjectId::from_json(value)?;
        if let SubjectId::Complex(complex) = &subject
            && let Some(member) = complex
                .unprocessed
                .iter()
                .find(|m| self.critical.contains(m))
        {
            return Err(SetError::CriticalMember(member.clone()));
        }
        Ok(subject)
    }

    /// SSF §8.1.4.1 and §8.1.5: `sub_id` is an `opaque` identifier whose
    /// `id` is the stream id.
    fn stream_id(&self) -> Result<String, SetError> {
        match self.sub_id.map(SubjectId::from_json) {
            Some(Ok(SubjectId::Opaque { id })) => Ok(id),
            _ => Err(SetError::Event("sub_id is not an opaque stream id")),
        }
    }

    fn time(&self) -> Result<u64, SetError> {
        let stated = match self.body.get("event_timestamp") {
            None => self.toe,
            Some(v) => Some(numeric_date(v).ok_or(SetError::Event("event_timestamp"))?),
        };
        Ok(stated.map_or(self.iat, |t| t.min(self.iat)))
    }
}

/// A JWT `NumericDate` (RFC 7519 §2): a non-negative number of seconds. A
/// fractional value is rounded down.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the float is range checked before the cast"
)]
fn numeric_date(value: &Value) -> Option<u64> {
    if let Some(n) = value.as_u64() {
        return Some(n);
    }
    let f = value.as_f64()?;
    // Below 2^53 every integer is exact, which covers any real date.
    if (0.0..9_007_199_254_740_992.0).contains(&f) {
        Some(f.floor() as u64)
    } else {
        None
    }
}

fn json_object(b64: &str) -> Option<Map<String, Value>> {
    let bytes = URL_SAFE_NO_PAD.decode(b64).ok()?;
    match serde_json::from_slice(&bytes).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

/// The key that verifies a SET with `kid` and `alg`. Without a `kid` the
/// Transmitter must have exactly one key, so a key added by a rotation never
/// changes which key a kid-less SET is checked against. A key published
/// for another use or algorithm never verifies (RFC 7517 §4.2 to §4.4), and
/// an RSA key under [`MIN_RSA_BITS`] is refused.
fn select_key<'a>(
    keys: &'a JwkSet,
    kid: Option<&str>,
    alg: Algorithm,
) -> Result<&'a Jwk, SetError> {
    if keys.keys.is_empty() {
        return Err(SetError::NoKeys);
    }
    let jwk = match kid {
        Some(kid) => keys
            .keys
            .iter()
            .find(|jwk| jwk.common.key_id.as_deref() == Some(kid)),
        None if keys.keys.len() == 1 => keys.keys.first(),
        None => None,
    };
    jwk.filter(|jwk| usable(jwk, alg))
        .ok_or(SetError::UnknownKey)
}

fn usable(jwk: &Jwk, alg: Algorithm) -> bool {
    let common = &jwk.common;
    let for_signatures = common
        .public_key_use
        .as_ref()
        .is_none_or(|u| *u == PublicKeyUse::Signature)
        && common
            .key_operations
            .as_ref()
            .is_none_or(|ops| ops.contains(&KeyOperations::Verify))
        && common
            .key_algorithm
            .is_none_or(|key_alg| Algorithm::try_from(key_alg).is_ok_and(|a| a == alg));
    let strong_enough = match &jwk.algorithm {
        AlgorithmParameters::RSA(rsa) => URL_SAFE_NO_PAD.decode(&rsa.n).is_ok_and(|n| {
            let significant = n.iter().skip_while(|b| **b == 0).count();
            significant * 8 >= MIN_RSA_BITS
        }),
        _ => true,
    };
    for_signatures && strong_enough
}
