//! One stream from one Transmitter: verify, apply, answer.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use jsonwebtoken::jwk::JwkSet;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::error::SetError;
use crate::set::{self, ChangeType, Event, Expected, VerifiedSet};
use crate::signals::StreamHealth;
use crate::store::{Key, Reason, RevocationStore, StoreFull};
use crate::subject::SubjectId;

/// The most verification `state` values a receiver waits for at once. The
/// oldest is forgotten first.
pub const MAX_PENDING_STATES: usize = 8;

/// The longest `state` remembered, in bytes.
const MAX_STATE_LEN: usize = 256;

/// One stream's settings.
#[derive(Debug, Clone)]
pub struct StreamConfig {
    /// The Transmitter's Issuer Identifier: the metadata's `issuer` and every
    /// SET's `iss` (SSF §4.1.6, §7.2.4).
    pub issuer: String,
    /// The values that name this receiver in a SET's `aud` (SSF §4.1.8).
    /// At least one must be present in every SET.
    pub audiences: Vec<String>,
    /// The issuers of the tokens this stream's events apply to. An `iss_sub`
    /// subject applies only when its `iss` is one of them; an `email`,
    /// `opaque` or session subject applies to tokens from each of them.
    pub subject_issuers: Vec<String>,
    /// The stream id, when known: a Verification or Stream Updated event
    /// for another stream is refused.
    pub stream_id: Option<String>,
    /// Complex Subject members the Transmitter marks critical (SSF §7.1
    /// `critical_subject_members`). An event whose subject has one this
    /// receiver does not process is refused (SSF §3.6). Only `user` and
    /// `session` are processed.
    pub critical_subject_members: Vec<String>,
    /// How far ahead of the clock a SET's `iat` may be, in seconds.
    pub leeway: u64,
    /// With `Some`, the stream is stale once it has not been healthy for
    /// this many seconds (see [`StreamHealth`]). With `None`, a stream that
    /// has delivered once is never stale again however long it goes quiet,
    /// which leaves revocations unenforced if the Transmitter stops: set a
    /// bound in production. The `visado` server requires one.
    pub max_staleness: Option<u64>,
    /// The `Authorization` header value an RFC 8935 push must carry (SSF
    /// §6.1.1 `authorization_header`). `None` checks none; the server
    /// always sets one.
    pub push_authorization: Option<String>,
}

/// What a verified SET did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// The SET's `jti`.
    pub jti: String,
    /// Revocations stored (a key already revoked by a later event counts).
    pub revoked: usize,
    /// Events not acted on: unknown types, `credential-change` with
    /// `change_type` `create`, and subjects of issuers this stream does not
    /// cover.
    pub ignored: usize,
    /// Of those, revocations naming an `iss_sub` issuer this stream does not
    /// cover: a Transmitter that spells the issuer differently from the
    /// tokens (a trailing slash, case) shows up here.
    pub uncovered: usize,
    /// Whether the SET carried a Verification event.
    pub verification: bool,
}

/// The answer to an RFC 8935 push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushResponse {
    /// 202 for an accepted SET (§2.2), 400 for a SET that failed (§2.3),
    /// 415 for another media type, 503 when the store is full.
    pub status: u16,
    /// For a 400, the `{"err", "description"}` JSON object of §2.3, to be
    /// sent as `application/json` with `Content-Language: en`.
    pub body: Option<String>,
    /// The error, for the caller's logs and to refetch keys on
    /// [`SetError::UnknownKey`].
    pub error: Option<SetError>,
    /// The receipt of an accepted SET.
    pub receipt: Option<Receipt>,
}

/// What an RFC 8936 poll response held.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PollOutcome {
    /// `jti` values to acknowledge in the next request (`ack`).
    pub acks: Vec<String>,
    /// `jti` values of SETs that failed, with why, for `setErrs`.
    pub errors: Vec<(String, SetError)>,
    /// `jti` values of SETs that may verify later (keys not yet fetched,
    /// store full): neither acknowledged nor reported, so the Transmitter
    /// delivers them again.
    pub retry: Vec<String>,
    /// Some SET named a key this receiver does not hold: refetch the JWKS.
    pub refetch_keys: bool,
    /// `moreAvailable` (§2.3).
    pub more_available: bool,
    /// Revocations in acknowledged SETs that named an issuer this stream
    /// does not cover (see [`Receipt::uncovered`]).
    pub uncovered: usize,
}

/// One stream: its settings, the Transmitter's keys, and where verified
/// revocations go.
#[derive(Debug)]
pub struct Receiver {
    config: StreamConfig,
    push_authorization: Option<[u8; 32]>,
    keys: RwLock<Arc<JwkSet>>,
    critical: RwLock<Arc<[String]>>,
    store: Arc<RevocationStore>,
    health: Arc<StreamHealth>,
    states: Mutex<VecDeque<String>>,
}

impl Receiver {
    /// A receiver for the stream `config`, storing into `store`. It holds
    /// no key until [`Receiver::set_keys`].
    #[must_use]
    pub fn new(config: StreamConfig, store: Arc<RevocationStore>) -> Self {
        let health = Arc::new(StreamHealth::new(
            config.subject_issuers.clone(),
            config.max_staleness,
        ));
        let critical = RwLock::new(config.critical_subject_members.clone().into());
        Self {
            push_authorization: config
                .push_authorization
                .as_deref()
                .map(|a| Sha256::digest(a.as_bytes()).into()),
            config,
            keys: RwLock::new(Arc::new(JwkSet { keys: Vec::new() })),
            critical,
            store,
            health,
            states: Mutex::new(VecDeque::new()),
        }
    }

    /// The stream's settings.
    #[must_use]
    pub const fn config(&self) -> &StreamConfig {
        &self.config
    }

    /// The stream's health, shared with [`crate::Signals`].
    #[must_use]
    pub fn health(&self) -> Arc<StreamHealth> {
        Arc::clone(&self.health)
    }

    /// Replaces the Transmitter's keys: the JWKS at its metadata's
    /// `jwks_uri` (SSF §7.1, CAEP Interoperability Profile §2.4.2).
    pub fn set_keys(&self, keys: JwkSet) {
        *self.keys.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(keys);
    }

    /// Replaces the Complex Subject members treated as critical: the
    /// configured ones and the metadata's `critical_subject_members` (SSF
    /// §7.1).
    pub fn set_critical_subject_members(&self, metadata: &[String]) {
        let mut members = self.config.critical_subject_members.clone();
        members.extend(
            metadata
                .iter()
                .filter(|m| !members.contains(m))
                .cloned()
                .collect::<Vec<_>>(),
        );
        *self
            .critical
            .write()
            .unwrap_or_else(PoisonError::into_inner) = members.into();
    }

    /// Whether any key is held.
    #[must_use]
    pub fn has_keys(&self) -> bool {
        !self
            .keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .keys
            .is_empty()
    }

    /// Remembers `state`, sent in a verification request (SSF §8.1.4.2), so
    /// the Verification event that echoes it is accepted. At most
    /// [`MAX_PENDING_STATES`] are remembered.
    pub fn expect_state(&self, state: &str) {
        let mut states = self.states.lock().unwrap_or_else(PoisonError::into_inner);
        if states.len() >= MAX_PENDING_STATES {
            states.pop_front();
        }
        states.push_back(state.chars().take(MAX_STATE_LEN).collect());
    }

    /// Verifies `token` at `now` and applies what it revokes.
    ///
    /// The SET is checked as [`VerifiedSet`] describes; a Verification event
    /// must name this stream and, with a `state`, one this receiver asked
    /// for (SSF §8.1.4.1). Revocation events are then stored: for
    /// `session-revoked`, the session (a simple `opaque` subject, or a
    /// Complex Subject's `session`) or else the user; for the account and
    /// credential events, the user (or else the session). A Complex Subject
    /// with a `user` and other members (a device, a tenant) revokes the
    /// user's tokens from every device and tenant: the narrower scope
    /// cannot be told from a token, so the wider one is taken.
    ///
    /// The same SET delivered twice has the same effect as once (RFC 8935
    /// §2: a Recipient answers a repeat as if it were new).
    ///
    /// # Errors
    ///
    /// [`SetError`]; nothing is applied, except that a SET refused with
    /// [`SetError::StoreFull`] may have stored some of its revocations
    /// before the store filled, which a redelivery completes.
    pub fn receive(&self, token: &str, now: u64) -> Result<Receipt, SetError> {
        self.apply_set(token, now, None, true)
    }

    /// Verifies and applies one SET; marks the stream healthy on success
    /// when `mark` is set. With `jti`, a SET whose `jti` differs is refused
    /// before anything in it is applied.
    fn apply_set(
        &self,
        token: &str,
        now: u64,
        jti: Option<&str>,
        mark: bool,
    ) -> Result<Receipt, SetError> {
        let keys = Arc::clone(&self.keys.read().unwrap_or_else(PoisonError::into_inner));
        let critical = Arc::clone(&self.critical.read().unwrap_or_else(PoisonError::into_inner));
        let set = set::verify(
            token,
            &Expected {
                issuer: &self.config.issuer,
                audiences: &self.config.audiences,
                keys: &keys,
                critical: &critical,
                now,
                leeway: self.config.leeway,
                horizon: self.store.horizon(),
            },
        )?;
        if jti.is_some_and(|jti| jti != set.jti) {
            return Err(SetError::Claim("jti does not match the sets member name"));
        }
        self.check_stream_events(&set)?;
        let mut receipt = Receipt {
            jti: set.jti.clone(),
            revoked: 0,
            ignored: 0,
            uncovered: 0,
            verification: false,
        };
        // Stream state changes wait until every event of the SET applied:
        // a SET refused halfway must not lift a pause.
        let mut stopped = None;
        let mut answered = Vec::new();
        for event in &set.events {
            match event {
                Event::Verification { state, .. } => {
                    receipt.verification = true;
                    if let Some(state) = state {
                        answered.push(state.as_str());
                    }
                    stopped = Some(false);
                }
                Event::StreamUpdated { status, .. } => {
                    stopped = Some(status != "enabled");
                }
                Event::Ignored { .. }
                | Event::CredentialChange {
                    change_type: ChangeType::Create,
                    ..
                } => receipt.ignored += 1,
                Event::SessionRevoked { subject, time } => {
                    self.apply(
                        subject,
                        Scope::Session,
                        *time,
                        Reason::SessionRevoked,
                        now,
                        &mut receipt,
                    )?;
                }
                Event::SessionsRevoked { subject, time } => {
                    self.apply(
                        subject,
                        Scope::User,
                        *time,
                        Reason::SessionRevoked,
                        now,
                        &mut receipt,
                    )?;
                }
                Event::CredentialChange { subject, time, .. } => {
                    self.apply(
                        subject,
                        Scope::User,
                        *time,
                        Reason::CredentialChanged,
                        now,
                        &mut receipt,
                    )?;
                }
                Event::AccountDisabled { subject, time } => {
                    self.apply(
                        subject,
                        Scope::User,
                        *time,
                        Reason::AccountDisabled,
                        now,
                        &mut receipt,
                    )?;
                }
            }
        }
        for state in answered {
            self.forget_state(state);
        }
        if let Some(stopped) = stopped {
            self.health.set_stopped(stopped, set.iat);
        }
        // A pushed SET shows the stream delivered when the Transmitter
        // issued it, not when it arrived: a replayed old SET refreshes
        // nothing.
        if mark {
            self.health.mark(set.iat.min(now));
        }
        Ok(receipt)
    }

    /// Answers an RFC 8935 push: the request's `Content-Type` and
    /// `Authorization` and its body, at `now`.
    #[must_use]
    pub fn push(
        &self,
        content_type: Option<&str>,
        authorization: Option<&str>,
        body: &[u8],
        now: u64,
    ) -> PushResponse {
        if let Some(expected) = &self.push_authorization {
            let given: [u8; 32] = Sha256::digest(authorization.unwrap_or("").as_bytes()).into();
            if !equal(&given, expected) {
                return failure(SetError::AuthenticationFailed);
            }
        }
        // §2.1: `application/secevent+jwt`. Parameters are ignored.
        let media_type = content_type
            .and_then(|c| c.split(';').next())
            .map(str::trim);
        if !media_type.is_some_and(|m| m.eq_ignore_ascii_case(crate::SET_MEDIA_TYPE)) {
            return PushResponse {
                status: 415,
                body: None,
                error: None,
                receipt: None,
            };
        }
        let Ok(token) = std::str::from_utf8(body) else {
            return failure(SetError::Malformed("the body is not UTF-8"));
        };
        match self.receive(token.trim_ascii(), now) {
            Ok(receipt) => PushResponse {
                status: 202,
                body: None,
                error: None,
                receipt: Some(receipt),
            },
            Err(SetError::StoreFull) => PushResponse {
                status: 503,
                body: None,
                error: Some(SetError::StoreFull),
                receipt: None,
            },
            Err(e) => failure(e),
        }
    }

    /// Reads an RFC 8936 poll response body (§2.3) at `now`, verifying and
    /// applying each SET. A response that parses marks the stream healthy,
    /// unless a SET in it is left for a retry.
    ///
    /// # Errors
    ///
    /// [`SetError::Malformed`] when the body is not a JSON object with a
    /// `sets` object; nothing in it is applied.
    pub fn poll_response(&self, body: &[u8], now: u64) -> Result<PollOutcome, SetError> {
        let malformed = SetError::Malformed("not an RFC 8936 poll response");
        let Ok(Value::Object(response)) = serde_json::from_slice::<Value>(body) else {
            return Err(malformed);
        };
        let Some(sets) = response.get("sets").and_then(Value::as_object) else {
            return Err(malformed);
        };
        let more_available = match response.get("moreAvailable") {
            None => false,
            Some(Value::Bool(more)) => *more,
            Some(_) => return Err(malformed),
        };
        let mut outcome = PollOutcome {
            more_available,
            ..PollOutcome::default()
        };
        for (jti, token) in sets {
            let jti: String = jti.chars().take(set::MAX_JTI_LEN).collect();
            let result = match token.as_str() {
                Some(token) => self
                    .apply_set(token, now, Some(&jti), false)
                    .map(|receipt| outcome.uncovered += receipt.uncovered),
                None => Err(SetError::Malformed("a sets member is not a string")),
            };
            match result {
                Ok(()) => outcome.acks.push(jti),
                Err(e) if e.retryable() => {
                    outcome.refetch_keys |= matches!(e, SetError::NoKeys | SetError::UnknownKey);
                    outcome.retry.push(jti);
                }
                Err(e) => outcome.errors.push((jti, e)),
            }
        }
        // A SET left for a retry may be a revocation not yet applied: the
        // stream has not shown it is delivering until every SET is settled.
        if outcome.retry.is_empty() {
            self.health.mark(now);
        }
        Ok(outcome)
    }

    /// Refuses a Verification or Stream Updated event for another stream,
    /// and a Verification `state` this receiver did not ask for, before
    /// anything in the SET is applied.
    fn check_stream_events(&self, set: &VerifiedSet) -> Result<(), SetError> {
        for event in &set.events {
            let (stream_id, state) = match event {
                Event::Verification { stream_id, state } => (stream_id, state.as_deref()),
                Event::StreamUpdated { stream_id, .. } => (stream_id, None),
                _ => continue,
            };
            if self
                .config
                .stream_id
                .as_ref()
                .is_some_and(|ours| ours != stream_id)
            {
                return Err(SetError::StreamId);
            }
            if let Some(state) = state {
                let states = self.states.lock().unwrap_or_else(PoisonError::into_inner);
                if !states.iter().any(|s| s == state) {
                    return Err(SetError::State);
                }
            }
        }
        Ok(())
    }

    fn forget_state(&self, state: &str) {
        let mut states = self.states.lock().unwrap_or_else(PoisonError::into_inner);
        states.retain(|s| s != state);
    }

    fn apply(
        &self,
        subject: &SubjectId,
        scope: Scope,
        time: u64,
        reason: Reason,
        now: u64,
        receipt: &mut Receipt,
    ) -> Result<(), SetError> {
        let target = target(subject, scope)?;
        let issuers = &self.config.subject_issuers;
        let mut stored = 0;
        let mut insert = |key: Key<'_>| -> Result<(), StoreFull> {
            if self.store.insert(key, time, reason, now)? {
                stored += 1;
            }
            Ok(())
        };
        match target {
            Target::Subject { iss, sub } => {
                if issuers.iter().any(|i| i == iss) {
                    insert(Key::Subject {
                        issuer: iss,
                        subject: sub,
                    })
                    .map_err(|StoreFull| SetError::StoreFull)?;
                } else {
                    receipt.uncovered += 1;
                }
            }
            Target::AnySubject(sub) => {
                for issuer in issuers {
                    insert(Key::Subject {
                        issuer,
                        subject: sub,
                    })
                    .map_err(|StoreFull| SetError::StoreFull)?;
                }
            }
            Target::Session(session) => {
                for issuer in issuers {
                    insert(Key::Session { issuer, session })
                        .map_err(|StoreFull| SetError::StoreFull)?;
                }
            }
            Target::Email(email) => {
                for issuer in issuers {
                    insert(Key::Email { issuer, email })
                        .map_err(|StoreFull| SetError::StoreFull)?;
                }
            }
        }
        if stored == 0 {
            receipt.ignored += 1;
        } else {
            receipt.revoked += stored;
        }
        Ok(())
    }
}

/// What a revocation event is about, before its subject is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// One session, if the subject names one.
    Session,
    /// The user's account.
    User,
}

/// What a subject names, as a token would carry it.
enum Target<'a> {
    /// A token's `iss` and `sub`.
    Subject { iss: &'a str, sub: &'a str },
    /// A `sub` from any issuer this stream covers.
    AnySubject(&'a str),
    /// A `sid` from any issuer this stream covers.
    Session(&'a str),
    /// An `email` from any issuer this stream covers.
    Email(&'a str),
}

/// What `subject` names for an event of `scope`. A simple `opaque` subject
/// is the session for `session-revoked` (CAEP §3.1.2 Figure 3) and the
/// user's `sub` otherwise.
fn target(subject: &SubjectId, scope: Scope) -> Result<Target<'_>, SetError> {
    let found = match (subject, scope) {
        (SubjectId::Opaque { id }, Scope::Session) => Some(Target::Session(id)),
        (SubjectId::Complex(complex), Scope::Session) => complex
            .session
            .as_deref()
            .and_then(session_target)
            .or_else(|| complex.user.as_deref().and_then(user_target)),
        (SubjectId::Complex(complex), Scope::User) => complex
            .user
            .as_deref()
            .and_then(user_target)
            .or_else(|| complex.session.as_deref().and_then(session_target)),
        (simple, _) => user_target(simple),
    };
    found.ok_or(SetError::Event(
        "the subject names neither a user nor a session this receiver can match",
    ))
}

/// A user named by a simple subject.
fn user_target(subject: &SubjectId) -> Option<Target<'_>> {
    match subject {
        SubjectId::IssSub { iss, sub } => Some(Target::Subject { iss, sub }),
        SubjectId::Opaque { id } => Some(Target::AnySubject(id)),
        SubjectId::Email { email } => Some(Target::Email(email)),
        SubjectId::Complex(_) => None,
    }
}

/// A session named by a simple subject: an `opaque` id, or the `sub` of an
/// `iss_sub` one.
fn session_target(subject: &SubjectId) -> Option<Target<'_>> {
    match subject {
        SubjectId::Opaque { id } => Some(Target::Session(id)),
        SubjectId::IssSub { sub, .. } => Some(Target::Session(sub)),
        _ => None,
    }
}

fn failure(error: SetError) -> PushResponse {
    PushResponse {
        status: 400,
        body: Some(error_body(&error).to_string()),
        error: Some(error),
        receipt: None,
    }
}

fn error_body(error: &SetError) -> Value {
    json!({ "err": error.code(), "description": error.to_string() })
}

/// Compares two digests in time independent of where they differ.
fn equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// An RFC 8936 poll request body (§2.2): `ack` and `setErrs` when there is
/// anything to report, `maxEvents` when given, and `returnImmediately`
/// (short polling: the receiver polls on its own interval).
#[must_use]
pub fn poll_request(
    acks: &[String],
    errors: &[(String, SetError)],
    max_events: Option<u32>,
) -> String {
    let mut body = Map::new();
    if !acks.is_empty() {
        body.insert("ack".into(), json!(acks));
    }
    if !errors.is_empty() {
        let errs: Map<String, Value> = errors
            .iter()
            .map(|(jti, e)| (jti.clone(), error_body(e)))
            .collect();
        body.insert("setErrs".into(), Value::Object(errs));
    }
    if let Some(max) = max_events {
        body.insert("maxEvents".into(), json!(max));
    }
    body.insert("returnImmediately".into(), json!(true));
    Value::Object(body).to_string()
}

#[cfg(test)]
mod tests {
    use super::{equal, poll_request};
    use crate::error::SetError;

    #[test]
    fn digests_compare() {
        assert!(equal(&[1; 32], &[1; 32]));
        let mut other = [1; 32];
        other[31] = 0;
        assert!(!equal(&[1; 32], &other));
    }

    /// RFC 8936 §2.4.1 Figure 1 and §2.4.4 Figure 5.
    #[test]
    fn poll_requests() {
        assert_eq!(
            poll_request(&[], &[], None),
            r#"{"returnImmediately":true}"#
        );
        let body: serde_json::Value = serde_json::from_str(&poll_request(
            &["3d0c3cf797584bd193bd0fb1bd4e7d30".into()],
            &[(
                "4d3559ec67504aaba65d40b0363faad8".into(),
                SetError::Signature,
            )],
            Some(10),
        ))
        .unwrap();
        assert_eq!(body["ack"][0], "3d0c3cf797584bd193bd0fb1bd4e7d30");
        assert_eq!(
            body["setErrs"]["4d3559ec67504aaba65d40b0363faad8"]["err"],
            "invalid_key"
        );
        assert_eq!(body["maxEvents"], 10);
    }
}
