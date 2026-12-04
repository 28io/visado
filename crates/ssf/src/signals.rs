//! What the request path asks: is this token's subject revoked?

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use crate::store::{Key, Reason, RevocationStore};

/// Whether a stream has been delivering, for the staleness bound.
///
/// A stream is healthy at the time of its last successful poll (RFC 8936)
/// or verified SET, Verification events (SSF §8.1.4) included. A Stream
/// Updated event (SSF §8.1.5) with status `paused` or `disabled` makes it
/// unhealthy until one with `enabled`, or a Verification event, arrives.
#[derive(Debug)]
pub struct StreamHealth {
    last_healthy: AtomicU64,
    stopped: AtomicBool,
    /// `iat` of the SET that last changed `stopped`.
    stopped_at: Mutex<u64>,
    max_staleness: Option<u64>,
    subject_issuers: Vec<String>,
}

impl StreamHealth {
    /// The health of a stream that revokes tokens from `subject_issuers`
    /// and, with `max_staleness`, is stale when it has not been healthy for
    /// longer than that many seconds. It starts stale: it has not delivered
    /// yet.
    #[must_use]
    pub const fn new(subject_issuers: Vec<String>, max_staleness: Option<u64>) -> Self {
        Self {
            last_healthy: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
            stopped_at: Mutex::new(0),
            max_staleness,
            subject_issuers,
        }
    }

    /// Records that the stream delivered at `now`.
    pub fn mark(&self, now: u64) {
        self.last_healthy.fetch_max(now, Ordering::AcqRel);
    }

    /// Records that the Transmitter paused or disabled the stream (`true`),
    /// or enabled it again (`false`), in a SET issued at `iat`. A SET older
    /// than the one that last changed the state is ignored, so a replayed
    /// Verification or `enabled` cannot lift a later pause.
    pub fn set_stopped(&self, stopped: bool, iat: u64) {
        let mut at = self
            .stopped_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if iat >= *at {
            *at = iat;
            self.stopped.store(stopped, Ordering::Release);
        }
    }

    /// When the stream last delivered, or 0 if it never has.
    #[must_use]
    pub fn last_healthy(&self) -> u64 {
        self.last_healthy.load(Ordering::Acquire)
    }

    /// Whether the stream is stale at `now`: paused or disabled by the
    /// Transmitter, not yet delivered, or past its staleness bound. Without
    /// a bound, a stream that has delivered once and is not stopped is not
    /// stale.
    #[must_use]
    pub fn is_stale(&self, now: u64) -> bool {
        let last = self.last_healthy();
        self.stopped.load(Ordering::Acquire)
            || last == 0
            || self
                .max_staleness
                .is_some_and(|max| now.saturating_sub(last) > max)
    }

    /// The token issuers whose tokens this stream's events apply to.
    #[must_use]
    pub fn subject_issuers(&self) -> &[String] {
        &self.subject_issuers
    }

    /// Whether this stream's events apply to tokens from `issuer`.
    #[must_use]
    pub fn covers(&self, issuer: &str) -> bool {
        self.subject_issuers.iter().any(|i| i == issuer)
    }
}

/// The token whose subject is checked: from an access token, or the
/// principal of a delegation chain.
#[derive(Debug, Clone, Copy)]
pub struct TokenSubject<'a> {
    /// `iss`.
    pub issuer: &'a str,
    /// `sub`, as the issuer signed it.
    pub subject: &'a str,
    /// `sid`, when the token has one.
    pub session_id: Option<&'a str>,
    /// `email`, when the token has one.
    pub email: Option<&'a str>,
    /// `iat`. Without one, the token cannot be shown to postdate any
    /// revocation, so any revocation of its subject refuses it.
    pub issued_at: Option<u64>,
}

/// Why [`Signals::check`] refused a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Denial {
    /// The deny reason code: [`Reason::code`], `ssf.stream_stale` or
    /// `ssf.store_full`.
    pub code: &'static str,
    /// The revocation that matched, with its event time.
    pub revoked: Option<(Reason, u64)>,
}

impl Denial {
    /// A stream that covers the token's issuer is past its staleness bound.
    pub const STREAM_STALE: &'static str = "ssf.stream_stale";
    /// The store had to refuse a revocation whose horizon has not passed.
    pub const STORE_FULL: &'static str = "ssf.store_full";
}

/// The revocation store and the streams that fill it, as the request path
/// reads them.
#[derive(Debug)]
pub struct Signals {
    store: Arc<RevocationStore>,
    streams: Vec<Arc<StreamHealth>>,
}

impl Signals {
    /// The signals in `store`, received over `streams`.
    #[must_use]
    pub const fn new(store: Arc<RevocationStore>, streams: Vec<Arc<StreamHealth>>) -> Self {
        Self { store, streams }
    }

    /// The store.
    #[must_use]
    pub fn store(&self) -> &RevocationStore {
        &self.store
    }

    /// Refuses `token` at `now` when:
    ///
    /// - a stream whose events apply to its issuer is stale
    ///   (`ssf.stream_stale`);
    /// - the store had to refuse a revocation whose horizon has not passed
    ///   (`ssf.store_full`), since that one might have been for this token;
    /// - its subject, session or email was revoked by an event at or after
    ///   its `iat` ([`Reason::code`]).
    ///
    /// A token from an issuer no stream covers is not checked. Allocates
    /// nothing.
    ///
    /// # Errors
    ///
    /// The [`Denial`].
    pub fn check(&self, token: &TokenSubject<'_>, now: u64) -> Result<(), Denial> {
        let mut covered = false;
        for stream in &self.streams {
            if stream.covers(token.issuer) {
                covered = true;
                if stream.is_stale(now) {
                    return Err(Denial {
                        code: Denial::STREAM_STALE,
                        revoked: None,
                    });
                }
            }
        }
        if !covered {
            return Ok(());
        }
        if self.store.lost_until() > now {
            return Err(Denial {
                code: Denial::STORE_FULL,
                revoked: None,
            });
        }
        let issuer = token.issuer;
        let keys = [
            Some(Key::Subject {
                issuer,
                subject: token.subject,
            }),
            token
                .session_id
                .map(|session| Key::Session { issuer, session }),
            token.email.map(|email| Key::Email { issuer, email }),
        ];
        for key in keys.into_iter().flatten() {
            if let Some((time, reason)) = self.store.lookup(key, now)
                && token.issued_at.is_none_or(|iat| time >= iat)
            {
                return Err(Denial {
                    code: reason.code(),
                    revoked: Some((reason, time)),
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{Denial, Signals, StreamHealth, TokenSubject};
    use crate::store::{Key, Reason, RevocationStore};

    const IDP: &str = "https://idp.example";

    fn token(iat: Option<u64>) -> TokenSubject<'static> {
        TokenSubject {
            issuer: IDP,
            subject: "alice",
            session_id: Some("s-1"),
            email: Some("Alice@Example.com"),
            issued_at: iat,
        }
    }

    fn signals(max_staleness: Option<u64>) -> (Signals, Arc<StreamHealth>) {
        let store = Arc::new(RevocationStore::new(10, 3600));
        let health = Arc::new(StreamHealth::new(vec![IDP.into()], max_staleness));
        // Without a bound, start from a stream that has delivered.
        if max_staleness.is_none() {
            health.mark(1);
        }
        (Signals::new(store, vec![Arc::clone(&health)]), health)
    }

    #[test]
    fn a_token_issued_at_or_before_the_event_is_refused() {
        let (signals, _) = signals(None);
        signals
            .store()
            .insert(
                Key::Subject {
                    issuer: IDP,
                    subject: "alice",
                },
                100,
                Reason::AccountDisabled,
                110,
            )
            .unwrap();
        let refused = signals.check(&token(Some(100)), 110).unwrap_err();
        assert_eq!(refused.code, "ssf.account_disabled");
        assert_eq!(refused.revoked, Some((Reason::AccountDisabled, 100)));
        assert!(signals.check(&token(Some(99)), 110).is_err());
        // Issued after the event: not affected.
        signals.check(&token(Some(101)), 110).unwrap();
        // No iat: cannot be shown to postdate it.
        assert!(signals.check(&token(None), 110).is_err());
        // Another subject, or the same one from an issuer no stream covers.
        let mut bob = token(Some(50));
        bob.subject = "bob";
        bob.session_id = None;
        bob.email = None;
        signals.check(&bob, 110).unwrap();
        let mut other = token(Some(50));
        other.issuer = "https://other.example";
        signals.check(&other, 110).unwrap();
    }

    #[test]
    fn sessions_and_emails_match_too() {
        let (signals, _) = signals(None);
        signals
            .store()
            .insert(
                Key::Session {
                    issuer: IDP,
                    session: "s-1",
                },
                100,
                Reason::SessionRevoked,
                110,
            )
            .unwrap();
        assert_eq!(
            signals.check(&token(Some(90)), 110).unwrap_err().code,
            "ssf.session_revoked"
        );
        let mut other_session = token(Some(90));
        other_session.session_id = Some("s-2");
        signals.check(&other_session, 110).unwrap();
        signals
            .store()
            .insert(
                Key::Email {
                    issuer: IDP,
                    email: "alice@example.com",
                },
                100,
                Reason::CredentialChanged,
                110,
            )
            .unwrap();
        assert_eq!(
            signals.check(&other_session, 110).unwrap_err().code,
            "ssf.credential_changed"
        );
    }

    #[test]
    fn a_stale_stream_refuses_the_issuers_it_covers() {
        let (signals, health) = signals(Some(60));
        // Never delivered yet.
        assert_eq!(
            signals.check(&token(Some(1)), 1000).unwrap_err().code,
            Denial::STREAM_STALE
        );
        health.mark(990);
        signals.check(&token(Some(1)), 1000).unwrap();
        signals.check(&token(Some(1)), 1050).unwrap();
        assert!(signals.check(&token(Some(1)), 1051).is_err());
        health.mark(1051);
        health.set_stopped(true, 1051);
        assert!(signals.check(&token(Some(1)), 1052).is_err());
        health.set_stopped(false, 1052);
        signals.check(&token(Some(1)), 1052).unwrap();
        // Another issuer is not this stream's concern.
        let mut other = token(Some(1));
        other.issuer = "https://other.example";
        signals.check(&other, 5000).unwrap();
    }

    #[test]
    fn a_paused_stream_refuses_without_a_staleness_bound() {
        let fresh = Arc::new(StreamHealth::new(vec![IDP.into()], None));
        // Never delivered: stale even without a bound.
        assert!(fresh.is_stale(1000));
        fresh.mark(10);
        assert!(!fresh.is_stale(1000));
        let (signals, health) = signals(None);
        // No bound: once delivered, its age is not watched.
        signals.check(&token(Some(1)), 1000).unwrap();
        health.set_stopped(true, 500);
        assert_eq!(
            signals.check(&token(Some(1)), 1000).unwrap_err().code,
            Denial::STREAM_STALE
        );
        // A replayed older SET cannot lift the pause.
        health.set_stopped(false, 400);
        assert!(signals.check(&token(Some(1)), 1000).is_err());
        health.set_stopped(false, 600);
        signals.check(&token(Some(1)), 1000).unwrap();
    }

    #[test]
    fn a_lost_revocation_refuses_until_its_horizon() {
        let store = Arc::new(RevocationStore::new(1, 100));
        let health = Arc::new(StreamHealth::new(vec![IDP.into()], None));
        health.mark(1);
        let signals = Signals::new(Arc::clone(&store), vec![health]);
        let key = |s| Key::Subject {
            issuer: IDP,
            subject: s,
        };
        store
            .insert(key("x"), 10, Reason::SessionRevoked, 10)
            .unwrap();
        assert!(
            store
                .insert(key("y"), 20, Reason::SessionRevoked, 20)
                .is_err()
        );
        assert_eq!(
            signals.check(&token(Some(50)), 60).unwrap_err().code,
            Denial::STORE_FULL
        );
        signals.check(&token(Some(50)), 120).unwrap();
    }
}
