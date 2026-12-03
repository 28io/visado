//! The revocations received so far.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{PoisonError, RwLock};

use sha2::{Digest, Sha256};

/// What a revocation is about. The issuer is the issuer of the tokens it
/// applies to, so a revocation from one issuer's Transmitter never matches
/// another issuer's tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key<'a> {
    /// A subject: a token's `iss` and `sub`.
    Subject {
        /// The token issuer.
        issuer: &'a str,
        /// `sub` as the issuer signed it.
        subject: &'a str,
    },
    /// A session: a token's `iss` and `sid`.
    Session {
        /// The token issuer.
        issuer: &'a str,
        /// `sid`.
        session: &'a str,
    },
    /// An email address: a token's `iss` and `email`. ASCII letters are
    /// compared without case (RFC 9493 §3.2.2.1 leaves canonicalization to
    /// the Receiver; this is the only one applied).
    Email {
        /// The token issuer.
        issuer: &'a str,
        /// `email`.
        email: &'a str,
    },
}

/// Why a subject is revoked: the event that revoked it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Reason {
    /// CAEP `session-revoked`, or RISC `sessions-revoked`.
    SessionRevoked,
    /// CAEP `credential-change` with `change_type` `revoke`, `update` or
    /// `delete`.
    CredentialChanged,
    /// RISC `account-disabled` or `account-purged`.
    AccountDisabled,
}

impl Reason {
    /// The gate's deny reason code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::SessionRevoked => "ssf.session_revoked",
            Self::CredentialChanged => "ssf.credential_changed",
            Self::AccountDisabled => "ssf.account_disabled",
        }
    }

    /// How strongly the reason refuses: an account disabled outranks a
    /// changed credential, which outranks a revoked session, when two
    /// events for one key have the same time.
    const fn rank(self) -> u8 {
        match self {
            Self::SessionRevoked => 0,
            Self::CredentialChanged => 1,
            Self::AccountDisabled => 2,
        }
    }
}

/// The store had no room for a revocation, even after dropping the expired
/// ones. The revocation was not stored; [`RevocationStore::lost_until`] says
/// until when that leaves the store incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the revocation store is full")]
pub struct StoreFull;

#[derive(Debug, Clone, Copy)]
struct Entry {
    /// The time of the latest event for the key.
    time: u64,
    reason: Reason,
}

/// Revocations, keyed by [`Key`], each with the time of its event.
///
/// A token issued at or before that time is revoked. An entry is kept for
/// `horizon` seconds after its event: the longest lifetime of a token it
/// could apply to, so that once the horizon has passed every such token has
/// expired anyway.
///
/// Bounded: at most `capacity` entries. When an insert finds the store
/// full, the expired entries are dropped first; if it is still full the new
/// revocation is refused with [`StoreFull`], and
/// [`RevocationStore::lost_until`] moves to the end of that revocation's
/// horizon. A live entry is never evicted to make room, so a stored
/// revocation is never forgotten early; the caller is expected to treat a
/// store that lost a revocation as unusable until `lost_until`.
///
/// Keys are SHA-256 digests of the key's kind, issuer and value, so a lookup
/// hashes its key on the stack and allocates nothing. Lookups take a shared
/// lock; inserts, which follow a received SET, take the exclusive one.
#[derive(Debug)]
pub struct RevocationStore {
    entries: RwLock<HashMap<[u8; 32], Entry>>,
    /// The entry count, read without the lock so that an empty store costs
    /// a lookup one atomic load.
    len: AtomicUsize,
    capacity: usize,
    horizon: u64,
    lost_until: AtomicU64,
}

impl RevocationStore {
    /// A store of at most `capacity` entries, each kept `horizon` seconds
    /// after its event.
    #[must_use]
    pub fn new(capacity: usize, horizon: u64) -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
            len: AtomicUsize::new(0),
            capacity,
            horizon,
            lost_until: AtomicU64::new(0),
        }
    }

    /// The most entries the store holds.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// How long an entry is kept after its event, in seconds.
    #[must_use]
    pub const fn horizon(&self) -> u64 {
        self.horizon
    }

    /// The number of entries held, expired ones included until they are
    /// purged.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len.load(Ordering::Acquire)
    }

    /// Whether the store holds no entry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The end of the horizon of the latest revocation the store had to
    /// refuse, or 0 if it never refused one. Until then, some token that
    /// should be refused may not be.
    #[must_use]
    pub fn lost_until(&self) -> u64 {
        self.lost_until.load(Ordering::Acquire)
    }

    /// Records that `key` was revoked by an event at `time`. A later event
    /// for the same key replaces an earlier one; an earlier one changes
    /// nothing. Returns whether anything was stored: an event whose horizon
    /// has already passed at `now` is not.
    ///
    /// # Errors
    ///
    /// [`StoreFull`] when the store is full of live entries.
    pub fn insert(
        &self,
        key: Key<'_>,
        time: u64,
        reason: Reason,
        now: u64,
    ) -> Result<bool, StoreFull> {
        let expires = time.saturating_add(self.horizon);
        if expires <= now {
            return Ok(false);
        }
        let digest = digest(key);
        let mut entries = self.entries.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = entries.get_mut(&digest) {
            if time > entry.time || (time == entry.time && reason.rank() > entry.reason.rank()) {
                *entry = Entry { time, reason };
            }
            return Ok(true);
        }
        if entries.len() >= self.capacity {
            let horizon = self.horizon;
            entries.retain(|_, e| e.time.saturating_add(horizon) > now);
            self.len.store(entries.len(), Ordering::Release);
        }
        if entries.len() >= self.capacity {
            self.lost_until.fetch_max(expires, Ordering::AcqRel);
            return Err(StoreFull);
        }
        entries.insert(digest, Entry { time, reason });
        self.len.store(entries.len(), Ordering::Release);
        Ok(true)
    }

    /// The time and reason of the live revocation of `key`, if any.
    #[must_use]
    pub fn lookup(&self, key: Key<'_>, now: u64) -> Option<(u64, Reason)> {
        if self.is_empty() {
            return None;
        }
        let digest = digest(key);
        let entries = self.entries.read().unwrap_or_else(PoisonError::into_inner);
        entries
            .get(&digest)
            .filter(|e| e.time.saturating_add(self.horizon) > now)
            .map(|e| (e.time, e.reason))
    }

    /// Drops the entries whose horizon has passed at `now`.
    pub fn purge(&self, now: u64) {
        let mut entries = self.entries.write().unwrap_or_else(PoisonError::into_inner);
        let horizon = self.horizon;
        entries.retain(|_, e| e.time.saturating_add(horizon) > now);
        self.len.store(entries.len(), Ordering::Release);
    }
}

/// The digest a key is stored under: a kind tag, the issuer's length and
/// bytes, then the value, so no two keys share an encoding.
fn digest(key: Key<'_>) -> [u8; 32] {
    let (tag, issuer, value) = match key {
        Key::Subject { issuer, subject } => (b's', issuer, subject),
        Key::Session { issuer, session } => (b'i', issuer, session),
        Key::Email { issuer, email } => (b'e', issuer, email),
    };
    let mut hasher = Sha256::new();
    hasher.update([tag]);
    hasher.update((issuer.len() as u64).to_be_bytes());
    hasher.update(issuer.as_bytes());
    if tag == b'e' {
        // Lowercased through a stack buffer, so the lookup stays free of
        // allocation.
        let mut buffer = [0u8; 64];
        for chunk in value.as_bytes().chunks(buffer.len()) {
            let out = &mut buffer[..chunk.len()];
            out.copy_from_slice(chunk);
            out.make_ascii_lowercase();
            hasher.update(&*out);
        }
    } else {
        hasher.update(value.as_bytes());
    }
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::{Key, Reason, RevocationStore, StoreFull};

    const ALICE: Key<'static> = Key::Subject {
        issuer: "https://idp.example",
        subject: "alice",
    };

    #[test]
    fn keeps_the_latest_event_per_key() {
        let store = RevocationStore::new(10, 100);
        assert_eq!(
            store.insert(ALICE, 50, Reason::SessionRevoked, 60),
            Ok(true)
        );
        assert_eq!(
            store.insert(ALICE, 40, Reason::AccountDisabled, 60),
            Ok(true)
        );
        assert_eq!(store.lookup(ALICE, 60), Some((50, Reason::SessionRevoked)));
        assert_eq!(
            store.insert(ALICE, 50, Reason::AccountDisabled, 60),
            Ok(true)
        );
        assert_eq!(store.lookup(ALICE, 60), Some((50, Reason::AccountDisabled)));
        assert_eq!(
            store.insert(ALICE, 55, Reason::SessionRevoked, 60),
            Ok(true)
        );
        assert_eq!(store.lookup(ALICE, 60), Some((55, Reason::SessionRevoked)));
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn kinds_and_issuers_do_not_collide() {
        let store = RevocationStore::new(10, 100);
        store.insert(ALICE, 50, Reason::SessionRevoked, 60).unwrap();
        for other in [
            Key::Session {
                issuer: "https://idp.example",
                session: "alice",
            },
            Key::Email {
                issuer: "https://idp.example",
                email: "alice",
            },
            Key::Subject {
                issuer: "https://other.example",
                subject: "alice",
            },
            // Issuer and subject boundaries are length-prefixed.
            Key::Subject {
                issuer: "https://idp.examplea",
                subject: "lice",
            },
        ] {
            assert_eq!(store.lookup(other, 60), None, "{other:?}");
        }
    }

    #[test]
    fn email_ignores_ascii_case() {
        let store = RevocationStore::new(10, 100);
        let long = format!("{}@Example.COM", "A".repeat(100));
        store
            .insert(
                Key::Email {
                    issuer: "i",
                    email: &long,
                },
                50,
                Reason::CredentialChanged,
                60,
            )
            .unwrap();
        let lower = long.to_ascii_lowercase();
        assert!(
            store
                .lookup(
                    Key::Email {
                        issuer: "i",
                        email: &lower
                    },
                    60
                )
                .is_some()
        );
    }

    #[test]
    fn entries_expire_after_the_horizon() {
        let store = RevocationStore::new(10, 100);
        // Already past its horizon: nothing to store.
        assert_eq!(
            store.insert(ALICE, 10, Reason::SessionRevoked, 110),
            Ok(false)
        );
        assert!(store.is_empty());
        store.insert(ALICE, 50, Reason::SessionRevoked, 60).unwrap();
        assert!(store.lookup(ALICE, 149).is_some());
        assert_eq!(store.lookup(ALICE, 150), None);
        store.purge(150);
        assert!(store.is_empty());
    }

    #[test]
    fn a_full_store_drops_expired_entries_then_refuses() {
        let store = RevocationStore::new(2, 100);
        let key = |s| Key::Subject {
            issuer: "i",
            subject: s,
        };
        store
            .insert(key("a"), 10, Reason::SessionRevoked, 20)
            .unwrap();
        store
            .insert(key("b"), 50, Reason::SessionRevoked, 60)
            .unwrap();
        // "a" has expired at 115 and makes room.
        assert_eq!(
            store.insert(key("c"), 100, Reason::SessionRevoked, 115),
            Ok(true)
        );
        assert_eq!(store.lookup(key("a"), 115), None);
        assert_eq!(store.lost_until(), 0);
        // Both live: the new one is refused, and the live ones stay.
        assert_eq!(
            store.insert(key("d"), 110, Reason::AccountDisabled, 115),
            Err(StoreFull)
        );
        assert!(store.lookup(key("b"), 115).is_some());
        assert!(store.lookup(key("c"), 115).is_some());
        assert_eq!(store.lost_until(), 210);
        // An update to a held key still lands.
        assert_eq!(
            store.insert(key("b"), 112, Reason::AccountDisabled, 115),
            Ok(true)
        );
    }
}
