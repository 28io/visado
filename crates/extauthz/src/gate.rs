//! The decision pipeline, independent of the transport.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::{Map, Value, json};
use tracing::Instrument;
use visado_authzen::{Action, Entity, EvaluationRequest, Pdp};
use visado_chain::algebra::{Action as ChainAction, Algebras};
use visado_chain::invariants::{Checked, Engine};
use visado_chain::replay::{Recorded, ReplayCache};
use visado_chain::{ActorId, Hop, NormalizedChain, Principal, Profile};
use visado_chain_aat::{Invocation, MemoryReplayCache, Presentation, Verifier, jwk_thumbprint};
use visado_chain_act::{ActError, ActToken, Caller as ActCaller};
use visado_chain_asor::{Action as AsorAction, HttpRequest};
use visado_credentials::{
    AccessToken, AuthError, Authenticated, Authenticator, DPOP_ALGS, Method, Nonces, RequestView,
};
use visado_ssf::{Denial, Reason, Signals, TokenSubject};
use visado_txn_token::{
    KeySet, Replacement, Scope, TxnSigningKey, TxnTokenClaims, Validation, VerifiedTxnToken,
    mint_with, replace, verify,
};

use crate::audit::{AUDIT_VERSION, AuditChain, AuditRecord};
use crate::recent::{
    ChainSummary, Decision, PdpResult, RequestLog, RequestSummary, actor_parts, scrubbed,
};

/// The header carrying an AAT chain, root first, comma-separated.
pub const AAT_CHAIN_HEADER: &str = "aat-chain";
/// The header carrying the AAT proof of possession.
pub const AAT_POP_HEADER: &str = "aat-pop";
/// The header carrying an asor Delegation Chain, root first, comma-separated.
pub const ASOR_CHAIN_HEADER: &str = "agent-delegation-chain";
/// The header carrying a DPoP proof (RFC 9449): for a DPoP-bound access
/// token, or for the asor leaf key.
pub const DPOP_HEADER: &str = visado_credentials::DPOP_HEADER;
/// The response header carrying a server-provided DPoP nonce (RFC 9449
/// §8), lowercased.
pub const DPOP_NONCE_HEADER: &str = "dpop-nonce";

/// Headers always removed before the request goes upstream, in addition to the
/// authenticator's user token header. The upstream gets the Transaction Token
/// instead (MCP and the Txn-Token draft both forbid forwarding the inbound
/// access token).
pub const STRIPPED_HEADERS: [&str; 4] = [
    "authorization",
    "workload-identity-token",
    "signature-input",
    "signature",
];

/// Forwarding headers a client can set to tell the upstream a different
/// host, port, prefix or path from the one visado authorized. visado never
/// reads them; it removes them so the upstream cannot either.
/// `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Client-Cert` are
/// left to the proxy, which sets or sanitizes them itself (Envoy:
/// `use_remote_address`, `forward_client_cert_details`).
pub const FORWARDED_HEADERS: [&str; 7] = [
    "forwarded",
    "x-forwarded-host",
    "x-forwarded-port",
    "x-forwarded-prefix",
    "x-forwarded-uri",
    "x-original-url",
    "x-rewrite-url",
];

/// Settings for one trust domain.
#[derive(Debug)]
pub struct GateConfig {
    /// The trust domain: `aud` of minted Transaction Tokens.
    pub trust_domain: String,
    /// Key that signs Transaction Tokens: `Ed25519`, `ES256`, or an RSA key
    /// for `RS256`. A [`wimsey_jose::SigningKey`] converts with `into()`.
    pub signing_key: TxnSigningKey,
    /// `kid` for that key.
    pub kid: String,
    /// Lifetime of minted Transaction Tokens, in seconds.
    pub txn_lifetime: u64,
    /// Scope for a workload that calls on its own behalf, with no user token.
    pub default_scope: Scope,
    /// Workloads (by WIT `sub`) allowed to forward a Transaction Token from an
    /// earlier hop. Anyone else's inbound `Txn-Token` is rejected.
    pub internal_callers: BTreeSet<String>,
    /// Authorities (host and optional port) this gate protects. Requests for
    /// any other authority are denied. Empty means any authority.
    pub allowed_authorities: BTreeSet<String>,
    /// AAT delegation-chain verification. `None` rejects requests that carry
    /// an `AAT-Chain` header.
    pub aat: Option<Verifier>,
    /// asor delegation-chain verification. `None` rejects requests that
    /// carry an `Agent-Delegation-Chain` header. When the authenticator
    /// requires DPoP nonces, the gate gives the verifier the same ones, so
    /// the leaf proof needs a nonce too; a verifier with its own nonces
    /// keeps them otherwise.
    pub asor: Option<visado_chain_asor::Verifier>,
    /// RFC 8693 `act` chains in the caller's access token. `None` rejects
    /// requests whose access token carries an `act` claim.
    pub act: Option<visado_chain_act::Verifier>,
    /// Deny requests that carry no delegation chain of any format.
    pub require_chain: bool,
}

/// The parts of the request the gate looks at.
#[derive(Debug, Clone)]
pub struct CheckInput {
    /// HTTP method.
    pub method: String,
    /// `http` or `https`.
    pub scheme: String,
    /// Host and optional port.
    pub authority: String,
    /// Path and query.
    pub path: String,
    /// Headers, names lowercased.
    pub headers: Vec<(String, String)>,
    /// The request body exactly as received, when the proxy sends it
    /// (`with_request_body` in Envoy).
    pub body: Option<Vec<u8>>,
    /// The peer certificate from the proxy's own TLS termination, URL-encoded
    /// PEM as in Envoy's `source.certificate`.
    pub peer_certificate: Option<String>,
}

/// What to do with the request.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// Forward it, with these headers set and removed.
    Allow {
        /// `txn` of the Transaction Token now on the request.
        txn: String,
        /// Headers to set, overwriting any existing value.
        set: Vec<(String, String)>,
        /// Headers to remove.
        remove: Vec<String>,
        /// Headers to add to the response the client gets: a fresh
        /// `DPoP-Nonce` after a request with a DPoP proof, when nonces are
        /// required (RFC 9449 §8.2).
        response_headers: Vec<(String, String)>,
    },
    /// Reject it.
    Deny {
        /// HTTP status: 401 for authentication failures, 403 otherwise.
        status: u16,
        /// Stable reason code.
        code: String,
        /// `WWW-Authenticate` value for a 401.
        challenge: Option<String>,
        /// Other response headers: on a 401 when DPoP nonces are required,
        /// a fresh `DPoP-Nonce` and `Cache-Control: no-store` (RFC 9449 §8,
        /// §8.2, §9).
        headers: Vec<(String, String)>,
    },
}

/// The decision pipeline: authenticate, authorize, mint.
#[derive(Debug)]
pub struct Gate<P> {
    config: GateConfig,
    authenticator: Authenticator,
    pdp: P,
    txn_keys: KeySet,
    stripped: Vec<String>,
    /// AAT PoP `jti` values, per leaf holder key.
    aat_replay: MemoryReplayCache,
    /// asor leaf DPoP proof `jti` values, per leaf key.
    asor_replay: MemoryReplayCache,
    /// The nonces handed out: the authenticator's, or else the asor
    /// verifier's.
    nonces: Option<Nonces>,
    log: Option<Arc<RequestLog>>,
    /// Revocations received over Shared Signals streams.
    signals: Option<Arc<Signals>>,
    /// Runs on every chain after its format's checks.
    engine: Engine,
    audit: AuditChain,
}

/// The tool and its arguments a chain is asked to authorize.
type Invoked = (String, String);

impl<P: Pdp> Gate<P> {
    /// A gate. Inbound Transaction Tokens are verified with the gate's own key.
    pub fn new(mut config: GateConfig, authenticator: Authenticator, pdp: P) -> Self {
        // One set of nonces for both proofs. Never drop the verifier's own:
        // a leaf proof must not lose its nonce check because the
        // authenticator has none.
        if let Some(nonces) = authenticator.dpop_nonces() {
            config.asor = config
                .asor
                .map(|asor| asor.with_dpop_nonces(Some(nonces.clone())));
        }
        let nonces = authenticator
            .dpop_nonces()
            .or_else(|| config.asor.as_ref().and_then(|a| a.dpop_nonces()))
            .cloned();
        let txn_keys: KeySet = config.signing_key.key_set(&config.kid);
        let mut stripped: Vec<String> = STRIPPED_HEADERS.iter().map(|h| (*h).to_owned()).collect();
        stripped.extend(
            [
                AAT_CHAIN_HEADER,
                AAT_POP_HEADER,
                ASOR_CHAIN_HEADER,
                DPOP_HEADER,
            ]
            .map(str::to_owned),
        );
        stripped.extend(FORWARDED_HEADERS.map(str::to_owned));
        stripped.push(authenticator.user_token_header().to_owned());
        let engine = Engine::new(chain_algebras(&config));
        let replay_limits = authenticator.replay_limits();
        Self {
            config,
            authenticator,
            pdp,
            txn_keys,
            stripped,
            aat_replay: replay_cache(replay_limits),
            asor_replay: replay_cache(replay_limits),
            nonces,
            log: None,
            signals: None,
            engine,
            audit: AuditChain::default(),
        }
    }

    /// Bounds the replay caches of chain proofs (AAT PoP and asor leaf proof
    /// `jti` values, one cache each): at most `capacity` live entries, at
    /// most `key_quota` of them for one holder key. By default the
    /// authenticator's limits ([`Authenticator::replay_limits`]).
    #[must_use]
    pub fn with_replay_limits(mut self, capacity: usize, key_quota: usize) -> Self {
        self.aat_replay = replay_cache((capacity, key_quota));
        self.asor_replay = replay_cache((capacity, key_quota));
        self
    }

    /// Records a summary of every decision in `log`, for the chain view.
    /// The summaries hold identifiers and outcomes, never tokens.
    #[must_use]
    pub fn with_request_log(mut self, log: Arc<RequestLog>) -> Self {
        self.log = Some(log);
        self
    }

    /// Refuses requests whose user token or chain principal was revoked by
    /// an event received over a Shared Signals stream (OpenID SSF 1.0, CAEP
    /// 1.0, RISC 1.0), or whose issuer's stream has gone stale. See
    /// [`Gate::check`]: the check runs once the caller, its chain and any
    /// forwarded Transaction Token are verified, before the PDP is asked.
    /// The `sub` of a forwarded Transaction Token is not looked up: it names
    /// the subject within the trust domain, not the issuer a Transmitter
    /// names, so the hop that minted it checked the user token instead, and
    /// a revocation after that reaches the transaction within `txn_lifetime`.
    #[must_use]
    pub fn with_signals(mut self, signals: Arc<Signals>) -> Self {
        self.signals = Some(signals);
        self
    }

    /// Records a request the transport refused before the gate could decide
    /// on it (no HTTP attributes, a header that is not text, no clock): one
    /// audit record and one request log entry, like any other denial, with
    /// what `input` holds of the request and the rest empty. `now` is 0
    /// when the clock could not be read.
    pub(crate) fn record_refusal(
        &self,
        input: &CheckInput,
        now: u64,
        id: &str,
        status: u16,
        code: &'static str,
    ) {
        let result = Err(Denied::new(status, code, &Trail::default()));
        if let Some(log) = &self.log {
            log.record(summary(input, now, id, &result));
        }
        self.audit.append(audit_record(input, now, id, &result));
    }

    /// The `seq` the next audit record gets.
    #[cfg(test)]
    pub(crate) fn next_audit_seq(&self) -> u64 {
        self.audit.next_seq()
    }

    /// Decides on `input` at `now`. `txn` is the identifier used if a new
    /// Transaction Token is minted.
    pub async fn check(&self, input: &CheckInput, now: u64, txn: &str) -> Outcome {
        let resource = crate::audit::scrub_tokens(&resource_id(input));
        let span = tracing::info_span!(
            "visado.authorize",
            otel.name = %format!("visado.authorize {resource}"),
            otel.kind = "server",
            http.request.method = %input.method,
            url.full = %resource,
            visado.txn = tracing::field::Empty,
            visado.agent = tracing::field::Empty,
            visado.principal = tracing::field::Empty,
            visado.decision = tracing::field::Empty,
            visado.reason = tracing::field::Empty,
        );
        let result = self.decide(input, now, txn).instrument(span.clone()).await;
        let (trail, decision, reason) = match &result {
            Ok(allowed) => (&allowed.trail, "allow", "ok"),
            Err(denied) => (&*denied.trail, "deny", denied.code),
        };
        span.record("visado.txn", trail.txn.as_str());
        span.record("visado.agent", trail.agent.as_str());
        span.record("visado.principal", trail.principal.as_str());
        span.record("visado.decision", decision);
        span.record("visado.reason", reason);
        if let Some(log) = &self.log {
            log.record(summary(input, now, txn, &result));
        }
        let nonces = self.nonces.as_ref();
        let fresh_nonce = || {
            let now = i64::try_from(now).unwrap_or(i64::MAX);
            nonces.map(|n| (DPOP_NONCE_HEADER.to_owned(), n.issue(now)))
        };
        self.audit.append(audit_record(input, now, txn, &result));
        match result {
            Ok(allowed) => {
                let response_headers = if allowed.dpop_proof {
                    fresh_nonce().into_iter().collect()
                } else {
                    Vec::new()
                };
                Outcome::Allow {
                    txn: allowed.trail.txn,
                    set: vec![("txn-token".into(), allowed.token)],
                    remove: self.stripped.clone(),
                    response_headers,
                }
            }
            Err(denied) => {
                // Every 401 hands out a nonce, so a client learns it at the
                // first challenge whatever went wrong.
                let headers = match fresh_nonce() {
                    Some(nonce) if denied.status == 401 => {
                        vec![nonce, ("cache-control".into(), "no-store".into())]
                    }
                    _ => Vec::new(),
                };
                Outcome::Deny {
                    status: denied.status,
                    code: denied.code.to_owned(),
                    challenge: denied.challenge.map(Challenge::render),
                    headers,
                }
            }
        }
    }

    async fn decide(&self, input: &CheckInput, now: u64, txn: &str) -> Result<Allowed, Denied> {
        let mut trail = Trail::default();
        self.check_target(input)?;
        let caller = self.authenticate(input, now)?;
        trail.agent.clone_from(&caller.caller);
        trail.method = Some(caller.method);
        let chain = match self.verify_chain(input, &caller, now, &trail)? {
            Some((chain, checked)) => {
                trail.depth_semantics = Some(checked.depth_semantics.as_str());
                Some(chain)
            }
            None => None,
        };
        if let Some(chain) = &chain {
            trail.set_chain(chain);
        }

        let inbound = input
            .headers
            .iter()
            .find(|(n, _)| n == "txn-token")
            .map(|(_, v)| v.as_str());
        let forwarded = match inbound {
            Some(token) => Some(self.accept_forwarded(&caller, token, now, &trail)?),
            None => None,
        };
        // A chain that names its principal must be about the forwarded
        // transaction's subject; otherwise the replaced token would record
        // one user's delegation inside another user's transaction.
        if let (Some(claims), Some(chain)) = (&forwarded, &chain)
            && let Principal::Subject { subject, .. } = &chain.principal
            && subject != &claims.sub
        {
            let mut denied = Denied::new(403, "chain.principal_mismatch", &trail);
            denied.detail = Some(
                format!(
                    "chain principal {subject:?} is not the transaction subject {:?}",
                    claims.sub
                )
                .into_boxed_str(),
            );
            return Err(denied);
        }
        let (principal, scope) = match &forwarded {
            Some(claims) => (claims.sub.clone(), claims.scope.clone()),
            None => self.principal_and_scope(&caller, &trail)?,
        };
        trail.principal.clone_from(&principal);
        trail.txn = forwarded
            .as_ref()
            .map_or_else(|| txn.to_owned(), |c| c.txn.clone());
        if let Some(signals) = &self.signals {
            check_signals(signals, &caller, chain.as_ref(), now, &trail)?;
        }

        let mut request = evaluation_request(input, &caller, &principal, &scope, &trail.txn);
        if let Some(chain) = &chain {
            request = request.with_context("chain", chain_context(chain, &caller, Reader::Pdp));
        }
        match self.pdp.evaluate(&request, &trail.txn).await {
            Ok(decision) if decision.allowed => trail.pdp = Some(PdpResult::Allow),
            Ok(_) => {
                trail.pdp = Some(PdpResult::Deny);
                return Err(Denied::new(403, "pdp.deny", &trail));
            }
            Err(e) => {
                trail.pdp = Some(PdpResult::Error(e.code().to_owned()));
                return Err(Denied::new(403, e.code(), &trail));
            }
        }

        let token = if let (Some(claims), Some(token)) = (forwarded, inbound) {
            match &chain {
                // A chain verified at this hop is recorded in the token. The
                // forwarded token is replaced, never widened: tctx only gains
                // a member named after this caller, scope and identity stay,
                // and the lifetime does not grow.
                Some(chain) => self.replace_with_chain(claims, chain, &caller, now, &trail)?,
                None => token.to_owned(),
            }
        } else {
            let claims = TxnTokenClaims {
                iss: None,
                iat: now,
                aud: self.config.trust_domain.clone(),
                exp: now + self.config.txn_lifetime,
                txn: trail.txn.clone(),
                sub: principal,
                scope,
                req_wl: requesting_workload(&caller),
                tctx: Some(tctx(&caller, chain.as_ref())),
                rctx: Some(rctx(input)),
            };
            mint_with(&claims, Some(&self.config.kid), &self.config.signing_key)
                .map_err(|e| Denied::new(403, e.code(), &trail))?
        };
        // A proof checked against nonces gets the next one.
        let dpop_proof = (caller.method == Method::OAuthDpop
            && self.authenticator.dpop_nonces().is_some())
            || (chain.as_ref().is_some_and(|c| c.profile == Profile::Asor03)
                && self
                    .config
                    .asor
                    .as_ref()
                    .is_some_and(|a| a.dpop_nonces().is_some()));
        Ok(Allowed {
            token,
            trail,
            dpop_proof,
        })
    }

    /// Verifies the delegation chain if the request carries one (see
    /// docs/bindings.md): an AAT chain, an asor chain, or an RFC 8693 `act`
    /// claim in the caller's access token, never more than one. Only a key
    /// holding caller may present an AAT or asor chain, and the chain's
    /// holder must be the workload that proved possession of that key. An
    /// `act` chain's current actor must be the caller.
    ///
    /// Every chain then goes through the invariant engine, which must agree
    /// with the format's own checks: for AAT and asor with the invoked tool
    /// as the action, for `act` with none (its actors hold no authority).
    fn verify_chain(
        &self,
        input: &CheckInput,
        caller: &Authenticated,
        now: u64,
        trail: &Trail,
    ) -> Result<Option<(NormalizedChain, Checked)>, Denied> {
        let aat = header(input, AAT_CHAIN_HEADER);
        let asor = header(input, ASOR_CHAIN_HEADER);
        let act = caller.user.as_ref().filter(|user| user.act.is_some());
        // The verifiers record no proof `jti`: the gate records it only once
        // the chain is known to be the caller's, so a stolen chain and proof
        // presented by someone else cannot use up the holder's `jti`.
        let (chain, invoked, proof) = match (aat, asor, act) {
            (None, None, None) => {
                if self.config.require_chain {
                    return Err(Denied::new(403, "chain.required", trail));
                }
                return Ok(None);
            }
            (None, None, Some(user)) => (self.verify_act(caller, user, trail)?, None, None),
            (Some(chain), None, None) => {
                let (chain, invoked, proof) = self.verify_aat(input, caller, chain, now, trail)?;
                (chain, Some(invoked), Some(proof))
            }
            (None, Some(chain), None) => {
                let (chain, invoked, proof) = self.verify_asor(input, caller, chain, now, trail)?;
                (chain, Some(invoked), Some(proof))
            }
            _ => return Err(Denied::new(400, "chain.ambiguous", trail)),
        };
        let holder = match &proof {
            Some(_) => Some(bound_to_caller(&chain, caller, trail)?),
            None => None,
        };
        let action = invoked.as_ref().map(|(tool, args)| ChainAction {
            name: tool,
            params_json: args,
        });
        let checked = self.engine.check(&chain, action.as_ref()).map_err(|e| {
            let mut denied = Denied::new(403, e.invariant.code(), trail);
            denied.detail = Some(format!("invariant engine: {e}").into_boxed_str());
            denied
        })?;
        if let (Some(proof), Some(holder)) = (proof, holder) {
            let now = i64::try_from(now).map_err(|_| Denied::new(500, "internal.clock", trail))?;
            proof.record(&holder, now, trail)?;
        }
        Ok(Some((chain, checked)))
    }

    fn verify_aat(
        &self,
        input: &CheckInput,
        caller: &Authenticated,
        chain_header: &str,
        now: u64,
        trail: &Trail,
    ) -> Result<(NormalizedChain, Invoked, ChainProof<'_>), Denied> {
        let Some(verifier) = &self.config.aat else {
            return Err(Denied::new(403, "chain.unsupported", trail));
        };
        // The chain must belong to the caller: the leaf holder must be the key
        // the caller proved possession of (the WIT key, or the certificate key
        // over mTLS). A bearer caller has no such key and cannot present one.
        if caller.proof_key.is_none() {
            return Err(Denied::new(403, "chain.unbound_caller", trail));
        }
        let pop = header(input, AAT_POP_HEADER)
            .ok_or_else(|| Denied::new(401, "chain.missing_pop", trail))?;
        let chain = split_chain(chain_header);
        let (tool, args) = invoked(input, trail)?;
        let now = i64::try_from(now).map_err(|_| Denied::new(500, "internal.clock", trail))?;
        verifier
            .verify(
                &Presentation { chain: &chain, pop },
                &Invocation {
                    tool: &tool,
                    args_json: &args,
                },
                now,
                None,
            )
            .map(|authorized| {
                let proof = ChainProof {
                    cache: &self.aat_replay,
                    jti: authorized.pop_jti,
                    until: authorized.pop_until,
                    replayed: "aat.pop_replayed",
                };
                (authorized.chain, (tool, args), proof)
            })
            .map_err(|e| Denied::new(403, e.code(), trail))
    }

    /// An asor chain: the tool is the action's scope and its arguments the
    /// action's parameters; the DPoP proof binds the leaf key to this
    /// request.
    fn verify_asor(
        &self,
        input: &CheckInput,
        caller: &Authenticated,
        chain_header: &str,
        now: u64,
        trail: &Trail,
    ) -> Result<(NormalizedChain, Invoked, ChainProof<'_>), Denied> {
        let Some(verifier) = &self.config.asor else {
            return Err(Denied::new(403, "chain.unsupported", trail));
        };
        if caller.proof_key.is_none() {
            return Err(Denied::new(403, "chain.unbound_caller", trail));
        }
        // The one DPoP header already proves the caller's access token, so
        // it cannot also prove the leaf key.
        if caller.method == Method::OAuthDpop {
            return Err(Denied::new(400, "chain.proof_conflict", trail));
        }
        let proof = header(input, DPOP_HEADER)
            .ok_or_else(|| Denied::new(401, "chain.missing_pop", trail))?;
        let chain = split_chain(chain_header);
        let (tool, args) = invoked(input, trail)?;
        let uri = format!("{}://{}{}", input.scheme, input.authority, input.path);
        let now = i64::try_from(now).map_err(|_| Denied::new(500, "internal.clock", trail))?;
        verifier
            .verify(
                &visado_chain_asor::Presentation {
                    chain: &chain,
                    dpop: proof,
                },
                &HttpRequest {
                    method: &input.method,
                    uri: &uri,
                },
                &AsorAction {
                    scope: &tool,
                    params_json: &args,
                    totals: None,
                },
                now,
                None,
            )
            .map(|authorized| {
                let proof = ChainProof {
                    cache: &self.asor_replay,
                    jti: authorized.proof_jti,
                    until: authorized.proof_until,
                    replayed: "asor.holder_binding_failed",
                };
                (authorized.chain, (tool, args), proof)
            })
            .map_err(|e| match e.dpop_nonce() {
                // The leaf proof is fine but for its nonce: ask for a retry
                // with the fresh one the 401 carries (RFC 9449 §9).
                Some(nonce) => {
                    let mut denied = Denied::new(401, nonce.code(), trail);
                    denied.challenge =
                        Some(Challenge::DpopFor(DpopError::UseNonce, ProofOf::AsorLeaf));
                    denied.detail = Some(e.to_string().into_boxed_str());
                    denied
                }
                None => Denied::new(403, e.code(), trail),
            })
    }

    /// An RFC 8693 `act` chain from the caller's access token, which
    /// `visado-credentials` already verified. Only a caller that proved
    /// possession of a key may present one, and the current actor must be
    /// that caller; prior actors are recorded but not checked against
    /// anything.
    fn verify_act(
        &self,
        caller: &Authenticated,
        user: &AccessToken,
        trail: &Trail,
    ) -> Result<NormalizedChain, Denied> {
        let Some(verifier) = &self.config.act else {
            return Err(Denied::new(403, "chain.unsupported", trail));
        };
        // As for AAT and asor, the chain must belong to a caller that proved
        // possession of a key for this request; a bearer token alone does
        // not show who presents it.
        if caller.proof_key.is_none() {
            return Err(Denied::new(403, "chain.unbound_caller", trail));
        }
        let Some(act) = user.act.as_ref() else {
            return Err(Denied::new(500, "internal.act", trail));
        };
        let token = ActToken {
            issuer: &user.issuer,
            subject: &user.subject,
            id: user.id.as_deref(),
            key_thumbprint: &user.key_thumbprint,
            issued_at: user.issued_at,
            expires_at: user.expires_at,
            act,
        };
        let presenter = ActCaller {
            id: &caller.caller,
            proved_key: caller.proof_key.is_some(),
        };
        verifier.verify(&token, &presenter).map_err(|e| {
            let mut denied = Denied::new(403, e.as_str(), trail);
            // Identifiers only, never the token.
            denied.detail = Some(match (e, act.get("sub").and_then(Value::as_str)) {
                (ActError::ActorMismatch, Some(actor)) => format!(
                    "current actor {actor:?} is bound to {:?}, not to the caller {:?}",
                    verifier.bound_caller(actor),
                    caller.caller
                )
                .into_boxed_str(),
                _ => e.to_string().into_boxed_str(),
            });
            denied
        })
    }

    fn replace_with_chain(
        &self,
        claims: TxnTokenClaims,
        chain: &NormalizedChain,
        caller: &Authenticated,
        now: u64,
        trail: &Trail,
    ) -> Result<String, Denied> {
        let max_exp = claims.exp;
        let previous = VerifiedTxnToken {
            claims,
            kid: Some(self.config.kid.clone()),
        };
        let mut additions = Map::new();
        additions.insert(
            format!("chain:{}", caller.caller),
            chain_context(chain, caller, Reader::TxnToken),
        );
        let next = replace(
            &previous,
            Replacement {
                tctx_additions: additions,
                req_wl: Some(requesting_workload(caller)),
                ..Replacement::default()
            },
            now,
            self.config.txn_lifetime,
            Some(max_exp),
        )
        .map_err(|e| Denied::new(403, e.code(), trail))?;
        mint_with(&next, Some(&self.config.kid), &self.config.signing_key)
            .map_err(|e| Denied::new(403, e.code(), trail))
    }

    fn check_target(&self, input: &CheckInput) -> Result<(), Denied> {
        let none = Trail::default();
        if input.scheme.is_empty() {
            return Err(Denied::new(400, "request.no_scheme", &none));
        }
        if !self.config.allowed_authorities.is_empty()
            && !self.config.allowed_authorities.contains(&input.authority)
        {
            return Err(Denied::new(403, "request.unknown_authority", &none));
        }
        if !is_normalized(&input.path) {
            return Err(Denied::new(400, "request.unnormalized_path", &none));
        }
        Ok(())
    }

    fn authenticate(&self, input: &CheckInput, now: u64) -> Result<Authenticated, Denied> {
        let view = RequestView {
            method: &input.method,
            scheme: &input.scheme,
            authority: &input.authority,
            path: &input.path,
            headers: &input.headers,
            body: input.body.as_deref(),
            peer_certificate: input.peer_certificate.as_deref(),
        };
        self.authenticator.authenticate(&view, now).map_err(|e| {
            let wimse = input
                .headers
                .iter()
                .any(|(n, _)| n == "workload-identity-token");
            let dpop = !wimse
                && header(input, "authorization").is_some_and(|a| {
                    a.trim_start()
                        .split_once(' ')
                        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("dpop"))
                });
            let (status, challenge) = match e {
                AuthError::ReplayCacheFull => (503, None),
                // This caller alone has too many live proofs; others are
                // still served.
                AuthError::ReplayQuota => (429, None),
                // draft-ietf-wimse-http-signature: a failed signed request is
                // a 400 that does not say which check failed.
                AuthError::HttpSig(_) => (400, None),
                // No scheme the client could answer: the certificate came
                // from the TLS handshake.
                AuthError::Certificate(_) | AuthError::CertificateUntrustedDomain => (401, None),
                // RFC 9449 §7.1.
                AuthError::DpopProof(_) | AuthError::DpopReplay => {
                    (401, Some(Challenge::Dpop(DpopError::InvalidProof)))
                }
                AuthError::DpopBinding(_) | AuthError::DpopBound => {
                    (401, Some(Challenge::Dpop(DpopError::InvalidToken)))
                }
                AuthError::DpopNonce(_) => (401, Some(Challenge::Dpop(DpopError::UseNonce))),
                _ if wimse => (401, Some(Challenge::Wpt)),
                AuthError::MissingCredentials => (401, Some(Challenge::Bearer)),
                _ if dpop => (401, Some(Challenge::Dpop(DpopError::InvalidToken))),
                _ => (401, Some(Challenge::Bearer)),
            };
            let mut denied = Denied::new(status, e.code(), &Trail::default());
            denied.challenge = challenge;
            denied.detail = Some(e.to_string().into_boxed_str());
            denied
        })
    }

    /// An inbound Transaction Token is accepted only from a configured internal
    /// workload that proved possession of a key for this request, and only if
    /// it verifies against this gate's key and domain. With a WPT the token is
    /// bound through `tth`; with an HTTP signature it is a covered component;
    /// with mTLS it arrived on the connection the certificate authenticated.
    /// Bearer callers (an access token or a JWT-SVID) and OAuth clients
    /// (DPoP-bound tokens) cannot forward one.
    fn accept_forwarded(
        &self,
        caller: &Authenticated,
        token: &str,
        now: u64,
        trail: &Trail,
    ) -> Result<TxnTokenClaims, Denied> {
        if !matches!(
            caller.method,
            Method::WitWpt | Method::WitHttpSig | Method::Mtls
        ) || !self.config.internal_callers.contains(&caller.caller)
        {
            return Err(Denied::new(403, "txn.untrusted_hop", trail));
        }
        let validation = Validation::new(&self.config.trust_domain, now);
        verify(token, &self.txn_keys, &validation)
            .map(|verified| verified.claims)
            .map_err(|e| Denied::new(403, e.code(), trail))
    }

    /// Who the transaction is for, and with what scope. A user token without a
    /// scope grants nothing; the default scope is only for a workload calling
    /// on its own behalf.
    fn principal_and_scope(
        &self,
        caller: &Authenticated,
        trail: &Trail,
    ) -> Result<(String, Scope), Denied> {
        match &caller.user {
            Some(user) => match user.scope.as_deref().map(Scope::parse) {
                Some(scope) if !scope.is_empty() => Ok((user.subject.clone(), scope)),
                _ => Err(Denied::new(403, "token.no_scope", trail)),
            },
            None => Ok((caller.caller.clone(), self.config.default_scope.clone())),
        }
    }
}

/// Checks the user token and every hop's principal against the received
/// revocations. A user token is matched by its `iss` and `sub` as signed,
/// its `sid` and its `email`, against its `iat`; a hop's principal by the
/// issuer and subject that hop names, against that hop's `iat`, so a
/// revocation after any hop was issued refuses the chain. Actors and
/// delegators are workload identities, which no Transmitter names, and are
/// not looked up.
///
/// A revoked session or changed credential is a 401: signing in again
/// gives a token issued after the event. A disabled account is a 403. A
/// stale stream, or a store that had to drop a revocation, is a 503.
fn check_signals(
    signals: &Signals,
    caller: &Authenticated,
    chain: Option<&NormalizedChain>,
    now: u64,
    trail: &Trail,
) -> Result<(), Denied> {
    let user = caller.user.as_ref().map(|user| TokenSubject {
        issuer: &user.issuer,
        subject: &user.raw_subject,
        session_id: user.session_id.as_deref(),
        email: user.email.as_deref(),
        issued_at: user.issued_at,
    });
    let hop_principals =
        chain
            .into_iter()
            .flat_map(|chain| &chain.hops)
            .filter_map(|hop| match &hop.principal {
                // The user token itself, already checked above by its raw
                // `sub`: an RFC 8693 `act` chain names it with the
                // configured subject prefix, which no revocation carries.
                Principal::Subject { issuer, subject }
                    if caller
                        .user
                        .as_ref()
                        .is_some_and(|u| &u.issuer == issuer && &u.subject == subject) =>
                {
                    None
                }
                Principal::Subject { issuer, subject } => Some(TokenSubject {
                    issuer,
                    subject,
                    session_id: None,
                    email: None,
                    issued_at: u64::try_from(hop.validity.issued_at).ok(),
                }),
                _ => None,
            });
    for subject in user.into_iter().chain(hop_principals) {
        signals.check(&subject, now).map_err(|denial| {
            let status = match denial.revoked {
                None => 503,
                Some((Reason::AccountDisabled, _)) => 403,
                Some(_) => 401,
            };
            let mut denied = Denied::new(status, denial.code, trail);
            denied.detail = Some(signal_detail(&denial, subject.issued_at).into_boxed_str());
            if status == 401 {
                denied.challenge = Some(match caller.method {
                    Method::OAuthDpop => Challenge::Dpop(DpopError::InvalidToken),
                    Method::WitWpt => Challenge::Wpt,
                    _ => Challenge::Bearer,
                });
            }
            denied
        })?;
    }
    Ok(())
}

/// Why a signal refused the request, for the audit record: the event time
/// and the token's `iat`, no identifier.
fn signal_detail(denial: &Denial, issued_at: Option<u64>) -> String {
    let issued = issued_at.map_or_else(|| "no iat".to_owned(), |iat| format!("iat {iat}"));
    match denial.revoked {
        Some((_, time)) => format!("revoked by a Shared Signals event at {time}; token {issued}"),
        None if denial.code == Denial::STORE_FULL => {
            "the revocation store dropped a revocation that may apply".to_owned()
        }
        None => "the Shared Signals stream for the token issuer is stale".to_owned(),
    }
}

/// The authority algebras for the chain formats `config` accepts, with the
/// limits of their verifiers. A format that is not configured has no
/// algebra, so the engine denies its authorities too.
fn chain_algebras(config: &GateConfig) -> Algebras {
    let mut algebras = Algebras::new();
    if let Some(aat) = &config.aat {
        algebras = algebras.with(Arc::new(aat.algebra()));
    }
    if let Some(asor) = &config.asor {
        algebras = algebras.with(Arc::new(asor.algebra()));
    }
    if config.act.is_some() {
        algebras = algebras.with(Arc::new(visado_chain_act::Algebra));
    }
    algebras
}

/// A chain-proof replay cache with the given capacity and per-key quota.
fn replay_cache((capacity, key_quota): (usize, usize)) -> MemoryReplayCache {
    MemoryReplayCache::new(capacity).with_owner_quota(key_quota)
}

/// A chain proof whose `jti` is still to be recorded.
struct ChainProof<'a> {
    cache: &'a MemoryReplayCache,
    jti: String,
    /// The last second the proof is accepted in.
    until: i64,
    /// The code for a replayed proof, as the format's verifier names it.
    replayed: &'static str,
}

impl ChainProof<'_> {
    /// Records the `jti` for `holder`, the thumbprint of the key the caller
    /// proved and the chain's leaf holds.
    fn record(self, holder: &str, now: i64, trail: &Trail) -> Result<(), Denied> {
        let refused = |status, code: &'static str, detail: &str| {
            let mut denied = Denied::new(status, code, trail);
            denied.detail = Some(detail.into());
            Err(denied)
        };
        match self
            .cache
            .check_and_record(holder, &self.jti, self.until, now)
        {
            Recorded::Fresh => Ok(()),
            Recorded::Replayed | Recorded::Stale => {
                refused(403, self.replayed, "chain proof jti already accepted")
            }
            Recorded::OverQuota => refused(
                429,
                "chain.replay_quota",
                "too many live chain proofs from this holder key",
            ),
            Recorded::Full => refused(
                503,
                "chain.replay_cache_full",
                "chain proof replay cache full",
            ),
        }
    }
}

/// Checks that the chain's leaf holder is the key the caller proved, and
/// returns that key's thumbprint.
fn bound_to_caller(
    chain: &NormalizedChain,
    caller: &Authenticated,
    trail: &Trail,
) -> Result<String, Denied> {
    let key = caller
        .proof_key
        .as_ref()
        .ok_or_else(|| Denied::new(403, "chain.unbound_caller", trail))?;
    let holder = chain
        .leaf()
        .and_then(|leaf| leaf.cnf.as_ref())
        .map(|c| c.thumbprint.0.as_str());
    let thumbprint = jwk_thumbprint(key);
    if holder == Some(thumbprint.as_str()) {
        Ok(thumbprint)
    } else {
        Err(Denied::new(403, "chain.holder_mismatch", trail))
    }
}

/// The first value of header `name`.
fn header<'a>(input: &'a CheckInput, name: &str) -> Option<&'a str> {
    input
        .headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// A chain header's tokens. A comma never appears in a compact JWS, so a
/// proxy that joins repeated headers with commas does not change it.
fn split_chain(value: &str) -> Vec<String> {
    value.split(',').map(|t| t.trim().to_owned()).collect()
}

/// What is known about the request so far, for the audit record.
#[derive(Debug, Default, Clone)]
struct Trail {
    agent: String,
    principal: String,
    txn: String,
    /// How the caller authenticated, once it has.
    method: Option<Method>,
    /// What the PDP said, once asked.
    pdp: Option<PdpResult>,
    /// The verified chain, without its tokens, for the chain view.
    chain: Option<Box<ChainSummary>>,
    /// Every hop's actor, first hop first, for the audit record. Taken from
    /// the verified chain rather than from [`chain`](Self::chain), so the
    /// record lists each hop it counts whatever the view keeps; the
    /// invariant engine bounds the count to
    /// [`visado_chain::invariants::MAX_HOPS`].
    chain_actors: Vec<String>,
    /// The verified chain's trust anchor, for the audit record.
    chain_issuer: String,
    /// How the chain's depth bound was read (`del_max_depth`), once the
    /// invariant engine accepted it.
    depth_semantics: Option<&'static str>,
}

impl Trail {
    /// Records the verified `chain`: its summary for the chain view and
    /// every hop's actor for the audit record.
    fn set_chain(&mut self, chain: &NormalizedChain) {
        self.chain = Some(Box::new(ChainSummary::from_chain(chain)));
        self.chain_issuer.clone_from(&chain.root.issuer);
        self.chain_actors = chain
            .hops
            .iter()
            .map(|hop| actor_parts(&hop.actor).1.to_owned())
            .collect();
    }
}

struct Allowed {
    token: String,
    trail: Trail,
    /// The request carried a DPoP proof that was checked: for the caller's
    /// access token or for an asor leaf key.
    dpop_proof: bool,
}

/// Whose `alg` values a `DPoP` challenge advertises.
#[derive(Debug, Clone, Copy)]
enum ProofOf {
    /// A DPoP-bound access token: [`DPOP_ALGS`].
    AccessToken,
    /// An asor leaf key: [`visado_chain_asor::DPOP_ALGS`].
    AsorLeaf,
}

struct Denied {
    status: u16,
    code: &'static str,
    challenge: Option<Challenge>,
    /// Why, for the audit record only. Never contains a token.
    detail: Option<Box<str>>,
    trail: Box<Trail>,
}

/// The `WWW-Authenticate` challenge for a 401.
#[derive(Debug, Clone, Copy)]
enum Challenge {
    Wpt,
    /// `Bearer`, with `DPoP` alongside so a client can tell DPoP is accepted.
    Bearer,
    /// `DPoP` with an RFC 9449 §7.1 `error` code, for an access token's
    /// proof.
    Dpop(DpopError),
    /// `DPoP` with an `error` code, for an asor leaf proof.
    DpopFor(DpopError, ProofOf),
}

/// The `error` of a `DPoP` challenge (RFC 9449 §7.1).
#[derive(Debug, Clone, Copy)]
enum DpopError {
    /// The proof is missing, repeated or invalid.
    InvalidProof,
    /// The token is invalid or not bound to the proof key.
    InvalidToken,
    /// The proof needs a nonce from this server (RFC 9449 §9).
    UseNonce,
}

impl Challenge {
    fn render(self) -> String {
        let algs = DPOP_ALGS.join(" ");
        match self {
            Self::Wpt => "WPT".to_owned(),
            Self::Bearer => format!("Bearer, DPoP algs=\"{algs}\""),
            Self::Dpop(error) => Self::DpopFor(error, ProofOf::AccessToken).render(),
            Self::DpopFor(error, of) => {
                let algs = match of {
                    ProofOf::AccessToken => algs,
                    ProofOf::AsorLeaf => visado_chain_asor::DPOP_ALGS.join(" "),
                };
                let error = match error {
                    DpopError::InvalidProof => "invalid_dpop_proof",
                    DpopError::InvalidToken => "invalid_token",
                    DpopError::UseNonce => "use_dpop_nonce",
                };
                format!("DPoP error=\"{error}\", algs=\"{algs}\"")
            }
        }
    }
}

impl Denied {
    fn new(status: u16, code: &'static str, trail: &Trail) -> Self {
        Self {
            status,
            code,
            challenge: None,
            detail: None,
            trail: Box::new(trail.clone()),
        }
    }
}

/// Rejects request targets an upstream might resolve differently from how
/// they are authorized. The PDP, the minted token, the DPoP `htu` and HTTP
/// signature `@path` all see the path as received, so it must have one
/// reading:
///
/// - a fragment (`#`), which never belongs in a request target;
/// - in the path, any character outside RFC 3986 `pchar` and `/`
///   (backslashes, control characters, spaces, non-ASCII);
/// - `;`, which Tomcat, Jetty and others read as the start of path
///   parameters (`/public/..;/admin`, `/admin;jsessionid=x`);
/// - percent-encoding that is malformed, that encodes an unreserved
///   character (RFC 3986 §2.3 says it should not be), `%`, `/`, `\`, `;`
///   or a control character, or that decodes to bytes that are not UTF-8
///   (overlong forms such as `%c0%ae` included);
/// - dot segments and empty segments.
fn is_normalized(path: &str) -> bool {
    if path.contains('#') {
        return false;
    }
    let path = path.split('?').next().unwrap_or("");
    if !path.starts_with('/') || path.contains("//") {
        return false;
    }
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            let (Some(hi), Some(lo)) = (
                bytes.get(i + 1).and_then(|c| hex(*c)),
                bytes.get(i + 2).and_then(|c| hex(*c)),
            ) else {
                return false;
            };
            let byte = (hi << 4) | lo;
            if is_unreserved(byte)
                || matches!(byte, b'%' | b'/' | b'\\' | b';')
                || byte.is_ascii_control()
            {
                return false;
            }
            decoded.push(byte);
            i += 3;
            continue;
        }
        // `pchar` and `/`, but not the sub-delim `;`.
        if !(is_unreserved(b) || b"/:@!$&'()*+,=".contains(&b)) {
            return false;
        }
        decoded.push(b);
        i += 1;
    }
    if std::str::from_utf8(&decoded).is_err() {
        return false;
    }
    !path
        .split('/')
        .any(|segment| segment == "." || segment == "..")
}

/// RFC 3986 §2.3 `unreserved`.
const fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

const fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// `req_wl` for the token. Access token callers are OAuth clients, not
/// workloads, so they are marked to keep them apart from workload identifiers.
fn requesting_workload(caller: &Authenticated) -> String {
    match caller.method {
        Method::Bearer | Method::OAuthDpop => format!("oauth-client:{}", caller.caller),
        _ => caller.caller.clone(),
    }
}

/// The resource as recorded: empty when the transport refused a request
/// before its target was known.
fn recorded_resource(input: &CheckInput) -> String {
    if input.scheme.is_empty() && input.authority.is_empty() && input.path.is_empty() {
        String::new()
    } else {
        resource_id(input)
    }
}

fn resource_id(input: &CheckInput) -> String {
    let path = input.path.split(['?', '#']).next().unwrap_or("");
    format!("{}://{}{}", input.scheme, input.authority, path)
}

fn evaluation_request(
    input: &CheckInput,
    caller: &Authenticated,
    principal: &str,
    scope: &Scope,
    txn: &str,
) -> EvaluationRequest {
    let principal = (principal != caller.caller).then(|| Entity::new("user", principal));
    let mut request = EvaluationRequest::for_agent(
        caller.caller.clone(),
        principal,
        Entity::new("http_resource", resource_id(input)),
        Action::new(input.method.clone()),
    );
    if matches!(caller.method, Method::Bearer | Method::OAuthDpop) {
        request.subject.kind = "client".into();
    }
    request
        .with_context("scope", json!(scope.to_string()))
        .with_context("auth_method", json!(method_name(caller.method)))
        .with_context("txn", json!(txn))
}

const fn method_name(method: Method) -> &'static str {
    match method {
        Method::WitWpt => "wit-wpt",
        Method::WitHttpSig => "wit-httpsig",
        Method::Mtls => "mtls",
        Method::JwtSvid => "jwt-svid",
        Method::Bearer => "bearer",
        Method::OAuthDpop => "oauth-dpop",
    }
}

fn tctx(caller: &Authenticated, chain: Option<&NormalizedChain>) -> Map<String, Value> {
    let mut map = Map::new();
    map.insert("agent".into(), json!(caller.caller));
    map.insert("auth_method".into(), json!(method_name(caller.method)));
    if let Some(chain) = chain {
        map.insert(
            "chain".into(),
            chain_context(chain, caller, Reader::TxnToken),
        );
    }
    map
}

/// Who a chain context is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reader {
    /// The PDP, which makes the access decision.
    Pdp,
    /// The Transaction Token, a record for downstream services.
    TxnToken,
}

/// The chain as the PDP and the Transaction Token see it: format, depth, the
/// holders from root to leaf, and the leaf's authority. An RFC 8693 `act`
/// chain has its own shape (see [`act_context`]).
fn chain_context(chain: &NormalizedChain, caller: &Authenticated, reader: Reader) -> Value {
    if chain.profile == Profile::Rfc8693Act {
        return act_context(chain, caller, reader);
    }
    let holders: Vec<String> = chain
        .hops
        .iter()
        .filter_map(|hop| hop.cnf.as_ref().map(|c| c.thumbprint.0.clone()))
        .collect();
    let mut context = json!({
        "profile": chain.profile.as_str(),
        "issuer": chain.root.issuer,
        "depth": chain.hops.len().saturating_sub(1),
        "holders": holders,
        "authority": chain.leaf().map(|leaf| leaf.authority.json.clone()),
    });
    if let Principal::Subject { subject, .. } = &chain.principal {
        context["principal"] = json!(subject);
    }
    context
}

/// An RFC 8693 `act` chain: the issuer, the principal, the current actor
/// and the kind of caller it was bound to (`workload` or `client`). RFC 8693 §4.1 says prior actors "are not to be considered in
/// access control decisions", so the PDP does not get them; the Transaction
/// Token records them, least recent first, with the depth.
fn act_context(chain: &NormalizedChain, caller: &Authenticated, reader: Reader) -> Value {
    let (current, prior) = chain
        .hops
        .split_last()
        .map_or((None, &[][..]), |(current, prior)| (Some(current), prior));
    let mut context = json!({
        "profile": chain.profile.as_str(),
        "issuer": chain.root.issuer,
        "actor": current.map(actor_json),
        "caller_kind": caller_kind(caller.method),
    });
    if let Principal::Subject { subject, .. } = &chain.principal {
        context["principal"] = json!(subject);
    }
    if reader == Reader::TxnToken {
        context["depth"] = json!(prior.len());
        context["prior_actors"] = prior.iter().map(actor_json).collect();
    }
    context
}

/// What the caller the current actor was bound to is, so a policy can tell a
/// workload from an OAuth client with the same name.
const fn caller_kind(method: Method) -> &'static str {
    match method {
        Method::Bearer | Method::OAuthDpop => "client",
        Method::WitWpt | Method::WitHttpSig | Method::Mtls | Method::JwtSvid => "workload",
    }
}

fn actor_json(hop: &Hop) -> Value {
    match &hop.actor {
        ActorId::Subject { issuer, subject } => json!({ "iss": issuer, "sub": subject }),
        ActorId::Name(name) => json!({ "sub": name }),
        ActorId::Key(key) => json!({ "jkt": key.0 }),
        _ => Value::Null,
    }
}

/// The tool and its arguments the chain must authorize, read from a body
/// that must be the whole body.
fn invoked(input: &CheckInput, trail: &Trail) -> Result<Invoked, Denied> {
    if body_incomplete(input) {
        return Err(Denied::new(400, "chain.partial_body", trail));
    }
    invocation(input).ok_or_else(|| Denied::new(400, "chain.bad_invocation", trail))
}

/// The header Envoy sets on the check request when it sent only the first
/// `max_request_bytes` of the body (`allow_partial_message`).
const PARTIAL_BODY_HEADER: &str = "x-envoy-auth-partial-body";

/// Whether the body the proxy sent may be cut short: a partial-body header
/// that is not `false` (every one of them, in case a client sent its own),
/// or a `Content-Length` that is not the body's length. A second JSON-RPC
/// message could hide past the cut.
fn body_incomplete(input: &CheckInput) -> bool {
    if input
        .headers
        .iter()
        .any(|(n, v)| n == PARTIAL_BODY_HEADER && !v.trim().eq_ignore_ascii_case("false"))
    {
        return true;
    }
    let received = input.body.as_ref().map_or(0, Vec::len);
    input
        .headers
        .iter()
        .filter(|(n, _)| n == "content-length")
        .any(|(_, v)| v.trim().parse::<usize>().ok() != Some(received))
}

/// The tool and its arguments the chain must authorize.
///
/// Two forms are accepted:
///
/// - A JSON-RPC `tools/call` object: `params.name` and the exact text of
///   `params.arguments` (an object, `{}` when absent).
/// - GET, HEAD, DELETE or OPTIONS with no body and no query string: the tool
///   `<METHOD> <path>` with no arguments.
///
/// Everything else is refused rather than guessed, because the chain would
/// otherwise be checked against less than the request carries: batches,
/// other JSON-RPC methods, bodies that are not UTF-8 JSON, malformed
/// `tools/call`, query strings, and a missing body on a method that carries
/// one.
fn invocation(input: &CheckInput) -> Option<(String, String)> {
    use serde_json::value::RawValue;

    #[derive(serde::Deserialize)]
    struct Call<'a> {
        method: String,
        #[serde(borrow, default)]
        params: Option<&'a RawValue>,
    }
    #[derive(serde::Deserialize)]
    struct Params<'a> {
        name: String,
        #[serde(borrow, default)]
        arguments: Option<&'a RawValue>,
    }

    let body = match input.body.as_deref() {
        // A body that is not UTF-8 is refused: decoding it lossily would check
        // different text from the bytes the upstream gets.
        Some(bytes) => Some(std::str::from_utf8(bytes).ok()?),
        None => None,
    };
    let Some(body) = body.filter(|b| !b.trim().is_empty()) else {
        let bodiless = matches!(input.method.as_str(), "GET" | "HEAD" | "DELETE" | "OPTIONS");
        if !bodiless || input.path.contains(['?', '#']) {
            return None;
        }
        return Some((format!("{} {}", input.method, input.path), "{}".to_owned()));
    };
    if !body.trim_start().starts_with('{') {
        return None;
    }
    let call: Call<'_> = serde_json::from_str(body).ok()?;
    if call.method != "tools/call" {
        return None;
    }
    let params: Params<'_> = serde_json::from_str(call.params?.get()).ok()?;
    let args = params.arguments.map_or("{}", RawValue::get);
    if !args.trim_start().starts_with('{') {
        return None;
    }
    Some((params.name, args.to_owned()))
}

fn rctx(input: &CheckInput) -> Map<String, Value> {
    let mut map = Map::new();
    map.insert("method".into(), json!(input.method));
    map.insert("resource".into(), json!(resource_id(input)));
    map
}

/// The request log entry for one decision: identifiers and outcomes only.
fn summary(
    input: &CheckInput,
    now: u64,
    id: &str,
    result: &Result<Allowed, Denied>,
) -> RequestSummary {
    let (trail, decision, status, code) = match result {
        Ok(allowed) => (&allowed.trail, Decision::Allow, 200, "ok"),
        Err(denied) => (&*denied.trail, Decision::Deny, denied.status, denied.code),
    };
    let known = |s: &str| (!s.is_empty()).then(|| scrubbed(s));
    RequestSummary {
        id: scrubbed(id),
        txn: known(&trail.txn),
        time: now,
        method: scrubbed(&input.method),
        resource: scrubbed(&recorded_resource(input)),
        caller: known(&trail.agent),
        auth_method: trail.method.map(method_name),
        principal: known(&trail.principal),
        decision,
        status,
        code: code.to_owned(),
        pdp: trail.pdp.clone(),
        chain: trail.chain.as_deref().cloned(),
    }
}

/// The audit record of one decision, before it is linked into the chain.
fn audit_record(
    input: &CheckInput,
    now: u64,
    id: &str,
    result: &Result<Allowed, Denied>,
) -> AuditRecord {
    let (trail, decision, status, reason, detail) = match result {
        Ok(allowed) => (&allowed.trail, "allow", 200, "ok", ""),
        Err(denied) => (
            &*denied.trail,
            "deny",
            denied.status,
            denied.code,
            denied.detail.as_deref().unwrap_or(""),
        ),
    };
    let chain = trail.chain.as_deref();
    let actors: Vec<String> = trail.chain_actors.iter().map(|a| scrubbed(a)).collect();
    let remediation = match (decision, status) {
        ("allow", _) => "none",
        (_, 401) => "reauthenticate",
        (_, 503) => "retry_later",
        _ => "refused",
    };
    AuditRecord {
        audit_version: AUDIT_VERSION,
        seq: 0,
        prev: String::new(),
        id: scrubbed(id),
        txn: scrubbed(&trail.txn),
        time: now,
        agent: scrubbed(&trail.agent),
        auth_method: trail.method.map(method_name).unwrap_or_default().to_owned(),
        sender_constrained: trail.method.is_some_and(sender_constrained),
        principal: scrubbed(&trail.principal),
        chain_profile: chain.map(|c| c.profile).unwrap_or_default().to_owned(),
        chain_issuer: scrubbed(&trail.chain_issuer),
        chain_hops: u32::try_from(actors.len()).unwrap_or(u32::MAX),
        chain_actors: serde_json::to_string(&actors).unwrap_or_else(|_| "[]".into()),
        depth_semantics: trail.depth_semantics.unwrap_or_default().to_owned(),
        resource: scrubbed(&recorded_resource(input)),
        tool: mcp_tool(input).as_deref().map(scrubbed).unwrap_or_default(),
        action: scrubbed(&input.method),
        decision: decision.to_owned(),
        status,
        reason: reason.to_owned(),
        detail: scrubbed(detail),
        pdp: match &trail.pdp {
            None => "not_asked".to_owned(),
            Some(PdpResult::Allow) => "allow".to_owned(),
            Some(PdpResult::Deny) => "deny".to_owned(),
            Some(PdpResult::Error(code)) => format!("error:{code}"),
        },
        remediation: remediation.to_owned(),
        hash: String::new(),
    }
}

/// Whether the caller proved possession of a key for the request: a WIT
/// with a WPT or a signature, a client certificate, or a DPoP proof.
const fn sender_constrained(method: Method) -> bool {
    match method {
        Method::WitWpt | Method::WitHttpSig | Method::Mtls | Method::OAuthDpop => true,
        Method::JwtSvid | Method::Bearer => false,
    }
}

/// The tool of a JSON-RPC `tools/call` body.
fn mcp_tool(input: &CheckInput) -> Option<String> {
    if input
        .body
        .as_deref()
        .is_none_or(|b| b.trim_ascii().is_empty())
    {
        return None;
    }
    invocation(input).map(|(tool, _)| tool)
}

#[cfg(test)]
mod tests {
    use super::{Allowed, CheckInput, Trail, audit_record};
    use crate::recent::MAX_HOPS;
    use visado_chain::{
        ActorId, Assurance, Authority, Hop, KeyThumbprint, Link, NormalizedChain, Principal,
        Profile, SignerBinding, TrustRef, Validity,
    };

    fn chain(len: u32) -> NormalizedChain {
        let hops = (0..len)
            .map(|depth| Hop {
                id: format!("jti-{depth}"),
                depth,
                max_depth: None,
                actor: ActorId::Name(format!("agent-{depth}")),
                principal: Principal::Unspecified,
                delegator: None,
                signer: KeyThumbprint("signer".into()),
                signer_binding: SignerBinding::ParentCnf,
                link: if depth == 0 { Link::Root } else { Link::Nested },
                authority: Authority {
                    detail_type: "tool".into(),
                    json: "{}".into(),
                },
                validity: Validity {
                    issued_at: 0,
                    expires_at: 1,
                },
                audience: None,
                cnf: None,
                status: None,
                assurance: Assurance::Declared,
            })
            .collect();
        NormalizedChain {
            profile: Profile::Rfc8693Act,
            principal: Principal::Unspecified,
            root: TrustRef {
                issuer: "https://anchor".into(),
                key: KeyThumbprint("anchor-key".into()),
            },
            hops,
            holder_proof: false,
        }
    }

    /// The record lists every hop it counts, even of a chain longer than the
    /// chain view keeps. The invariant engine refuses such a chain, but the
    /// record does not depend on that.
    #[test]
    fn the_record_lists_every_actor_it_counts() {
        let len = u32::try_from(MAX_HOPS).unwrap() + 8;
        let mut trail = Trail::default();
        trail.set_chain(&chain(len));
        assert_eq!(trail.chain.as_ref().unwrap().hops.len(), MAX_HOPS);
        let input = CheckInput {
            method: "GET".into(),
            scheme: "https".into(),
            authority: "tools.example".into(),
            path: "/".into(),
            headers: Vec::new(),
            body: None,
            peer_certificate: None,
        };
        let allowed = Allowed {
            token: String::new(),
            trail,
            dpop_proof: false,
        };
        let record = audit_record(&input, 1, "c", &Ok(allowed));
        let actors: Vec<String> = serde_json::from_str(&record.chain_actors).unwrap();
        assert_eq!(record.chain_hops, len);
        assert_eq!(actors.len(), usize::try_from(len).unwrap());
        assert_eq!(actors.last().map(String::as_str), Some("agent-39"));
    }
}
