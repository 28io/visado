//! The TOML configuration file.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use visado_chain_aat::{Limits, Policy, TrustAnchor, Verifier};
use visado_credentials::{Authenticator, JwtBundle, Nonces, OAuthIssuer, WitIssuer, X509Bundle};
use visado_extauthz::GateConfig;
use visado_txn_token::{Scope, TxnSigningKey};
use wimsey_jose::{Jwk, PrivateJwk, VerifyingKey};

use crate::ssf::{Delivery, SsfRuntime, Stream};
use crate::status::{Source, StatusRefresh};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub trust_domain: String,
    #[serde(default = "default_grpc")]
    pub grpc_listen: SocketAddr,
    /// Anyone who can call the gRPC port gets a decision and, on an allow, a
    /// minted Transaction Token, and can put any certificate in an mTLS
    /// check. Unless this is set, a non-loopback `grpc_listen` needs
    /// `[grpc_tls]` with a `client_ca_file`; set it only when the network
    /// lets nothing but the proxy reach the port.
    #[serde(default)]
    pub grpc_reachable_only_by_proxy: bool,
    /// TLS on the gRPC listener.
    #[serde(default)]
    pub grpc_tls: Option<GrpcTlsConfig>,
    #[serde(default = "default_http")]
    pub http_listen: SocketAddr,
    #[serde(default = "default_lifetime")]
    pub txn_lifetime: u64,
    pub default_scope: String,
    #[serde(default)]
    pub internal_callers: BTreeSet<String>,
    #[serde(default)]
    pub user_token_header: Option<String>,
    #[serde(default)]
    pub allowed_authorities: BTreeSet<String>,
    /// The most live proofs each replay cache holds. There is one cache per
    /// proof type: WPT `jti`, HTTP signature nonce, DPoP proof `jti`, AAT PoP
    /// `jti` and asor leaf proof `jti`.
    #[serde(default = "default_replay_capacity")]
    pub replay_capacity: usize,
    /// The most live proofs one caller may hold in a replay cache that is at
    /// least half full: a workload by WIT `sub`, or a proof key by
    /// thumbprint. Default a 64th of `replay_capacity`, at most 5000.
    #[serde(default)]
    pub replay_key_quota: Option<usize>,
    /// The most live DPoP proofs one OAuth client (issuer and `client_id`)
    /// may hold across all its keys in a DPoP cache that is at least half
    /// full. Default a 32nd of `replay_capacity`, at most 10000.
    #[serde(default)]
    pub replay_client_quota: Option<usize>,
    #[serde(default = "default_max_wpt_lifetime")]
    pub max_wpt_lifetime: u64,
    /// The longest HTTP message signature window (`expires` minus
    /// `created`), and the oldest `created` accepted, in seconds.
    #[serde(default = "default_max_wpt_lifetime")]
    pub max_signature_lifetime: u64,
    /// How far a DPoP proof's `iat` may be behind now, in seconds.
    #[serde(default = "default_dpop_iat_window")]
    pub dpop_iat_window: u64,
    /// How far ahead of now, in seconds, a proof's issue time may be: DPoP
    /// and AAT PoP `iat`, HTTP signature `created`.
    #[serde(default = "default_max_proof_skew")]
    pub max_proof_skew: u64,
    #[serde(default)]
    pub dpop: DpopConfig,
    pub signing_key: KeyFile,
    pub pdp: PdpConfig,
    #[serde(default)]
    pub wit_issuers: Vec<WitIssuerConfig>,
    #[serde(default)]
    pub oauth_issuers: Vec<OAuthIssuerConfig>,
    #[serde(default)]
    pub telemetry: Option<TelemetryConfig>,
    #[serde(default)]
    pub aat: Option<AatConfig>,
    #[serde(default)]
    pub mtls: Option<MtlsConfig>,
    #[serde(default)]
    pub jwt_svid: Option<JwtSvidConfig>,
    #[serde(default)]
    pub asor: Option<AsorConfig>,
    #[serde(default)]
    pub act: Option<ActConfig>,
    #[serde(default)]
    pub chain_view: ChainViewConfig,
    /// Shared Signals streams. Without this section no signal is received
    /// and nothing is refused for one.
    #[serde(default)]
    pub ssf: Option<SsfConfig>,
}

/// Receiving OpenID Shared Signals (SSF 1.0, CAEP 1.0, RISC 1.0).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SsfConfig {
    /// How long a revocation is kept after its event, in seconds: at least
    /// the longest lifetime of a token from any covered issuer, or a token
    /// issued before the event could outlive its revocation.
    #[serde(default = "default_ssf_horizon")]
    pub horizon: u64,
    /// The most revocations held. When it is full of live ones, a new one
    /// is refused and every covered token is denied (`ssf.store_full`)
    /// until that revocation's horizon has passed.
    #[serde(default = "default_ssf_capacity")]
    pub capacity: usize,
    /// How far ahead of the clock a SET's `iat` may be, in seconds.
    #[serde(default = "default_ssf_leeway")]
    pub leeway: u64,
    pub streams: Vec<SsfStreamConfig>,
}

/// How a stream's SETs arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SsfDelivery {
    /// RFC 8935: the Transmitter POSTs each SET to `push_path`.
    Push,
    /// RFC 8936: visado polls `poll_endpoint`.
    Poll,
}

/// One stream from one Transmitter.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SsfStreamConfig {
    /// The Transmitter's Issuer Identifier.
    pub issuer: String,
    /// Where its Transmitter Configuration Metadata is. Default: the
    /// SSF §7.2 well-known URL for `issuer`.
    #[serde(default)]
    pub metadata_url: Option<String>,
    /// The values that name visado in a SET's `aud`.
    pub audiences: Vec<String>,
    /// The issuers of the tokens this stream's events apply to.
    pub subject_issuers: Vec<String>,
    /// The stream id: required for verification requests.
    #[serde(default)]
    pub stream_id: Option<String>,
    /// Complex Subject members treated as critical, besides the metadata's.
    #[serde(default)]
    pub critical_subject_members: Vec<String>,
    pub delivery: SsfDelivery,
    /// Push: the path on `http_listen` the Transmitter POSTs to.
    #[serde(default)]
    pub push_path: Option<String>,
    /// Push: the environment variable holding the `Authorization` header
    /// value the Transmitter must send (SSF §6.1.1
    /// `authorization_header`).
    #[serde(default)]
    pub push_authorization_env: Option<String>,
    /// Poll: the Transmitter's endpoint (SSF §6.1.2 `endpoint_url`).
    #[serde(default)]
    pub poll_endpoint: Option<String>,
    /// Poll: seconds between polls when nothing more is available.
    #[serde(default = "default_ssf_poll_interval")]
    pub poll_interval: u64,
    /// Poll: `maxEvents` per request.
    #[serde(default = "default_ssf_max_events")]
    pub max_events: u32,
    /// The environment variable holding the OAuth access token for poll and
    /// verification requests (CAEP Interoperability Profile §2.4.3).
    #[serde(default)]
    pub bearer_env: Option<String>,
    /// Seconds between verification requests (SSF §8.1.4.2). Needs
    /// `stream_id` and `bearer_env`.
    #[serde(default)]
    pub verify_interval: Option<u64>,
    /// Deny tokens from `subject_issuers` (`ssf.stream_stale`) once the
    /// stream has not delivered for this many seconds. Required.
    #[serde(default)]
    pub max_staleness: Option<u64>,
    /// Timeout of one HTTP request to the Transmitter, in milliseconds.
    #[serde(default = "default_ssf_timeout_ms")]
    pub timeout_ms: u64,
    /// Seconds between fetches of the metadata and keys.
    #[serde(default = "default_ssf_key_refresh")]
    pub key_refresh: u64,
}

const fn default_ssf_horizon() -> u64 {
    3600
}

const fn default_ssf_capacity() -> usize {
    100_000
}

const fn default_ssf_leeway() -> u64 {
    30
}

const fn default_ssf_poll_interval() -> u64 {
    30
}

const fn default_ssf_max_events() -> u32 {
    100
}

const fn default_ssf_timeout_ms() -> u64 {
    5000
}

const fn default_ssf_key_refresh() -> u64 {
    300
}

/// The longest SSF horizon: a week.
pub const MAX_SSF_HORIZON: u64 = 7 * 86_400;

/// The most revocations the store may be configured to hold.
pub const MAX_SSF_CAPACITY: usize = 10_000_000;

/// Paths the HTTP listener already serves, which a push path must not take.
const RESERVED_HTTP_PATHS: [&str; 4] = ["/healthz", "/.well-known/", "/api/", "/chain"];

/// Server-provided DPoP nonces (RFC 9449 §9), for DPoP-bound access tokens
/// and asor leaf proofs alike.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DpopConfig {
    /// Every DPoP proof must carry a nonce this server issued.
    #[serde(default)]
    pub require_nonce: bool,
    /// Seconds a nonce is accepted for after it is issued.
    #[serde(default = "default_dpop_nonce_lifetime")]
    pub nonce_lifetime: u64,
    /// Files holding a base64url key of at least 32 bytes each. The first
    /// issues nonces and every one is accepted, so replicas that share the
    /// files accept each other's nonces and a key can be rotated. Without
    /// any, a random key is made at startup.
    #[serde(default)]
    pub nonce_key_files: Vec<PathBuf>,
}

impl Default for DpopConfig {
    fn default() -> Self {
        Self {
            require_nonce: false,
            nonce_lifetime: default_dpop_nonce_lifetime(),
            nonce_key_files: Vec::new(),
        }
    }
}

const fn default_dpop_nonce_lifetime() -> u64 {
    300
}

/// The longest DPoP nonce lifetime accepted in configuration, in seconds.
pub const MAX_DPOP_NONCE_LIFETIME: u64 = 3600;

/// Where the DPoP nonce key came from, for the startup log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonceKeys {
    /// Made at startup: only this process accepts its nonces.
    Generated,
    /// Read from this many files.
    Files(usize),
}

/// The chain view: recent decisions and their delegation chains, served on
/// the HTTP listener. It shows caller and principal identities, so it is off
/// by default and refuses a non-loopback `http_listen` unless
/// `allow_remote` is set.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainViewConfig {
    #[serde(default)]
    pub enabled: bool,
    /// How many recent decisions to keep in memory. 0 keeps none.
    #[serde(default = "default_chain_view_capacity")]
    pub capacity: usize,
    /// Serve the view on a non-loopback `http_listen`.
    #[serde(default)]
    pub allow_remote: bool,
    /// `Host` values (without the port) the view answers. Others get 421,
    /// which keeps a DNS-rebound page from reading the view through the
    /// browser.
    #[serde(default = "default_chain_view_hosts")]
    pub allowed_hosts: Vec<String>,
}

impl Default for ChainViewConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            capacity: default_chain_view_capacity(),
            allow_remote: false,
            allowed_hosts: default_chain_view_hosts(),
        }
    }
}

const fn default_chain_view_capacity() -> usize {
    256
}

fn default_chain_view_hosts() -> Vec<String> {
    ["localhost", "127.0.0.1", "[::1]"]
        .map(str::to_owned)
        .to_vec()
}

/// The most decisions the chain view may keep.
pub const MAX_CHAIN_VIEW_CAPACITY: usize = 10_000;

/// What the server needs to serve the chain view.
#[derive(Debug)]
pub struct ChainView {
    pub capacity: usize,
    pub allowed_hosts: Vec<String>,
}

/// RFC 8693 `act` (actor) chains in the caller's access token.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActConfig {
    /// Deny requests that carry no chain. Has no default, as for `[aat]`.
    pub required: bool,
    /// The most actors one `act` claim may name, the current one included.
    #[serde(default = "default_max_actors")]
    pub max_actors: usize,
    /// Maps an actor's `act.sub` to the caller identifier it must
    /// authenticate as, for issuers that name actors differently. Without an
    /// entry, `act.sub` must equal the caller identifier.
    #[serde(default)]
    pub actors: BTreeMap<String, String>,
}

const fn default_max_actors() -> usize {
    visado_chain_act::DEFAULT_MAX_ACTORS
}

/// SPIFFE JWT-SVIDs as bearer tokens.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtSvidConfig {
    /// This service's names, matched exactly against `aud`.
    pub audiences: Vec<String>,
    pub trust_bundles: Vec<JwtBundleConfig>,
}

/// The JWT signing keys for one trust domain.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtBundleConfig {
    pub trust_domain: String,
    /// A SPIFFE trust bundle (JWK set); keys with `use` `jwt-svid` are used.
    pub bundle_file: PathBuf,
}

/// mTLS with X.509-SVIDs. The proxy must terminate the client's TLS itself and
/// pass the peer certificate (Envoy: `include_peer_certificate`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MtlsConfig {
    pub trust_bundles: Vec<X509BundleConfig>,
    /// Moved to the top level, where it covers every configuration. Kept
    /// here only to say so.
    #[serde(default)]
    pub grpc_reachable_only_by_proxy: Option<bool>,
}

/// TLS on the gRPC listener, so the proxy can authenticate visado and, with a
/// client CA, visado the proxy.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(
    clippy::struct_field_names,
    reason = "every file setting in this file ends in _file"
)]
pub struct GrpcTlsConfig {
    /// The server certificate chain, PEM.
    pub cert_file: PathBuf,
    /// The server private key, PEM.
    pub key_file: PathBuf,
    /// CA certificates, PEM, that issue the proxy's client certificate. When
    /// set, a client without a certificate from one of them is refused during
    /// the handshake.
    #[serde(default)]
    pub client_ca_file: Option<PathBuf>,
}

/// The gRPC listener's TLS material, read at startup.
#[derive(Debug, Clone)]
pub struct GrpcTls {
    pub cert: Vec<u8>,
    pub key: Vec<u8>,
    pub client_ca: Option<Vec<u8>>,
}

/// The CA for one trust domain. Leaf certificates must be issued directly by
/// it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct X509BundleConfig {
    pub trust_domain: String,
    /// One PEM certificate.
    pub ca_file: PathBuf,
}

/// AAT delegation-chain verification.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AatConfig {
    /// Identifiers of this enforcement point, matched exactly against `aud`.
    pub audiences: Vec<String>,
    pub trust_anchors: Vec<AatAnchorConfig>,
    /// Deny unless some token in the chain names this enforcement point in
    /// `aud`. On by default, so a chain cannot be replayed at another
    /// enforcement point that trusts the same anchor.
    #[serde(default = "yes")]
    pub require_chain_aud: bool,
    /// Deny a proof of possession without `aat_aud`. On by default.
    #[serde(default = "yes")]
    pub require_pop_aud: bool,
    /// Deny requests that carry no chain. Has no default: an operator who
    /// enables AAT must decide whether a request may leave the chain out.
    pub required: bool,
}

/// asor delegation-chain verification
/// (draft-asor-wimse-agent-delegation-chain-03).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AsorConfig {
    /// Identifiers of this enforcement point, matched exactly against the
    /// leaf token's `aud`.
    pub audiences: Vec<String>,
    /// Keys trusted to sign Delegation Tokens. Each key's type sets its
    /// algorithm: `Ed25519` for an OKP key, `ES256` for a P-256 key.
    pub trust_anchors: Vec<AatAnchorConfig>,
    /// Deny requests that carry no chain. Has no default, as for `[aat]`.
    pub required: bool,
    /// Token Status Lists for step 7. Without this section, a token with a
    /// `status` claim is denied (`asor.status_unknown`).
    #[serde(default)]
    pub status: Option<AsorStatusConfig>,
}

/// The Token Status Lists the gate holds for step 7
/// (draft-ietf-oauth-status-list-21).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AsorStatusConfig {
    /// Keys trusted to sign Status List Tokens. A token with an `iss` must
    /// name the key's issuer.
    pub trust_anchors: Vec<AatAnchorConfig>,
    /// The lists. A token whose `status_list.uri` is not one of them is
    /// denied: the gate never fetches a URI a token names.
    pub lists: Vec<StatusListConfig>,
    /// How long a fetched list is trusted, in seconds, when its `ttl` is
    /// longer or absent.
    #[serde(default = "default_status_max_age")]
    pub max_age: u64,
    /// How often each list is fetched again, in seconds. Sooner when the
    /// held list would otherwise go stale first.
    #[serde(default = "default_status_refresh")]
    pub refresh: u64,
    /// The timeout of one HTTP fetch, in milliseconds.
    #[serde(default = "default_status_timeout_ms")]
    pub timeout_ms: u64,
}

/// One Status List Token.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusListConfig {
    /// The list's URI, as tokens name it in `status_list.uri` and the list
    /// in `sub`.
    pub uri: String,
    /// Read the token from this file, at startup and at each refresh,
    /// instead of fetching `uri`.
    #[serde(default)]
    pub file: Option<PathBuf>,
}

const fn default_status_max_age() -> u64 {
    visado_chain_asor::DEFAULT_STATUS_MAX_AGE.unsigned_abs()
}

const fn default_status_refresh() -> u64 {
    60
}

const fn default_status_timeout_ms() -> u64 {
    2000
}

/// The longest `max_age` for status lists: a day.
pub const MAX_STATUS_MAX_AGE: u64 = 86_400;

const fn yes() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AatAnchorConfig {
    pub issuer: String,
    #[serde(default)]
    pub kid: Option<String>,
    pub jwk_file: PathBuf,
}

/// Where to send OpenTelemetry traces.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    /// OTLP gRPC endpoint, for example `http://otel-collector:4317`.
    pub otlp_endpoint: String,
    #[serde(default = "default_service_name")]
    pub service_name: String,
}

fn default_service_name() -> String {
    "visado".into()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyFile {
    pub kid: String,
    pub jwk_file: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PdpConfig {
    pub endpoint: String,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Name of an environment variable holding a bearer token for the PDP.
    #[serde(default)]
    pub bearer_env: Option<String>,
    /// Also send the `context` members as `subject.properties`, for PDPs
    /// that do not pass `context` to the policy (Cerbos).
    #[serde(default)]
    pub context_in_subject: bool,
    /// Allow a plain `http` endpoint that is not loopback. Anyone on the path
    /// can then answer for the PDP, so set it only on a network nothing else
    /// can reach. Logged as a warning at startup.
    #[serde(default)]
    pub allow_insecure_http: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitIssuerConfig {
    pub trust_domain: String,
    #[serde(default)]
    pub issuer: Option<String>,
    /// Single keys, each in its own JWK file.
    #[serde(default)]
    pub keys: Vec<KeyFile>,
    /// A JWK set, such as a SPIRE WIT bundle. Read at startup.
    #[serde(default)]
    pub jwks_file: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthIssuerConfig {
    pub issuer: String,
    pub audience: String,
    pub jwks_file: PathBuf,
    /// Prefix for `sub` and `client_id`; required when several issuers are trusted.
    #[serde(default)]
    pub subject_prefix: Option<String>,
}

// Loopback by default: ext_authz responses carry minted Transaction Tokens, so
// only the proxy should reach the gRPC port.
fn default_grpc() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9191))
}

fn default_http() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8080))
}

const fn default_replay_capacity() -> usize {
    100_000
}

const fn default_max_wpt_lifetime() -> u64 {
    60
}

const fn default_dpop_iat_window() -> u64 {
    60
}

const fn default_max_proof_skew() -> u64 {
    visado_credentials::DEFAULT_PROOF_SKEW
}

/// The most a proof's issue time may be ahead of the clock in configuration,
/// in seconds: the clock leeway's ceiling.
pub const MAX_PROOF_SKEW: u64 = 60;

/// The widest DPoP `iat` window accepted in configuration, in seconds.
/// RFC 9449 §11.1 expects seconds or minutes, and every proof is remembered
/// for this long.
pub const MAX_DPOP_IAT_WINDOW: u64 = 300;

/// The longest Transaction Token lifetime accepted in configuration, in seconds.
pub const MAX_TXN_LIFETIME: u64 = 300;

/// The longest HTTP signature window accepted in configuration, in seconds.
/// The draft asks for minutes, not hours.
pub const MAX_SIGNATURE_LIFETIME: u64 = 300;

const fn default_lifetime() -> u64 {
    60
}

// Below Envoy's usual ext_authz timeout, so visado denies before Envoy gives up.
const fn default_timeout_ms() -> u64 {
    150
}

/// Everything built from the file.
pub struct Loaded {
    pub gate: GateConfig,
    pub authenticator: Authenticator,
    pub pdp_endpoint: String,
    pub pdp_timeout: Duration,
    pub pdp_bearer: Option<String>,
    pub pdp_context_in_subject: bool,
    /// The PDP endpoint is plain `http` to another host
    /// (`pdp.allow_insecure_http`).
    pub pdp_insecure_http: bool,
    /// The public half of the Transaction Token signing key, for the JWKS.
    pub public_jwk: serde_json::Value,
    pub grpc_listen: SocketAddr,
    pub grpc_tls: Option<GrpcTls>,
    /// `grpc_listen` is not loopback and no client certificate is required:
    /// the operator vouched for the network (`grpc_reachable_only_by_proxy`).
    pub grpc_open: bool,
    pub http_listen: SocketAddr,
    pub telemetry: Option<TelemetryConfig>,
    pub chain_view: Option<ChainView>,
    pub asor_status: Option<StatusRefresh>,
    pub dpop_nonce_keys: Option<NonceKeys>,
    pub ssf: Option<SsfRuntime>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Loaded, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let config: Self = toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        config.validate()?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        config.build(base)
    }

    /// The replay cache sizes and the proof time limits.
    fn validate_proof_limits(&self) -> Result<(), String> {
        if self.replay_capacity == 0 || self.max_wpt_lifetime == 0 {
            return Err("replay_capacity and max_wpt_lifetime must be positive".into());
        }
        for (name, quota) in [
            ("replay_key_quota", self.replay_key_quota),
            ("replay_client_quota", self.replay_client_quota),
        ] {
            if quota.is_some_and(|quota| !(1..=self.replay_capacity).contains(&quota)) {
                return Err(format!("{name} must be 1..=replay_capacity"));
            }
        }
        if !(1..=MAX_SIGNATURE_LIFETIME).contains(&self.max_signature_lifetime) {
            return Err(format!(
                "max_signature_lifetime must be 1..={MAX_SIGNATURE_LIFETIME} seconds"
            ));
        }
        if !(1..=MAX_DPOP_IAT_WINDOW).contains(&self.dpop_iat_window) {
            return Err(format!(
                "dpop_iat_window must be 1..={MAX_DPOP_IAT_WINDOW} seconds"
            ));
        }
        if self.max_proof_skew > MAX_PROOF_SKEW {
            return Err(format!(
                "max_proof_skew must be 0..={MAX_PROOF_SKEW} seconds"
            ));
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), String> {
        if self.trust_domain.trim().is_empty() {
            return Err("trust_domain is empty".into());
        }
        // WPT and HTTP signature audiences name the request's own authority;
        // without a list, anyone who sets Host matches any audience.
        if self.allowed_authorities.is_empty() {
            return Err("allowed_authorities must list the authorities this gate protects".into());
        }
        if !(1..=MAX_TXN_LIFETIME).contains(&self.txn_lifetime) {
            return Err(format!(
                "txn_lifetime must be 1..={MAX_TXN_LIFETIME} seconds"
            ));
        }
        if let Some(header) = &self.user_token_header {
            check_user_token_header(header)?;
        }
        check_no_userinfo("pdp.endpoint", &self.pdp.endpoint)?;
        if let Some(telemetry) = &self.telemetry {
            check_no_userinfo("telemetry.otlp_endpoint", &telemetry.otlp_endpoint)?;
        }
        if self.pdp.timeout_ms == 0 {
            return Err("pdp.timeout_ms must be positive".into());
        }
        self.validate_proof_limits()?;
        if !(1..=MAX_DPOP_NONCE_LIFETIME).contains(&self.dpop.nonce_lifetime) {
            return Err(format!(
                "dpop.nonce_lifetime must be 1..={MAX_DPOP_NONCE_LIFETIME} seconds"
            ));
        }
        if !self.dpop.require_nonce && !self.dpop.nonce_key_files.is_empty() {
            return Err("dpop.nonce_key_files needs dpop.require_nonce = true".into());
        }
        // Whoever answers the PDP endpoint decides every request, so it must
        // be authenticated by TLS unless it is on this host.
        if !is_https_or_loopback(&self.pdp.endpoint) {
            let http = reqwest::Url::parse(&self.pdp.endpoint).is_ok_and(|u| u.scheme() == "http");
            if !(http && self.pdp.allow_insecure_http) {
                return Err(
                    "pdp.endpoint needs https (or a loopback http address); set pdp.allow_insecure_http = true only when nothing else can reach the network path to the PDP".into(),
                );
            }
            if self.pdp.bearer_env.is_some() {
                return Err("pdp.bearer_env needs an https endpoint (or loopback)".into());
            }
        }
        let mut domains = BTreeSet::new();
        for issuer in &self.wit_issuers {
            if !domains.insert(&issuer.trust_domain) {
                return Err(format!(
                    "duplicate wit_issuers trust_domain {}",
                    issuer.trust_domain
                ));
            }
            if issuer.keys.is_empty() == issuer.jwks_file.is_none() {
                return Err(format!(
                    "wit_issuers {} needs exactly one of keys and jwks_file",
                    issuer.trust_domain
                ));
            }
        }
        self.validate_grpc()?;
        if let Some(mtls) = &self.mtls {
            if mtls.grpc_reachable_only_by_proxy.is_some() {
                return Err(
                    "[mtls] grpc_reachable_only_by_proxy moved to the top level of the file".into(),
                );
            }
            check_trust_domains(
                "mtls.trust_bundles",
                mtls.trust_bundles.iter().map(|b| &b.trust_domain),
            )?;
        }
        if let Some(jwt) = &self.jwt_svid {
            check_trust_domains(
                "jwt_svid.trust_bundles",
                jwt.trust_bundles.iter().map(|b| &b.trust_domain),
            )?;
            if jwt.audiences.is_empty() || jwt.audiences.iter().any(|a| a.trim().is_empty()) {
                return Err("jwt_svid.audiences needs at least one non-empty audience".into());
            }
        }
        self.validate_chains()?;
        self.validate_chain_view()?;
        if let Some(ssf) = &self.ssf {
            ssf.validate()?;
        }
        let mut issuers = BTreeSet::new();
        for issuer in &self.oauth_issuers {
            if !issuers.insert(&issuer.issuer) {
                return Err(format!("duplicate oauth_issuers issuer {}", issuer.issuer));
            }
        }
        Ok(())
    }

    /// Only the proxy may call the gRPC port: it is loopback, the proxy
    /// presents a client certificate, or the operator says the network
    /// allows nothing else.
    fn validate_grpc(&self) -> Result<(), String> {
        let proxy_authenticated = self
            .grpc_tls
            .as_ref()
            .is_some_and(|tls| tls.client_ca_file.is_some());
        if !self.grpc_listen.ip().is_loopback()
            && !proxy_authenticated
            && !self.grpc_reachable_only_by_proxy
        {
            return Err("a non-loopback grpc_listen needs [grpc_tls] with a client_ca_file, or grpc_reachable_only_by_proxy = true when only the proxy can reach the port: anyone who can call it gets decisions and Transaction Tokens".into());
        }
        Ok(())
    }

    /// The chain sections: `[act]` itself and `required` across formats.
    fn validate_chains(&self) -> Result<(), String> {
        if let Some(act) = &self.act {
            if !(1..=visado_chain_act::MAX_ACTORS_LIMIT).contains(&act.max_actors) {
                return Err(format!(
                    "act.max_actors must be 1..={}",
                    visado_chain_act::MAX_ACTORS_LIMIT
                ));
            }
            if act
                .actors
                .iter()
                .any(|(actor, caller)| actor.is_empty() || caller.trim().is_empty())
            {
                return Err("act.actors needs non-empty actors and callers".into());
            }
            if self.oauth_issuers.is_empty() {
                return Err("[act] needs at least one oauth_issuers entry".into());
            }
        }
        // One request carries one chain, so a format with required = false
        // would let a request without any chain through even when another
        // format says a chain is required.
        let required: BTreeSet<bool> = [
            self.aat.as_ref().map(|c| c.required),
            self.asor.as_ref().map(|c| c.required),
            self.act.as_ref().map(|c| c.required),
        ]
        .into_iter()
        .flatten()
        .collect();
        if let Some(status) = self.asor.as_ref().and_then(|a| a.status.as_ref()) {
            status.validate()?;
        }
        if required.len() > 1 {
            return Err(
                "[aat], [asor] and [act] must all set the same required value: whether a request without a chain is denied applies to every format".into(),
            );
        }
        Ok(())
    }
    fn validate_chain_view(&self) -> Result<(), String> {
        let view = &self.chain_view;
        if !view.enabled {
            return Ok(());
        }
        if !self.http_listen.ip().is_loopback() && !view.allow_remote {
            return Err("[chain_view] shows caller and principal identities: it needs a loopback http_listen, or allow_remote = true".into());
        }
        if view.capacity > MAX_CHAIN_VIEW_CAPACITY {
            return Err(format!(
                "chain_view.capacity must be 0..={MAX_CHAIN_VIEW_CAPACITY}"
            ));
        }
        if view.allowed_hosts.is_empty()
            || view.allowed_hosts.iter().any(|h| {
                // The request Host loses its port before the comparison, so an
                // entry with one could never match. A colon is allowed only
                // inside a bracketed IPv6 literal such as [::1].
                let port = if h.starts_with('[') {
                    !h.ends_with(']')
                } else {
                    h.contains(':')
                };
                h.is_empty() || port || h.contains(['/', ' ', '@']) || h != &h.to_ascii_lowercase()
            })
        {
            return Err(
                "chain_view.allowed_hosts needs lowercase host names without a port".into(),
            );
        }
        Ok(())
    }

    /// The replay cache and proof time limits, on `authenticator`.
    fn proof_limits(&self, authenticator: Authenticator) -> Authenticator {
        let authenticator = authenticator
            .with_replay_limits(self.replay_capacity, self.max_wpt_lifetime)
            .with_signature_lifetime(self.max_signature_lifetime)
            .with_dpop_iat_window(self.dpop_iat_window)
            .with_proof_skew(self.max_proof_skew);
        let authenticator = match self.replay_key_quota {
            Some(quota) => authenticator.with_replay_key_quota(quota),
            None => authenticator,
        };
        match self.replay_client_quota {
            Some(quota) => authenticator.with_replay_client_quota(quota),
            None => authenticator,
        }
    }

    fn build(self, base: &Path) -> Result<Loaded, String> {
        let (signing_key, public_jwk) = txn_signing_key(&base.join(&self.signing_key.jwk_file))?;

        let anchors = self.chain_anchor_thumbprints(base)?;
        let grpc_tls = self.grpc_tls.as_ref().map(|t| t.read(base)).transpose()?;
        let grpc_open = !self.grpc_listen.ip().is_loopback()
            && grpc_tls.as_ref().is_none_or(|t| t.client_ca.is_none());
        let mut authenticator = self.proof_limits(Authenticator::new());
        if let Some(header) = &self.user_token_header {
            authenticator = authenticator.with_user_token_header(header);
        }
        for issuer in self.wit_issuers {
            let mut wit = WitIssuer::new(issuer.trust_domain);
            if let Some(iss) = issuer.issuer {
                wit = wit.expect_issuer(iss);
            }
            for key in issuer.keys {
                let jwk: Jwk = read_json(&base.join(&key.jwk_file))?;
                let verifying = jwk
                    .to_verifying_key()
                    .map_err(|e| format!("{}: {e}", key.jwk_file.display()))?;
                wit = wit.with_key(key.kid, verifying);
            }
            if let Some(file) = &issuer.jwks_file {
                let path = base.join(file);
                let set: JwkSet = read_json(&path)?;
                for (kid, verifying) in set.verifying_keys(&path)? {
                    wit = wit.with_key(kid, verifying);
                }
            }
            authenticator = authenticator.with_wit_issuer(wit);
        }
        let authenticator = with_oauth_issuers(authenticator, self.oauth_issuers, &anchors, base)?;
        let mut authenticator = with_svid_bundles(authenticator, self.mtls, self.jwt_svid, base)?;
        let dpop_nonce_keys = if self.dpop.require_nonce {
            let (nonces, keys) = self.dpop.nonces(base)?;
            authenticator = authenticator.with_dpop_nonces(nonces);
            Some(keys)
        } else {
            None
        };
        authenticator.check()?;

        let require_chain = self.aat.as_ref().is_some_and(|a| a.required)
            || self.asor.as_ref().is_some_and(|a| a.required)
            || self.act.as_ref().is_some_and(|a| a.required);
        let act = self.act.map(ActConfig::verifier);
        let skew = i64::try_from(self.max_proof_skew).map_err(|e| e.to_string())?;
        let aat = self.aat.map(|c| c.verifier(base, skew)).transpose()?;
        let (asor, asor_status) = match self.asor {
            Some(c) => {
                let (verifier, status) = c.verifier(base, skew)?;
                (Some(verifier), status)
            }
            None => (None, None),
        };

        let ssf = self.ssf.map(SsfConfig::runtime).transpose()?;
        let pdp_bearer = match &self.pdp.bearer_env {
            Some(name) => Some(std::env::var(name).map_err(|_| format!("{name} is not set"))?),
            None => None,
        };
        let default_scope = Scope::parse(&self.default_scope);
        if default_scope.is_empty() {
            return Err("default_scope is empty".into());
        }
        Ok(Loaded {
            gate: GateConfig {
                trust_domain: self.trust_domain,
                signing_key,
                kid: self.signing_key.kid,
                txn_lifetime: self.txn_lifetime,
                default_scope,
                internal_callers: self.internal_callers,
                allowed_authorities: self.allowed_authorities,
                aat,
                asor,
                act,
                require_chain,
            },
            authenticator,
            pdp_insecure_http: !is_https_or_loopback(&self.pdp.endpoint),
            pdp_endpoint: self.pdp.endpoint,
            pdp_timeout: Duration::from_millis(self.pdp.timeout_ms),
            pdp_bearer,
            pdp_context_in_subject: self.pdp.context_in_subject,
            public_jwk,
            grpc_listen: self.grpc_listen,
            grpc_tls,
            grpc_open,
            http_listen: self.http_listen,
            telemetry: self.telemetry,
            chain_view: self.chain_view.enabled.then_some(ChainView {
                capacity: self.chain_view.capacity,
                allowed_hosts: self.chain_view.allowed_hosts,
            }),
            asor_status,
            dpop_nonce_keys,
            ssf,
        })
    }
}

impl Config {
    /// The RFC 7638 thumbprint of every `[aat]` and `[asor]` trust anchor key,
    /// mapped to the section and issuer it is trusted for.
    fn chain_anchor_thumbprints(&self, base: &Path) -> Result<BTreeMap<String, String>, String> {
        let sections = [
            ("aat", self.aat.as_ref().map(|c| &c.trust_anchors)),
            ("asor", self.asor.as_ref().map(|c| &c.trust_anchors)),
        ];
        let mut thumbprints = BTreeMap::new();
        for (section, anchors) in sections {
            for anchor in anchors.into_iter().flatten() {
                let key = anchor_key(base, anchor)?;
                thumbprints.insert(
                    visado_chain_aat::jwk_thumbprint(&key),
                    format!("[{section}] {}", anchor.issuer),
                );
            }
        }
        Ok(thumbprints)
    }
}

impl GrpcTlsConfig {
    fn read(&self, base: &Path) -> Result<GrpcTls, String> {
        let read = |file: &PathBuf| {
            let path = base.join(file);
            std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))
        };
        Ok(GrpcTls {
            cert: read(&self.cert_file)?,
            key: read(&self.key_file)?,
            client_ca: self.client_ca_file.as_ref().map(read).transpose()?,
        })
    }
}

impl DpopConfig {
    /// The nonces, from the key files or a key made now.
    fn nonces(&self, base: &Path) -> Result<(Nonces, NonceKeys), String> {
        let lifetime = i64::try_from(self.nonce_lifetime).map_err(|e| e.to_string())?;
        let mut keys = Vec::new();
        for file in &self.nonce_key_files {
            let path = base.join(file);
            keys.push(read_nonce_key(&path).map_err(|e| format!("{}: {e}", path.display()))?);
        }
        let source = if keys.is_empty() {
            let mut key = vec![0; 32];
            getrandom::fill(&mut key).map_err(|e| format!("DPoP nonce key: {e}"))?;
            keys.push(key);
            NonceKeys::Generated
        } else {
            NonceKeys::Files(keys.len())
        };
        let mut nonces = Nonces::new(&keys[0], lifetime)?;
        for key in &keys[1..] {
            nonces = nonces.with_previous_key(key)?;
        }
        Ok((nonces, source))
    }
}

/// A DPoP nonce key: base64url, without padding, of at least 32 bytes.
fn read_nonce_key(path: &Path) -> Result<Vec<u8>, String> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let key = URL_SAFE_NO_PAD
        .decode(text.trim())
        .map_err(|_| "not base64url without padding".to_owned())?;
    if key.len() < visado_credentials::MIN_DPOP_NONCE_KEY_LEN {
        return Err(format!(
            "a DPoP nonce key needs at least {} bytes",
            visado_credentials::MIN_DPOP_NONCE_KEY_LEN
        ));
    }
    Ok(key)
}

/// Adds the OAuth issuers. A key that is also a chain trust anchor key
/// (`anchors`, by RFC 7638 thumbprint) is refused: a delegation token it
/// signs would verify as an access token.
fn with_oauth_issuers(
    mut authenticator: Authenticator,
    issuers: Vec<OAuthIssuerConfig>,
    anchors: &BTreeMap<String, String>,
    base: &Path,
) -> Result<Authenticator, String> {
    for issuer in issuers {
        let jwks: jsonwebtoken::jwk::JwkSet = read_json(&base.join(&issuer.jwks_file))?;
        for key in &jwks.keys {
            // A key that cannot be thumbprinted cannot be compared with the
            // anchors, so it is not trusted at all.
            let thumbprint = key
                .thumbprint(jsonwebtoken::jwk::ThumbprintHash::SHA256)
                .map_err(|e| {
                    format!(
                        "oauth_issuers {}: a key in {} has no RFC 7638 thumbprint: {e}",
                        issuer.issuer,
                        issuer.jwks_file.display(),
                    )
                })?;
            if let Some(anchor) = anchors.get(&thumbprint) {
                return Err(format!(
                    "oauth_issuers {}: a key in {} is also the {anchor} trust anchor key; a delegation token it signs would verify as an access token, so the two need different keys",
                    issuer.issuer,
                    issuer.jwks_file.display(),
                ));
            }
        }
        let mut oauth = OAuthIssuer::new(issuer.issuer, issuer.audience, jwks);
        if let Some(prefix) = issuer.subject_prefix {
            oauth = oauth.with_subject_prefix(prefix);
        }
        authenticator = authenticator.with_oauth_issuer(oauth);
    }
    Ok(authenticator)
}

/// Adds the SPIFFE trust bundles: X.509 CAs for mTLS and JWT keys for
/// JWT-SVIDs.
fn with_svid_bundles(
    mut authenticator: Authenticator,
    mtls: Option<MtlsConfig>,
    jwt_svid: Option<JwtSvidConfig>,
    base: &Path,
) -> Result<Authenticator, String> {
    for bundle in mtls.map(|m| m.trust_bundles).unwrap_or_default() {
        let path = base.join(&bundle.ca_file);
        let pem = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let trusted = X509Bundle::from_pem(bundle.trust_domain, &pem)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        authenticator = authenticator.with_x509_bundle(trusted);
    }
    if let Some(jwt) = jwt_svid {
        for bundle in jwt.trust_bundles {
            let path = base.join(&bundle.bundle_file);
            let json: serde_json::Value = read_json(&path)?;
            let trusted = JwtBundle::from_spiffe_bundle(bundle.trust_domain, &json)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            authenticator = authenticator.with_jwt_bundle(trusted);
        }
        for audience in jwt.audiences {
            authenticator = authenticator.with_jwt_svid_audience(audience);
        }
    }
    Ok(authenticator)
}

/// At least one trust domain, each a bare name (no scheme or path) and listed
/// once.
fn check_trust_domains<'a>(
    what: &str,
    domains: impl Iterator<Item = &'a String>,
) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for domain in domains {
        if domain.is_empty()
            || domain.contains([':', '/'])
            || domain != &domain.to_ascii_lowercase()
        {
            return Err(format!("{what}: {domain:?} is not a trust domain name"));
        }
        if !seen.insert(domain) {
            return Err(format!("{what}: duplicate trust_domain {domain}"));
        }
    }
    if seen.is_empty() {
        return Err(format!("{what} is empty"));
    }
    Ok(())
}

impl AatConfig {
    fn verifier(self, base: &Path, skew: i64) -> Result<Verifier, String> {
        let mut anchors = Vec::new();
        for anchor in &self.trust_anchors {
            let mut trusted = TrustAnchor::new(anchor.issuer.clone(), anchor_key(base, anchor)?);
            if let Some(kid) = &anchor.kid {
                trusted = trusted.with_kid(kid.clone());
            }
            anchors.push(trusted);
        }
        if anchors.is_empty() || self.audiences.is_empty() {
            return Err("aat needs at least one trust anchor and one audience".into());
        }
        Ok(Verifier::new(anchors, self.audiences)
            .with_policy(Policy {
                require_chain_aud: self.require_chain_aud,
                require_pop_aud: self.require_pop_aud,
                nonces: None,
            })
            .with_limits(Limits {
                pop_max_future: skew,
                ..Limits::default()
            }))
    }
}

impl ActConfig {
    fn verifier(self) -> visado_chain_act::Verifier {
        let mut verifier = visado_chain_act::Verifier::new().with_max_actors(self.max_actors);
        for (actor, caller) in self.actors {
            verifier = verifier.with_actor(actor, caller);
        }
        verifier
    }
}

impl AsorConfig {
    fn verifier(
        self,
        base: &Path,
        skew: i64,
    ) -> Result<(visado_chain_asor::Verifier, Option<StatusRefresh>), String> {
        let anchors = asor_anchors(base, &self.trust_anchors)?;
        if anchors.is_empty() || self.audiences.is_empty() {
            return Err("asor needs at least one trust anchor and one audience".into());
        }
        let verifier = visado_chain_asor::Verifier::new(anchors, self.audiences).with_limits(
            visado_chain_asor::Limits {
                proof_max_future: skew,
                ..visado_chain_asor::Limits::default()
            },
        );
        let Some(status) = self.status else {
            return Ok((verifier, None));
        };
        let refresh = status.refresh(base)?;
        let verifier = verifier
            .with_status_lists(refresh.lists.clone())
            .with_status_max_age(refresh.max_age);
        Ok((verifier, Some(refresh)))
    }
}

impl SsfConfig {
    /// Checked by `Config::validate`, before any environment variable is
    /// read.
    fn validate(&self) -> Result<(), String> {
        if !(1..=MAX_SSF_HORIZON).contains(&self.horizon) {
            return Err(format!("ssf.horizon must be 1..={MAX_SSF_HORIZON} seconds"));
        }
        if !(1..=MAX_SSF_CAPACITY).contains(&self.capacity) {
            return Err(format!("ssf.capacity must be 1..={MAX_SSF_CAPACITY}"));
        }
        if self.leeway > MAX_PROOF_SKEW {
            return Err(format!("ssf.leeway must be 0..={MAX_PROOF_SKEW} seconds"));
        }
        if self.streams.is_empty() {
            return Err("[ssf] needs at least one [[ssf.streams]]".into());
        }
        let mut issuers = BTreeSet::new();
        let mut paths = BTreeSet::new();
        for stream in &self.streams {
            if !issuers.insert(&stream.issuer) {
                return Err(format!(
                    "ssf.streams: issuer {} is listed twice",
                    stream.issuer
                ));
            }
            stream.validate()?;
            if let Some(path) = &stream.push_path
                && !paths.insert(path)
            {
                return Err(format!("ssf.streams: push_path {path} is listed twice"));
            }
        }
        Ok(())
    }

    fn runtime(self) -> Result<SsfRuntime, String> {
        let store = Arc::new(visado_ssf::RevocationStore::new(
            self.capacity,
            self.horizon,
        ));
        let env = |name: &Option<String>| -> Result<Option<String>, String> {
            name.as_ref()
                .map(|n| std::env::var(n).map_err(|_| format!("{n} is not set")))
                .transpose()
        };
        let mut streams = Vec::new();
        for s in self.streams {
            let metadata_url = match &s.metadata_url {
                Some(url) => url.clone(),
                None => visado_ssf::metadata_url(&s.issuer)
                    .ok_or_else(|| format!("ssf.streams: issuer {} is not a URL", s.issuer))?,
            };
            let push_authorization = env(&s.push_authorization_env)?;
            if push_authorization
                .as_deref()
                .is_some_and(|a| a.trim().is_empty())
            {
                return Err("ssf.streams: push_authorization_env is empty".into());
            }
            let delivery = match s.delivery {
                SsfDelivery::Push => Delivery::Push {
                    path: s.push_path.clone().unwrap_or_default(),
                },
                SsfDelivery::Poll => Delivery::Poll {
                    endpoint: s.poll_endpoint.clone().unwrap_or_default(),
                    interval: Duration::from_secs(s.poll_interval),
                    max_events: s.max_events,
                },
            };
            let receiver = visado_ssf::Receiver::new(
                visado_ssf::StreamConfig {
                    issuer: s.issuer,
                    audiences: s.audiences,
                    subject_issuers: s.subject_issuers,
                    stream_id: s.stream_id.clone(),
                    critical_subject_members: s.critical_subject_members,
                    leeway: self.leeway,
                    max_staleness: s.max_staleness,
                    push_authorization,
                },
                Arc::clone(&store),
            );
            streams.push(Arc::new(Stream::new(
                receiver,
                metadata_url,
                delivery,
                env(&s.bearer_env)?,
                s.stream_id,
                s.verify_interval.map(Duration::from_secs),
                Duration::from_secs(s.key_refresh),
                Duration::from_millis(s.timeout_ms),
            )));
        }
        Ok(SsfRuntime { store, streams })
    }
}

impl SsfStreamConfig {
    fn validate(&self) -> Result<(), String> {
        let issuer = &self.issuer;
        let fail = |what: &str| Err(format!("ssf.streams {issuer}: {what}"));
        // SSF §7.1: the issuer is an https URL; a loopback http one is
        // allowed for a local Transmitter.
        if !is_https_or_loopback(issuer) || visado_ssf::metadata_url(issuer).is_none() {
            return fail(
                "issuer must be an https URL (or loopback http) without query or fragment",
            );
        }
        for (what, url) in [
            ("metadata_url", self.metadata_url.as_deref()),
            ("poll_endpoint", self.poll_endpoint.as_deref()),
        ] {
            if let Some(url) = url {
                check_no_userinfo(&format!("ssf.streams {issuer}: {what}"), url)?;
                if !is_https_or_loopback(url) {
                    return fail(&format!("{what} needs https (or loopback http)"));
                }
            }
        }
        if self.audiences.is_empty() || self.audiences.iter().any(|a| a.trim().is_empty()) {
            return fail("audiences needs at least one non-empty value");
        }
        if self.subject_issuers.is_empty()
            || self.subject_issuers.iter().any(|i| i.trim().is_empty())
        {
            return fail("subject_issuers needs at least one non-empty issuer");
        }
        match self.delivery {
            SsfDelivery::Push => {
                let Some(path) = &self.push_path else {
                    return fail("push delivery needs push_path");
                };
                if !path.starts_with('/')
                    || path.len() < 2
                    || path.contains(['?', '#', ' ', '{', '}', '*'])
                    || RESERVED_HTTP_PATHS
                        .iter()
                        .any(|r| path == r.trim_end_matches('/') || path.starts_with(r))
                {
                    return fail(
                        "push_path must be an absolute path the HTTP listener does not already serve",
                    );
                }
                if self.push_authorization_env.is_none() {
                    return fail(
                        "push delivery needs push_authorization_env: anyone who can reach the path could otherwise push",
                    );
                }
                if self.poll_endpoint.is_some() {
                    return fail("poll_endpoint is for poll delivery");
                }
            }
            SsfDelivery::Poll => {
                if self.poll_endpoint.is_none() {
                    return fail("poll delivery needs poll_endpoint");
                }
                if self.push_path.is_some() || self.push_authorization_env.is_some() {
                    return fail("push_path and push_authorization_env are for push delivery");
                }
                if self.poll_interval == 0 || self.max_events == 0 {
                    return fail("poll_interval and max_events must be positive");
                }
            }
        }
        if let Some(interval) = self.verify_interval
            && (interval == 0 || self.stream_id.is_none() || self.bearer_env.is_none())
        {
            return fail("verify_interval must be positive and needs stream_id and bearer_env");
        }
        // Without a bound, a stream that never delivers would leave every
        // revocation unenforced and the gate would allow: fail closed.
        let Some(max) = self.max_staleness else {
            return fail("max_staleness is required");
        };
        // A quiet stream proves itself only by polls or by verification
        // events; without either within the bound it is always stale.
        let proof = match self.delivery {
            SsfDelivery::Poll => Some(self.poll_interval),
            SsfDelivery::Push => self.verify_interval,
        };
        if proof.is_none_or(|every| every >= max) {
            return fail(
                "max_staleness must exceed poll_interval (poll) or verify_interval (push)",
            );
        }
        if self.timeout_ms == 0 || self.key_refresh == 0 {
            return fail("timeout_ms and key_refresh must be positive");
        }
        Ok(())
    }
}

impl AsorStatusConfig {
    /// Checked by `Config::validate`, before any file is read.
    fn validate(&self) -> Result<(), String> {
        if self.lists.is_empty() {
            return Err("asor.status.lists is empty".into());
        }
        let mut uris = BTreeSet::new();
        for list in &self.lists {
            check_no_userinfo("asor.status.lists uri", &list.uri)?;
            if list.uri.trim().is_empty() || !uris.insert(&list.uri) {
                return Err(format!(
                    "asor.status.lists: {:?} is empty or listed twice",
                    list.uri
                ));
            }
            // A list fetched over plain http could be swapped for an older
            // one that still verifies.
            if list.file.is_none() && !is_https_or_loopback(&list.uri) {
                return Err(format!(
                    "asor.status.lists: {} needs an https uri (or loopback), or a file",
                    list.uri
                ));
            }
        }
        if !(1..=MAX_STATUS_MAX_AGE).contains(&self.max_age) {
            return Err(format!(
                "asor.status.max_age must be 1..={MAX_STATUS_MAX_AGE} seconds"
            ));
        }
        if !(1..self.max_age).contains(&self.refresh) {
            return Err("asor.status.refresh must be at least 1 and less than max_age".into());
        }
        if !(1..=self.refresh.saturating_mul(1000)).contains(&self.timeout_ms) {
            return Err("asor.status.timeout_ms must be positive and at most refresh".into());
        }
        Ok(())
    }

    /// Builds the lists and loads the file ones, so a bad file stops
    /// startup.
    fn refresh(self, base: &Path) -> Result<StatusRefresh, String> {
        let anchors = asor_anchors(base, &self.trust_anchors)?;
        if anchors.is_empty() {
            return Err("asor.status needs at least one trust anchor".into());
        }
        let refresh = StatusRefresh {
            lists: Arc::new(visado_chain_asor::MemoryStatusLists::new()),
            verifier: visado_chain_asor::StatusListVerifier::new(anchors),
            sources: self
                .lists
                .into_iter()
                .map(|list| {
                    let source = list
                        .file
                        .map_or(Source::Http, |file| Source::File(base.join(file)));
                    (list.uri, source)
                })
                .collect(),
            max_age: i64::try_from(self.max_age).map_err(|e| e.to_string())?,
            refresh: Duration::from_secs(self.refresh),
            timeout: Duration::from_millis(self.timeout_ms),
        };
        refresh.load_files()?;
        Ok(refresh)
    }
}

fn asor_anchors(
    base: &Path,
    anchors: &[AatAnchorConfig],
) -> Result<Vec<visado_chain_asor::TrustAnchor>, String> {
    anchors
        .iter()
        .map(|anchor| {
            let key = anchor_key(base, anchor)?;
            let trusted = visado_chain_asor::TrustAnchor::new(anchor.issuer.clone(), key);
            Ok(match &anchor.kid {
                Some(kid) => trusted.with_kid(kid.clone()),
                None => trusted,
            })
        })
        .collect()
}

fn anchor_key(base: &Path, anchor: &AatAnchorConfig) -> Result<VerifyingKey, String> {
    let jwk: Jwk = read_json(&base.join(&anchor.jwk_file))?;
    jwk.to_verifying_key()
        .map_err(|e| format!("{}: {e}", anchor.jwk_file.display()))
}

/// A JWK set as a SPIFFE bundle or a JWKS endpoint serves it.
#[derive(Deserialize)]
struct JwkSet {
    keys: Vec<SetKey>,
}

#[derive(Deserialize)]
struct SetKey {
    kid: Option<String>,
    #[serde(rename = "use")]
    key_use: Option<String>,
    #[serde(flatten)]
    jwk: Jwk,
}

impl JwkSet {
    /// Every key with its `kid`. A key without `alg` (SPIRE writes none) gets
    /// the one algorithm its type allows: `ES256` for P-256, `EdDSA` for
    /// Ed25519. Any other key, a missing or repeated `kid`, or an empty set
    /// fails, so a bundle is never trusted only in part.
    fn verifying_keys(self, path: &Path) -> Result<Vec<(String, VerifyingKey)>, String> {
        let err = |m: &str| format!("{}: {m}", path.display());
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for key in self.keys {
            if key
                .key_use
                .as_deref()
                .is_some_and(|u| u != "sig" && u != "wit-svid")
            {
                continue;
            }
            let kid = key.kid.ok_or_else(|| err("a key has no kid"))?;
            if !seen.insert(kid.clone()) {
                return Err(err(&format!("kid {kid} appears twice")));
            }
            let mut jwk = key.jwk;
            if jwk.alg.is_none() {
                jwk.alg = match (jwk.kty.as_str(), jwk.crv.as_str()) {
                    ("EC", "P-256") => Some("ES256".into()),
                    ("OKP", "Ed25519") => Some("EdDSA".into()),
                    _ => return Err(err(&format!("key {kid}: unsupported key type"))),
                };
            }
            let verifying = jwk
                .to_verifying_key()
                .map_err(|e| err(&format!("key {kid}: {e}")))?;
            out.push((kid, verifying));
        }
        if out.is_empty() {
            return Err(err("no signing keys"));
        }
        Ok(out)
    }
}

/// Headers a user token header may not be: credentials and proofs visado
/// reads itself, the delegation chain headers, and headers the proxy or HTTP
/// itself owns.
const RESERVED_HEADERS: [&str; 18] = [
    "authorization",
    "proxy-authorization",
    "workload-identity-token",
    visado_credentials::DPOP_HEADER,
    visado_extauthz::DPOP_NONCE_HEADER,
    "txn-token",
    visado_extauthz::AAT_CHAIN_HEADER,
    visado_extauthz::AAT_POP_HEADER,
    "agent-delegation-chain",
    "host",
    "cookie",
    "x-forwarded-client-cert",
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Prefixes of reserved headers: HTTP message signatures, the body's
/// metadata and digest, and Envoy's own headers.
const RESERVED_HEADER_PREFIXES: [&str; 3] = ["signature", "content-", "x-envoy-"];

/// A lowercase HTTP field name (RFC 9110 §5.1) that is not a reserved header.
fn check_user_token_header(name: &str) -> Result<(), String> {
    let token = !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&b)
        });
    if !token {
        return Err(format!(
            "user_token_header {name:?} is not a lowercase HTTP header name"
        ));
    }
    if RESERVED_HEADERS.contains(&name)
        || RESERVED_HEADER_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
    {
        return Err(format!(
            "user_token_header {name:?} is a header visado or the proxy already uses"
        ));
    }
    Ok(())
}

/// The Transaction Token signing key from a private JWK: `OKP` Ed25519 or
/// `EC` P-256 through wimsey-jose, or `RSA` (at least 2048 bits) for `RS256`.
fn txn_signing_key(path: &Path) -> Result<(TxnSigningKey, serde_json::Value), String> {
    let value: serde_json::Value = read_json(path)?;
    if value.get("kty").and_then(serde_json::Value::as_str) == Some("RSA") {
        let key = TxnSigningKey::from_rsa_jwk(&value).map_err(|e| format!("signing key: {e}"))?;
        let public = key.public_jwk().map_err(|e| format!("signing key: {e}"))?;
        return Ok((key, public));
    }
    let private: PrivateJwk =
        serde_json::from_value(value).map_err(|e| format!("{}: {e}", path.display()))?;
    let key = private
        .to_signing_key()
        .map_err(|e| format!("signing key: {e}"))?;
    let public = serde_json::to_value(private.to_public()).map_err(|e| e.to_string())?;
    Ok((key.into(), public))
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Refuses a URL with userinfo (`user:password@`): it would be logged, and
/// credentials belong in `bearer_env`. The error does not repeat the URL.
fn check_no_userinfo(what: &str, url: &str) -> Result<(), String> {
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return Ok(());
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "{what} must not carry credentials (user:password@) in the URL"
        ));
    }
    Ok(())
}

/// `scheme://host:port` of `url`, for logs: no userinfo, path or query.
pub fn url_origin(url: &str) -> String {
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return "<invalid url>".into();
    };
    let host = parsed.host_str().unwrap_or("");
    match parsed.port_or_known_default() {
        Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    }
}

pub(crate) fn is_https_or_loopback(endpoint: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(endpoint) else {
        return false;
    };
    match url.scheme() {
        "https" => true,
        "http" => url.host_str().is_some_and(|host| {
            host == "localhost"
                || host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        }),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::Config;

    const BASE: &str = r#"
trust_domain = "td.example"
allowed_authorities = ["tools.td.example"]
default_scope = "read"
[signing_key]
kid = "k"
jwk_file = "k.json"
[pdp]
endpoint = "http://127.0.0.1:8181/access/v1/evaluation"
"#;

    fn parse(extra: &str) -> Result<(), String> {
        let config: Config =
            toml::from_str(&format!("{extra}\n{BASE}")).map_err(|e| e.to_string())?;
        config.validate()
    }

    /// Like `parse`, with `tables` after the base file.
    fn parse_tables(tables: &str) -> Result<(), String> {
        let config: Config =
            toml::from_str(&format!("{BASE}\n{tables}")).map_err(|e| e.to_string())?;
        config.validate()
    }

    #[test]
    fn defaults_are_valid_and_loopback() {
        parse("").unwrap();
        let config: Config = toml::from_str(BASE).unwrap();
        assert!(config.grpc_listen.ip().is_loopback());
        assert!(config.http_listen.ip().is_loopback());
        assert_eq!(config.pdp.timeout_ms, 150);
        assert!(!config.pdp.context_in_subject);
        let copying: Config =
            toml::from_str(&format!("{BASE}context_in_subject = true\n")).unwrap();
        assert!(copying.pdp.context_in_subject);
    }

    #[test]
    fn rejects_bad_values() {
        assert!(parse("txn_lifetime = 0").is_err());
        assert!(parse("txn_lifetime = 3600").is_err());
        assert!(parse("replay_capacity = 0").is_err());
        assert!(parse("replay_key_quota = 0").is_err());
        assert!(parse("replay_capacity = 10\nreplay_key_quota = 11").is_err());
        assert!(parse("replay_capacity = 10\nreplay_key_quota = 10").is_ok());
        assert!(parse("replay_client_quota = 0").is_err());
        assert!(parse("replay_capacity = 10\nreplay_client_quota = 11").is_err());
        assert!(parse("replay_capacity = 10\nreplay_client_quota = 10").is_ok());
        assert!(parse("max_signature_lifetime = 0").is_err());
        assert!(parse("max_signature_lifetime = 3600").is_err());
        assert!(parse("max_signature_lifetime = 120").is_ok());
        assert!(parse("max_proof_skew = 61").is_err());
        assert!(parse("max_proof_skew = 0").is_ok());
        assert!(parse("dpop_iat_window = 0").is_err());
        assert!(parse("dpop_iat_window = 3600").is_err());
        assert!(parse("dpop_iat_window = 10").is_ok());
        assert!(parse("unknown_key = 1").is_err());
        let blank: Config = toml::from_str(&BASE.replace("td.example", " ")).unwrap();
        assert!(blank.validate().is_err());
        let zero: Config = toml::from_str(&format!("{BASE}timeout_ms = 0\n")).unwrap();
        assert!(zero.validate().is_err());
    }

    #[test]
    fn rejects_duplicate_issuers() {
        let dup = r#"
[[oauth_issuers]]
issuer = "https://idp"
audience = "a"
jwks_file = "j"
[[oauth_issuers]]
issuer = "https://idp"
audience = "b"
jwks_file = "j"
"#;
        let config: Config = toml::from_str(&format!("{BASE}{dup}")).unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn aat_must_say_whether_a_chain_is_required() {
        let without = format!("{BASE}[aat]\naudiences = [\"a\"]\ntrust_anchors = []\n");
        assert!(toml::from_str::<Config>(&without).is_err());
        let with =
            format!("{BASE}[aat]\naudiences = [\"a\"]\ntrust_anchors = []\nrequired = true\n");
        assert!(toml::from_str::<Config>(&with).is_ok());
    }

    #[test]
    fn mtls_needs_distinct_trust_domains() {
        let bundle = |td: &str| {
            format!("[[mtls.trust_bundles]]\ntrust_domain = \"{td}\"\nca_file = \"ca.pem\"\n")
        };
        assert!(parse_tables(&bundle("td.example")).is_ok());
        assert!(parse_tables("[mtls]\ntrust_bundles = []\n").is_err());
        assert!(
            parse_tables(&format!("{}{}", bundle("td.example"), bundle("td.example"))).is_err()
        );
        assert!(parse_tables(&bundle("spiffe://td.example")).is_err());
        assert!(parse_tables(&bundle("")).is_err());
        let open = |extra: &str| {
            let config: Config = toml::from_str(&format!(
                "grpc_listen = \"0.0.0.0:9191\"\n{BASE}[mtls]\n{extra}[[mtls.trust_bundles]]\ntrust_domain = \"td.example\"\nca_file = \"ca.pem\"\n"
            ))
            .unwrap();
            config.validate()
        };
        assert!(open("").is_err());
        // The setting moved to the top level.
        assert!(open("grpc_reachable_only_by_proxy = true\n").is_err());
        let config: Config = toml::from_str(&format!(
            "grpc_listen = \"0.0.0.0:9191\"\ngrpc_reachable_only_by_proxy = true\n{BASE}[mtls]\n[[mtls.trust_bundles]]\ntrust_domain = \"td.example\"\nca_file = \"ca.pem\"\n"
        ))
        .unwrap();
        config.validate().unwrap();
        assert!(parse_tables("[[mtls.trust_bundles]]\ntrust_domain = \"td.example\"\nca_file = \"ca.pem\"\nchain = true\n").is_err());
    }

    #[test]
    fn a_reachable_grpc_listener_needs_client_certificates_or_a_closed_network() {
        let with = |top: &str, tables: &str| {
            let config: Config =
                toml::from_str(&format!("{top}{BASE}{tables}")).map_err(|e| e.to_string())?;
            config.validate()
        };
        let tls = "[grpc_tls]\ncert_file = \"c.pem\"\nkey_file = \"k.pem\"\n";
        let mtls = format!("{tls}client_ca_file = \"ca.pem\"\n");
        for listen in ["127.0.0.1:9191", "[::1]:9191"] {
            let top = format!("grpc_listen = \"{listen}\"\n");
            with(&top, "").unwrap();
            with(&top, tls).unwrap();
        }
        let remote = "grpc_listen = \"0.0.0.0:9191\"\n";
        assert!(with(remote, "").is_err());
        // TLS without client certificates still lets anyone call.
        assert!(with(remote, tls).is_err());
        with(remote, &mtls).unwrap();
        with(
            &format!("{remote}grpc_reachable_only_by_proxy = true\n"),
            "",
        )
        .unwrap();
        assert!(with(remote, "[grpc_tls]\ncert_file = \"c.pem\"\n").is_err());
    }

    #[test]
    fn jwt_svid_needs_an_audience_and_bundles() {
        let bundle =
            "[[jwt_svid.trust_bundles]]\ntrust_domain = \"td.example\"\nbundle_file = \"b.json\"\n";
        assert!(
            parse_tables(&format!(
                "[jwt_svid]\naudiences = [\"spiffe://td.example/visado\"]\n{bundle}"
            ))
            .is_ok()
        );
        assert!(parse_tables(&format!("[jwt_svid]\naudiences = []\n{bundle}")).is_err());
        assert!(parse_tables(&format!("[jwt_svid]\naudiences = [\" \"]\n{bundle}")).is_err());
        assert!(parse_tables("[jwt_svid]\naudiences = [\"a\"]\ntrust_bundles = []\n").is_err());
        assert!(
            toml::from_str::<Config>(&format!("{BASE}[jwt_svid]\ntrust_bundles = []\n")).is_err()
        );
    }

    #[test]
    fn loads_svid_trust_bundles_relative_to_the_file() {
        use visado_testkit::{certificate_pem, jwt_bundle, workload_ca};
        let dir = std::env::temp_dir().join(format!("visado-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/local/keys/txn-signing.private.jwk.json");
        std::fs::copy(key, dir.join("k.json")).unwrap();
        std::fs::write(
            dir.join("ca.pem"),
            certificate_pem(workload_ca().certificate_der()),
        )
        .unwrap();
        std::fs::write(dir.join("b.json"), jwt_bundle().to_string()).unwrap();
        let tables = "[mtls]\n[[mtls.trust_bundles]]\ntrust_domain = \"td.example\"\nca_file = \"ca.pem\"\n\
            [jwt_svid]\naudiences = [\"spiffe://td.example/visado\"]\n\
            [[jwt_svid.trust_bundles]]\ntrust_domain = \"td.example\"\nbundle_file = \"b.json\"\n";
        let path = dir.join("visado.toml");
        std::fs::write(&path, format!("{BASE}{tables}")).unwrap();
        let loaded = Config::load(&path);

        std::fs::write(dir.join("ca.pem"), "not a certificate").unwrap();
        let bad_ca = Config::load(&path);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(loaded.is_ok());
        assert!(bad_ca.is_err());
    }

    #[test]
    fn an_rsa_signing_key_mints_rs256() {
        use visado_txn_token::{Scope, TxnTokenClaims, Validation, mint_with, verify};
        let fixtures =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../txn-token/tests/fixtures");
        let dir = std::env::temp_dir().join(format!("visado-rsa-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(
            fixtures.join("rsa-2048.private.jwk.json"),
            dir.join("k.json"),
        )
        .unwrap();
        let path = dir.join("visado.toml");
        std::fs::write(&path, BASE).unwrap();
        let loaded = Config::load(&path);
        // A public key alone, or one under 2048 bits, is refused at startup.
        std::fs::copy(
            fixtures.join("rsa-1024.public.jwk.json"),
            dir.join("k.json"),
        )
        .unwrap();
        let weak = Config::load(&path);
        std::fs::remove_dir_all(&dir).unwrap();
        let loaded = loaded.unwrap();
        assert!(weak.is_err());

        assert_eq!(loaded.public_jwk["kty"], "RSA");
        assert_eq!(loaded.public_jwk["alg"], "RS256");
        assert!(loaded.public_jwk.get("d").is_none());
        let claims = TxnTokenClaims {
            iss: None,
            iat: 1_000,
            aud: "td.example".into(),
            exp: 1_060,
            txn: "t".into(),
            sub: "s".into(),
            scope: Scope::parse("read"),
            req_wl: "w".into(),
            tctx: None,
            rctx: None,
        };
        let gate = &loaded.gate;
        let token = mint_with(&claims, Some(&gate.kid), &gate.signing_key).unwrap();
        let keys = gate.signing_key.key_set(&gate.kid);
        assert!(verify(&token, &keys, &Validation::new("td.example", 1_010)).is_ok());
    }

    #[test]
    fn a_wit_issuer_takes_keys_or_a_jwks_file() {
        let issuer =
            |body: &str| format!("{BASE}[[wit_issuers]]\ntrust_domain = \"td.example\"\n{body}");
        let config: Config = toml::from_str(&issuer("jwks_file = \"b.json\"\n")).unwrap();
        assert!(config.validate().is_ok());
        let config: Config = toml::from_str(&issuer("")).unwrap();
        assert!(config.validate().is_err(), "neither");
        let both = "jwks_file = \"b.json\"\nkeys = [{ kid = \"k\", jwk_file = \"k.json\" }]\n";
        let config: Config = toml::from_str(&issuer(both)).unwrap();
        assert!(config.validate().is_err(), "both");
    }

    #[test]
    fn a_jwks_file_is_trusted_whole_or_not_at_all() {
        use super::JwkSet;
        use std::path::Path;
        let ec = serde_json::json!({"kty": "EC", "crv": "P-256",
            "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"});
        let with = |extra: serde_json::Value| {
            let mut key = ec.clone();
            key.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            key
        };
        let keys = |keys: Vec<serde_json::Value>| -> Result<usize, String> {
            let set: JwkSet = serde_json::from_value(serde_json::json!({ "keys": keys })).unwrap();
            set.verifying_keys(Path::new("b.json")).map(|k| k.len())
        };
        // SPIRE's WIT bundle: kid, no alg, no use.
        assert_eq!(keys(vec![with(serde_json::json!({"kid": "a"}))]), Ok(1));
        // Keys for other SVID types in the same bundle are skipped.
        assert_eq!(
            keys(vec![
                with(serde_json::json!({"kid": "a"})),
                with(serde_json::json!({"kid": "b", "use": "x509-svid"})),
            ]),
            Ok(1)
        );
        assert!(keys(vec![]).is_err(), "empty");
        assert!(keys(vec![ec.clone()]).is_err(), "no kid");
        assert!(
            keys(vec![
                with(serde_json::json!({"kid": "a"})),
                with(serde_json::json!({"kid": "a"}))
            ])
            .is_err(),
            "repeated kid"
        );
        assert!(
            keys(vec![with(serde_json::json!({"kid": "a", "alg": "EdDSA"}))]).is_err(),
            "alg disagrees with the key"
        );
        assert!(
            keys(vec![
                serde_json::json!({"kid": "r", "kty": "RSA", "crv": "", "x": "", "n": "AQAB"})
            ])
            .is_err(),
            "unsupported key"
        );
    }

    #[test]
    fn asor_must_say_whether_a_chain_is_required() {
        let without = format!("{BASE}[asor]\naudiences = [\"a\"]\ntrust_anchors = []\n");
        assert!(toml::from_str::<Config>(&without).is_err());
        let with =
            format!("{BASE}[asor]\naudiences = [\"a\"]\ntrust_anchors = []\nrequired = false\n");
        assert!(toml::from_str::<Config>(&with).is_ok());
    }

    #[test]
    fn act_must_say_whether_a_chain_is_required() {
        let issuer =
            "[[oauth_issuers]]\nissuer = \"https://idp\"\naudience = \"a\"\njwks_file = \"j\"\n";
        assert!(toml::from_str::<Config>(&format!("{BASE}{issuer}[act]\n")).is_err());
        assert!(parse_tables(&format!("{issuer}[act]\nrequired = false\n")).is_ok());
        let config: Config =
            toml::from_str(&format!("{BASE}{issuer}[act]\nrequired = true\n")).unwrap();
        let act = config.act.unwrap();
        assert_eq!(act.max_actors, visado_chain_act::DEFAULT_MAX_ACTORS);
        assert!(act.actors.is_empty());
    }

    #[test]
    fn act_settings_are_checked() {
        let issuer =
            "[[oauth_issuers]]\nissuer = \"https://idp\"\naudience = \"a\"\njwks_file = \"j\"\n";
        let act = |extra: &str| parse_tables(&format!("{issuer}[act]\nrequired = true\n{extra}"));
        assert!(act("max_actors = 1\n").is_ok());
        assert!(act("max_actors = 32\n").is_ok());
        assert!(act("max_actors = 0\n").is_err());
        assert!(act("max_actors = 33\n").is_err());
        assert!(act("unknown = 1\n").is_err());
        assert!(
            act("[act.actors]\n\"agent-b-client\" = \"spiffe://td.example/agent-b\"\n").is_ok()
        );
        assert!(act("[act.actors]\n\"agent-b-client\" = \" \"\n").is_err());
        assert!(act("[act.actors]\n\"\" = \"spiffe://td.example/agent-b\"\n").is_err());
        // An act chain is read from an access token, so an issuer is needed.
        assert!(parse_tables("[act]\nrequired = true\n").is_err());
    }

    #[test]
    fn chain_formats_must_agree_on_required() {
        let issuer =
            "[[oauth_issuers]]\nissuer = \"https://idp\"\naudience = \"a\"\njwks_file = \"j\"\n";
        let tables = |aat: bool, asor: Option<bool>, act: Option<bool>| {
            let asor = asor.map_or(String::new(), |r| {
                format!("[asor]\naudiences = [\"a\"]\ntrust_anchors = []\nrequired = {r}\n")
            });
            let act = act.map_or(String::new(), |r| format!("[act]\nrequired = {r}\n"));
            let t = format!(
                "{issuer}[aat]\naudiences = [\"a\"]\ntrust_anchors = []\nrequired = {aat}\n{asor}{act}"
            );
            parse_tables(&t)
        };
        assert!(tables(true, None, Some(true)).is_ok());
        assert!(tables(false, Some(false), Some(false)).is_ok());
        let err = tables(true, None, Some(false)).unwrap_err();
        assert!(err.contains("same required value"), "{err}");
        assert!(tables(false, Some(true), None).is_err());
        assert!(tables(true, Some(true), Some(false)).is_err());
    }

    #[test]
    fn plain_http_only_to_loopback() {
        for ok in [
            "https://pdp.example/x",
            "http://localhost:8181/x",
            "http://127.0.0.1/x",
            "http://127.0.0.2/x",
            "http://[::1]:80/x",
        ] {
            assert!(super::is_https_or_loopback(ok), "{ok}");
        }
        for bad in [
            "http://localhost.evil.example/1",
            "http://127.0.0.1.evil.example/1",
            "http://[::1].evil.example/1",
            "http://localhost@status.example/1",
            "http://pdp.example/x",
            "ftp://127.0.0.1/x",
            "localhost/x",
        ] {
            assert!(!super::is_https_or_loopback(bad), "{bad}");
        }
    }

    #[test]
    fn the_chain_view_is_off_by_default() {
        let config: Config = toml::from_str(BASE).unwrap();
        assert!(!config.chain_view.enabled);
        assert_eq!(config.chain_view.capacity, 256);
        parse_tables("[chain_view]\nenabled = true").unwrap();
    }

    #[test]
    fn chain_view_hosts_have_no_port() {
        let parse = |hosts: &str| {
            let config: Config = toml::from_str(&format!(
                "{BASE}\n[chain_view]\nenabled = true\nallowed_hosts = [{hosts}]"
            ))
            .map_err(|e| e.to_string())?;
            config.validate()
        };
        parse(r#""localhost", "127.0.0.1", "[::1]""#).unwrap();
        assert!(parse(r#""localhost:8080""#).is_err());
        assert!(parse(r#""[::1]:8080""#).is_err());
        assert!(parse(r#""::1""#).is_err());
    }

    #[test]
    fn the_chain_view_stays_on_loopback_unless_allowed() {
        let remote = "http_listen = \"0.0.0.0:8080\"";
        let parse_remote = |view: &str| {
            let config: Config =
                toml::from_str(&format!("{remote}\n{BASE}\n{view}")).map_err(|e| e.to_string())?;
            config.validate()
        };
        parse_remote("").unwrap();
        parse_remote("[chain_view]\nenabled = false").unwrap();
        let err = parse_remote("[chain_view]\nenabled = true").unwrap_err();
        assert!(err.contains("allow_remote"), "{err}");
        parse_remote("[chain_view]\nenabled = true\nallow_remote = true").unwrap();
    }

    #[test]
    fn chain_view_settings_are_checked() {
        assert!(parse_tables("[chain_view]\nenabled = true\ncapacity = 0").is_ok());
        assert!(parse_tables("[chain_view]\nenabled = true\ncapacity = 10001").is_err());
        assert!(parse_tables("[chain_view]\nenabled = true\nallowed_hosts = []").is_err());
        assert!(
            parse_tables("[chain_view]\nenabled = true\nallowed_hosts = [\"Localhost\"]").is_err()
        );
        assert!(
            parse_tables("[chain_view]\nenabled = true\nallowed_hosts = [\"visado.internal\"]")
                .is_ok()
        );
        assert!(parse_tables("[chain_view]\nenabled = true\nport = 1").is_err());
    }

    fn asor_status(status: &str) -> String {
        format!(
            "[asor]\naudiences = [\"a\"]\ntrust_anchors = []\nrequired = true\n\
             [asor.status]\ntrust_anchors = []\n{status}"
        )
    }

    #[test]
    fn asor_status_settings_are_checked() {
        let list = "lists = [{ uri = \"https://s.example/1\" }]\n";
        parse_tables(&asor_status(list)).unwrap();
        let config: Config = toml::from_str(&format!("{BASE}{}", asor_status(list))).unwrap();
        let status = config.asor.unwrap().status.unwrap();
        assert_eq!(
            (status.max_age, status.refresh, status.timeout_ms),
            (300, 60, 2000)
        );
        parse_tables(&asor_status(
            "lists = [{ uri = \"http://127.0.0.1:8080/1\" }]\n",
        ))
        .unwrap();
        parse_tables(&asor_status(
            "lists = [{ uri = \"http://s.example/1\", file = \"l.jwt\" }]\n",
        ))
        .unwrap();
        for bad in [
            "lists = []\n",
            "lists = [{ uri = \"\" }]\n",
            "lists = [{ uri = \"http://s.example/1\" }]\n",
            "lists = [{ uri = \"https://s.example/1\" }, { uri = \"https://s.example/1\" }]\n",
            &format!("{list}max_age = 0\n"),
            &format!("{list}max_age = 86401\n"),
            &format!("{list}refresh = 300\n"),
            &format!("{list}refresh = 0\n"),
            &format!("{list}timeout_ms = 0\n"),
            &format!("{list}timeout_ms = 60001\n"),
            &format!("{list}ttl = 1\n"),
        ] {
            assert!(parse_tables(&asor_status(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn asor_status_files_must_verify_at_startup() {
        use visado_testkit::{
            ASOR_ISSUER, STATUS_LIST_ISSUER, STATUS_LIST_URI, asor_anchor_key, status_list_key,
            status_list_lst, status_list_token,
        };
        use wimsey_jose::Jwk;
        let dir = std::env::temp_dir().join(format!("visado-status-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/local/keys/txn-signing.private.jwk.json");
        std::fs::copy(key, dir.join("k.json")).unwrap();
        let jwk = |key: &wimsey_jose::SigningKey| {
            serde_json::to_string(&Jwk::from_verifying_key(&key.verifying_key())).unwrap()
        };
        std::fs::write(dir.join("asor.json"), jwk(&asor_anchor_key())).unwrap();
        std::fs::write(dir.join("status.json"), jwk(&status_list_key())).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let list = |sub: &str| {
            status_list_token(
                &serde_json::json!({ "alg": "Ed25519", "typ": "statuslist+jwt" }),
                &serde_json::json!({
                    "sub": sub, "iat": now, "exp": now + 3600,
                    "status_list": { "bits": 1, "lst": status_list_lst(1, &[0, 1]) },
                }),
            )
        };
        let tables = format!(
            "[asor]\naudiences = [\"a\"]\nrequired = true\n\
             trust_anchors = [{{ issuer = \"{ASOR_ISSUER}\", jwk_file = \"asor.json\" }}]\n\
             [asor.status]\n\
             trust_anchors = [{{ issuer = \"{STATUS_LIST_ISSUER}\", jwk_file = \"status.json\" }}]\n\
             lists = [{{ uri = \"{STATUS_LIST_URI}\", file = \"list.jwt\" }}]\n"
        );
        let path = dir.join("visado.toml");
        std::fs::write(&path, format!("{BASE}{tables}")).unwrap();
        let missing = Config::load(&path).err();
        std::fs::write(dir.join("list.jwt"), list(STATUS_LIST_URI) + "\n").unwrap();
        let loaded = Config::load(&path).map(|l| l.asor_status.is_some());
        std::fs::write(dir.join("list.jwt"), list("https://other.example/1")).unwrap();
        let other = Config::load(&path).err();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(missing.is_some_and(|e| e.contains("could not be fetched")));
        assert_eq!(loaded, Ok(true));
        assert!(other.is_some_and(|e| e.contains("sub is not the uri")));
    }

    /// `max_proof_skew` reaches every proof check: the authenticator's, the
    /// AAT PoP and the asor leaf proof.
    #[test]
    fn the_proof_skew_reaches_the_chain_verifiers() {
        use visado_testkit::{AAT_ISSUER, ASOR_ISSUER, aat_anchor_key, asor_anchor_key};
        use wimsey_jose::Jwk;
        let dir = std::env::temp_dir().join(format!("visado-skew-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/local/keys/txn-signing.private.jwk.json");
        std::fs::copy(key, dir.join("k.json")).unwrap();
        let jwk = |key: &wimsey_jose::SigningKey| {
            serde_json::to_string(&Jwk::from_verifying_key(&key.verifying_key())).unwrap()
        };
        std::fs::write(dir.join("aat.json"), jwk(&aat_anchor_key())).unwrap();
        std::fs::write(dir.join("asor.json"), jwk(&asor_anchor_key())).unwrap();
        let path = dir.join("visado.toml");
        let base = format!("max_proof_skew = 2\n{BASE}");
        std::fs::write(
            &path,
            format!(
                "{base}[aat]\naudiences = [\"a\"]\nrequired = false\n\
                 trust_anchors = [{{ issuer = \"{AAT_ISSUER}\", jwk_file = \"aat.json\" }}]\n\
                 [asor]\naudiences = [\"a\"]\nrequired = false\n\
                 trust_anchors = [{{ issuer = \"{ASOR_ISSUER}\", jwk_file = \"asor.json\" }}]\n"
            ),
        )
        .unwrap();
        let loaded = Config::load(&path);
        std::fs::remove_dir_all(&dir).unwrap();
        let loaded = loaded.unwrap();
        assert_eq!(loaded.gate.aat.unwrap().limits().pop_max_future, 2);
        assert_eq!(loaded.gate.asor.unwrap().limits().proof_max_future, 2);
    }

    #[test]
    fn a_chain_anchor_key_is_never_an_oauth_issuer_key() {
        use visado_testkit::{AAT_ISSUER, ASOR_ISSUER, aat_anchor_key, asor_anchor_key, oauth_key};
        use wimsey_jose::{Algorithm, Jwk, SigningKey};
        let dir = std::env::temp_dir().join(format!("visado-anchors-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/local/keys/txn-signing.private.jwk.json");
        std::fs::copy(key, dir.join("k.json")).unwrap();
        let jwk = |key: &SigningKey| {
            serde_json::to_string(&Jwk::from_verifying_key(&key.verifying_key())).unwrap()
        };
        // The same key as an OAuth issuer publishes it: `EdDSA`, with a kid.
        let jwks = |key: &SigningKey| {
            let key = key.clone().with_algorithm(Algorithm::EdDsa).unwrap();
            let mut jwk =
                serde_json::to_value(Jwk::from_verifying_key(&key.verifying_key())).unwrap();
            jwk["kid"] = serde_json::json!("k1");
            jwk["use"] = serde_json::json!("sig");
            serde_json::json!({ "keys": [jwk] }).to_string()
        };
        std::fs::write(dir.join("asor.json"), jwk(&asor_anchor_key())).unwrap();
        std::fs::write(dir.join("aat.json"), jwk(&aat_anchor_key())).unwrap();
        std::fs::write(dir.join("idp.json"), jwks(&oauth_key())).unwrap();
        std::fs::write(dir.join("asor-idp.json"), jwks(&asor_anchor_key())).unwrap();
        std::fs::write(dir.join("aat-idp.json"), jwks(&aat_anchor_key())).unwrap();
        // An OKP key on P-256 parses but has no RFC 7638 thumbprint, so it
        // could not be compared with the anchors.
        let mut odd: serde_json::Value = serde_json::from_str(&jwks(&oauth_key())).unwrap();
        odd["keys"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({ "kty": "OKP", "crv": "P-256", "x": "AAAA", "kid": "k2" }));
        std::fs::write(dir.join("odd-idp.json"), odd.to_string()).unwrap();
        let path = dir.join("visado.toml");
        let load = |jwks_file: &str| {
            let tables = format!(
                "[[oauth_issuers]]\nissuer = \"https://idp\"\naudience = \"a\"\njwks_file = \"{jwks_file}\"\n\
                 [aat]\naudiences = [\"a\"]\nrequired = true\n\
                 trust_anchors = [{{ issuer = \"{AAT_ISSUER}\", jwk_file = \"aat.json\" }}]\n\
                 [asor]\naudiences = [\"a\"]\nrequired = true\n\
                 trust_anchors = [{{ issuer = \"{ASOR_ISSUER}\", jwk_file = \"asor.json\" }}]\n"
            );
            std::fs::write(&path, format!("{BASE}{tables}")).unwrap();
            Config::load(&path).err()
        };
        let distinct = load("idp.json");
        let asor = load("asor-idp.json");
        let aat = load("aat-idp.json");
        let odd = load("odd-idp.json");
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(
            odd.as_ref()
                .is_some_and(|e| e.contains("no RFC 7638 thumbprint")),
            "a key without a thumbprint must stop startup"
        );
        assert_eq!(distinct, None);
        assert!(
            asor.as_ref()
                .is_some_and(|e| e.contains("[asor] https://asor.td.example trust anchor")),
            "an [asor] anchor key in an OAuth JWKS did not stop startup"
        );
        assert!(
            aat.as_ref()
                .is_some_and(|e| e.contains("[aat] https://aat.td.example trust anchor")),
            "an [aat] anchor key in an OAuth JWKS did not stop startup"
        );
    }

    #[test]
    fn user_token_header_is_a_free_lowercase_header_name() {
        for ok in ["x-user-token", "x-subject-token", "user_token"] {
            parse(&format!("user_token_header = \"{ok}\"")).unwrap();
        }
        for bad in [
            "",
            "X-User-Token",
            "x user",
            "x-user:",
            ":authority",
            "authorization",
            "proxy-authorization",
            "dpop",
            "dpop-nonce",
            "workload-identity-token",
            "txn-token",
            "aat-chain",
            "aat-pop",
            "agent-delegation-chain",
            "signature",
            "signature-input",
            "signature-agent",
            "content-digest",
            "content-type",
            "host",
            "cookie",
            "x-forwarded-client-cert",
            "x-envoy-original-path",
            "transfer-encoding",
        ] {
            assert!(
                parse(&format!("user_token_header = \"{bad}\"")).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_remote_pdp_needs_https_unless_insecure_http_is_allowed() {
        let with = |endpoint: &str, extra: &str| {
            let config: Config = toml::from_str(&format!(
                "{}{extra}",
                BASE.replace("http://127.0.0.1:8181/access/v1/evaluation", endpoint)
            ))
            .unwrap();
            config.validate()
        };
        with("https://pdp.example/access/v1/evaluation", "").unwrap();
        with("http://127.0.0.1:8181/e", "").unwrap();
        with("http://[::1]:8181/e", "").unwrap();
        with("http://localhost:8181/e", "").unwrap();
        assert!(with("http://pdp:8181/e", "").is_err());
        assert!(with("http://10.0.0.1:8181/e", "").is_err());
        assert!(with("ftp://pdp/e", "").is_err());
        assert!(with("not a url", "").is_err());
        with("http://pdp:8181/e", "allow_insecure_http = true\n").unwrap();
        assert!(with("ftp://pdp/e", "allow_insecure_http = true\n").is_err());
        // A bearer token never goes over plain http to another host.
        assert!(
            with(
                "http://pdp:8181/e",
                "allow_insecure_http = true\nbearer_env = \"T\"\n"
            )
            .is_err()
        );
        with("https://pdp/e", "bearer_env = \"T\"\n").unwrap();
    }

    #[test]
    fn configured_urls_carry_no_credentials() {
        let pdp = |endpoint: &str| {
            let config: Config = toml::from_str(
                &BASE.replace("http://127.0.0.1:8181/access/v1/evaluation", endpoint),
            )
            .unwrap();
            config.validate()
        };
        pdp("https://pdp.example/e").unwrap();
        // The assertion messages name the case, never the URL or the error,
        // so a test failure does not print the credentials either.
        for (case, bad) in [
            ("user and password", "https://user:secret@pdp.example/e"),
            ("user only", "https://user@pdp.example/e"),
            ("password only", "https://:secret@pdp.example/e"),
            ("loopback", "http://user:secret@127.0.0.1:8181/e"),
        ] {
            let refused = pdp(bad).is_err_and(|e| {
                e.contains("credentials") && !e.contains("secret") && !e.contains("user@")
            });
            assert!(
                refused,
                "pdp.endpoint with userinfo ({case}) was accepted or echoed"
            );
        }
        let otlp = |endpoint: &str| {
            parse_tables(&format!("[telemetry]\notlp_endpoint = \"{endpoint}\"\n"))
        };
        otlp("http://jaeger:4317").unwrap();
        assert!(otlp("http://u:p@jaeger:4317").is_err());
        let status = |uri: &str| {
            parse_tables(&format!(
                "[asor]\naudiences = [\"a\"]\ntrust_anchors = []\nrequired = true\n\
                 [asor.status]\ntrust_anchors = []\nlists = [{{ uri = \"{uri}\" }}]\n"
            ))
        };
        status("https://status.example/1").unwrap();
        let refused = status("https://u:secret@status.example/1")
            .is_err_and(|e| e.contains("credentials") && !e.contains("secret"));
        assert!(
            refused,
            "a status list uri with userinfo was accepted or echoed"
        );
    }

    #[test]
    fn url_origin_keeps_only_scheme_host_and_port() {
        use super::url_origin;
        assert_eq!(
            url_origin("http://user:secret@pdp:8181/access/v1/evaluation?x=1"),
            "http://pdp:8181"
        );
        assert_eq!(
            url_origin("https://pdp.example/e"),
            "https://pdp.example:443"
        );
        assert_eq!(url_origin("http://[::1]:8181/e"), "http://[::1]:8181");
        assert_eq!(url_origin("not a url"), "<invalid url>");
    }

    #[test]
    fn pdp_bearer_needs_tls() {
        let remote = BASE.replace("http://127.0.0.1:8181", "http://pdp.example");
        let config: Config = toml::from_str(&format!("{remote}bearer_env = \"T\"\n")).unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn dpop_nonce_settings_are_checked() {
        parse_tables("[dpop]\nrequire_nonce = true\n").unwrap();
        parse_tables("[dpop]\nrequire_nonce = true\nnonce_lifetime = 3600\n").unwrap();
        assert!(parse_tables("[dpop]\nrequire_nonce = true\nnonce_lifetime = 0\n").is_err());
        assert!(parse_tables("[dpop]\nrequire_nonce = true\nnonce_lifetime = 3601\n").is_err());
        assert!(parse_tables("[dpop]\nnonce_key_files = [\"k\"]\n").is_err());
        assert!(parse_tables("[dpop]\nrequire_nonces = true\n").is_err());
        let config: Config = toml::from_str(BASE).unwrap();
        assert!(!config.dpop.require_nonce);
        assert_eq!(config.dpop.nonce_lifetime, 300);
    }

    #[test]
    fn dpop_nonce_keys_load_from_files_or_are_made_at_startup() {
        use super::NonceKeys;
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        use visado_credentials::Nonces;
        let dir = std::env::temp_dir().join(format!("visado-nonce-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/local/keys/txn-signing.private.jwk.json");
        std::fs::copy(key, dir.join("k.json")).unwrap();
        std::fs::write(dir.join("new.key"), URL_SAFE_NO_PAD.encode([1; 32]) + "\n").unwrap();
        std::fs::write(dir.join("old.key"), URL_SAFE_NO_PAD.encode([2; 40])).unwrap();
        std::fs::write(dir.join("short.key"), URL_SAFE_NO_PAD.encode([3; 31])).unwrap();
        std::fs::write(
            dir.join("padded.key"),
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        )
        .unwrap();
        let path = dir.join("visado.toml");
        let load = |dpop: &str| {
            std::fs::write(&path, format!("{BASE}[dpop]\nrequire_nonce = true\n{dpop}")).unwrap();
            Config::load(&path)
        };
        let files = load("nonce_key_files = [\"new.key\", \"old.key\"]\nnonce_lifetime = 60\n");
        let generated = load("");
        let short = load("nonce_key_files = [\"short.key\"]\n").err();
        let padded = load("nonce_key_files = [\"padded.key\"]\n").err();
        let missing = load("nonce_key_files = [\"absent.key\"]\n").err();
        std::fs::write(&path, BASE).unwrap();
        let off = Config::load(&path).map(|l| l.authenticator.dpop_nonces().is_some());
        std::fs::remove_dir_all(&dir).unwrap();

        let files = files.unwrap();
        assert_eq!(files.dpop_nonce_keys, Some(NonceKeys::Files(2)));
        let nonces = files.authenticator.dpop_nonces().unwrap();
        assert_eq!(nonces.lifetime(), 60);
        let now = 1_800_000_000;
        // The first file issues; both are accepted.
        let new = Nonces::new(&[1; 32], 60).unwrap();
        let old = Nonces::new(&[2; 40], 60).unwrap();
        assert_eq!(new.check(&nonces.issue(now), now), Ok(now));
        assert_eq!(nonces.check(&old.issue(now), now), Ok(now));

        let generated = generated.unwrap();
        assert_eq!(generated.dpop_nonce_keys, Some(NonceKeys::Generated));
        let made = generated.authenticator.dpop_nonces().unwrap();
        assert!(made.check(&made.issue(now), now).is_ok());
        assert!(new.check(&made.issue(now), now).is_err());

        assert!(short.is_some_and(|e| e.contains("at least 32 bytes")));
        assert!(padded.is_some_and(|e| e.contains("base64url")));
        assert!(missing.is_some_and(|e| e.contains("absent.key")));
        assert_eq!(off, Ok(false));
    }

    const PUSH: &str = r#"
[ssf]
[[ssf.streams]]
issuer = "https://ssf.idp.example"
audiences = ["https://visado.td.example/ssf"]
subject_issuers = ["https://idp.example"]
delivery = "push"
push_path = "/ssf/events"
push_authorization_env = "VISADO_SSF_PUSH"
bearer_env = "VISADO_SSF_TOKEN"
stream_id = "s0"
verify_interval = 300
max_staleness = 900
"#;

    const POLL: &str = r#"
[ssf]
horizon = 7200
[[ssf.streams]]
issuer = "https://ssf.idp.example/tenant-1"
audiences = ["https://visado.td.example/ssf"]
subject_issuers = ["https://idp.example"]
delivery = "poll"
poll_endpoint = "https://ssf.idp.example/poll"
bearer_env = "VISADO_SSF_TOKEN"
stream_id = "s1"
verify_interval = 300
max_staleness = 900
"#;

    #[test]
    fn ssf_streams_are_checked() {
        parse_tables(PUSH).unwrap();
        parse_tables(POLL).unwrap();
        let bad = [
            (
                PUSH.replace("https://ssf.idp.example", "http://ssf.idp.example"),
                "https URL",
            ),
            (
                PUSH.replace(
                    "\"https://ssf.idp.example\"",
                    "\"https://ssf.idp.example/?x=1\"",
                ),
                "without query",
            ),
            (
                PUSH.replace("[\"https://visado.td.example/ssf\"]", "[]"),
                "audiences",
            ),
            (
                PUSH.replace("[\"https://idp.example\"]", "[\" \"]"),
                "subject_issuers",
            ),
            (
                PUSH.replace("push_path = \"/ssf/events\"\n", ""),
                "needs push_path",
            ),
            (PUSH.replace("/ssf/events", "/healthz"), "push_path"),
            (PUSH.replace("/ssf/events", "/.well-known/x"), "push_path"),
            (PUSH.replace("/ssf/events", "ssf"), "push_path"),
            (
                PUSH.replace("push_authorization_env = \"VISADO_SSF_PUSH\"\n", ""),
                "push_authorization_env",
            ),
            (
                PUSH.replace("max_staleness = 900", "max_staleness = 60"),
                "max_staleness",
            ),
            (
                PUSH.replace("max_staleness = 900\n", ""),
                "max_staleness is required",
            ),
            (
                PUSH.replace("verify_interval = 300\n", ""),
                "max_staleness must exceed",
            ),
            (
                PUSH.replace("delivery = \"push\"", "delivery = \"poll\""),
                "poll_endpoint",
            ),
            (
                POLL.replace(
                    "https://ssf.idp.example/poll",
                    "http://ssf.idp.example/poll",
                ),
                "poll_endpoint needs https",
            ),
            (
                POLL.replace(
                    "https://ssf.idp.example/poll",
                    "https://u:p@ssf.idp.example/poll",
                ),
                "credentials",
            ),
            (
                POLL.replace("max_staleness = 900", "max_staleness = 10"),
                "max_staleness",
            ),
            (POLL.replace("stream_id = \"s1\"\n", ""), "verify_interval"),
            (POLL.replace("horizon = 7200", "horizon = 0"), "ssf.horizon"),
            (
                POLL.replace("horizon = 7200", "capacity = 0"),
                "ssf.capacity",
            ),
            (POLL.replace("horizon = 7200", "leeway = 600"), "ssf.leeway"),
            ("[ssf]\nstreams = []\n".to_owned(), "at least one"),
            (
                format!("{PUSH}{}", PUSH.replace("[ssf]\n", "")),
                "listed twice",
            ),
        ];
        for (tables, expected) in bad {
            let err = parse_tables(&tables).unwrap_err();
            assert!(err.contains(expected), "{tables}: {err}");
        }
        // Two push streams may not share a path.
        let second = PUSH
            .replace("[ssf]\n", "")
            .replace("https://ssf.idp.example", "https://other.idp.example");
        assert!(
            parse_tables(&format!("{PUSH}{second}"))
                .unwrap_err()
                .contains("push_path")
        );
    }

    #[test]
    fn ssf_secrets_come_from_the_environment() {
        let config: Config = toml::from_str(&format!(
            "{BASE}\n{}",
            PUSH.replace("VISADO_SSF_PUSH", "VISADO_TEST_SURELY_UNSET_7F3A")
        ))
        .unwrap();
        config.validate().unwrap();
        let err = config.ssf.unwrap().runtime().err().unwrap();
        assert!(
            err.contains("VISADO_TEST_SURELY_UNSET_7F3A is not set"),
            "{err}"
        );
    }
}
