# visado-ssf

Receives OpenID Shared Signals: Security Event Tokens (RFC 8417) sent by a Transmitter such as an identity provider, profiled by the [Shared Signals Framework 1.0](https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html), [CAEP 1.0](https://openid.net/specs/openid-caep-1_0-final.html) and [RISC 1.0](https://openid.net/specs/openid-risc-1_0-final.html). It keeps what they revoke so a token issued before the event can be refused.

- `Receiver` verifies a SET (`typ` `secevent+jwt`, a signature by a key from the Transmitter's JWKS, `iss`, `aud`, `iat`, no `sub` or `exp`) and applies its events: CAEP `session-revoked` and `credential-change`, RISC `account-disabled`, `account-purged` and `sessions-revoked`, and the SSF Verification and Stream Updated events. Other event types are ignored.
- Subjects are RFC 9493 `iss_sub`, `email` and `opaque` identifiers, and SSF Complex Subjects with `user` and `session` members.
- `Receiver::push` answers an RFC 8935 push (202, or 400 with `{"err", "description"}`); `Receiver::poll_response` and `poll_request` read and build RFC 8936 poll messages. The crate does no I/O.
- `RevocationStore` is bounded and in memory; entries expire after a horizon (the longest token lifetime). `Signals::check` refuses a token whose subject, session or email was revoked at or after its `iat`, or whose stream has gone stale. It allocates nothing.

The vectors in [conformance/ssf](https://github.com/dyokto/visado/tree/main/conformance/ssf) pass. `cargo bench -p visado-ssf` times `Signals::check`.

Pre-alpha. Licensed under Apache-2.0.
