# Shared Signals receiver vectors

`vectors.json` tests how visado receives Security Event Tokens: [RFC 8417](https://www.rfc-editor.org/rfc/rfc8417) as profiled by the [OpenID Shared Signals Framework 1.0](https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html) (final, 29 August 2025), with the events of [CAEP 1.0](https://openid.net/specs/openid-caep-1_0-final.html) and [RISC 1.0](https://openid.net/specs/openid-risc-1_0-final.html) (both final, 29 August 2025) and the Subject Identifiers of [RFC 9493](https://www.rfc-editor.org/rfc/rfc9493). None of these publishes test vectors, so the cases are visado's own; several reuse the claim sets of the specifications' figures with `iss`, `aud` and times changed, and each case's `source` says which.

`receiver` gives the receiver's settings: the Transmitter's `issuer`, the `audiences` that name the receiver, the `subject_issuers` whose tokens the stream's events apply to, the `stream_id`, the `critical_subject_members`, the verification `pending_states` the receiver asked for, the verification time `now`, the `leeway` for `iat`, and the revocation `horizon` in seconds. `keys` is the Transmitter's JWKS: `ssf-1` (RSA 2048, the key every SET is signed with), `small` (RSA 1024) and `other` (another RSA 2048 key).

Each case gives a SET (`set`), verified on a receiver with nothing stored yet. An accepted case has `"expect": "accept"`, the revocations it stores in `revokes` (each with the `kind` of key, `subject`, `session` or `email`, the token `issuer` and `value` it matches, the event `time` and the deny `reason`), and the number of events it did not act on in `ignored`. A rejected one has the RFC 8935 §2.4 Security Event Token Error Code in `expect` (or `invalid_state`, SSF §8.1.4.1) and visado's description in `description`; nothing from it is stored.

The check order, which decides `expect` for a SET with more than one defect: size, structure, `typ`, `alg`, `crit`, key selection, signature, payload, `iss`, `aud`, `sub` and `exp`, `jti`, `iat`, `events`, each event, then the stream id and verification state.

`crates/ssf/tests/vectors.rs` generates the file, fails when the committed one is stale, and runs every case: 51 cases, 18 accepted and 33 rejected. SETs are signed RS256 (PKCS#1 v1.5, deterministic) with the Transaction Token suite's RSA fixture, so regenerating gives the same bytes:

```bash
VISADO_REGENERATE=1 cargo test -p visado-ssf --test vectors
```
