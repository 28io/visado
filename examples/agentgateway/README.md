# visado with agentgateway

A minimal setup that puts visado behind [agentgateway](https://agentgateway.dev) as its external authorization service. An agent gets an access token from Keycloak with `client_credentials` and calls an HTTP API and an MCP server through agentgateway. For each request agentgateway asks visado over ext_authz; visado verifies the access token, asks OPA over [AuthZEN](https://openid.net/specs/authorization-api-1_0.html), and on allow replaces the access token with an [OAuth Transaction Token](https://datatracker.ietf.org/doc/draft-ietf-oauth-transaction-tokens/) before the request goes upstream.

```text
agent-a ──access token──> agentgateway :3000 ──> upstream (HTTP echo) / MCP server
                              │   ▲                    receives Txn-Token, not the access token
                     ext_authz│   │allow + Txn-Token
                              ▼   │
                            visado ──AuthZEN──> OPA
                              │
                     Keycloak JWKS (read at startup)
```

For the full lab, with SPIFFE workload identities, delegation chains (AAT, asor, RFC 8693 `act`), Envoy next to agentgateway and attack demos, see [deploy/lab](../../deploy/lab/).

## Run it

Needs Docker, and curl and jq on the host. The first start builds visado from this repository, which takes a few minutes.

```bash
cd examples/agentgateway
docker compose up -d --build
./demo.sh
docker compose down -v
```

`demo.sh` prints the access token's claims, the Transaction Token the upstream received in its place, and these decisions:

| Request | Result |
| --- | --- |
| `GET /tickets` with `tickets.read` | 200, upstream gets a `Txn-Token` and no `Authorization` |
| `POST /tickets` with `tickets.read` only | 403, the PDP denies |
| `POST /tickets` with `tickets.write` | 200 |
| `GET /tickets` without a token, or with a forged one | 401 |
| MCP `tools/call` to `read_file` | 200 |

## The files

| File | What it sets |
| --- | --- |
| [agentgateway.yaml](agentgateway.yaml) | The `extAuthz` policy on both routes: gRPC to visado, `failureMode: deny`, and the request body as raw bytes (`packAsBytes: true`) so visado can read MCP arguments and check `Content-Digest` |
| [visado.toml](visado.toml) | Keycloak as the OAuth issuer, the AuthZEN PDP, the Txn-Token signing key and the trust domain |
| [policy/visado.rego](policy/visado.rego) | The AuthZEN policy: writes to `/tickets` need `tickets.write`, everything else `tickets.read` |
| [realm.json](realm.json) | The Keycloak realm: client `agent-a`, its scopes, and the audience `http://localhost:3000` |
| [compose.yaml](compose.yaml) | The services. visado's gRPC port is on a network only agentgateway shares |

The agentgateway settings visado needs, and the ones it refuses, are listed in [docs/bindings.md](../../docs/bindings.md).

## Not for production as is

- The Txn-Token signing key is the fixed demo key in [deploy/local/keys](../../deploy/local/keys/); anyone can sign with it.
- Keycloak runs in dev mode over plain HTTP, and the client secret is in `realm.json`.
- visado reads Keycloak's keys once at startup, so restart it after Keycloak rotates them.
- agentgateway reaches visado without TLS because nothing else can reach the gRPC port. Where you cannot close the network like that, set `[grpc_tls]` with a `client_ca_file`.
