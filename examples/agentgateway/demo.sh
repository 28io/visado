#!/usr/bin/env bash
# Runs the example's requests against the stack in compose.yaml.
# Needs curl and jq on the host.
set -euo pipefail

GW=http://localhost:3000
TOKEN_URL=http://localhost:8180/realms/agents/protocol/openid-connect/token

token() {
  curl -fsS -d grant_type=client_credentials -u agent-a:agent-a-example-secret \
    "$@" "$TOKEN_URL" | jq -er .access_token
}

# The payload of a JWT, decoded.
payload() {
  local p
  p=$(cut -d. -f2 <<<"$1" | tr '_-' '/+')
  while (( ${#p} % 4 )); do p+='='; done
  base64 -d <<<"$p" | jq .
}

status() { curl -s -o /dev/null -w '%{http_code}' "$@"; }

check() {
  local want=$1 what=$2 got
  shift 2
  got=$(status "$@")
  if [ "$got" = "$want" ]; then echo "ok    $got  $what"; else echo "FAIL  $got (want $want)  $what"; exit 1; fi
}

# Keycloak and visado take a while on the first start.
for i in $(seq 300); do
  [ "$(status "$GW/tickets")" = 401 ] && curl -fsS -o /dev/null "$TOKEN_URL/../certs" && break
  [ "$i" = 300 ] && { echo "the stack did not come up; see docker compose logs" >&2; exit 1; }
  sleep 1
done

read_token=$(token)
write_token=$(token -d scope=tickets.write)

echo "== agent-a's access token from Keycloak (scope tickets.read)"
payload "$read_token" | jq '{iss, aud, azp, scope}'

echo
echo "== GET /tickets through agentgateway"
received=$(curl -fsS -H "Authorization: Bearer $read_token" "$GW/tickets")
echo "upstream got Authorization: $(jq -r '.headers | has("authorization")' <<<"$received")"
txn=$(jq -er '.headers["txn-token"]' <<<"$received")
echo "upstream got Txn-Token:"
payload "$txn"

echo
echo "== decisions"
check 200 "GET /tickets with tickets.read" -H "Authorization: Bearer $read_token" "$GW/tickets"
check 403 "POST /tickets with tickets.read only" -X POST -H "Authorization: Bearer $read_token" "$GW/tickets"
check 200 "POST /tickets with tickets.write" -X POST -H "Authorization: Bearer $write_token" "$GW/tickets"
check 401 "GET /tickets without a token" "$GW/tickets"
check 401 "GET /tickets with a forged token" -H "Authorization: Bearer ${read_token%?????}AAAAA" "$GW/tickets"
check 200 "MCP tools/call read_file" -X POST \
  -H "Authorization: Bearer $read_token" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/data/report.pdf"}}}' \
  "$GW/mcp"

echo
echo "Verify the Txn-Token with visado's keys at http://localhost:8080/.well-known/jwks.json"
