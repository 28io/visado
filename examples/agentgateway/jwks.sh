#!/bin/sh
# One-shot, before visado starts: waits for Keycloak to serve the realm, then
# writes its signing keys to /out/jwks.json for visado's [[oauth_issuers]]
# jwks_file. Keycloak's JWKS also lists an encryption key; only keys with use
# "sig" are kept.
set -eu
apk add --no-cache jq >/dev/null

certs=http://keycloak:8080/realms/agents/protocol/openid-connect/certs
for i in $(seq 300); do
  wget -q -O /tmp/certs.json "$certs" 2>/dev/null && break
  [ "$i" = 300 ] && { echo "Keycloak did not come up" >&2; exit 1; }
  sleep 1
done

jq -e '{keys: [.keys[] | select(.use == "sig")]} | select(.keys | length > 0)' \
  /tmp/certs.json > /out/jwks.json.tmp
mv /out/jwks.json.tmp /out/jwks.json
jq -r '.keys[] | "trusting Keycloak key \(.kid) (\(.alg))"' /out/jwks.json
