#!/usr/bin/env bash
# ABOUTME: Smoke test for the container image: hardened run (read-only, no caps,
# ABOUTME: UID 65532), set-key into the state volume, health, auth and no VOLUME.
#
# Usage: scripts/smoke-image.sh <image>
# Needs docker, curl and go (to generate a throwaway age identity with the
# module's own age version). Uses fake secrets only. Exits non-zero on the
# first failed check.
set -euo pipefail

IMG=${1:?usage: smoke-image.sh <image>}
PORT=${SMOKE_PORT:-18080}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/smoke-image.XXXXXX")
NAME=mcp-auth-proxy-smoke-$$
VOL=mcp-auth-proxy-smoke-state-$$
FAKE_KEY=fake-smoke-static-key-0123456789
FAKE_INBOUND=fake-smoke-inbound-token-0123456789

cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  docker volume rm "$VOL" >/dev/null 2>&1 || true
  rm -rf "$W"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok: $*"; }

mkdir -p "$W/secrets"
(cd "$ROOT" && go run filippo.io/age/cmd/age-keygen -o "$W/secrets/age.key" 2>/dev/null)
printf '%s' "$FAKE_INBOUND" >"$W/secrets/inbound"
cat >"$W/config.yaml" <<'EOF'
listen: ":8080"
age_identity_file: /run/secrets/age.key
providers:
  - name: demo
    inbound_token_file: /run/secrets/inbound
    credential:
      type: static
      header: X-Api-Key
    routes:
      - prefix: /mcp
        upstream: https://upstream.example.invalid/mcp
EOF
# The container's UID (65532) must be able to read the fake secrets.
chmod 0755 "$W/secrets"
chmod 0444 "$W/secrets/"* "$W/config.yaml"

HARDENED=(--read-only --cap-drop ALL --security-opt no-new-privileges
  -v "$W/config.yaml:/etc/mcp-auth-proxy/config.yaml:ro"
  -v "$W/secrets:/run/secrets:ro")
SETKEY=(set-key --config /etc/mcp-auth-proxy/config.yaml --provider demo)

banner=$(docker run --rm "$IMG" --help 2>&1 | head -1 || true)
[[ $banner == "mcp-auth-proxy "* ]] || fail "usage banner is '$banner'"
pass "banner: $banner"

volumes=$(docker image inspect -f '{{json .Config.Volumes}}' "$IMG")
[[ $volumes == null || $volumes == '{}' ]] || fail "image declares VOLUME $volumes"
pass "no VOLUME directive"

# Without a state mount the read-only root filesystem must refuse the write.
if printf '%s' "$FAKE_KEY" | docker run --rm -i "${HARDENED[@]}" "$IMG" "${SETKEY[@]}" >/dev/null 2>&1; then
  fail "set-key succeeded without a state mount"
fi
pass "set-key without a state mount fails"

printf '%s' "$FAKE_KEY" | docker run --rm -i "${HARDENED[@]}" -v "$VOL:/var/lib/mcp-auth-proxy" "$IMG" "${SETKEY[@]}" >/dev/null ||
  fail "set-key into the state volume"
pass "set-key into the state volume"

docker run -d --name "$NAME" "${HARDENED[@]}" -v "$VOL:/var/lib/mcp-auth-proxy" \
  -p "127.0.0.1:$PORT:8080" "$IMG" >/dev/null
base=http://127.0.0.1:$PORT
code=000
for _ in $(seq 1 50); do
  code=$(curl -s -o /dev/null -w '%{http_code}' "$base/healthz" || true)
  [[ $code == 200 ]] && break
  sleep 0.2
done
[[ $code == 200 ]] || { docker logs "$NAME" >&2 || true; fail "/healthz returned $code"; }
pass "/healthz 200"

ready=$(curl -s -w ' %{http_code}' "$base/readyz")
[[ $ready == *'"demo":{"ready":true'*' 200' ]] || fail "/readyz: $ready"
pass "/readyz: $ready"

code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$base/mcp")
[[ $code == 401 ]] || fail "POST without a token returned $code"
pass "POST without a token 401"

cfg=$(docker inspect -f 'User={{.Config.User}} ReadonlyRootfs={{.HostConfig.ReadonlyRootfs}} CapDrop={{.HostConfig.CapDrop}} Running={{.State.Running}}' "$NAME")
[[ $cfg == 'User=65532:65532 ReadonlyRootfs=true CapDrop=[ALL] Running=true' ]] || fail "container config: $cfg"
pass "$cfg"

uids=$(docker top "$NAME" -eo pid,uid | awk 'NR > 1 { print $2 }' | sort -u)
[[ $uids == 65532 ]] || fail "process UIDs: $uids"
pass "process UID 65532"

# docker cp streams a tar that keeps the file's numeric owner and mode.
entry=$(docker cp "$NAME:/var/lib/mcp-auth-proxy/demo.age" - | tar --numeric-owner -tvf -)
[[ $entry == '-rw------- 65532/65532 '* ]] || fail "state file: $entry"
pass "state file 0600 65532"

logs=$(docker logs "$NAME" 2>&1)
[[ $logs != *"$FAKE_KEY"* && $logs != *"$FAKE_INBOUND"* ]] || fail "a fake secret appears in the logs"
pass "no secret in the logs"

echo "SMOKE PASSED"
