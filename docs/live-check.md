# Live check against Google, Todoist and Readwise

This checklist shows that a grant obtained by `consent` and injected by
`serve` works against the real upstreams, and it records how each provider
rotates refresh tokens. Gate G1 passed on 2026-12-12; its results are at the
end. To re-run the check, fill in the blanks (`____`).

The proxy enforces each route's method and tool policy (step 3). This
checklist still runs it on your laptop, bound to `127.0.0.1`, with throwaway
inbound tokens; stop it when you are done. For a deployment, see the README.

## 0. Setup

```sh
go build -o mcp-auth-proxy ./cmd/mcp-auth-proxy

# Secrets live in tmpfs, never in the repo. umask 077 keeps every file 0600;
# >| overwrites even with zsh's noclobber set.
umask 077
S="$XDG_RUNTIME_DIR/mcp-live"          # tmpfs on most Linux desktops; /dev/shm also works
mkdir -p "$S/state"
for p in google todoist readwise; do
  head -c 32 /dev/urandom | base64 | tr -d '/+=' >| "$S/$p.inbound"
  # curl reads the header from a file, which keeps the bearer off argv.
  printf 'Authorization: Bearer %s\n' "$(cat "$S/$p.inbound")" >| "$S/$p.auth-header"
done

# The proxy accepts only a post-quantum (ML-KEM-768 + X25519) identity,
# which age 1.4 generates by default.
age-keygen -o "$S/age.key"
```

Create a Google **Desktop app** OAuth client in the Google Cloud console and
save its secret to `$S/google.secret`.

## 1. Config

Each provider has its own inbound token; a token works only on its own
provider's routes. Every secret path must be absolute. The heredoc expands
`$S`:

```sh
cat >| "$S/config.yaml" <<EOF
listen: "127.0.0.1:8080"
age_identity_file: $S/age.key
state_dir: $S/state
providers:
  - name: google
    inbound_token_file: $S/google.inbound
    credential:
      type: oauth2_refresh
      token_url: https://oauth2.googleapis.com/token
      client_id: "<CLIENT_ID>.apps.googleusercontent.com"
      client_secret_file: $S/google.secret
      scopes:
        - https://www.googleapis.com/auth/gmail.readonly
        - https://www.googleapis.com/auth/calendar.events.readonly
      # The routes have different upstreams, so the RFC 8707 resource must
      # be named. It is sent at consent and on every refresh.
      resource: https://gmailmcp.googleapis.com/mcp/v1
    routes:
      - prefix: /gmail
        upstream: https://gmailmcp.googleapis.com/mcp/v1
      - prefix: /calendar
        upstream: https://calendarmcp.googleapis.com/mcp/v1
  - name: todoist
    inbound_token_file: $S/todoist.inbound
    credential:
      type: oauth2_refresh
      token_url: https://todoist.com/oauth/access_token
      scopes: [data:read]
      # client_id and callback_port come from consent --register (step 2).
    routes:
      - prefix: /todoist
        upstream: https://ai.todoist.net/mcp
  - name: readwise
    inbound_token_file: $S/readwise.inbound
    credential:
      type: oauth2_refresh
      token_url: https://readwise.io/o/token/
      scopes: [openid, read, write]
    routes:
      - prefix: /readwise
        upstream: https://mcp2.readwise.io/mcp
EOF
```

A provider with one upstream (or several routes on the same upstream)
defaults `credential.resource` to that upstream. Check `token_url` for Todoist
and Readwise against the token endpoint that `consent` discovers: on a
mismatch `consent` refuses to write state and names `credential.token_url`.

## 2. Consent

`consent` reads everything else from the config and writes the encrypted
state to `<state_dir>/<provider>.age` (mode 0600). Stdout stays empty;
instructions go to stderr. Let it discover the authorization server from the
resource's RFC 9728 metadata. Pass `--auth-url` only when discovery fails,
because the envelope then records the issuer as the resource metadata spells
it, and not as the authorization server's own metadata does.

### Google (one grant for Gmail and Calendar)

A Desktop client accepts any loopback port:

```sh
./mcp-auth-proxy consent --config "$S/config.yaml" --provider google --port 0 \
  --auth-param access_type=offline --auth-param prompt=consent \
  --auth-param include_granted_scopes=false
```

- Consent completed and `state/google.age` was written? ____

`calendar.events.readonly` covers events only. `list_calendars` answers 403
"insufficient scopes", because it needs the calendarlist scope.

### Todoist and Readwise (dynamic client registration)

```sh
./mcp-auth-proxy consent --config "$S/config.yaml" --provider todoist --register
./mcp-auth-proxy consent --config "$S/config.yaml" --provider readwise --register
```

Each run ends with `Set credential.client_id: "<id>" and
credential.callback_port: <port> for provider <name>`. Copy both into the
config. The client is bound to the port it registered: a later consent
without `--register` reuses `callback_port`, and Readwise rejects any other
port with "Mismatching redirect URI". If the server grants other scopes than
`credential.scopes`, consent warns, prints the granted list, exits 1 and
writes no state. Fix `credential.scopes` and run it again.

- Todoist registered and consented? ____  Readwise? ____

If an authorization server issues a client secret during registration,
consent refuses to write state, because the state file cannot hold one. Rerun
with `--force`, which prints the envelope and the secret to stdout and writes
no state, then store the secret in `credential.client_secret_file`.

## 3. Serve

```sh
./mcp-auth-proxy serve --config "$S/config.yaml"
```

Every POST is parsed strictly and checked against the route's policy
(`allow_methods`, default `initialize`, `ping`, `notifications/*`,
`server/discover`, `tools/list`, `tools/call`; `allow_tools`/`deny_tools`).
A denied request is answered locally with a JSON-RPC error and never reaches
the provider. Logs are JSON lines on stdout, one per request, with
`provider`, `route`, `method`, `tool` and `decision` (`forwarded`, `denied`,
`bad_message`, `header_mismatch`, and the `upstream_*` 502s; the README's
"Errors, logs and limits" lists every value and the size and idle limits).
One signal
drains in-flight requests for up to 8 seconds; a second signal kills the
process.

```sh
curl -s http://127.0.0.1:8080/readyz
# {"ready":true,"providers":{"google":{"ready":true,...},"todoist":{...},"readwise":{...}}}
```

- Startup mint succeeded for google ____ todoist ____ readwise ____

## 4. tools/list and one read tool per route

```sh
P=http://127.0.0.1:8080/gmail; A="$S/google.auth-header"   # then /calendar (google), /todoist, /readwise
H=(-H @"$A" -H "Content-Type: application/json"
   -H "Accept: application/json, text/event-stream" -H "MCP-Protocol-Version: 2025-06-18")

curl -si "${H[@]}" "$P" -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"live-check","version":"0"}}}'
curl -s  "${H[@]}" "$P" -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'
curl -s  "${H[@]}" "$P" -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
# One read tool; take its name and arguments from tools/list's inputSchema.
curl -s  "${H[@]}" "$P" -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_labels","arguments":{}}}'
```

Todoist and Readwise answer as SSE (`data: {...}` lines); pipe their output
through `sed -n 's/^data: //p' | jq`.

| Route | tools/list | Read tool | Result OK |
|---|---|---|---|
| /gmail | ____ | ____ | ____ |
| /calendar | ____ | ____ | ____ |
| /todoist | ____ | ____ | ____ |
| /readwise | ____ | ____ | ____ |

Also check that the todoist token is refused on `/gmail` (401, logged with
`"provider":"todoist","route":"/gmail"`). ____

## 5. Rotation

Every `serve` start mints with the current refresh token, and an upstream 401
forces one more. Restart serve twice. A rotating provider logs one line per
rotation, `refresh token rotated` with `seq` and `persisted`, and the state
file's seq advances. Serve resumes from the state file on the next start.

`"persisted":false` (logged at error level, and shown by `/readyz`) means the
new token is in memory only: the state file still holds the previous,
already-retired token. Fix the cause it names (`class`: seal, write or
dir_sync; dir_sync still counts as persisted). The next rotation rewrites the
file. Until then, do not restart serve: a restart sends the retired token,
which Readwise rejects (invalid_grant). If that happens, run consent again.

- seq after two restarts: todoist ____ readwise ____ (google does not rotate)

## 6. Re-consent

Stop serve **before** running consent for a provider it serves, and start it
afterwards. A running serve keeps the old grant and seq, and its next
rotation would overwrite the state file consent just wrote.

## 7. Clean up

```sh
pkill -f 'mcp-auth-proxy serve'
rm -rf "$S"
```

Revoke the test grants in each provider's account settings if you don't keep
them.

## G1 results (2026-12-12)

| Provider | Protocol | Responses | Mcp-Session-Id | Read tools called | Rotates | Old refresh token replayed |
|---|---|---|---|---|---|---|
| Google (gmail, calendar `/mcp/v1`) | 2025-06-18 | JSON | none | list_labels, list_events | no | n/a |
| Todoist | 2025-06-18 | SSE | none | user-info, find-projects | every refresh | 200, no new token, grant kept |
| Readwise | 2025-06-18 | SSE | none | reader_list_tags, readwise_list_highlights | every refresh | invalid_grant, grant kept |

- Google: the loopback redirect and the `resource` parameter were accepted,
  and no quota-project header was needed.
- Readwise: scope `read` alone gives upstream 401 invalid_token; it needs
  `openid read write`. Its access token lives about 304 days.
- Secret hygiene: the serve logs held no inbound or refresh token.
