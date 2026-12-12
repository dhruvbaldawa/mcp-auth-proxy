# Gate G1: live check against Google, Todoist and Readwise

This checklist proves that a token obtained by `consent` and injected by the
skeleton proxy works against the real upstreams. It also records how each
provider rotates refresh tokens. It takes about 30 minutes. Fill in every blank
(`____`) and commit the filled-in file.

The skeleton has **no JSON-RPC policy**: every method and tool is forwarded.
Run it only on your laptop, bound to `127.0.0.1`, and stop it when you are done.

## 0. Setup

```sh
go build -o mcp-auth-proxy ./cmd/mcp-auth-proxy

# Secrets live in tmpfs for the check, never in the repo.
S="$XDG_RUNTIME_DIR/mcp-live"          # tmpfs on most Linux desktops; /dev/shm also works
mkdir -m 700 -p "$S"
head -c 32 /dev/urandom | base64 | tr -d '/+=' > "$S/inbound_token"
IN=$(cat "$S/inbound_token")

# Age identity for rotation state: age 1.4 generates a post-quantum
# (ML-KEM-768 + X25519) key by default; the proxy accepts only those.
age-keygen -o "$S/age.key"
RECIPIENT=$(age-keygen -y "$S/age.key")   # starts with age1pq1
mkdir -p "$S/state"
```

`consent` prints one JSON object: the v1 envelope plus `client_secret`. The
proxy rejects an envelope that holds `client_secret`, so split it:

```sh
split_consent() {  # usage: consent ... | split_consent <name>
  tee "$S/$1.consent.json" >/dev/null
  jq -r '.client_secret // empty' "$S/$1.consent.json" > "$S/$1.client_secret"
  jq 'del(.client_secret)' "$S/$1.consent.json" > "$S/$1.refresh_token"
  [ -s "$S/$1.client_secret" ] || rm "$S/$1.client_secret"
  rm "$S/$1.consent.json"
}
```

## 1. Consent

### Google (one grant for Gmail and Calendar)

Create a **Desktop app** OAuth client in the Google Cloud console, save its
secret to `$S/google.secret`, then:

```sh
./mcp-auth-proxy consent --instance gmail-read \
  --resource https://gmailmcp.googleapis.com/mcp/v1 \
  --client-id <CLIENT_ID>.apps.googleusercontent.com \
  --client-secret-file "$S/google.secret" \
  --token-url https://oauth2.googleapis.com/token \
  --scopes "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/calendar.events.readonly" \
  --auth-param access_type=offline --auth-param prompt=consent \
  --auth-param include_granted_scopes=false \
  | split_consent gmail-read
```

- Loopback redirect (`http://127.0.0.1:<port>/callback`) accepted by Google? ____
- Google accepted the RFC 8707 `resource` parameter (no error on the consent screen or at the token endpoint)? ____
  If not: record the error text here, and M2 adds `--no-resource`. ____
- Granted scopes as recorded in the envelope (`jq .scopes "$S/gmail-read.refresh_token"`): ____
- Any "granted fewer scopes" warning on stderr? ____

### Todoist (dynamic client registration)

```sh
./mcp-auth-proxy consent --instance todoist --resource https://ai.todoist.net/mcp \
  --register --scopes data:read | split_consent todoist
```

- Registration and consent worked? ____
- Granted scopes recorded: ____

### Readwise (dynamic client registration)

```sh
./mcp-auth-proxy consent --instance readwise --resource https://mcp2.readwise.io/mcp \
  --register --scopes read | split_consent readwise
```

- Registration and consent worked? ____
- Granted scopes recorded: ____

## 2. Configs

Use the `client_id`, `token_url` and `scopes` from each envelope
(`jq '{client_id, token_url, scopes}' "$S/<name>.refresh_token"`); a mismatch
makes startup fail with a binding error.

`$S/gmail-read.yaml`:

```yaml
name: gmail-read
listen: "127.0.0.1:8081"
inbound_token_file: /run/user/1000/mcp-live/inbound_token     # your $S
credential:
  type: oauth2_refresh
  token_url: https://oauth2.googleapis.com/token
  client_id: "<CLIENT_ID>.apps.googleusercontent.com"
  client_secret_file: /run/user/1000/mcp-live/gmail-read.client_secret
  refresh_token_file: /run/user/1000/mcp-live/gmail-read.refresh_token
  scopes:
    - https://www.googleapis.com/auth/gmail.readonly
    - https://www.googleapis.com/auth/calendar.events.readonly
routes:
  - prefix: /gmail
    upstream: https://gmailmcp.googleapis.com/mcp/v1
  - prefix: /calendar
    upstream: https://calendarmcp.googleapis.com/mcp/v1
```

`$S/todoist.yaml` and `$S/readwise.yaml` follow the same shape, with listen
ports 8082 and 8083, no `client_secret_file` (DCR public clients) unless
consent issued one, routes `/todoist` → `https://ai.todoist.net/mcp` and
`/readwise` → `https://mcp2.readwise.io/mcp`, and rotation enabled:

```yaml
rotation:
  age_recipients: ["<RECIPIENT>"]
  state_file: /run/user/1000/mcp-live/state/readwise.refresh.age
```

## 3. Serve

One terminal per instance:

```sh
./mcp-auth-proxy serve --config "$S/gmail-read.yaml" --skeleton-no-policy
```

Without `--skeleton-no-policy` it must refuse to start (exit 2). Logs are JSON
on stdout, one line per request. Check readiness:

```sh
curl -s http://127.0.0.1:8081/readyz    # {"ready":true,"rotated":false,"persisted":false}
```

- Startup mint succeeded (`ready:true`) for gmail-read ____ todoist ____ readwise ____

## 4. tools/list and one read tool per route

```sh
P=http://127.0.0.1:8081/gmail      # then /calendar, :8082/todoist, :8083/readwise
H=(-H "Authorization: Bearer $IN" -H "Content-Type: application/json"
   -H "Accept: application/json, text/event-stream" -H "MCP-Protocol-Version: 2025-06-18")

# initialize; note any Mcp-Session-Id response header and send it on every later call
curl -si "${H[@]}" "$P" -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"live-check","version":"0"}}}'
curl -s  "${H[@]}" "$P" -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'
curl -s  "${H[@]}" "$P" -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | jq '.result.tools[].name'

# one read tool, for example (take the tool name and arguments from tools/list's inputSchema):
curl -s "${H[@]}" http://127.0.0.1:8081/gmail -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_labels","arguments":{}}}'
curl -s "${H[@]}" http://127.0.0.1:8083/readwise -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_readwise_highlights","arguments":{"vector_search_term":"habits"}}}'
```

| Route | tools/list worked | Read tool called | Result OK | Protocol version returned | Mcp-Session-Id issued | SSE (text/event-stream) seen |
|---|---|---|---|---|---|---|
| /gmail | ____ | ____ | ____ | ____ | ____ | ____ |
| /calendar | ____ | ____ | ____ | ____ | ____ | ____ |
| /todoist | ____ | ____ | ____ | ____ | ____ | ____ |
| /readwise | ____ | ____ | ____ | ____ | ____ | ____ |

- Google: any HTTP 403 mentioning a quota project / `X-Goog-User-Project`? Paste the error message (no tokens): ____
- Google audience: did `/mcp/v1` work as configured? If it failed, does `/mcp` work? ____
- Todoist tool names (from tools/list): ____
- Readwise tool names (from tools/list): ____
- Calendar tool names (from tools/list): ____

## 5. Force two refreshes and record rotation

There is no refresh endpoint; every `serve` start mints with the refresh token,
and an upstream 401 forces one more. Do this per provider:

1. Stop serve, start it again: that is one refresh. Repeat: two refreshes. Each
   start logs `token refreshed`; a rotation also logs `refresh token rotated`
   with `seq`, and `/readyz` shows `"rotated":true`.
2. If the token rotated, render the new token before the next start, or the
   next start sends the retired token:

   ```sh
   age -d -i "$S/age.key" "$S/state/readwise.refresh.age" > "$S/readwise.refresh_token"
   ```

3. **Last, and only after recording everything else** (on a rotating provider
   with reuse detection this can revoke the whole grant): keep a copy of the
   *previous* refresh token file, start serve with it, and see whether it still
   mints.

| Provider | Refresh token changed on refresh? | seq after two refreshes | Old token still works afterwards? | Grant revoked by the reuse? |
|---|---|---|---|---|
| Google | ____ | ____ | ____ | ____ |
| Todoist | ____ | ____ | ____ | ____ |
| Readwise | ____ | ____ | ____ | ____ |

## 6. Clean up

```sh
pkill -f 'mcp-auth-proxy serve'
rm -rf "$S"
```

Revoke the test grants in each provider's account settings if you don't keep them.

## Findings and plan changes

- ____ (for example: Google needs `X-Goog-User-Project` → add a non-secret `upstream_headers` config in M2)
