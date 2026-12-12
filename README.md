# mcp-auth-proxy

A small reverse proxy that lets an AI agent use remote MCP servers (Gmail,
Google Calendar, Todoist, Readwise, Parallel, Context7, ...) without ever
holding their credentials.

The agent authenticates to the proxy with a per-provider inbound token. The
proxy checks every JSON-RPC message against the route's method and tool
policy. It injects the real upstream credential (an OAuth access token it
refreshes itself, or a static API key) and filters what comes back. Upstream
credentials exist only in process memory and in age-encrypted state files; a
rotated refresh token is never written in plaintext.

```
agent ──(inbound token)──▶ mcp-auth-proxy ──(upstream credential)──▶ MCP server
         /gmail, /todoist    policy, injection,                       Google, Todoist,
                             response filtering                       Readwise, ...
```

A prompt-injected agent therefore can't read or exfiltrate the upstream
credentials, and can't call a method or tool its route denies, whatever shape
of request it sends.

## Contents

- [How a request is handled](#how-a-request-is-handled)
- [Commands](#commands)
- [Configuration](#configuration)
- [Credentials and state](#credentials-and-state)
- [Deployment](#deployment)
- [MCP compatibility and policy](#mcp-compatibility-and-policy)
- [Errors, logs and limits](#errors-logs-and-limits)
- [Telemetry](#telemetry)
- [Threat model and non-goals](#threat-model-and-non-goals)
- [Provider notes (live check results)](#provider-notes-live-check-results)
- [Verifying a release](#verifying-a-release)

Further docs: [container image](docs/container-image.md),
[static keys and off-host sealing](docs/static-keys-and-sealing.md),
[telemetry](docs/telemetry.md), [live check](docs/live-check.md).

## How a request is handled

1. **Inbound auth.** The `Authorization: Bearer` token is compared, as a
   SHA-256 digest in constant time, with every provider's inbound token. A
   token authorizes only its own provider's routes; anything else gets 401.
2. **Route.** The path must equal a route prefix exactly.
3. **Parse.** A POST body must be one strict JSON-RPC message (see
   [policy](#mcp-compatibility-and-policy)). Anything ambiguous is answered
   locally and never forwarded.
4. **Policy.** The method must be in the route's `allow_methods`, and a
   `tools/call` name must pass `allow_tools`/`deny_tools`. `Mcp-Method` and
   `Mcp-Name` headers must match the body.
5. **Forward.** A new request is built from an allowlist: the upstream URL
   exactly, a fixed set of MCP headers, the re-marshaled body, and the
   injected credential. Redirects are never followed. An upstream 401 gets one
   forced token refresh and one retry.
6. **Respond.** Only JSON or SSE is relayed. `tools/list` results are filtered
   to the allowed tools, and any response that contains the live credential
   is replaced by a 502.

## Commands

| Command | What it does |
|---|---|
| `serve --config <file>` | Run the proxy. |
| `consent --config <file> --provider <name>` | Run the OAuth flow for an `oauth2_refresh` provider in a browser and write its encrypted state file. |
| `set-key --config <file> --provider <name>` | Read a `static` provider's API key from stdin and write its encrypted state file. |
| `recipient --config <file>` | Print the public age recipient (`age1pq1…`) derived from the config's identity. |

`consent` and `set-key` take `--recipient <age1pq1…>` or `--recipient-file
<file>` to seal to a proxy's recipient without having its identity; that is
how state is prepared off-host. `consent` also takes `--register` (dynamic
client registration), `--port`, `--auth-param k=v`, `--auth-url` and
`--force` (print the plaintext envelope instead of writing state).

## Configuration

The config is YAML, parsed strictly: unknown keys, a second document and a
secret value inline (any key named like `token`, `secret`, `client_secret`,
`api_key`, `password` or `value`, at any depth) are rejected. Secrets are
always referenced by absolute file path, and every secret file is read once at
startup. Working examples are in [`examples/config`](examples/config); a
deployment combines their `providers:` entries into one list.

### Top level

| Key | Default | Meaning |
|---|---|---|
| `listen` | `:8080` | Listen address, `host:port`. |
| `age_identity_file` | none | Post-quantum age identity (ML-KEM-768 + X25519) that decrypts every state file; the encryption recipient is derived from it. Required if any provider is `oauth2_refresh`, or `static` without `value_file`. An X25519-only identity fails startup. |
| `state_dir` | `/var/lib/mcp-auth-proxy` | Holds `<provider>.age` per provider. Absolute and clean. |
| `allow_insecure_loopback` | `false` | Allow `http://` for loopback hosts only (tests). |
| `providers` | required | List of providers, below. |
| `telemetry` | off | OTLP/HTTP export; see [Telemetry](#telemetry). |

### Provider

| Key | Meaning |
|---|---|
| `name` | `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, unique ignoring case. Names the state file and binds the envelope. |
| `inbound_token_file` | The bearer the agent presents. Each provider needs its own file, and the values must differ. |
| `credential` | `oauth2_refresh` or `static`, below. |
| `routes` | At least one route. |

**`credential` with `type: oauth2_refresh`**

| Key | Meaning |
|---|---|
| `token_url` | Token endpoint (https). Must match what `consent` discovers. |
| `client_id` | OAuth client. May be empty until `consent --register` prints one; `serve` refuses to start without it. |
| `client_secret_file` | Confidential clients only. |
| `scopes` | Requested scopes. The grant must return exactly these, or `consent` refuses to write state. |
| `resource` | RFC 8707 resource, sent at consent and on every refresh. Defaults to the upstream when all routes share one; required otherwise. |
| `callback_port` | Loopback port the client was registered with; `consent` reuses it. |
| `issuer` | Optional; when set, the envelope's issuer must equal it. |
| `auth_style` | `auto` (default), `header` or `params`. |
| `refresh_token_file` | Optional seed (raw token or v1 envelope), read only when the state file is absent. |

**`credential` with `type: static`**

| Key | Default | Meaning |
|---|---|---|
| `header` | `Authorization` | Header the key is injected into. Headers the proxy forwards or controls are refused. |
| `format` | `Bearer {{value}}` | Header value; must contain `{{value}}`. |
| `value_file` | none | Optional seed, read only when the state file is absent. Without it the key comes from `set-key`. |

### Route

| Key | Default | Meaning |
|---|---|---|
| `prefix` | required | Exact path such as `/gmail`. Prefixes can't overlap each other, another provider's, `/healthz` or `/readyz`. |
| `upstream` | required | The MCP endpoint (https). The proxy sends to exactly this URL. |
| `allow_methods` | see below | JSON-RPC methods; a trailing `/*` matches a prefix. An explicit empty list denies all. |
| `allow_tools` | absent | Absent: every tool is allowed. Present: only these exact names (empty denies every tool). |
| `deny_tools` | none | Exact tool names blocked even when `allow_tools` allows them. |
| `allow_client_responses` | `false` | Forward JSON-RPC responses sent by the client (needed for sampling or elicitation). |
| `allow_get_stream` | `false` | Forward `GET` (the server-to-client SSE stream). |

The default `allow_methods` is `initialize`, `ping`, `notifications/*`,
`server/discover`, `tools/list` and `tools/call`. `"*"` is not accepted in
either tool list: omit `allow_tools` to allow every tool.

## Credentials and state

Every provider's credential lives in `<state_dir>/<provider>.age`, a binary
age file sealed to the recipient derived from `age_identity_file`. Only
ciphertext ever touches the state volume.

### The v1 envelope

```json
{"v":1,"kind":"mcp-auth-proxy/refresh-token","instance":"todoist","issuer":"…",
 "token_url":"…","client_id":"…","scopes":["…"],"refresh_token":"…","rotated_at":"…","seq":3}

{"v":1,"kind":"mcp-auth-proxy/static-key","instance":"context7","key":"…","set_at":"…"}
```

- **Binding.** At startup the envelope must match the config: `instance`
  equals the provider name, and for a refresh token `token_url`, `client_id`,
  `scopes` and (if configured) `issuer` too. An envelope holding a
  `client_secret` is rejected. A mismatch fails startup.
- **Precedence.** If the state file exists, it must decrypt with the identity
  and bind, or startup fails; there is no fallback. Otherwise the seed
  (`refresh_token_file` or `value_file`) is used. With neither, an
  `oauth2_refresh` provider fails startup, while a `static` provider starts
  not ready (its routes get 502 and `/readyz` returns 503) so the rest of the
  proxy keeps serving.
- **Rotation.** When a provider returns a new refresh token, the proxy seals
  the envelope with `seq + 1` and replaces the file atomically (temp file
  0600, fsync, rename, directory fsync). Each refresh token is sent at most
  once, and refreshes are single-flight.
- **Write failure.** The new token stays in memory, the failure is logged at
  error level, and `/readyz` shows `"rotated":true,"persisted":false`. Don't
  restart until it is fixed: the file still holds the retired token, and
  providers such as Readwise reject a retired token, which means running
  consent again.
- State is read only at startup. Restart after `set-key` or after copying in
  a new state file, and stop the proxy **before** re-consenting a provider it
  serves; otherwise its next rotation overwrites the new file.

### Consent recipes

`consent` needs a browser and a loopback callback, so it runs on a
workstation. It takes the resource, scopes and client from the config, writes
`<state_dir>/<provider>.age`, and prints instructions on stderr. Seal it to
the proxy with `--recipient`; the workstation then needs no identity.

```sh
# A copy of the proxy's config whose state_dir points at a local directory and
# whose client_secret_file (Google) points at a local copy of the secret.
# age_identity_file is not read when --recipient is given.
mkdir -p ./state
R=age1pq1...   # from `mcp-auth-proxy recipient`, see Deployment

# Google: a "Desktop app" OAuth client accepts any loopback port.
mcp-auth-proxy consent --config ./config.yaml --provider google --port 0 --recipient "$R" \
  --auth-param access_type=offline --auth-param prompt=consent \
  --auth-param include_granted_scopes=false

# Todoist and Readwise: dynamic client registration on first use.
mcp-auth-proxy consent --config ./config.yaml --provider todoist --register --recipient "$R"
```

`--register` ends with `Set credential.client_id: "<id>" and
credential.callback_port: <port>`. Copy both into the config (the proxy's and
your local copy). Later consents without `--register` reuse that port; a
registered client is bound to it.

If the authorization server grants different scopes than `credential.scopes`,
`consent` prints the granted list, exits 1 and writes nothing; fix the config
and run it again. If registration issues a client secret, `consent` refuses
to write state (state can't hold one). `--force` can't be combined with
`--recipient`, so register once with `--register --force` and no
`--recipient`: it prints the client id and secret to stdout. Store the secret
in `client_secret_file`, set `client_id` and `callback_port`, discard the
printed envelope, and run consent again without `--register` and `--force`
but with `--recipient`. That run reads the secret and writes sealed state.

### Static keys

`set-key` reads the key from stdin (a no-echo prompt on a terminal), never
from argv or the environment. It accepts one line; empty input, a second
line, control characters and surrounding whitespace are refused. See
[docs/static-keys-and-sealing.md](docs/static-keys-and-sealing.md).

## Deployment

The image is a static binary on distroless `nonroot`: binary `/mcp-auth-proxy`
(not on `PATH`), UID 65532, default command `serve --config
/etc/mcp-auth-proxy/config.yaml`, port 8080, state at
`/var/lib/mcp-auth-proxy`. It has no shell. See
[docs/container-image.md](docs/container-image.md).

### Container hardening

[`examples/compose.yaml`](examples/compose.yaml) is a working starting point:

- **A dedicated network.** Callers reach the proxy on an `internal: true`
  network that has no route out, and the proxy alone also joins an egress
  network. Put the agent only on the internal network, so the proxy is its
  only path to the upstreams. Publish no ports.
- **`cap_drop: [ALL]`**, `security_opt: [no-new-privileges:true]` and a fixed
  `user: "65532:65532"`.
- **`read_only: true`.** The proxy writes only to `state_dir`.
- **Secrets read-only from tmpfs** (`/run/secrets`), readable by UID 65532,
  for example `chown 65532 <file>; chmod 0400 <file>`.
- **State on a persistent volume** owned by 65532. A new named volume inherits
  the image's ownership; a bind mount must be `chown 65532:65532` and `0700`
  on the host. Back it up: it holds rotated refresh tokens, and losing it
  means consenting again.

The image has no `HEALTHCHECK` (distroless has no curl). Probe `/healthz`
(liveness) and `/readyz` (readiness; 503 until every provider is ready) from
outside. Both are unauthenticated, and `/readyz` lists provider names.

### The age identity

Use a dedicated identity for each deployment. Never reuse a host-wide key:
anything that can read that key could then decrypt the proxy's state.

`age-keygen` (age 1.4 or later) creates a post-quantum identity by default.
Keep it on disk only in sealed form, and unlock it into tmpfs at boot. For
example, seal it with [Clevis](https://github.com/latchset/clevis) to a Tang
server, so the host can unlock it only while it can reach Tang:

```sh
# Once, on the host. The plaintext lives only in tmpfs, owned by the
# container's UID (65532) so the first start can read it.
umask 077
install -d -m 0700 -o 65532 -g 65532 /run/mcp-auth-proxy
age-keygen -o /run/mcp-auth-proxy/age.key
chown 65532:65532 /run/mcp-auth-proxy/age.key
clevis encrypt tang '{"url":"https://tang.example.net"}' \
  < /run/mcp-auth-proxy/age.key > /etc/mcp-auth-proxy/age.key.jwe

# At every boot, before the container starts (for example a systemd oneshot).
umask 077
install -d -m 0700 -o 65532 -g 65532 /run/mcp-auth-proxy
clevis decrypt < /etc/mcp-auth-proxy/age.key.jwe > /run/mcp-auth-proxy/age.key
chown 65532:65532 /run/mcp-auth-proxy/age.key
```

Put the inbound tokens and client secrets in the same tmpfs directory, by
whatever secret delivery you use.

### First start and operations

The order matters: an `oauth2_refresh` provider without `client_id` or state
fails startup, so its state goes in before the first `up`.

```sh
# 1. The proxy's recipient, from a one-off container (needs only the identity).
R=$(docker compose run --rm -T mcp-auth-proxy recipient --config /etc/mcp-auth-proxy/config.yaml)

# 2. On a workstation: consent with --recipient "$R" (see Consent recipes).

# 3. Create the container and its state volume, then copy the ciphertext in.
#    The file must belong to 65532: a plain `docker cp` keeps your UID, and
#    the proxy then fails with "permission denied". A tar stream sets the owner.
docker compose create
tar -C ./state --owner=65532 --group=65532 --mode=0600 -cf - todoist.age \
  | docker cp - mcp-auth-proxy:/var/lib/mcp-auth-proxy/
docker compose up -d

# Static keys: set-key inside the container, key on stdin, then restart.
printf '%s' "$PARALLEL_API_KEY" | docker compose exec -T mcp-auth-proxy \
  /mcp-auth-proxy set-key --config /etc/mcp-auth-proxy/config.yaml --provider parallel
docker compose restart mcp-auth-proxy

# Re-consent later: stop, copy the new file in (step 3's tar command), start.
docker compose stop mcp-auth-proxy
docker compose start mcp-auth-proxy
```

`mcp-auth-proxy` is the `container_name` set in the example compose file. With
a bind-mounted state directory, use `install -o 65532 -g 65532 -m 0600` on the
host instead of `docker cp`. `printf` keeps the key off argv in shells where
it is a builtin (bash, zsh).

## MCP compatibility and policy

The proxy is protocol-version agnostic: it forwards `MCP-Protocol-Version` and
`Mcp-Session-Id` and doesn't interpret them. The providers in
[provider notes](#provider-notes-live-check-results) speak 2025-06-18.

**Requests (POST).** The body must be one UTF-8 JSON object with no BOM or
trailing bytes, exact-case member names, no duplicate member in any case, and
an object `params`. `Content-Type` must be `application/json` (utf-8 or no
charset), with no `Content-Encoding`. The message must be exactly one shape:
a request (`method` and `id`), a notification (`method`, no `id`) or a
response (`id` and one of `result`/`error`). Upstream receives the
re-marshaled message, never the caller's bytes.

**Batches are not supported.** A top-level array gets `-32600`. JSON-RPC
batching was removed from MCP in 2025-06-18.

| Local answer | When |
|---|---|
| `-32700` | Not one strict JSON value (duplicates, trailing data, BOM, invalid UTF-8). |
| `-32600` | A batch, or a malformed or ambiguous message shape. |
| `-32601` | The method is not in `allow_methods`. |
| `-32602` | The tool is denied, or its name is missing or not a string. |
| `-32020` | `Mcp-Method` or `Mcp-Name` is repeated or differs from the body. |

**Other HTTP methods.** `GET` is forwarded only with `allow_get_stream`, and
`DELETE` (session end) with an empty body. Client-sent JSON-RPC responses are
forwarded only with `allow_client_responses`. Everything else gets 405.
`resources/*`, `prompts/*` and `subscriptions/*` are denied unless you add
them to `allow_methods`.

**Responses.** Only `application/json` and `text/event-stream` are relayed,
with `Content-Type`, `Mcp-Session-Id` and `MCP-Protocol-Version` as the only
headers. A gzip body is decoded first; other encodings get 502. Every JSON
reply and every SSE event is parsed strictly and `tools/list` results are
filtered to the route's allowed tools, so `tools/list` and `tools/call` always
agree. This fails closed: a reply nested deeper than 64 levels or with
duplicate members becomes a 502 (JSON) or ends the stream (SSE), even for
methods other than `tools/list`.

## Errors, logs and limits

serve writes JSON lines to stdout: one per request, with `provider`, `route`,
`method`, `tool`, `decision`, `status`, `upstream_status` and `latency_ms`,
plus one line per token refresh and rotation. Method and tool names are
truncated to 128 bytes. No secret is ever logged.

Local errors use fixed bodies that never echo input. The `decision` field
says why. This is every value serve logs; the local answers are defined in
`internal/proxy/proxy.go` (`fail*`), with the policy decisions in
`internal/proxy/enforce.go`:

| Decision | Status | Meaning |
|---|---|---|
| `forwarded` | upstream's | Passed policy and was relayed. |
| `health` | 200/503 | A `/healthz` or `/readyz` probe. |
| `aborted` | already sent | A relayed response was cut off mid-stream and the connection dropped. |
| `denied`, `bad_message`, `header_mismatch` | 200/400 | Policy or parsing refused it (JSON-RPC error above). |
| `unauthorized` | 401 | Missing or wrong inbound token, or another provider's token. |
| `not_found`, `method_not_allowed` | 404, 405 | No such route, or an HTTP method the route does not accept. |
| `bad_header` | 400 | The request repeats a header the proxy forwards. |
| `bad_content_type`, `bad_content_encoding` | 415 | A POST that is not `application/json` (utf-8), or that has any `Content-Encoding`. |
| `bad_body` | 400 | The request body could not be read. |
| `too_large`, `overloaded` | 413, 503 | Request size and concurrency limits. |
| `panic` | 500 | Internal error; if headers were already sent, the connection is dropped. |
| `credential_error` | 502 | No usable upstream credential (for example `invalid_grant`); `/readyz` shows it. |
| `upstream_unauthorized` | 502 | Upstream still answered 401 after a forced refresh. |
| `wrong_origin` | 502 | The outgoing request was not for the route's configured upstream origin, so no credential was attached. |
| `upstream_redirect`, `upstream_header`, `upstream_content_type`, `upstream_encoding`, `upstream_too_large`, `upstream_idle`, `upstream_bad_reply` | 502 | The upstream response broke a response rule (`upstream_header`: a forwarded response header repeated). |
| `upstream_reflection` | 502 | The response contained the live credential and was withheld. |
| `upstream_error` | 502 | Transport failure. |

Limits: request bodies up to 1 MiB; 64 concurrent requests (GET streams
counted separately); JSON responses, SSE lines and SSE events up to 4 MiB
after decoding; a response body that sends nothing for 5 minutes is cut. On
SIGTERM, serve drains in-flight requests for up to 8 seconds; a second signal
kills it.

## Telemetry

With a `telemetry:` block, serve exports traces, metrics and logs over
OTLP/HTTP. Attributes are limited to log-line fields with bounded values, no
trace context is sent upstream, and a slow collector never delays requests.
Collector auth headers go in `headers_file`; serve refuses to start if
`OTEL_EXPORTER_OTLP*_HEADERS` is set. Metrics, example queries and a local
smoke test are in [docs/telemetry.md](docs/telemetry.md).

## Threat model and non-goals

**Protects against** a compromised or prompt-injected agent that:

- reads or exfiltrates upstream credentials (it never has them; responses
  that echo the credential are withheld);
- calls a method or tool its route denies, including through parsing
  differentials, mixed message shapes, batches, header/body mismatches or
  smuggled headers;
- uses one provider's inbound token on another provider's routes.

It also keeps credentials at rest encrypted, so a leaked state volume or
backup reveals nothing without the identity.

**Does not protect against:**

- **Host compromise.** The identity is on the same host as the state, and the
  proxy holds plaintext tokens in memory. Write access to the state volume
  amounts to host trust.
- **Misuse of allowed tools.** Tool arguments are not inspected. Use
  `allow_tools` and `deny_tools`, and scope the OAuth grant narrowly.
- **A stolen inbound token.** It grants that provider's routes, within their
  policy, to anyone who can reach the proxy; hence the internal network.
- **A malicious upstream.** The reflection guard checks the raw and
  JSON-escaped forms of the credential in response bodies and in the relayed
  `Mcp-Session-Id` and `MCP-Protocol-Version` headers. A credential written
  with arbitrary `\uXXXX` escapes is not caught.
- **A crash between a rotation and its fsync**, which loses the new grant.

**Non-goals:** policy on tool arguments; JSON-RPC batches; `resources/*` and
subscriptions beyond what `allow_methods` lets through unfiltered; stdio MCP
servers; merging several servers into one endpoint; per-route inbound tokens.

## Provider notes (live check results)

From the live check on 2026-12-12 ([docs/live-check.md](docs/live-check.md)):

| Provider | Protocol | Responses | Rotates refresh token | Notes |
|---|---|---|---|---|
| Google Gmail, Calendar (`/mcp/v1`) | 2025-06-18 | JSON | no | One Desktop-app grant serves both; loopback redirect and `resource` accepted; no quota-project header needed. `calendar.events.readonly` doesn't cover `list_calendars` (403), so the example locks Calendar to `list_events`, `get_event`, `search_events`. |
| Todoist | 2025-06-18 | SSE | every refresh | A replayed old refresh token got 200 but no new token; the grant was kept. 55 tools; the example denies `delete-object`. |
| Readwise | 2025-06-18 | SSE | every refresh | Needs scopes `openid read write` (`read` alone gives upstream 401). A replayed old refresh token gets `invalid_grant`. The DCR client is bound to its registration port. |

No provider issued `Mcp-Session-Id`. The Parallel and Context7 examples
follow those providers' documentation and were not part of the live check.

## Verifying a release

Releases are built by [`.github/workflows/release.yml`](.github/workflows/release.yml)
when a `v*` tag is pushed: `linux/amd64` and `linux/arm64`, without a build
cache, with BuildKit provenance, an SBOM, and a signed SLSA build provenance
attestation stored with GitHub and in the registry.

```sh
IMG=ghcr.io/dhruvbaldawa/mcp-auth-proxy
TAG=v0.1.0

# Resolve the tag to a digest, verify it, then deploy by digest.
DIGEST=$(docker buildx imagetools inspect "$IMG:$TAG" --format '{{json .Manifest}}' | jq -r .digest)
gh attestation verify "oci://$IMG@$DIGEST" \
  --repo dhruvbaldawa/mcp-auth-proxy \
  --signer-workflow dhruvbaldawa/mcp-auth-proxy/.github/workflows/release.yml \
  --source-ref "refs/tags/$TAG"
```

The per-platform images are reproducible: building the tagged commit with
`SOURCE_DATE_EPOCH` set to the commit time and `rewrite-timestamp=true` gives
the same platform manifest digests. The top-level index digest differs
between builds, because it includes the build-specific attestations.

## Building and testing

```sh
go build ./... && go vet ./... && go test -race ./... && golangci-lint run && govulncheck ./...
docker build --build-arg VERSION=v0.0.0-local -t mcp-auth-proxy:local .
```
