# Static keys and off-host sealing

Every provider's credential lives in `<state_dir>/<provider>.age`, a binary
age file sealed to the recipient derived from `age_identity_file`. For an
`oauth2_refresh` provider, `consent` writes that file. For a `static`
provider, `set-key` writes it. Only ciphertext touches the state volume.

## Static keys: `set-key`

`set-key` reads the API key from stdin and never from argv or the
environment. On a terminal it prompts without echo.

```sh
# Interactive: the prompt hides what you type.
mcp-auth-proxy set-key --config /etc/mcp-auth-proxy/config.yaml --provider context7

# Piped, such as into a container. printf keeps the key off argv in shells
# where printf is a builtin (bash, zsh).
printf '%s' "$CONTEXT7_API_KEY" | ssh pastel docker exec -i mcp-auth-proxy \
  /mcp-auth-proxy set-key --config /etc/mcp-auth-proxy/config.yaml --provider context7
```

- Input may end with one newline (LF or CRLF). `set-key` refuses empty input,
  a second line, control characters and surrounding whitespace.
- The file holds a v1 envelope,
  `{"v":1,"kind":"mcp-auth-proxy/static-key","instance":"<provider>","key":"…","set_at":"…"}`.
  The file is written atomically with mode 0600.
- Restart the proxy afterwards; it reads state only at startup.

A static provider's `value_file` is now an optional seed, read only when the
state file does not exist. This mirrors `refresh_token_file` for oauth2. A
static provider without `value_file` needs `age_identity_file`. If it has no
key yet, it starts not ready: `/readyz` returns 503 and shows
`"<provider>":{"ready":false,...}`, and its requests get 502. The rest of the
proxy keeps serving.

## Off-host sealing: `--recipient`

`consent` needs a browser and a loopback callback, so it can't run inside the
proxy's container. Run it on a laptop instead, and seal the result to the
proxy's public recipient. No identity is needed there:

```sh
# On the proxy host: print the proxy's public recipient (age1pq1…).
# Host and container names here are examples.
ssh pastel docker exec mcp-auth-proxy /mcp-auth-proxy recipient --config /etc/mcp-auth-proxy/config.yaml

# On the laptop, use a copy of the config whose state_dir points at a local
# directory. age_identity_file is not read when --recipient is given.
mcp-auth-proxy consent --config ./config.yaml --provider todoist --recipient age1pq1…

# Copy only the ciphertext into the proxy's state volume, then restart it.
scp ./state/todoist.age pastel:<state-volume>/todoist.age
```

- `--recipient-file <file>` reads post-quantum recipients from an age
  recipients file instead. `set-key` accepts the same two flags.
- Only `age1pq1…` recipients are accepted.
- The proxy still checks the binding at startup. A file sealed to the wrong
  recipient fails startup with an error that names the provider, says the
  identity cannot decrypt the state file, and points to the `recipient`
  command.

## `/readyz`

Each provider reports `ready` and `rotated`. It reports `persisted` only
after `rotated` is true, because before a rotation there is no new token to
persist.
