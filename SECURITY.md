# Security & privacy

`magpie-cherry-plus` is an unofficial standalone Cherry Cloud client for Magpie. It launches its own browser authorization, creates a new Ed25519 device key and saves that independent session in Magpie's private auth store. Cherry Studio is not needed at request time.

## Credentials at runtime

- Magpie's `plugin-auth.json` contains this plugin's access token, rotating refresh token, own device private key, device id, session id and derived machine code. Protect your local Magpie config directory.
- Optional legacy import mode is not automatic by default, and is only considered when the browser login cannot locate the official client signer (`CLIENT_SIGNER_UNAVAILABLE`). It runs when `CHERRY_STUDIO_CREDENTIAL_FILE` explicitly points to a credential file, or when `CHERRY_PLUS_ALLOW_IMPORT=1` (also `true`/`yes`) allows default-path discovery. It holds/rotates the official session from Cherry Studio's `cherry-account.json` and mirrors the rotated refresh token back to that file. Before mirroring, it checks that the file's refresh token still matches the token used for this refresh; if another process rotated it, the plugin leaves the file untouched and reports a warning. Imported mode shares a session with the desktop app; avoid concurrent rotation. The normal browser-login session is independent and does not read or mirror that file.
- During browser login the plugin reads, in memory only, the pre-login client HMAC signer already shipped with a locally installed official Cherry Studio client (or explicitly provided through `CHERRY_STUDIO_APP_ASAR` / `CHERRY_STUDIO_CLIENT_SECRET`). The shared vendor value is never hardcoded in this repository, printed, logged, saved to auth, or committed.
- The OS hardware identifier is only HMAC input for the derived machine code. Raw IDs, tokens, prompts and responses are never logged by the plugin.

Never post credentials, tokens, private keys, raw machine IDs, account identifiers, HAR exports, screenshots of account pages or real logs in issues/PRs. Use synthetic keys and UUIDs in tests.

## Network and browser boundary

- Cloud request origins are limited to the two official HTTPS Cherry Cloud origins; redirects are rejected.
- Inference requests only allow `POST /v1/chat/completions` and `/v1/messages`; inbound credentials and Magpie headers are stripped before fresh signatures are applied.
- Authorization creates a fresh device key, random state and PKCE verifier. The ephemeral listener binds only `127.0.0.1`, rejects requests whose Host header is not its own `127.0.0.1:<port>`, validates state/authorization_id/handoff_code, and closes on completion, cancellation or expiry. The verifier never appears in a URL. The browser authorization URL must use an official HTTPS Cherry domain.
- The completion page is static local HTML with no external resources. Authorization creation/exchange errors contain only fixed messages, HTTP status codes and a sanitized `Cherry-Error-Code` (uppercase `[A-Z0-9_]`, at most 64 chars; empty/blank headers fall back to the default error code and anything else becomes `UPSTREAM_ERROR`); response bodies and tokens are not included.

## Reporting

For credential leaks, privacy issues or forwarding weaknesses, use this repository's **GitHub Security Advisories** (private vulnerability reporting). Include a minimal reproduction with synthetic credentials only. Ordinary bugs without secrets can use the public issue tracker.
