# Security & privacy

`magpie-cherry-plus` is an unofficial standalone Cherry Cloud client for Magpie. It launches its own browser authorization, creates a new Ed25519 device key and saves that independent session in Magpie's private auth store. Cherry Studio is not needed at request time.

## Credentials at runtime

- Magpie's `plugin-auth.json` contains this plugin's access token, rotating refresh token, own device private key, device id, session id and derived machine code. Protect your local Magpie config directory.
- Optional legacy import mode is opt-in only: when browser login cannot locate the official client signer (`CLIENT_SIGNER_UNAVAILABLE`), it runs only if `CHERRY_STUDIO_CREDENTIAL_FILE` is set or `CHERRY_PLUS_ALLOW_IMPORT=1` (`true`/`yes`). It holds/rotates the official session from Cherry Studio's `cherry-account.json` and mirrors the rotated refresh token back after verifying the file's `refreshToken`, `devicePublicKey` and `accountId` still match (leaving conflicting files untouched). Imported mode shares a session with the desktop app; avoid concurrent rotation. The normal browser-login session is independent and does not read or mirror that file.
- During browser login the plugin reads, in memory only, the pre-login client HMAC signer already shipped with a locally installed official Cherry Studio client (or explicitly provided through `CHERRY_STUDIO_APP_ASAR` / `CHERRY_STUDIO_CLIENT_SECRET`). The shared vendor value is never hardcoded in this repository, printed, logged, saved to auth, or committed.
- The OS hardware identifier is only HMAC input for the derived machine code. Raw IDs, tokens, prompts and responses are never logged by the plugin.

Never post credentials, tokens, private keys, raw machine IDs, account identifiers, HAR exports, screenshots of account pages or real logs in issues/PRs. Use synthetic keys and UUIDs in tests.

## Network and browser boundary

- Cloud request origins are limited to the two official HTTPS Cherry Cloud origins; redirects are rejected.
- Inference requests only allow `POST /v1/chat/completions` and `/v1/messages`; inbound credentials and Magpie headers are stripped before fresh signatures are applied.
- Authorization creates a fresh device key, random state and PKCE verifier. The ephemeral listener binds only `127.0.0.1`, validates the `Host` header (`127.0.0.1:<port>`), state/authorization_id/handoff_code, and closes on completion, cancellation or expiry. Unmatched requests return 400 without consuming the pending flow. The verifier never appears in a URL. The browser authorization URL must use `https://accounts.cherryai.com.cn/desktop/authorize` or `https://accounts.cherryai.com/desktop/authorize`.
- The completion page is static local HTML with no external resources. Upstream `Cherry-Error-Code` values are sanitized to `^[A-Z][A-Z0-9_]{0,63}$` (empty headers keep default fallbacks; invalid values become `UPSTREAM_ERROR`); response bodies and tokens are never included.

## Reporting

For credential leaks, privacy issues or forwarding weaknesses, use this repository's **GitHub Security Advisories** (private vulnerability reporting). Include a minimal reproduction with synthetic credentials only. Ordinary bugs without secrets can use the public issue tracker.
