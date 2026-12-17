# Security & privacy

`magpie-cherry-plus` is a local-only adapter. It does not collect analytics, does not store Cherry Cloud tokens, and only forwards model traffic to a loopback Cherry Studio gateway.

## Sensitive information

Never include any of the following in an issue, pull request, discussion, screenshot, test fixture, or commit:

- `cherry-account.json`, its device private key, refresh token, device id, account id, or machine code;
- browser cookies, HAR exports, screenshots of account pages, API keys, Magpie gateway keys;
- prompts, completions, tool results, request/response logs from a real account;
- personal email addresses, phone numbers, absolute user directories or hardware identifiers.

The only key-like string saved by this plugin is the public placeholder `cherry-studio-local-gateway`. It is not a Cherry credential. The plugin never reads Cherry's credential file.

## Reporting

For a privacy leak, credential exposure, or forwarding weakness, use this repository's **GitHub Security Advisories** (private vulnerability reporting) instead of a public issue. Include a minimal, fully redacted reproduction. For ordinary bugs that contain no sensitive data, the public issue tracker is fine.

## Scope reminders

- Allowed outbound destinations are loopback origins only, on the fixed `/v1` base. Redirects are rejected and inbound credential headers are stripped.
- Cherry Studio itself talks to Cherry Cloud. Its own network behavior, account security, rate limits, terms, and availability are outside this plugin.
- Rotating tokens belong to the official desktop client. This project intentionally does not bundle shared vendor secrets or implement token harvesting.
