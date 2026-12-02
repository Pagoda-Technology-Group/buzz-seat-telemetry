# Security Policy

## Trust boundary and key access

`buzz-seat-telemetry` publishes kind-24200 observer frames signed by each seat's Nostr identity and encrypted with NIP-44 to the seat owner's public key.

Until Buzz Desktop exposes a scoped host-side observer signing API, signing kind-24200 frames requires access to the seat's Nostr secret key:

- Run `buzz-seat-telemetry` strictly under the same OS user account that hosts the Buzz Desktop seats.
- Use `BUZZ_TELEMETRY_SEATS` to restrict the bridge to an explicit allowlist of seat names or public keys.
- Prefer a dedicated credential helper (`BUZZ_TELEMETRY_KEY_CMD`) over broad keyring access where supported by your secrets manager.
- Never pass keys on command-line arguments (`argv`); all loaded secrets are wrapped in `zeroize::Zeroizing` buffers and cryptographically verified against the seat's declared public key before use.
- State files (`cursors.json`, `summaries.json`) are created with mode `0600` inside a `0700` directory.

## Secret redaction

Before any tool input, tool output, error text, or summary prompt leaves the process:

- `src/frame.rs` scrubs PEM private key blocks, embedded URL credentials, 64-hex secrets, Nostr `nsec1` keys, common API token prefixes (`sk-`, `ghp_`, `github_pat_`, `glpat-`, `xox*`, `AKIA`/`ASIA`, `AIza`, `cfut_`, `xai-`, `hf_`, `npm_`, `pypi-`, `lin_api_`, `dp.*`, Stripe/webhook keys, JWTs), HTTP `Bearer`/`Basic` headers, and key-value assignments (including JSON quoted pairs such as `"api_key": "..."`).
- Error text is never sent to the optional summarizer model, and `payload.dash` carries only coarse `errorClass` labels.
- The optional summarizer client disables HTTP redirects (`redirect::Policy::none()`) and rejects non-loopback `http://` URLs so bearer tokens cannot leak over cleartext or redirect targets.

Pattern-based scrubbing is defense-in-depth, not a formal guarantee: avoid printing unstructured secrets in agent tool stdout/stderr.

## Reporting a vulnerability

Open a private security advisory on GitHub for `Pagoda-Technology-Group/buzz-seat-telemetry` or contact Pagoda Technology Group maintainers directly. Do not post live credentials or exploit details in public issues.
