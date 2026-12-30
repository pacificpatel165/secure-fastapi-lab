# Threat model

## What we protect
Passwords, tokens, the signing secret, and each user's notes.

## Data flow and trust boundaries

```mermaid
flowchart LR
  U([Client]) -- HTTP --> B
  subgraph host [Trust boundary: this machine]
    B[Body limit, Host check] --> R[Routes: validate, authenticate, authorise]
    R --> D[(SQLite)]
    R --> L[[Audit log]]
  end
```

## STRIDE (Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege)

| Threat | Example | Control | Test |
|---|---|---|---|
| Spoofing | Forged or unsigned token | Pinned algorithm, required claims | `test_bad_tokens_are_refused` |
| Spoofing | Password guessing | Rate limit, slow hash (scrypt), 12+ characters | `test_guessing_is_rate_limited` |
| Tampering | SQL injection | Parameters only | `test_injection_text_is_only_text` |
| Tampering | Setting `owner_id` in the request | Unknown fields rejected | `test_cannot_set_owner_or_extra_fields` |
| Repudiation | "I never logged in" | Audit log of security events | not tested; the log is local and can be edited |
| Information disclosure | Reading another user's note | Owner in every query, same 404 | `test_other_user_cannot_read_list_or_delete` |
| Information disclosure | Password echoed in an error | Error handler drops input | `test_errors_do_not_echo_input` |
| Denial of service | Huge request body | 16 KiB limit on received bytes | `test_large_body_refused_even_without_length` |
| Elevation of privilege | Code execution in the container | Runs as a non-root user | not tested |

## Known gaps (be honest about these)

| Gap | What a real service would do |
|---|---|
| No TLS (Transport Layer Security) | Terminate TLS at a reverse proxy; never expose this port directly |
| Tokens cannot be revoked | Short life (15 minutes) now; add a deny list or sessions |
| Rate limit is per process and per source address | Shared store; also limit per account |
| Behind a proxy every client looks the same | Configure trusted proxy headers |
| `/register` says when a name is taken | Email-based sign-up flow |
| No multi-factor authentication | Add TOTP (time-based one-time password) or WebAuthn (Web Authentication) |
| Database is not encrypted | Disk or database encryption, backups |
| Slow requests are not timed out | Reverse proxy timeouts |
