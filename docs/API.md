# EchoTrap Gateway API

Base URL: `https://api.echotrap.local:8443` (mutual TLS required; the client certificate
must be signed by the EchoTrap CA, and the hardened app also pins the server key).

## `POST /v1/chat` - plaintext body (Phase 2)
Request: `{"prompt": "..."}`  (max 4000 chars)
Response 200: `{"reply": "...", "source": "mock" | "groq"}`
Disabled (`410`) when `REQUIRE_E2EE=1`.

## `POST /v2/chat` - end-to-end encrypted (Phase 3)
Request body is an envelope, not a prompt:
```json
{"v": 1, "id": "<request id>", "ts": 1767000000,
 "ek": "<RSA-OAEP(SHA-256) wrapped AES-256 key, base64>",
 "n":  "<AES-GCM nonce, base64>",
 "ct": "<AES-GCM ciphertext of {\"prompt\": ...}, base64>"}
```
- Encrypted to the **gateway's public key**; AAD binds direction, `id` and `ts`.
- `ts` must be within 30 s of gateway time; each `id` is accepted once.

Response 200 is an envelope with the same shape, encrypted to the **public key in the
caller's client certificate**, with the same `id`. Plaintext: `{"reply": ..., "source": ...}`.

## Processing order and error codes
Every request passes these checks in order; the first failure ends it.

| Order | Check | Status | `event` |
|-------|-------|--------|---------|
| 0 | TLS handshake (client cert, CA, TLS 1.2+) | connection refused | - |
| 1 | Plaintext endpoint disabled | 410 | `e2ee_required` |
| 2 | Rate limit / circuit breaker | 429 (+`Retry-After`) | `rate_limited`, `circuit_open` |
| 3 | Envelope decrypt, timestamp, replay | 400 | `bad_envelope` |
| 4 | Payload validation | 400 | - |
| 5 | Oversized prompt (> `ANOMALY_PROMPT_LEN`) | 413 | `anomalous_payload` |
| 6 | Semantic firewall | 403 | `prompt_injection_attempt` (+`rules`) |
| 7 | Upstream model call | 502 on failure | - |

Strikes (firewall hits, bad envelopes, oversized prompts, rate-limit hammering) accumulate per
client certificate; `BREAKER_STRIKES` consecutive strikes block that certificate for
`BREAKER_BLOCK_SECONDS`. A clean request resets the count.

## Configuration (environment)
`RATE_LIMIT_PER_MIN` (5), `BREAKER_STRIKES` (3), `BREAKER_BLOCK_SECONDS` (60),
`ANOMALY_PROMPT_LEN` (2000), `REQUIRE_E2EE` (0), `CLIENT_E2EE` (1), `ECHOTRAP_PIN`
(default: `certs/server.pin`, written by `generate_certs.sh`).
