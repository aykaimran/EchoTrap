# EchoTrap - Threat Model

## Assets
- User prompts and AI replies (may contain personal or proprietary data).
- The integrity of replies (a forged reply can phish the user).
- The upstream API budget (every request costs money).
- The private keys: CA, gateway, client.

## Attacker
A network-level adversary who can influence name resolution (rogue Wi-Fi, ARP/DNS
spoofing, hijacked router, DNS rebinding) and sit between the client and gateway.
In the lab, a hosts-file edit stands in for the redirection. Stronger attackers
considered in Phase 3: a mis-issuing or compromised CA, a stolen client certificate, and
a malicious *authenticated* user.

## Trust boundaries
```
 browser --(localhost)--> hardened app --[TLS boundary]--> gateway --(HTTPS)--> AI API
                          holds client key               holds server key
```
The browser-to-app hop is local and out of scope. The app-to-gateway hop crosses the
untrusted network and is where every defence below applies.

## Threats and mitigations

| # | Threat | Phase 1 | Mitigation | Where |
|---|--------|---------|------------|-------|
| T1 | Eavesdropping on prompts | Succeeds (cleartext) | TLS 1.2+ encryption | `echotrap/tls.py` |
| T2 | Server impersonation via DNS spoof | Succeeds | Client trusts only our CA | `tls.client_tls` |
| T3 | Reply tampering / forged reply | Succeeds | TLS integrity + AEAD (GCM) on payload | `tls.py`, `hybrid.py` |
| T4 | Unauthorised caller reaches the gateway | Succeeds | `CERT_REQUIRED` mutual TLS | `tls.build_server_context` |
| T5 | CA compromised / mis-issued cert for our hostname | Succeeds | SPKI public-key pinning, checked in the handshake before any byte is sent | `pinning.py` |
| T6 | TLS-terminating middlebox or compromised hop reads data | n/a | Prompt/reply encrypted at the application layer to the gateway's / client's key | `hybrid.py` |
| T7 | Replay of a captured request | n/a | Authenticated request id + timestamp, replay cache | `hybrid.ReplayCache` |
| T8 | Prompt injection / jailbreak / exfiltration request from an authenticated user | n/a | Semantic firewall, block + log + strike | `firewall.py` |
| T9 | Stolen client cert used to burn API budget (denial of wallet) | n/a | Token bucket per cert + circuit breaker, oversize-payload anomaly check | `ratelimit.py`, gateway |

Every defence has an automated test (`tests/`) and a live demonstration
(`scripts/advanced_demo.py`).

## Out of scope / residual risk (be honest in the talk)
- **Firewall is heuristic.** Regex patterns catch lazy attacks; a paraphrased or
  multi-turn injection can slip through, and indirect injection (poisoned documents or
  tool output the model reads) is not covered. Treat it as one layer, not a guarantee.
- **The gateway sees plaintext.** End-to-end encryption here protects the *network
  path*, not a compromised gateway: the gateway must decrypt to screen and forward.
- **Traffic analysis.** Packet sizes and timing still leak conversation topics even over
  encrypted channels (Microsoft's "Whisper Leak", Nov 2025). Mitigations such as response
  padding are not implemented.
- **Key management.** Private keys are files on disk; no HSM/KMS, revocation (CRL/OCSP)
  or rotation. The pin must be updated out-of-band when the server key changes.
- **Rate-limit state is in memory** (per process); it resets on restart and is not shared
  across multiple gateway instances.
- **The plaintext `/v1/chat` endpoint** remains for Phase 2 compatibility; set
  `REQUIRE_E2EE=1` to disable it.
- Compromise of the client machine (malware, stolen `client.key`) is out of scope.
