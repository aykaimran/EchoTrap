# EchoTrap — Architecture Document (HLD)

All components run on a single Windows host. Mermaid diagrams below render on GitHub, in VS Code
(Markdown Preview Mermaid), and most Markdown viewers.

---

## Phase 1 — Vulnerable (the attack succeeds)

The victim client resolves the API domain through the OS, which has been poisoned via the `hosts`
file to point at `127.0.0.1`. The client does not authenticate the server, so it happily talks to
the local "evil" proxy, which reads the prompt and returns a tampered response.

```mermaid
flowchart LR
    U[User] -->|types prompt| V[Victim Flask app<br/>no cert pinning]
    V -->|DNS lookup<br/>api.echotrap.local| H[(hosts file<br/>poisoned to 127.0.0.1)]
    H -. resolves to 127.0.0.1 .-> V
    V -->|HTTP request| E[Evil proxy<br/>127.0.0.1:8443]
    E -->|1. logs prompt to console| L[/Attacker console/]
    E -->|2. returns tampered JSON| V
    V -->|renders fake answer| U

    classDef bad fill:#FCEBEB,stroke:#A32D2D,color:#501313;
    classDef vuln fill:#FAEEDA,stroke:#854F0B,color:#412402;
    class E,L bad;
    class V,H vuln;
```

**Why it works:** trust is placed entirely in DNS + plain transport. Whoever answers on that
IP/port is believed. No server identity check, no client identity, no certificate.

---

## Phase 2 — Secure (the same attack fails)

A private Certificate Authority issues a server certificate (to the gateway) and a client
certificate (to the app). The gateway requires a valid client cert; the client trusts only our CA
and presents its cert. Mutual TLS authenticates **both** ends before any data flows. The gateway
then forwards the request to the real Groq API over normal TLS.

```mermaid
flowchart LR
    CA[Private CA<br/>ca.crt / ca.key] -->|signs| SC[server.crt]
    CA -->|signs| CC[client.crt]

    U[User] --> A[Hardened Flask app<br/>trusts only our CA<br/>presents client.crt]
    A <-->|mutual TLS handshake<br/>both certs verified| G[Secure gateway<br/>127.0.0.1:8443<br/>CERT_REQUIRED]
    G -->|real request over TLS| GROQ[(Groq API<br/>cloud)]
    GROQ -->|real answer| G
    G --> A --> U

    SC -. installed on .-> G
    CC -. installed on .-> A

    classDef good fill:#E1F5EE,stroke:#0F6E56,color:#04342C;
    classDef trust fill:#EEEDFE,stroke:#534AB7,color:#26215C;
    class A,G good;
    class CA,SC,CC trust;
```

---

## Phase 2 — Attacker retry (handshake refused)

With the spoof still active, the attacker restarts the evil proxy. The hardened client connects,
but the proxy cannot present a server certificate signed by our CA — the TLS handshake aborts
before a single prompt byte is sent.

```mermaid
sequenceDiagram
    participant A as Hardened app
    participant E as Evil proxy (no valid cert)
    A->>E: ClientHello (TLS 1.2+)
    E->>A: ServerHello + self-signed / no cert
    A->>A: Verify server cert against our CA
    Note over A: Not signed by our CA
    A--xE: Abort: SSLCertVerificationError
    Note over A,E: No prompt ever leaves the client
```

---

## Trust & data summary

| Property | Phase 1 (vulnerable) | Phase 2 (secure) |
|----------|----------------------|------------------|
| Server authenticated? | No | Yes — cert signed by our CA |
| Client authenticated? | No | Yes — mTLS client cert |
| Transport | Plain / untrusted | TLS 1.2+ |
| Result of spoof | Prompt stolen, answer tampered | Handshake refused, zero data leaked |


---

## Phase 3 - Advanced gateway (defence in depth)

```mermaid
flowchart LR
  U[Browser] --> A[Hardened app<br/>holds client key + server pin]
  A -- "1. mTLS handshake + SPKI pin check" --> G
  A -- "2. E2E envelope (RSA-OAEP + AES-GCM)" --> G
  subgraph G [Secure gateway]
    direction TB
    R[Rate limit + circuit breaker<br/>per client cert] --> D[Decrypt + replay check]
    D --> F[Semantic firewall]
    F --> Q[Upstream AI call]
  end
  G -- "3. reply encrypted to client cert key" --> A
  X[Attacker: spoofed DNS,<br/>mis-issued cert] -. "refused in handshake (pin)" .-> A
```

| Step | Layer | Module |
|------|-------|--------|
| 1 | mTLS + key pin | `echotrap/tls.py`, `echotrap/pinning.py` |
| 2 | Traffic control | `echotrap/ratelimit.py` |
| 3 | End-to-end decryption, replay protection | `echotrap/hybrid.py` |
| 4 | Semantic firewall | `echotrap/firewall.py` |
| 5 | Upstream model | `echotrap/upstream.py` |

Module view (LLD): `echotrap/identity.py` derives the caller's identity from the verified
client certificate; the gateway (`phase2_defense/secure_gateway.py`) only wires these
together. See `docs/THREAT_MODEL.md` and `docs/API.md`.
