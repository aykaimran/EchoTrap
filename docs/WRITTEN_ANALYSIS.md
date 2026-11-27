# EchoTrap — Written Analysis

## 1. The problem class: trusting the network

Most AI-powered apps are thin clients: they collect a user's prompt and ship it to a remote
inference API. The security of that round-trip rests on two questions the client often answers
carelessly:

1. **Am I talking to the real server?** (server authentication)
2. **Is the server talking to a legitimate client?** (client authentication)

When an app relies only on DNS to find the API and uses transport without strict certificate
verification, it answers "yes" to the first question without proof. Anyone who can influence name
resolution — on the same LAN, on public Wi-Fi, through a rogue resolver, or on a compromised host
— can stand in the middle, read every prompt, and rewrite every response. Prompts frequently carry
personal data, credentials pasted by users, proprietary text, or chat history, so the blast radius
is large.

### Real-world equivalents (2025-2026, AI-specific)
- **NVIDIA NemoClaw, Aug 2026 (CVE-2026-65105).** Oasis Security showed that DNS rebinding
  let a single malicious web page take control of a developer's local model server and
  poison the AI agent behind it (missing authentication, service exposed on all interfaces).
  A DNS trick aimed at an AI endpoint is the same family as EchoTrap's spoof.
  ([Dark Reading](https://www.darkreading.com/cyber-risk/nemo-claw-networking-llm-poisoning-openclaw))
- **NVIDIA NemoClaw, CVE-2026-24222.** Prompt-injected content made the agent expose and
  exfiltrate host environment variables: the case for the Phase 3 semantic firewall.
  ([NVD record via OSV](https://osv.dev/vulnerability/CVE-2026-24222))
- **Whisper Leak, Microsoft, Nov 2025.** A passive network observer can infer chat topics
  from packet sizes and timing even though the traffic is encrypted; providers deployed
  mitigations. A reminder that encryption does not hide everything.
  ([Microsoft Security Blog](https://microsoft.com/en-us/security/blog/2025/11/07/whisper-leak-a-novel-side-channel-cyberattack-on-remote-language-models/))
- **Chattee Chat and GiMe Chat, Oct 2025.** An unprotected streaming server exposed about
  43 million private AI-companion messages from more than 400,000 users. This was a
  server-side misconfiguration, not interception, but it shows how sensitive these
  prompts are. ([Malwarebytes](https://www.malwarebytes.com/blog/news/2025/10/millions-of-very-private-chats-exposed-by-two-ai-companion-apps))
- **Research.** "Injecting Falsehoods" (arXiv 2511.05919) models a man-in-the-middle that
  alters queries on the way to an LLM so the model returns falsehoods.
  ([paper](https://arxiv.org/html/2511.05919))

We are not aware of a documented in-the-wild case of someone intercepting and rewriting AI
API traffic; the incidents above show the surrounding attack surface and the technique.
Classic non-AI precedent that DNS redirection works in practice: the 2018 MyEtherWallet
DNS hijack (BGP hijack of Amazon Route 53) that sent users to a phishing site.

(EchoTrap demonstrates the underlying transport weakness and its defences, not any
specific vendor failure.)

## 2. Mechanics of the DNS spoof (as modelled here)

The victim app resolves `api.echotrap.local` through the OS resolver. We add one line to the
Windows `hosts` file:

```
127.0.0.1    api.echotrap.local
```

The `hosts` file is consulted before DNS, so the name now resolves to the local machine, where the
evil proxy is listening. The app, using plain HTTP and no certificate checks, cannot distinguish
the imposter from the real API. It sends the prompt; the attacker logs it and returns a forged
answer.

In a real attack the redirection is produced differently — ARP spoofing, a malicious DHCP-supplied
DNS server, DNS cache poisoning, or a compromised router — but the *client-side* consequence is
identical: the name points at the attacker. The `hosts` file simply lets us reproduce that
consequence safely and locally.

## 3. Why the interception works in Phase 1

- **No server authentication.** Plain HTTP (or TLS without verification) means the client accepts
  whoever answers on the resolved address.
- **No client authentication.** The server accepts any caller, so the attacker needs nothing to
  participate.
- **Readable transport.** With plain HTTP the prompt is cleartext on the wire (Wireshark capture
  #1). Even over opportunistic TLS, a client that doesn't verify certificates would accept an
  attacker-presented certificate and the attacker could read the decrypted content.

## 4. How mTLS closes it (Phase 2)

Mutual TLS adds cryptographic identity to **both** ends of the connection, anchored to a private
Certificate Authority that only we control:

1. **Server identity.** The gateway presents `server.crt`, signed by our CA. The client is
   configured with `verify=ca.crt`, so it trusts *only* that CA. A rogue server presenting a
   self-signed certificate (the evil proxy's `evil.crt`) fails verification → the client aborts at
   the handshake with an *unknown CA* alert (Wireshark capture #2). The DNS spoof still points the
   name at the attacker, but the attacker cannot produce a certificate our client will accept.
2. **Client identity.** The gateway sets `ssl.CERT_REQUIRED` and verifies the client's `client.crt`
   against the same CA. A caller without a CA-signed client certificate is rejected during the
   handshake. This stops an attacker from using the gateway even if they reach it.
3. **Confidentiality + integrity.** Once the handshake completes, TLS 1.2+ encrypts and
   integrity-protects the channel, so prompts and responses can be neither read nor altered in
   transit.

The decisive property: **authentication happens before any application data is exchanged.** The
prompt is never transmitted to an untrusted peer, so there is nothing to steal and nothing to
tamper with.

## 5. Mapping to the demonstration

| Control | Where it lives in the code |
|---------|----------------------------|
| Trust only our CA | `secure_app.py`: `verify=certs/ca.crt` |
| Present client identity | `secure_app.py`: `cert=(client.crt, client.key)` |
| Require client identity | `secure_gateway.py`: `ctx.verify_mode = ssl.CERT_REQUIRED` |
| Modern transport floor | `secure_gateway.py`: `ctx.minimum_version = TLSv1_2` |
| CA-signed server identity | `generate_certs.sh`: server cert signed by CA, with SANs |
| The attack that now fails | `evil_proxy.py --tls` presents `evil.crt` (self-signed) |

## 6. Limitations and honest scope
- This is a lab: the "DNS spoof" is a local `hosts` edit, and certificates are issued by a private
  CA we generate. It models the transport weakness and the mTLS defense, not a full production PKI
  (no revocation/OCSP, no short-lived cert rotation, no hardware key storage).
- Real deployments should also pin or rotate CAs, protect private keys in an HSM/KMS, and combine
  mTLS with application-layer authN/Z. EchoTrap isolates and proves the one idea: mutual
  authentication of the transport defeats network-level interception.

## 7. Phase 3: defence in depth

mTLS answers "who is talking?" It does not answer "what are they saying?" or "how often?".
Phase 3 adds four layers (details: `docs/THREAT_MODEL.md`, `docs/API.md`):

1. **Public-key pinning** (`echotrap/pinning.py`). The client also requires the server's
   public key hash to match a pin. A certificate for our hostname signed by *our own CA*
   but carrying a different key (what a compromised or mis-issuing CA yields, simulated by
   `certs/mis.crt`) passes CA-only trust but is dropped in the handshake, with no request
   byte sent.
2. **Application-layer encryption** (`echotrap/hybrid.py`). The prompt is encrypted to the
   gateway's RSA key with a hybrid scheme (RSA-OAEP wraps a fresh AES-256-GCM key), with an
   authenticated request id and timestamp for replay protection; the reply is encrypted to
   the key in the client's certificate. If a TLS-terminating hop is fooled, it still only
   sees ciphertext. It does not protect against a compromised gateway, which must decrypt.
3. **Semantic firewall** (`echotrap/firewall.py`). Normalises text (case, spacing, zero-width
   and look-alike characters) and screens for instruction-override, system-prompt probes,
   role hijacks, exfiltration requests, SQL and script injection. Heuristic by nature: it
   stops the common attacks and gives an auditable block-and-log point, not a guarantee.
4. **Rate limiting and circuit breaker** (`echotrap/ratelimit.py`). A token bucket per client
   certificate plus a strike system: repeated abuse (limit hammering, firewall hits, forged
   envelopes, oversized prompts) opens the breaker and blocks that certificate for a
   cool-down. This limits a stolen certificate's ability to run up the API bill.

Together these verify the **identity**, the **payload** and the **behaviour** of every
request (zero-trust), each demonstrated by `scripts/advanced_demo.py` and covered by tests.
