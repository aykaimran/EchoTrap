# EchoTrap — Secure AI Gateway & Interception Analysis

A **web app** security lab. It shows how an AI chat app's API traffic can be silently intercepted
by a man-in-the-middle (via DNS spoofing), then defends it with a mutual-TLS (mTLS) API gateway.
Everything runs locally on one Windows machine (`localhost` + optional `hosts` entry). Nothing
touches a real network or a third party.

**What it covers:** the attack (DNS spoof, interception, forged replies) and five defence layers:
mutual TLS, public-key pinning, end-to-end payload encryption, a prompt-injection firewall, and
per-certificate rate limiting with a circuit breaker. 64 automated tests.

**Hands-on walkthrough (set up, test it yourself, Wireshark captures): [`GUIDE.md`](GUIDE.md).**
Narration for the video: [`docs/DEMO_VIDEO_SCRIPT.md`](docs/DEMO_VIDEO_SCRIPT.md).

This README is the guide for running and **demonstrating** the project.

---

## How it works (the briefing)

The project has two sides, a vulnerable one and a secure one, so you can show the problem and the fix.

**Why the unsecure side is unsecure.** The victim chat app does two careless things that real apps
sometimes do:
1. It talks over **plain HTTP** (no encryption), so anything it sends is readable on the wire.
2. It **does not check who it is talking to** — it trusts whatever machine answers at the API address.

So if an attacker can get in the middle of the connection, they can **read every prompt** and
**swap every reply**. In the real world they get in the middle by poisoning DNS or ARP; in this lab
we point the client at a local "attacker" to simulate the same thing. That is a **man-in-the-middle
(MITM) attack**.

**Why / when the secure side is secure.** The secure app talks to an **API gateway** over
**mutual TLS (mTLS)**, anchored to a **private Certificate Authority (CA)** we control:
- The **gateway proves its identity** with a certificate signed by our CA. The client trusts only
  that CA, so a fake server (with a self-signed cert) is rejected.
- The **client proves its identity** too (a client certificate), so the gateway refuses unknown callers.
- This check happens **during the TLS handshake, before any data is sent**.

The result: even with the attacker sitting in the exact same spot, it **cannot present a trusted
certificate**, so the handshake is refused and **the prompt never leaves the machine**. Authentication
happens before any message is exchanged, so there is nothing to steal and nothing to tamper with.

---

## One-time setup

From the `EchoTrap/` folder, in **Windows PowerShell**:
```powershell
./tasks.ps1 setup      # create .venv and install dependencies
./tasks.ps1 certs      # generate the CA, server, client, and rogue certs (Git Bash + OpenSSL)
```
Optional — real AI replies on the secure side: copy `.env.example` to `.env` and paste a free key
from <https://console.groq.com/keys> into `GROQ_API_KEY`. With no key, the gateway returns a clearly
labelled mock reply (the security demo works either way).

---

## Demonstration — do it in this order

> Each phase uses **two terminals**, both opened in the `EchoTrap/` folder. A server "runs" when its
> window prints `Running on http://127.0.0.1:...` and then sits there — leave it open. Stop a server
> with `Ctrl + C` in its window.

### Phase 1 — The attack (the unsecure site)

**Start the attacker (Terminal 1):**
```powershell
.\.venv\Scripts\python.exe phase1_attack\evil_proxy.py
```
**Start the victim site, pointed at the attacker (Terminal 2):**
```powershell
$env:VICTIM_AI_ENDPOINT="http://127.0.0.1:8443/v1/chat"; .\.venv\Scripts\python.exe phase1_attack\victim_app.py
```
Open **http://127.0.0.1:5000** and send a message.

**What to show and say:**
- "This is a normal AI chat app. It uses plain HTTP and never checks who it's really talking to."
- Point at **Terminal 1**: "The attacker's console just printed my prompt — my private message was read."
- Point at the **page**: "And the reply is fake — the attacker swapped the real answer for a phishing
  message asking for my password."
- "In the real world the attacker gets in the middle by spoofing DNS; here we point the client at the
  attacker to simulate exactly that."

Stop both terminals (`Ctrl + C`) before Phase 2.

### Phase 2 — The defense (the secure site)

**Start the secure gateway (Terminal 1):**
```powershell
.\.venv\Scripts\python.exe phase2_defense\secure_gateway.py
```
**Start the secure site (Terminal 2):**
```powershell
$env:GATEWAY_HOST="127.0.0.1"; .\.venv\Scripts\python.exe phase2_defense\secure_app.py
```
Open **http://127.0.0.1:5001** and send a message.

**What to show and say:**
- "Same app, but now it talks to a gateway over mutual TLS. Both sides prove their identity with
  certificates before any data moves."
- Point at the **"mutual TLS + key pin + E2E encrypted"** badge: "The channel is encrypted and both ends are verified,
  so the reply you see is exactly what the model sent."

Keep the secure site (Terminal 2) running for Phase 3.

### Phase 3 — The same attack now fails

In **Terminal 1**, stop the gateway (`Ctrl + C`), then start the attacker in rogue-TLS mode:
```powershell
.\.venv\Scripts\python.exe phase1_attack\evil_proxy.py --tls
```
Go back to **http://127.0.0.1:5001** and send a message.

**What to show and say:**
- "The attacker is back in the exact same spot. But it can't produce a certificate signed by our
  authority."
- Point at the **"Your message was never sent"** screen: "The connection is refused at the handshake.
  The prompt never left the machine. Same attack, now completely blocked."

Stop both terminals when done.

### Optional — make it fully authentic (DNS spoof + Wireshark)

For a more realistic demo, instead of the `$env:` overrides you can add the real DNS spoof:
add `127.0.0.1    api.echotrap.local` to `C:\Windows\System32\drivers\etc\hosts` (as Administrator),
run `ipconfig /flushdns`, then start the apps **without** the `$env:` lines. The exact steps and the
two Wireshark captures (stolen prompt in cleartext, and the refused handshake) are in
[`phase1_attack/run_attack.md`](phase1_attack/run_attack.md).

---

## Run it (quick reference)

| Thing | Command | Open |
|-------|---------|------|
| Attacker proxy | `.\.venv\Scripts\python.exe phase1_attack\evil_proxy.py` | — |
| Rogue TLS proxy | `.\.venv\Scripts\python.exe phase1_attack\evil_proxy.py --tls` | — |
| Victim site (Phase 1) | `$env:VICTIM_AI_ENDPOINT="http://127.0.0.1:8443/v1/chat"; .\.venv\Scripts\python.exe phase1_attack\victim_app.py` | http://127.0.0.1:5000 |
| Secure gateway (Phase 2) | `.\.venv\Scripts\python.exe phase2_defense\secure_gateway.py` | — |
| Secure site (Phase 2) | `$env:GATEWAY_HOST="127.0.0.1"; .\.venv\Scripts\python.exe phase2_defense\secure_app.py` | http://127.0.0.1:5001 |
| Command-line client | `.\.venv\Scripts\python.exe scripts\chat_cli.py "hello"` (also `--burst 8`, `--replay`) | — |

The chat UI keeps your message history and multiple sessions in the browser (no login, no database).

---

## Common tasks (one command each)

With `./tasks.ps1 <task>` (PowerShell) or `make <task>` (Git Bash):

| Task | Does |
|------|------|
| `setup` | Create `.venv` and install dependencies |
| `certs` | Generate the CA, server, client, rogue and mis-issued certificates, and the server pin |
| `test` | Run the `pytest` suite |
| `smoke` | Boot the gateway; confirm a 200 on the plaintext and the pinned, encrypted endpoints |
| `demo-advanced` | Live walk-through of every defence layer (10 checks) |
| `run-attack` / `run-secure` | Print the commands to launch each phase |

---

## Project layout

```
EchoTrap/
├── requirements.txt   .env.example   .gitignore   generate_certs.sh
├── Makefile   tasks.ps1   pytest.ini   requirements-dev.txt   GUIDE.md
├── certs/                     # generated, git-ignored
├── phase1_attack/   victim_app.py   evil_proxy.py   run_attack.md
├── phase2_defense/  secure_gateway.py   secure_app.py
├── echotrap/        config.py  tls.py  upstream.py  payloads.py  logging_setup.py
│                    pinning.py  hybrid.py  firewall.py  ratelimit.py  identity.py
├── scripts/         smoke.py  advanced_demo.py  chat_cli.py
├── tests/           (pytest suite, 64 tests)
├── docs/            ARCHITECTURE.md  THREAT_MODEL.md  API.md  WRITTEN_ANALYSIS.md
│                    DEMO_VIDEO_SCRIPT.md  7_DAY_PLAN.md  IMPLEMENTATION_PLAN.md
└── Documents/       proposal + reviewed papers
```

## Security notes
- Secrets live in `.env` (git-ignored); source never contains keys.
- The secure path uses TLS 1.2+, `ssl.CERT_REQUIRED`, trusts only our private CA and pins the server's public key. No verification bypass (`ECHOTRAP_PIN=off` and `GATEWAY_CERT` exist only to demonstrate attacks).
- The intercept proxy is inert: it only prints to its console and returns a canned string.


## Advanced gateway: the extra defence layers

Beyond mutual TLS, the gateway and hardened app add (each has tests and a live demo):

| Layer | What it stops | Code |
|-------|---------------|------|
| Public-key pinning | a certificate from a compromised or mis-issuing CA | `echotrap/pinning.py` |
| End-to-end payload encryption (RSA-OAEP + AES-GCM, replay protection) | a fooled or TLS-terminating hop reading prompts and replies | `echotrap/hybrid.py` |
| Semantic firewall | prompt injection, jailbreaks, exfiltration, SQL/script payloads (heuristic) | `echotrap/firewall.py` |
| Rate limit + circuit breaker per client certificate | a stolen certificate running up the API bill | `echotrap/ratelimit.py` |

```powershell
./tasks.ps1 certs            # adds certs/server.pin and the mis-issued certs/mis.crt
./tasks.ps1 test             # 64 tests across every layer
./tasks.ps1 demo-advanced    # live walk-through of all layers (10 checks)
```
Reference Wireshark captures of every scenario are in [`captures/`](captures/) (see `captures/PROOF.txt`).

Docs: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) (threats, mitigations, honest limits),
[`docs/API.md`](docs/API.md) (`/v1/chat`, encrypted `/v2/chat`, error codes, config),
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) (Phase 3 diagram). Re-run `certs` after pulling:
the pin file is generated, not committed. Set `REQUIRE_E2EE=1` to disable the plaintext endpoint.
