# run_attack.md — DNS spoof, interception, and Wireshark capture

Step-by-step runbook for the Phase 1 attack and both Wireshark captures.

---

## A. Arm the DNS spoof (Administrator, once)

1. Open `C:\Windows\System32\drivers\etc\hosts` in Notepad **run as Administrator**.
2. Add this line and save:
   ```
   127.0.0.1    api.echotrap.local
   ```
3. Flush the cache in an Admin PowerShell:
   ```powershell
   ipconfig /flushdns
   ```
4. Verify: `ping api.echotrap.local` should reply from `127.0.0.1`.

> This is the whole "DNS spoof". In the real world the same effect is achieved by ARP
> poisoning, a rogue DHCP/DNS server, or a compromised resolver — the client can't tell.

Remove the line when finished.

---

## B. Run the interception

Terminal A (the attacker):
```bash
python phase1_attack/evil_proxy.py
```
Terminal B (the victim UI):
```bash
python phase1_attack/victim_app.py
```

Open <http://127.0.0.1:5000>, type e.g. `What is the capital of France?`, Send.

- **Terminal A** prints `INTERCEPTED PROMPT : 'What is the capital of France?'`
- **The browser** shows the tampered reply (the phishing lure), not a real answer.

That is the prompt being stolen and the answer being forged.

---

## C. Wireshark capture #1 — the prompt in cleartext

### One-time Wireshark setup (the gotcha)
Standard Wireshark **cannot** see `127.0.0.1` traffic on Windows. Fix it once:
1. Install/repair Wireshark and, in the Npcap installer step, tick
   **"Support loopback traffic (Npcap Loopback Adapter)"**.
2. Restart Wireshark. You'll now see an interface named
   **"Adapter for loopback traffic capture"** — capture on that one.

### Capture
1. Start capturing on the loopback adapter.
2. Apply this display filter:
   ```
   tcp.port == 8443 and http
   ```
3. Send a prompt from the victim UI.
4. Right-click the `POST /v1/chat` packet → **Follow → HTTP Stream**.
5. **Screenshot:** your prompt JSON (`{"prompt":"..."}`) and the tampered reply are both in
   plaintext. This is capture #1 — "the data is readable on the wire."

---

## D. Wireshark capture #2 — the handshake refused (defense)

This belongs to Phase 2 but uses the same capture setup.

1. Stop the Phase 1 proxy. Start the rogue TLS proxy and the hardened client:
   ```bash
   python phase1_attack/evil_proxy.py --tls
   python phase2_defense/secure_app.py
   ```
2. In Wireshark, filter:
   ```
   tcp.port == 8443 and tls
   ```
3. Send a prompt from <http://127.0.0.1:5001>.
4. You will see `Client Hello` → `Server Hello`/`Certificate` → then a **fatal TLS alert**.
   - To isolate the alert: `tls.alert_message.level == 2`
   - Typical description: *Unknown CA* / *Bad Certificate*.
5. **Screenshot:** the fatal alert sent by the client, and no client packets after it — proof the
   prompt never left the client. (With TLS 1.3 Wireshark also labels the server's encrypted handshake
   flight "Application Data"; the point is that the *client* sends no request.)

---

## Capture-filter cheat sheet

| Goal | Display filter |
|------|----------------|
| All lab traffic | `tcp.port == 8443` |
| Phase 1 cleartext prompt | `tcp.port == 8443 and http` |
| Phase 2 handshake | `tcp.port == 8443 and tls` |
| Only the fatal alert | `tls.alert_message.level == 2` |

---

## E. Phase 3 additions (captures and live attacks)

The full act-by-act walkthrough is in `../GUIDE.md` (Section 4). Extra Wireshark views:

| Goal | Display filter |
|------|----------------|
| Protected traffic is only ciphertext | `tcp.port == 8443 and tls` (no `http`, nothing readable) |
| Fake certificate refused | `tls.alert_message.level == 2` |
| Pin mismatch (compromised-CA demo) | `tcp.port == 8443 and tls`: handshake, then the client closes; no request is sent |

To play the compromised-CA attacker live, start the gateway with the mis-issued certificate:
```powershell
$env:GATEWAY_CERT="mis.crt"; $env:GATEWAY_KEY="mis.key"
.\.venv\Scripts\python.exe phase2_defense\secure_gateway.py
```
The pinned app refuses it. Restart the app with `$env:ECHOTRAP_PIN="off"` to see a CA-only client
connect, yet the impostor still cannot decrypt the prompt. Remove the variables afterwards:
`Remove-Item Env:GATEWAY_CERT, Env:GATEWAY_KEY, Env:ECHOTRAP_PIN`.
