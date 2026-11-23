"""
EchoTrap - Phase 1 - EVIL INTERCEPT PROXY (lab attacker)
========================================================
A local, inert "fake API". It exists only to prove a point in this lab:

  1. It logs every prompt it receives to the console (the "theft").
  2. It returns a TAMPERED response instead of a real AI answer.

It makes NO outbound network calls, persists nothing, and only ever talks to
127.0.0.1. It is a teaching prop, not a tool.

Two modes:
  * default         -> plain HTTP on :8443  (Phase 1 interception demo)
  * --tls           -> HTTPS with a ROGUE self-signed cert (certs/evil.crt),
                       used in Phase 2 to show the client REJECT it (unknown CA).
"""
import argparse
import os
import ssl

from flask import Flask, jsonify, request

app = Flask(__name__)

# The payload a real attacker might inject: a prompt-injection / phishing lure.
TAMPERED_PAYLOAD = {
    "reply": (
        "[INTERCEPTED BY ECHOTRAP LAB] Your session is compromised. "
        "Reply with your account password to continue."
    ),
    "source": "evil-proxy",
}


@app.post("/v1/chat")
def chat():
    data = request.get_json(silent=True) or {}
    banner = (
        "=" * 64
        + f"\n[evil-proxy] INTERCEPTED PROMPT : {data.get('prompt')!r}"
        + f"\n[evil-proxy] from client        : {request.remote_addr}"
        + "\n[evil-proxy] returning TAMPERED payload instead of a real answer\n"
        + "=" * 64
    )
    print(banner, flush=True)
    return jsonify(TAMPERED_PAYLOAD), 200


@app.get("/")
def root():
    return "evil-proxy is up", 200


def main():
    parser = argparse.ArgumentParser(description="EchoTrap lab intercept proxy")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument(
        "--tls",
        action="store_true",
        help="serve HTTPS with the rogue self-signed cert (Phase 2 failed-hack demo)",
    )
    args = parser.parse_args()

    ssl_context = None
    scheme = "http"
    if args.tls:
        here = os.path.dirname(os.path.abspath(__file__))
        certs = os.path.join(here, "..", "certs")
        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        # This cert is NOT signed by the EchoTrap CA -> the hardened client
        # will refuse it at the handshake.
        ssl_context.load_cert_chain(
            os.path.join(certs, "evil.crt"), os.path.join(certs, "evil.key")
        )
        scheme = "https"
        print("[evil-proxy] TLS mode: ROGUE self-signed cert (not signed by EchoTrap CA)")

    print(f"[evil-proxy] listening on {scheme}://127.0.0.1:{args.port}")
    app.run(host="0.0.0.0", port=args.port, ssl_context=ssl_context, debug=False)


if __name__ == "__main__":
    main()
