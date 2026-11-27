"""Smoke test: boot the mTLS gateway in mock mode on an ephemeral port and
confirm an authenticated client gets a 200. Ten-second health check.

Usage:  python scripts/smoke.py
Exit code 0 on pass, 1 on failure.
"""
import os
import socket
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "phase2_defense"))

import requests  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

import secure_gateway  # noqa: E402
from echotrap import hybrid, pinning, tls  # noqa: E402

CERTS = os.path.join(ROOT, "certs")


def _free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def main():
    if not os.path.exists(os.path.join(CERTS, "server.crt")):
        print("SMOKE FAIL: certs missing. Run: bash generate_certs.sh")
        return 1

    port = _free_port()
    server = make_server(
        "127.0.0.1", port, secure_gateway.app,
        ssl_context=secure_gateway.build_ssl_context(), threaded=True,
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"https://127.0.0.1:{port}/v1/chat"
        resp = None
        for _ in range(25):
            try:
                resp = requests.post(
                    url, json={"prompt": "smoke test"}, timeout=5, **tls.client_tls(CERTS)
                )
                break
            except requests.exceptions.ConnectionError:
                time.sleep(0.2)
        if resp is not None and resp.status_code == 200 and "reply" in resp.json():
            source = resp.json().get("source")
            # Phase 3 check: encrypted /v2/chat through the key-pinned session.
            session = tls.client_session(CERTS, pin=pinning.load_pin(CERTS))
            env = hybrid.encrypt(
                {"prompt": "smoke v2"},
                hybrid.load_public_key_from_cert(os.path.join(CERTS, "server.crt")), "req")
            r2 = session.post(f"https://127.0.0.1:{port}/v2/chat", json=env, timeout=5)
            priv = hybrid.load_private_key(os.path.join(CERTS, "client.key"))
            hybrid.decrypt(r2.json(), priv, "res", expect_id=env["id"])
            print(f"SMOKE PASS: mTLS gateway answered 200 (source={source}); "
                  "pinned E2E /v2/chat OK")
            return 0
        print(f"SMOKE FAIL: {resp.status_code if resp is not None else 'no response'}")
        return 1
    finally:
        server.shutdown()


if __name__ == "__main__":
    sys.exit(main())
