"""Integration tests for the four security outcomes, all offline (mock upstream).

Each test spins the real gateway Flask app on an ephemeral port with a real
SSLContext, then connects with `requests`.
"""
import os
import ssl
import threading
import time

import pytest
import requests
from werkzeug.serving import make_server

import secure_gateway
from echotrap import tls


def _serve(app, ssl_context, port):
    server = make_server("127.0.0.1", port, app, ssl_context=ssl_context, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def _wait_post(url, **kwargs):
    last = None
    for _ in range(25):
        try:
            return requests.post(url, timeout=5, **kwargs)
        except requests.exceptions.ConnectionError as exc:
            last = exc
            time.sleep(0.2)
    raise last


def test_legit_mtls_client_succeeds(certs_dir, get_free_port):
    port = get_free_port()
    server = _serve(secure_gateway.app, secure_gateway.build_ssl_context(), port)
    try:
        url = f"https://127.0.0.1:{port}/v1/chat"
        resp = _wait_post(url, json={"prompt": "hi"}, **tls.client_tls(certs_dir))
        assert resp.status_code == 200
        assert "reply" in resp.json()
    finally:
        server.shutdown()


def test_missing_client_cert_is_rejected(certs_dir, get_free_port):
    port = get_free_port()
    server = _serve(secure_gateway.app, secure_gateway.build_ssl_context(), port)
    try:
        url = f"https://127.0.0.1:{port}/v1/chat"
        ca = tls.client_tls(certs_dir)["verify"]
        # Give the server a moment to bind, then connect with NO client cert.
        time.sleep(0.5)
        with pytest.raises(requests.exceptions.RequestException):
            requests.post(url, json={"prompt": "x"}, verify=ca, timeout=5)
    finally:
        server.shutdown()


def test_rogue_server_is_rejected(certs_dir, get_free_port):
    # A server presenting the self-signed rogue cert (not signed by our CA).
    port = get_free_port()
    rogue = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    rogue.load_cert_chain(
        os.path.join(certs_dir, "evil.crt"), os.path.join(certs_dir, "evil.key")
    )
    server = _serve(secure_gateway.app, rogue, port)
    try:
        url = f"https://127.0.0.1:{port}/v1/chat"
        time.sleep(0.5)
        with pytest.raises(requests.exceptions.SSLError):
            requests.post(url, json={"prompt": "x"}, timeout=5, **tls.client_tls(certs_dir))
    finally:
        server.shutdown()
