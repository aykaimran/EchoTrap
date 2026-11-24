"""All TLS / mutual-TLS policy lives here, so the security is auditable in one
place. No component should hand-roll an SSLContext."""
import os
import ssl


def _p(certs_dir, name):
    return os.path.join(certs_dir, name)


def build_server_context(certs_dir, cert="server.crt", key="server.key"):
    """Server side of mutual TLS: present our CA-signed server cert, and REQUIRE
    a CA-signed client cert (ssl.CERT_REQUIRED). TLS 1.2 floor, no legacy."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(_p(certs_dir, cert), _p(certs_dir, key))
    ctx.load_verify_locations(_p(certs_dir, "ca.crt"))
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def client_tls(certs_dir):
    """Client side of mutual TLS as kwargs for `requests`: present our client
    cert, and trust ONLY our CA (never the system store)."""
    return {
        "cert": (_p(certs_dir, "client.crt"), _p(certs_dir, "client.key")),
        "verify": _p(certs_dir, "ca.crt"),
    }


def client_session(certs_dir, pin=None):
    """A `requests.Session` configured for mutual TLS (client cert, trust only
    our CA) and, when `pin` is given, public-key pinning of the server."""
    from . import pinning

    session = pinning.pinned_session(pin) if pin else __import__("requests").Session()
    kw = client_tls(certs_dir)
    session.cert = kw["cert"]
    session.verify = kw["verify"]
    return session
