"""Public-key pinning for the client.

CA trust alone ("any cert signed by our CA") fails if the CA is compromised or
mis-issues a certificate. A pin is stricter: the client also requires the
server's public key (SPKI) to hash to a value it already knows. A certificate
for the right hostname, signed by the right CA, but carrying a different key is
refused *during the handshake*, before a single request byte is sent.
"""
import hashlib
import os
import ssl

import requests
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool


class PinMismatch(ssl.SSLError):
    """The server certificate's public key does not match the pinned hash."""


def spki_sha256(cert_der):
    """SHA-256 (hex) of the certificate's SubjectPublicKeyInfo.

    Pinning the key (not the whole cert) survives certificate renewal as long
    as the key pair is reused."""
    cert = x509.load_der_x509_certificate(cert_der)
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(spki).hexdigest()


def spki_sha256_of_pem_file(path):
    with open(path, "rb") as fh:
        cert = x509.load_pem_x509_certificate(fh.read())
    return spki_sha256(cert.public_bytes(serialization.Encoding.DER))


def load_pin(certs_dir):
    """The expected pin: ECHOTRAP_PIN (env, or "off" for the demo) wins, else certs/server.pin."""
    pin = (os.getenv("ECHOTRAP_PIN") or "").strip().lower()
    if pin == "off":  # demo only: shows what a CA-only client suffers without a pin
        return None
    if pin:
        return pin
    path = os.path.join(certs_dir, "server.pin")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip().lower()
    return None


def _pinned_pool_class(pin):
    class PinnedConnection(HTTPSConnection):
        def connect(self):
            super().connect()  # TCP + TLS (CA-verified) done; nothing sent yet
            der = self.sock.getpeercert(binary_form=True)
            got = spki_sha256(der) if der else None
            if got != pin:
                try:
                    self.sock.close()
                finally:
                    raise PinMismatch(
                        f"server public key pin mismatch (expected {pin[:12]}..., "
                        f"got {(got or 'none')[:12]}...)"
                    )

    class PinnedPool(HTTPSConnectionPool):
        ConnectionCls = PinnedConnection

    return PinnedPool


class PinnedAdapter(HTTPAdapter):
    """A `requests` adapter whose HTTPS connections enforce an SPKI pin."""

    def __init__(self, pin, **kwargs):
        self._pin = pin
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {
            "http": HTTPConnectionPool,
            "https": _pinned_pool_class(self._pin),
        }


def pinned_session(pin):
    session = requests.Session()
    session.mount("https://", PinnedAdapter(pin))
    return session
