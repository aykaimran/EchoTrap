"""Who is calling? Derived from the client certificate the TLS layer already
verified (the handshake used ssl.CERT_REQUIRED against our CA)."""
from collections import namedtuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

Identity = namedtuple("Identity", "name fingerprint cert")

ANONYMOUS = Identity("anonymous", "anonymous", None)


def client_identity(environ):
    """Identity from the WSGI environ (werkzeug puts the peer cert PEM in
    SSL_CLIENT_CERT). Returns ANONYMOUS when there is no TLS client cert."""
    pem = environ.get("SSL_CLIENT_CERT")
    if not pem:
        return ANONYMOUS
    cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
    cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    name = cns[0].value if cns else "unknown"
    return Identity(name, cert.fingerprint(hashes.SHA256()).hex(), cert)
