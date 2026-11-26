"""Application-layer (end-to-end) payload encryption.

RSA cannot encrypt a whole JSON body, so this is the standard hybrid scheme:
a fresh AES-256-GCM key encrypts the payload and RSA-OAEP(SHA-256) wraps that
key for the recipient. The envelope also carries a request id and timestamp
that are authenticated (GCM AAD), so a captured request cannot be replayed or
have its response swapped for another one.

  client -> gateway : encrypted to the gateway's public key
  gateway -> client : encrypted to the public key in the client's mTLS cert
"""
import base64
import json
import os
import threading
import time
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VERSION = 1
MAX_SKEW_SECONDS = 30
REPLAY_TTL_SECONDS = 120


class EnvelopeError(ValueError):
    """The envelope is malformed, forged, stale, replayed, or for someone else."""


def _b64e(raw):
    return base64.b64encode(raw).decode("ascii")


def _b64d(text):
    try:
        return base64.b64decode(text, validate=True)
    except Exception as exc:  # noqa: BLE001
        raise EnvelopeError("bad base64") from exc


def _oaep():
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None
    )


def _aad(direction, request_id, ts):
    return f"echotrap|v{VERSION}|{direction}|{request_id}|{ts}".encode()


def load_public_key_from_cert(path):
    with open(path, "rb") as fh:
        return x509.load_pem_x509_certificate(fh.read()).public_key()


def load_private_key(path):
    with open(path, "rb") as fh:
        return serialization.load_pem_private_key(fh.read(), password=None)


def encrypt(payload, recipient_public_key, direction, request_id=None, now=None):
    """Seal `payload` (a JSON-able dict) for `recipient_public_key`."""
    request_id = request_id or uuid.uuid4().hex
    ts = int(now if now is not None else time.time())
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    plaintext = json.dumps(payload, separators=(",", ":")).encode()
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, _aad(direction, request_id, ts))
    return {
        "v": VERSION,
        "id": request_id,
        "ts": ts,
        "ek": _b64e(recipient_public_key.encrypt(key, _oaep())),
        "n": _b64e(nonce),
        "ct": _b64e(ciphertext),
    }


class ReplayCache:
    """Remembers recent request ids so a captured envelope cannot be re-sent."""

    def __init__(self, ttl=REPLAY_TTL_SECONDS):
        self._ttl = ttl
        self._seen = {}
        self._lock = threading.Lock()

    def check_and_add(self, request_id, now=None):
        now = now if now is not None else time.time()
        with self._lock:
            self._seen = {k: t for k, t in self._seen.items() if now - t < self._ttl}
            if request_id in self._seen:
                return False
            self._seen[request_id] = now
            return True


def decrypt(envelope, private_key, direction, expect_id=None, replay=None, now=None,
            max_skew=MAX_SKEW_SECONDS):
    """Open an envelope. Returns (payload, request_id).

    Raises EnvelopeError for anything wrong: bad structure, wrong key, tampered
    ciphertext/metadata, stale timestamp, replayed id, or unexpected request id."""
    if not isinstance(envelope, dict) or envelope.get("v") != VERSION:
        raise EnvelopeError("unsupported envelope")
    try:
        request_id = str(envelope["id"])
        ts = int(envelope["ts"])
        wrapped, nonce, ct = _b64d(envelope["ek"]), _b64d(envelope["n"]), _b64d(envelope["ct"])
    except (KeyError, TypeError, ValueError) as exc:
        raise EnvelopeError("malformed envelope") from exc
    now = now if now is not None else time.time()
    if abs(now - ts) > max_skew:
        raise EnvelopeError("stale or future timestamp")
    if expect_id is not None and request_id != expect_id:
        raise EnvelopeError("response does not match request")
    try:
        key = private_key.decrypt(wrapped, _oaep())
        plaintext = AESGCM(key).decrypt(nonce, ct, _aad(direction, request_id, ts))
        payload = json.loads(plaintext)
    except Exception as exc:  # noqa: BLE001 - never leak which step failed
        raise EnvelopeError("cannot decrypt (wrong key or tampered)") from exc
    # Only burn the id once the envelope is proven authentic.
    if replay is not None and not replay.check_and_add(request_id, now):
        raise EnvelopeError("replayed request")
    return payload, request_id
