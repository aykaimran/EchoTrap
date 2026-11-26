import os

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from echotrap import hybrid


@pytest.fixture(scope="module")
def keys():
    a = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    b = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return a, b


def test_roundtrip(keys):
    gw, _ = keys
    env = hybrid.encrypt({"prompt": "hello"}, gw.public_key(), "req")
    payload, rid = hybrid.decrypt(env, gw, "req")
    assert payload == {"prompt": "hello"} and rid == env["id"]


def test_ciphertext_hides_plaintext(keys):
    gw, _ = keys
    env = hybrid.encrypt({"prompt": "very-secret-text"}, gw.public_key(), "req")
    assert "very-secret-text" not in str(env)


def test_large_payload_works(keys):
    gw, _ = keys
    big = "x" * 50_000  # far beyond what raw RSA could encrypt
    env = hybrid.encrypt({"prompt": big}, gw.public_key(), "req")
    assert hybrid.decrypt(env, gw, "req")[0]["prompt"] == big


def test_wrong_key_cannot_decrypt(keys):
    gw, other = keys
    env = hybrid.encrypt({"prompt": "hi"}, gw.public_key(), "req")
    with pytest.raises(hybrid.EnvelopeError):
        hybrid.decrypt(env, other, "req")


def test_tampered_ciphertext_is_rejected(keys):
    gw, _ = keys
    env = hybrid.encrypt({"prompt": "hi"}, gw.public_key(), "req")
    raw = bytearray(hybrid._b64d(env["ct"]))
    raw[0] ^= 1
    env["ct"] = hybrid._b64e(bytes(raw))
    with pytest.raises(hybrid.EnvelopeError):
        hybrid.decrypt(env, gw, "req")


def test_tampered_metadata_is_rejected(keys):
    gw, _ = keys
    env = hybrid.encrypt({"prompt": "hi"}, gw.public_key(), "req", now=1000)
    env["ts"] = 1001  # authenticated as AAD, so changing it breaks the tag
    with pytest.raises(hybrid.EnvelopeError):
        hybrid.decrypt(env, gw, "req", now=1001)


def test_direction_is_bound(keys):
    gw, _ = keys
    env = hybrid.encrypt({"prompt": "hi"}, gw.public_key(), "req")
    with pytest.raises(hybrid.EnvelopeError):
        hybrid.decrypt(env, gw, "res")  # a request cannot be passed off as a response


def test_stale_timestamp_rejected(keys):
    gw, _ = keys
    env = hybrid.encrypt({"prompt": "hi"}, gw.public_key(), "req", now=1000)
    with pytest.raises(hybrid.EnvelopeError):
        hybrid.decrypt(env, gw, "req", now=1000 + hybrid.MAX_SKEW_SECONDS + 5)


def test_replay_is_rejected_but_first_use_works(keys):
    gw, _ = keys
    replay = hybrid.ReplayCache()
    env = hybrid.encrypt({"prompt": "hi"}, gw.public_key(), "req")
    hybrid.decrypt(env, gw, "req", replay=replay)
    with pytest.raises(hybrid.EnvelopeError):
        hybrid.decrypt(env, gw, "req", replay=replay)


def test_response_must_match_request_id(keys):
    _, client = keys
    env = hybrid.encrypt({"reply": "x"}, client.public_key(), "res", request_id="abc")
    with pytest.raises(hybrid.EnvelopeError):
        hybrid.decrypt(env, client, "res", expect_id="different")


def test_malformed_envelopes(keys):
    gw, _ = keys
    for bad in (None, {}, {"v": 1}, {"v": 2}, "str", {"v": 1, "id": 1, "ts": "x"}):
        with pytest.raises(hybrid.EnvelopeError):
            hybrid.decrypt(bad, gw, "req")


def test_real_cert_keys_roundtrip(certs_dir):
    pub = hybrid.load_public_key_from_cert(os.path.join(certs_dir, "server.crt"))
    priv = hybrid.load_private_key(os.path.join(certs_dir, "server.key"))
    env = hybrid.encrypt({"prompt": "hi"}, pub, "req")
    assert hybrid.decrypt(env, priv, "req")[0] == {"prompt": "hi"}
