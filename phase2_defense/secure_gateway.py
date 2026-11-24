"""
EchoTrap - Phase 2/3 - SECURE API GATEWAY
=========================================
Thin entrypoint. Every request passes four layers, in this order:

  1. mTLS            (TLS handshake: CERT_REQUIRED, our CA, TLS 1.2+)  echotrap.tls
  2. Traffic control (token bucket + circuit breaker per client cert)  echotrap.ratelimit
  3. E2E decryption  (RSA-OAEP + AES-GCM envelope, replay-protected)   echotrap.hybrid
  4. Semantic firewall (prompt-injection / exfiltration screen)        echotrap.firewall

then the upstream AI call (echotrap.upstream) and, on /v2/chat, the reply is
encrypted back to the caller's certificate key.

  POST /v1/chat   plaintext JSON body (kept for Phase 2 compatibility;
                  disabled when REQUIRE_E2EE=1)
  POST /v2/chat   encrypted envelope (what the hardened app uses)

Runs on https://0.0.0.0:8443
"""
import functools
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from flask import Flask, jsonify, request  # noqa: E402

from echotrap import firewall, hybrid, identity, payloads, tls, upstream  # noqa: E402
from echotrap.config import load_config  # noqa: E402
from echotrap.logging_setup import setup_logging  # noqa: E402
from echotrap.ratelimit import TokenBucketLimiter  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
CERTS = os.path.join(HERE, "..", "certs")
CFG = load_config()
log = setup_logging("gateway")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024  # reject oversized request bodies

LIMITER = TokenBucketLimiter(
    capacity=CFG.rate_limit_per_min,
    refill_per_minute=CFG.rate_limit_per_min,
    strikes_to_trip=CFG.breaker_strikes,
    block_seconds=CFG.breaker_block_seconds,
)
REPLAY = hybrid.ReplayCache()


@functools.lru_cache(maxsize=4)
def _load_key(name):
    return hybrid.load_private_key(os.path.join(CERTS, name))


def _gateway_key():
    # Follows GATEWAY_KEY so an impostor demo (mis.key) really lacks the real key.
    return _load_key(os.getenv("GATEWAY_KEY") or "server.key")


def _deny(status, error, ident, event, **extra):
    log.warning("%s client=%s %s", event, ident.name, extra or "")
    return jsonify(error=error, event=event, **extra), status


def _admit(ident):
    """Layer 2: rate limit / circuit breaker. Returns an error response or None."""
    decision = LIMITER.check(ident.fingerprint)
    if decision.allowed:
        return None
    resp, status = _deny(429, f"{decision.reason}: slow down", ident, decision.reason,
                         retry_after=decision.retry_after)
    resp.headers["Retry-After"] = str(decision.retry_after)
    return resp, status


def _screen(ident, prompt):
    """Layer 4 (+ anomaly check). Returns an error response or None."""
    if len(prompt) > CFG.anomaly_prompt_len:
        LIMITER.strike(ident.fingerprint)
        return _deny(413, "prompt abnormally large", ident, "anomalous_payload",
                     length=len(prompt))
    verdict = firewall.inspect(prompt)
    if not verdict.allowed:
        LIMITER.strike(ident.fingerprint)
        return _deny(403, "blocked by semantic firewall", ident,
                     "prompt_injection_attempt", rules=verdict.rules)
    return None


def _ask_model(ident, prompt):
    try:
        result = upstream.get_reply(prompt, CFG.groq_api_key, CFG.groq_model)
    except Exception as exc:  # noqa: BLE001 - surface any upstream failure as 502
        log.error("upstream error: %s", exc)
        return None, (jsonify(error=f"upstream error: {exc}"), 502)
    LIMITER.good(ident.fingerprint)
    log.info("served reply client=%s prompt_len=%d source=%s",
             ident.name, len(prompt), result["source"])
    return result, None


@app.post("/v1/chat")
def chat_v1():
    """Phase 2 endpoint (plaintext body inside the mTLS tunnel)."""
    ident = identity.client_identity(request.environ)
    if CFG.require_e2ee:
        return _deny(410, "plaintext endpoint disabled; use /v2/chat", ident, "e2ee_required")
    denied = _admit(ident)
    if denied:
        return denied
    prompt, error = payloads.extract_prompt(request.get_json(silent=True))
    if error:
        log.warning("rejected request: %s", error)
        return jsonify(error=error), 400
    denied = _screen(ident, prompt)
    if denied:
        return denied
    result, failure = _ask_model(ident, prompt)
    return failure or (jsonify(**result), 200)


@app.post("/v2/chat")
def chat_v2():
    """Phase 3 endpoint: end-to-end encrypted request and response."""
    ident = identity.client_identity(request.environ)
    if ident.cert is None:
        return _deny(401, "client certificate required", ident, "no_client_cert")
    denied = _admit(ident)
    if denied:
        return denied
    try:
        payload, request_id = hybrid.decrypt(
            request.get_json(silent=True), _gateway_key(), "req", replay=REPLAY
        )
    except hybrid.EnvelopeError as exc:
        LIMITER.strike(ident.fingerprint)
        return _deny(400, "invalid envelope", ident, "bad_envelope", detail=str(exc))
    prompt, error = payloads.extract_prompt(payload)
    if error:
        return jsonify(error=error), 400
    denied = _screen(ident, prompt)
    if denied:
        return denied
    result, failure = _ask_model(ident, prompt)
    if failure:
        return failure
    sealed = hybrid.encrypt(result, ident.cert.public_key(), "res", request_id=request_id)
    return jsonify(sealed), 200


def build_ssl_context():
    # GATEWAY_CERT / GATEWAY_KEY exist only for the compromised-CA demo (serve
    # certs/mis.crt, a CA-signed cert with the wrong key). Defaults are the real ones.
    return tls.build_server_context(
        CERTS,
        cert=os.getenv("GATEWAY_CERT") or "server.crt",
        key=os.getenv("GATEWAY_KEY") or "server.key",
    )


if __name__ == "__main__":
    context = build_ssl_context()
    print(f"[gateway] mTLS gateway on https://0.0.0.0:{CFG.gateway_port}  (ssl.CERT_REQUIRED)")
    print(f"[gateway] layers: mTLS -> rate limit ({CFG.rate_limit_per_min}/min, breaker) "
          f"-> E2E decrypt -> semantic firewall")
    print(f"[gateway] plaintext /v1/chat: {'DISABLED' if CFG.require_e2ee else 'enabled'}")
    print(f"[gateway] upstream: {'MOCK (no key set)' if CFG.use_mock else 'Groq (live)'}")
    app.run(host="0.0.0.0", port=CFG.gateway_port, ssl_context=context, debug=False)
