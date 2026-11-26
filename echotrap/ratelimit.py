"""Per-client rate limiting and a circuit breaker (API-abuse / 'denial of wallet').

Even a legitimate mTLS client certificate can be stolen or abused, and every
request costs money upstream. Each client (identified by its certificate
fingerprint) gets a token bucket. Repeated bad behaviour - hammering past the
limit, tripping the firewall, sending oversized payloads, forging envelopes -
earns "strikes"; enough consecutive strikes opens the circuit breaker and the
certificate is blocked outright for a cool-down period.
"""
import threading
import time
from collections import namedtuple

Decision = namedtuple("Decision", "allowed reason retry_after")

ALLOWED = Decision(True, "ok", 0)


class _State:
    __slots__ = ("tokens", "last", "strikes", "blocked_until")

    def __init__(self, tokens, now):
        self.tokens = tokens
        self.last = now
        self.strikes = 0
        self.blocked_until = 0.0


class TokenBucketLimiter:
    def __init__(self, capacity=5, refill_per_minute=5, strikes_to_trip=3,
                 block_seconds=60, clock=time.monotonic):
        self.capacity = capacity
        self.rate = refill_per_minute / 60.0  # tokens per second
        self.strikes_to_trip = strikes_to_trip
        self.block_seconds = block_seconds
        self._clock = clock
        self._state = {}
        self._lock = threading.Lock()

    def _get(self, identity, now):
        st = self._state.get(identity)
        if st is None:
            st = self._state[identity] = _State(self.capacity, now)
        return st

    def _trip_if_needed(self, st, now):
        if st.strikes >= self.strikes_to_trip:
            st.blocked_until = now + self.block_seconds
            st.strikes = 0

    def check(self, identity):
        """Spend one token. Returns a Decision (allowed / rate_limited / circuit_open)."""
        with self._lock:
            now = self._clock()
            st = self._get(identity, now)
            if now < st.blocked_until:
                return Decision(False, "circuit_open", int(st.blocked_until - now) + 1)
            st.tokens = min(self.capacity, st.tokens + (now - st.last) * self.rate)
            st.last = now
            if st.tokens >= 1:
                st.tokens -= 1
                return ALLOWED
            st.strikes += 1
            self._trip_if_needed(st, now)
            wait = int((1 - st.tokens) / self.rate) + 1
            if now < st.blocked_until:
                return Decision(False, "circuit_open", int(st.blocked_until - now) + 1)
            return Decision(False, "rate_limited", wait)

    def strike(self, identity):
        """Record misbehaviour that is not just volume (firewall hit, forged envelope...)."""
        with self._lock:
            now = self._clock()
            st = self._get(identity, now)
            st.strikes += 1
            self._trip_if_needed(st, now)

    def good(self, identity):
        """A fully clean request resets the strike count."""
        with self._lock:
            st = self._state.get(identity)
            if st:
                st.strikes = 0

    def is_blocked(self, identity):
        with self._lock:
            st = self._state.get(identity)
            return bool(st and self._clock() < st.blocked_until)
