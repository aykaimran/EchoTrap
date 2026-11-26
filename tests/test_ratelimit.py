from echotrap.ratelimit import TokenBucketLimiter


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def make(clock, **kw):
    kw.setdefault("capacity", 3)
    kw.setdefault("refill_per_minute", 3)
    return TokenBucketLimiter(clock=clock, **kw)


def test_allows_up_to_capacity_then_limits():
    clock = Clock()
    rl = make(clock, strikes_to_trip=99)
    assert all(rl.check("a").allowed for _ in range(3))
    d = rl.check("a")
    assert not d.allowed and d.reason == "rate_limited" and d.retry_after >= 1


def test_tokens_refill_over_time():
    clock = Clock()
    rl = make(clock, strikes_to_trip=99)
    for _ in range(3):
        rl.check("a")
    assert not rl.check("a").allowed
    clock.t += 21  # 3 per minute -> one token every 20 s
    assert rl.check("a").allowed


def test_clients_are_independent():
    clock = Clock()
    rl = make(clock, strikes_to_trip=99)
    for _ in range(3):
        rl.check("a")
    assert not rl.check("a").allowed
    assert rl.check("b").allowed


def test_circuit_breaker_opens_after_repeated_abuse_then_closes():
    clock = Clock()
    rl = make(clock, strikes_to_trip=3, block_seconds=60)
    for _ in range(3):
        rl.check("a")
    reasons = [rl.check("a").reason for _ in range(3)]
    assert reasons[-1] == "circuit_open"
    assert rl.is_blocked("a")
    clock.t += 61
    assert not rl.is_blocked("a")
    assert rl.check("a").allowed


def test_strikes_from_other_abuse_also_trip_the_breaker():
    clock = Clock()
    rl = make(clock, capacity=10, strikes_to_trip=3)
    for _ in range(3):
        rl.strike("a")  # e.g. firewall hits
    assert rl.check("a").reason == "circuit_open"


def test_clean_request_resets_strikes():
    clock = Clock()
    rl = make(clock, capacity=10, strikes_to_trip=3)
    rl.strike("a")
    rl.strike("a")
    rl.good("a")
    rl.strike("a")
    assert rl.check("a").allowed
