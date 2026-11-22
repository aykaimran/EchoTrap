"""Typed configuration, loaded from the environment once and validated."""
import os

from dotenv import load_dotenv

load_dotenv()

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"


def _env(name, default):
    value = os.getenv(name)
    return value if value not in (None, "") else default


class Config:
    """Resolved EchoTrap configuration."""

    def __init__(self):
        self.groq_api_key = (os.getenv("GROQ_API_KEY") or "").strip()
        self.groq_model = _env("GROQ_MODEL", "openai/gpt-oss-20b")
        self.gateway_host = _env("GATEWAY_HOST", "api.echotrap.local")
        self.gateway_port = int(_env("GATEWAY_PORT", "8443"))
        # Phase 3 hardening knobs
        self.rate_limit_per_min = int(_env("RATE_LIMIT_PER_MIN", "5"))
        self.breaker_strikes = int(_env("BREAKER_STRIKES", "3"))
        self.breaker_block_seconds = int(_env("BREAKER_BLOCK_SECONDS", "60"))
        self.anomaly_prompt_len = int(_env("ANOMALY_PROMPT_LEN", "2000"))
        self.require_e2ee = _env("REQUIRE_E2EE", "0") == "1"
        self.client_e2ee = _env("CLIENT_E2EE", "1") == "1"

    @property
    def gateway_endpoint(self):
        return f"https://{self.gateway_host}:{self.gateway_port}/v1/chat"

    @property
    def gateway_endpoint_v2(self):
        return f"https://{self.gateway_host}:{self.gateway_port}/v2/chat"

    @property
    def use_mock(self):
        """True when no Groq key is set, so the gateway returns a mock reply."""
        return not self.groq_api_key


def load_config():
    return Config()
