from echotrap.config import Config


def test_defaults(monkeypatch):
    for key in ("GROQ_API_KEY", "GROQ_MODEL", "GATEWAY_HOST", "GATEWAY_PORT"):
        monkeypatch.delenv(key, raising=False)
    cfg = Config()
    assert cfg.gateway_host == "api.echotrap.local"
    assert cfg.gateway_port == 8443
    assert cfg.gateway_endpoint == "https://api.echotrap.local:8443/v1/chat"
    assert cfg.use_mock is True


def test_env_override(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "sk-test")
    monkeypatch.setenv("GATEWAY_HOST", "127.0.0.1")
    monkeypatch.setenv("GATEWAY_PORT", "9443")
    cfg = Config()
    assert cfg.use_mock is False
    assert cfg.gateway_endpoint == "https://127.0.0.1:9443/v1/chat"
