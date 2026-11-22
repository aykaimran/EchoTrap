from echotrap import upstream


def test_mock_mode_without_key():
    out = upstream.get_reply("hello", api_key="", model="m")
    assert out["source"] == "mock"
    assert "hello" in out["reply"]


def test_live_mode_calls_groq(monkeypatch):
    captured = {}

    class FakeResp:
        def raise_for_status(self):
            pass

        def json(self):
            return {"choices": [{"message": {"content": "Paris."}}]}

    def fake_post(url, headers=None, json=None, timeout=None):
        captured["url"] = url
        captured["auth"] = headers["Authorization"]
        return FakeResp()

    monkeypatch.setattr(upstream.requests, "post", fake_post)
    out = upstream.get_reply("capital of france?", api_key="sk-test", model="m")
    assert out == {"reply": "Paris.", "source": "groq"}
    assert captured["auth"] == "Bearer sk-test"
    assert captured["url"].startswith("https://api.groq.com/")
