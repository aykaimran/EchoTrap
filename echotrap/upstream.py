"""The upstream AI call, behind one interface. Runs in mock mode with no key so
the whole flow is testable offline."""
import requests

from .config import GROQ_URL


def get_reply(prompt, api_key, model, timeout=30):
    """Return {'reply': ..., 'source': 'mock'|'groq'}. Raises requests errors
    (or KeyError/ValueError on a malformed upstream response) for the caller."""
    if not api_key:
        return {
            "reply": f"[MOCK gateway] authenticated client received: {prompt}",
            "source": "mock",
        }
    resp = requests.post(
        GROQ_URL,
        headers={"Authorization": f"Bearer {api_key}"},
        json={"model": model, "messages": [{"role": "user", "content": prompt}]},
        timeout=timeout,
    )
    resp.raise_for_status()
    answer = resp.json()["choices"][0]["message"]["content"]
    return {"reply": answer, "source": "groq"}
