"""Request payload validation, shared by every endpoint."""

MAX_PROMPT_LEN = 4000


def extract_prompt(data, max_len=MAX_PROMPT_LEN):
    """Return (prompt, None) for a valid body, or (None, error_message)."""
    if not isinstance(data, dict):
        return None, "invalid payload"
    prompt = (data.get("prompt") or "").strip()
    if not prompt:
        return None, "empty prompt"
    if len(prompt) > max_len:
        return None, "prompt too long"
    return prompt, None
