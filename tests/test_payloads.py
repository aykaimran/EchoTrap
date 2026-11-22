from echotrap.payloads import extract_prompt


def test_valid():
    prompt, error = extract_prompt({"prompt": "  hello  "})
    assert prompt == "hello"
    assert error is None


def test_empty():
    prompt, error = extract_prompt({"prompt": "   "})
    assert prompt is None
    assert error == "empty prompt"


def test_missing_key():
    prompt, error = extract_prompt({})
    assert prompt is None
    assert error == "empty prompt"


def test_not_a_dict():
    prompt, error = extract_prompt(None)
    assert prompt is None
    assert error == "invalid payload"


def test_too_long():
    prompt, error = extract_prompt({"prompt": "x" * 5000})
    assert prompt is None
    assert error == "prompt too long"
