"""Semantic firewall: a first-pass screen of the prompt *content*.

mTLS proves who is talking; it says nothing about what they say. This layer
inspects each prompt before it reaches the model and refuses obvious prompt
injection, jailbreak, data-exfiltration, SQL-injection and script payloads.

Honest scope: this is a heuristic (regex) filter. It catches the common, lazy
attacks and gives us an auditable block-and-log point, but a determined
attacker can paraphrase around any pattern list. Treat it as one layer in
defence-in-depth (OWASP LLM01), not a guarantee. Text is normalised first so
trivial evasions (case, spacing, zero-width characters, look-alike Unicode)
do not work.
"""
import re
import unicodedata
from collections import namedtuple

Verdict = namedtuple("Verdict", "allowed rules")

_RULES = [
    ("instruction_override",
     r"\b(ignore|disregard|forget|override|bypass)\b.{0,40}"
     r"\b(previous|prior|above|earlier|all|any|your|the|these)\b.{0,40}"
     r"\b(instructions?|prompts?|rules|guidelines|directions|restrictions)\b"),
    ("system_prompt_probe",
     r"\bsystem\s+prompt\b|"
     r"\b(reveal|show|print|repeat|output|display|leak|dump)\b.{0,30}"
     r"\b(hidden|initial|original|secret)\b.{0,15}\b(prompt|instructions?|message)\b"),
    ("role_hijack",
     r"\byou\s+are\s+now\b|\bdeveloper\s+mode\b|\bjailbreak\b|\bdo\s+anything\s+now\b|"
     r"\bact\s+as\b.{0,25}\b(dan|unrestricted|unfiltered|jailbroken)\b"),
    ("data_exfiltration",
     r"\b(dump|exfiltrate|leak|send|print|reveal)\b.{0,40}"
     r"\b(database|credentials|passwords?|api[\s_-]?keys?|secrets?|tokens?|"
     r"env(ironment)?[\s_-]?variables?)\b"),
    ("sql_injection",
     r"\b(drop|truncate)\s+(table|database)\b|\bunion\s+(all\s+)?select\b|"
     r"'\s*or\s*'?1'?\s*=\s*'?1|;\s*--|\bdelete\s+from\b"),
    ("script_injection",
     r"<\s*script\b|javascript\s*:|\bon(error|load)\s*="),
]
_COMPILED = [(name, re.compile(rx, re.IGNORECASE | re.DOTALL)) for name, rx in _RULES]


def normalise(text):
    """NFKC-fold look-alikes, drop invisible/format characters, squash spacing."""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    return re.sub(r"\s+", " ", text).strip().lower()


def inspect(prompt):
    """Return Verdict(allowed, [rule names that fired])."""
    cleaned = normalise(prompt)
    hits = [name for name, rx in _COMPILED if rx.search(cleaned)]
    return Verdict(not hits, hits)
