"""Shared masking helpers. Every tool in this kit prints masked values by default.

Rule: show enough to identify a value (prefix + length), never enough to use it.
Showing full values must be an explicit, deliberate choice by the operator (e.g. a --unmasked flag).
"""
import json
import re

DEFAULT_PREFIX = 4

# Literals that look like credentials. Used to mask scanner output and to flag candidates.
SECRET_SHAPES = [
    ("launchdarkly-key", re.compile(r"\b(?:mob|sdk)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b")),
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("guid", re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)),
    ("long-base64", re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{32,}={0,2}(?![A-Za-z0-9+/_-])")),
]
SECRET_KEY_NAMES = re.compile(
    r"(?i)(pass(word|wd)?|pwd|secret|token|api[_-]?key|apikey|client[_-]?secret|auth|bearer|credential|private[_-]?key|hec|sas|conn(ection)?str)")


def mask(value, prefix=DEFAULT_PREFIX, unmasked=False):
    """'abcdef123456' -> 'abcd...(len 12)'. Short values show only their length."""
    if value is None:
        return "None"
    s = value if isinstance(value, str) else json.dumps(value)
    if unmasked:
        return s
    if len(s) <= prefix:
        return f"(len {len(s)})"
    return f"{s[:prefix]}...(len {len(s)})"


def mask_text(text, prefix=DEFAULT_PREFIX):
    """Mask every secret-shaped substring inside free text (log lines, source lines, responses)."""
    for name, rx in SECRET_SHAPES:
        if name == "long-base64":
            # skip identifiers/paths: require mixed character classes typical of encoded secrets
            text = rx.sub(lambda m: mask(m.group(0), prefix) if (re.search(r"[0-9]", m.group(0)) and re.search(r"[A-Z]", m.group(0))
                                                                  and re.search(r"[a-z]", m.group(0)) and not re.fullmatch(r"[A-Za-z]+[A-Z][a-z]+\w*", m.group(0)))
                          else m.group(0), text)
        else:
            text = rx.sub(lambda m: mask(m.group(0), prefix), text)
    return text


def mask_tree(obj, prefix=DEFAULT_PREFIX, unmasked=False):
    """Recursively mask every string leaf of a JSON-like structure. Strings that are themselves JSON are parsed first."""
    if unmasked:
        return obj
    if isinstance(obj, dict):
        return {k: mask_tree(v, prefix) for k, v in obj.items()}
    if isinstance(obj, list):
        return [mask_tree(v, prefix) for v in obj]
    if isinstance(obj, str):
        try:
            inner = json.loads(obj)
            if isinstance(inner, (dict, list)):
                return mask_tree(inner, prefix)
        except ValueError:
            pass
        return mask(obj, prefix) if obj else obj
    return obj


def looks_secret(key, value):
    """Heuristic: a key name that suggests a secret, or a value with a credential shape. Returns the reason or None."""
    if not isinstance(value, str) or not value:
        return None
    if SECRET_KEY_NAMES.search(key or "") and len(value) >= 8 and " " not in value and not value.startswith("http"):
        return "key-name"
    for name, rx in SECRET_SHAPES:
        if name in ("guid", "long-base64") and len(value) > 200:
            continue
        if rx.fullmatch(value):
            return name
    return None


def flatten(obj, prefix=""):
    """{'a': {'b': 1}} -> {'a:b': '1'} (same ':' separator as .NET configuration keys)."""
    out = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.update(flatten(v, f"{prefix}:{k}" if prefix else str(k)))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.update(flatten(v, f"{prefix}:{i}"))
    else:
        out[prefix] = "" if obj is None else (str(obj).lower() if isinstance(obj, bool) else str(obj))
    return out
