import json
import re

from .config import PROJECT_ROOT


PATTERN_PATH = PROJECT_ROOT / "knowledge" / "patterns.json"

OBFUSCATED_EXEC_RULES = [
    (
        "obfuscated_fernet_exec",
        re.compile(r"\b(?:exec|eval)\s*\(.*?\bFernet\s*\(.*?\.\s*decrypt\s*\(", re.DOTALL),
        "Dynamic execution of Fernet-decrypted payload (classic PyPI obfuscated malware).",
    ),
    (
        "obfuscated_base64_exec",
        re.compile(r"\b(?:exec|eval)\s*\(.*?\bb(?:64|32|16|85)decode\s*\(", re.DOTALL),
        "Dynamic execution of Base64/Base85-decoded payload.",
    ),
    (
        "obfuscated_zlib_marshal_exec",
        re.compile(
            r"\b(?:exec|eval)\s*\(.*?\b(?:zlib\s*\.\s*decompress|marshal\s*\.\s*loads|bz2\s*\.\s*decompress|lzma\s*\.\s*decompress)\s*\(",
            re.DOTALL,
        ),
        "Dynamic execution of compressed or marshaled bytecode payload.",
    ),
    (
        "obfuscated_compile_exec",
        re.compile(r"\bexec\s*\(\s*compile\s*\(.*?['\"]exec['\"]\s*\)", re.DOTALL),
        "Dynamic compilation and execution of obfuscated code string.",
    ),
]


def load_patterns():
    with open(PATTERN_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def is_subsequence(pattern, sequence):
    position = 0
    for action in sequence:
        if position < len(pattern) and action == pattern[position]:
            position += 1
    return position == len(pattern)


OBFUSCATED_EXEC_RULES.append((
    "obfuscated_pyarmor_exec",
    re.compile(r"(?:pyarmor_runtime\s*\(\s*\).*?__pyarmor__\s*\(|__pyarmor__\s*\([^)]*(?:PYARMOR|\\x50\\x59\\x41\\x52\\x4d\\x4f\\x52))", re.DOTALL),
    "PyArmor-encrypted Python bytecode payload hiding runtime behavior from static AST inspection.",
))


def detect_obfuscated_exec(source_code: str) -> list[dict]:
    """Detect high-confidence obfuscated dynamic execution patterns statically."""
    hits = []
    for name, regex, desc in OBFUSCATED_EXEC_RULES:
        if regex.search(source_code):
            hits.append({
                "name": name,
                "pattern_type": "deterministic",
                "classification": "malicious_only",
                "sequence": ["decrypt_or_decode_payload", "execute_dynamic_code"],
                "description": desc,
            })
    return hits


def match_patterns(action_sequence):
    patterns = load_patterns()
    matches = []
    for pattern in patterns:
        if is_subsequence(pattern["sequence"], action_sequence):
            matches.append(pattern)
    return matches