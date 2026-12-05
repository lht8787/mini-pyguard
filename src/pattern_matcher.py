import json

from .config import PROJECT_ROOT


PATTERN_PATH = PROJECT_ROOT / "knowledge" / "patterns.json"


def load_patterns():
    with open(PATTERN_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def is_subsequence(pattern, sequence):
    position = 0

    for action in sequence:
        if position < len(pattern) and action == pattern[position]:
            position += 1

    return position == len(pattern)


def match_patterns(action_sequence):
    patterns = load_patterns()

    matches = []

    for pattern in patterns:
        if is_subsequence(
            pattern["sequence"],
            action_sequence
        ):
            matches.append(pattern)

    return matches