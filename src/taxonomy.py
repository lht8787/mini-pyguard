import json

from .config import PROJECT_ROOT


TAXONOMY_PATH = PROJECT_ROOT / "knowledge" / "taxonomy.json"
OBJECT_TAXONOMY_PATH = PROJECT_ROOT / "knowledge" / "object_classification.json"
INTENTION_TAXONOMY_PATH = PROJECT_ROOT / "knowledge" / "intention_classification.json"


def load_taxonomy() -> dict:
    with open(TAXONOMY_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def load_object_taxonomy() -> dict:
    with open(OBJECT_TAXONOMY_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def load_intention_taxonomy() -> dict:
    with open(INTENTION_TAXONOMY_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def taxonomy_to_text(taxonomy: dict) -> str:
    lines = []
    for category, actions in taxonomy.items():
        lines.append(f"{category}:")
        for action in actions:
            lines.append(f"  - {action}")
    return "\n".join(lines)


def flat_taxonomy_to_text(flat_taxonomy: dict) -> str:
    lines = []
    for label, desc in flat_taxonomy.items():
        lines.append(f"  - {label}: {desc}")
    return "\n".join(lines)