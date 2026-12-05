import json
import re
from pathlib import Path

from .config import PROJECT_ROOT


ADAPTERS_DIR = PROJECT_ROOT / "knowledge" / "adapters"


def load_ecosystem_adapter(ecosystem: str) -> dict | None:
    """Load ecosystem-specific adapter JSON (e.g., npm_adapter.json) if available."""
    adapter_path = ADAPTERS_DIR / f"{ecosystem.lower()}_adapter.json"
    if not adapter_path.exists():
        return None
    return json.loads(adapter_path.read_text(encoding="utf-8"))


def get_ecosystem_rag_rules(ecosystem: str) -> list[str]:
    """Return ecosystem-specific RAG distinction rules."""
    adapter = load_ecosystem_adapter(ecosystem)
    if not adapter:
        return []
    return list(adapter.get("rag_distinction_rules", []))


def evaluate_npm_hooks(install_hooks: dict[str, str]) -> dict:
    """
    Classify NPM lifecycle scripts (preinstall/install/postinstall/prepare)
    using the NPM Ecosystem Adapter.
    """
    if not install_hooks:
        return {
            "adapter_applied": "npm",
            "verdict": "CLEAN",
            "hooks": [],
        }

    adapter = load_ecosystem_adapter("npm") or {}
    benign_rules = adapter.get("benign_hook_patterns", [])
    malicious_rules = adapter.get("malicious_hook_patterns", [])

    evaluated = []
    has_malicious_hook = False

    for hook_name, cmd in install_hooks.items():
        cmd_clean = cmd.strip()
        classification = "NEEDS_CODE_REVIEW"
        reason = "Custom script execution; defer verdict to JS behavioral + RAG analysis."

        # 1. Check high-confidence malicious hook patterns first
        matched_mal = False
        for rule in malicious_rules:
            if re.search(rule["regex"], cmd_clean, re.IGNORECASE):
                classification = "MALICIOUS_HOOK"
                reason = rule["label"]
                has_malicious_hook = True
                matched_mal = True
                break

        # 2. If not malicious, check known benign build/tooling hooks
        if not matched_mal:
            for rule in benign_rules:
                if re.search(rule["regex"], cmd_clean, re.IGNORECASE):
                    classification = "BENIGN_BUILD_HOOK"
                    reason = rule["label"]
                    break

        evaluated.append({
            "hook": hook_name,
            "command": cmd_clean,
            "classification": classification,
            "reason": reason,
        })

    return {
        "adapter_applied": "npm",
        "verdict": "MALICIOUS" if has_malicious_hook else "CLEAN",
        "hooks": evaluated,
    }