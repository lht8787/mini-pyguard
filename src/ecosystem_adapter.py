import json
import re
from pathlib import Path

from .config import PROJECT_ROOT


ADAPTERS_DIR = PROJECT_ROOT / "knowledge" / "adapters"


def load_ecosystem_adapter(ecosystem: str) -> dict:
    """Load ecosystem-specific adapter configuration (e.g., npm_adapter.json)."""
    eco = (ecosystem or "").strip().lower()
    adapter_path = ADAPTERS_DIR / f"{eco}_adapter.json"
    if not adapter_path.is_file():
        return {}
    try:
        return json.loads(adapter_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def get_ecosystem_rag_rules(ecosystem: str) -> list[str]:
    """Return ecosystem-specific RAG distinction rules (empty list if no custom adapter)."""
    adapter = load_ecosystem_adapter(ecosystem)
    rules = adapter.get("rag_distinction_rules", [])
    return [str(r).strip() for r in rules if str(r).strip()]


def _split_shell_segments(cmd: str) -> list[str]:
    """Split shell command on unquoted &&, ||, ; to catch commands masquerading behind benign tools."""
    segments = []
    buf = []
    in_single = False
    in_double = False
    i = 0
    n = len(cmd)

    while i < n:
        ch = cmd[i]
        nxt = cmd[i + 1] if i + 1 < n else ""

        if ch == "\\" and not in_single and i + 1 < n:
            buf.append(ch)
            buf.append(nxt)
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue

        if not in_single and not in_double:
            if (ch == "&" and nxt == "&") or (ch == "|" and nxt == "|"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 2
                continue
            if ch == ";":
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 1
                continue

        buf.append(ch)
        i += 1

    seg = "".join(buf).strip()
    if seg:
        segments.append(seg)
    return segments


def evaluate_npm_hooks(install_hooks: dict[str, str] | None) -> dict:
    """
    Evaluate NPM package.json lifecycle hooks (Extension #4):
    1. Malicious-first check across full command (blocks command masquerading like `husky && curl | sh`).
    2. Segment-wise verification for BENIGN_BUILD_HOOK (every chained segment must be verified benign).
    3. Local JS script execution (`node scripts/postinstall.js`) -> AUDIT_JS_SCRIPT (delegated to JS + RAG).
    4. Unknown shell commands -> SUSPICIOUS_HOOK (advisory without blind FP).
    """
    adapter = load_ecosystem_adapter("npm")
    benign_res = [
        re.compile(p, re.IGNORECASE)
        for p in adapter.get("benign_build_patterns", [])
    ]
    js_audit_res = [
        re.compile(p, re.IGNORECASE)
        for p in adapter.get("js_audit_patterns", [])
    ]
    malicious_res = [
        (re.compile(item["pattern"], re.IGNORECASE), item["reason"])
        for item in adapter.get("malicious_hook_patterns", [])
        if isinstance(item, dict) and "pattern" in item
    ]

    evaluated = []
    malicious_count = 0
    suspicious_count = 0
    benign_count = 0

    for hook_name, raw_cmd in (install_hooks or {}).items():
        cmd = str(raw_cmd or "").strip()
        if not cmd:
            continue

        # 1. Malicious-first check (defeats chaining/masquerading behind husky/prebuild-install)
        mal_reason = None
        for regex, reason in malicious_res:
            if regex.search(cmd):
                mal_reason = reason
                break

        if mal_reason:
            malicious_count += 1
            evaluated.append({
                "hook": hook_name,
                "command": cmd,
                "classification": "MALICIOUS_HOOK",
                "reason": mal_reason,
            })
            continue

        # 2. Segment-wise benign verification
        segments = _split_shell_segments(cmd)
        if segments and all(any(rx.match(seg) for rx in benign_res) for seg in segments):
            benign_count += 1
            evaluated.append({
                "hook": hook_name,
                "command": cmd,
                "classification": "BENIGN_BUILD_HOOK",
                "reason": "All command segments match verified benign NPM build/lifecycle tools.",
            })
            continue

        # 3. Local Node.js script execution -> delegate to Stage 1-4 JS Extractor + RAG
        if segments and all(
            any(rx.match(seg) for rx in js_audit_res) or any(rx.match(seg) for rx in benign_res)
            for seg in segments
        ):
            suspicious_count += 1
            evaluated.append({
                "hook": hook_name,
                "command": cmd,
                "classification": "AUDIT_JS_SCRIPT",
                "reason": "Executes local Node.js script during lifecycle hook; delegated to JS extractor & RAG.",
            })
            continue

        # 4. Unrecognized shell command
        suspicious_count += 1
        evaluated.append({
            "hook": hook_name,
            "command": cmd,
            "classification": "SUSPICIOUS_HOOK",
            "reason": "Non-standard shell command in NPM lifecycle hook; requires code/manual review.",
        })

    return {
        "verdict": "MALICIOUS" if malicious_count > 0 else "CLEAN",
        "malicious_count": malicious_count,
        "suspicious_count": suspicious_count,
        "benign_count": benign_count,
        "hooks": evaluated,
    }