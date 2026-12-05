import json
import re
from pathlib import Path

from .extractor import CandidateOperation


JS_PATTERNS = [
    (r"\bprocess\.env(?:\.[A-Za-z0-9_]+|\[['\"][^'\"]+['\"]\])?", "process.env"),
    (r"\b(?:fs|[a-zA-Z_$][\w$]*)\.(?:readFileSync|readFile|readdirSync)\s*\([^)]*\)", "fs.readFile"),
    (r"\b(?:child_process|[a-zA-Z_$][\w$]*)\.(?:execSync|exec|spawn|spawnSync)\s*\([^)]*\)", "child_process.exec"),
    (r"\b(?:https?|axios|[a-zA-Z_$][\w$]*)\.(?:request|get|post)\s*\([^)]*\)", "http.request"),
    (r"\bfetch\s*\([^)]*\)", "fetch"),
    (r"\bBuffer\.from\s*\([^)]*\)\.toString\s*\(\s*['\"]base64['\"]\s*\)", "base64.encode"),
    (r"\b(?:net|[a-zA-Z_$][\w$]*)\.connect\s*\([^)]*\)", "net.connect"),
    (r"\beval\s*\([^)]*\)", "eval"),
]


def _extract_require_aliases(source_code: str) -> dict[str, str]:
    """Resolve `const cp = require('child_process')` style aliases."""
    aliases = {}
    for match in re.finditer(
        r"(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*require\(\s*['\"]([^'\"]+)['\"]\s*\)",
        source_code,
    ):
        aliases[match.group(1)] = match.group(2)
    return aliases


def extract_js_candidates(source_code: str) -> list[CandidateOperation]:
    """Extract security-relevant JavaScript operations in source order."""
    lines = source_code.splitlines()
    aliases = _extract_require_aliases(source_code)
    candidates = []
    order = 0

    for line_idx, line_text in enumerate(lines, start=1):
        stripped = line_text.strip()
        if not stripped or stripped.startswith("//"):
            continue

        for regex, canonical_hint in JS_PATTERNS:
            for m in re.finditer(regex, line_text):
                expr = m.group(0)
                resolved_op = canonical_hint

                dot_match = re.match(r"([a-zA-Z_$][\w$]*)\.([a-zA-Z_$][\w$]*)", expr)
                if dot_match:
                    root, method = dot_match.group(1), dot_match.group(2)
                    if root in aliases:
                        resolved_op = f"{aliases[root]}.{method}"
                    elif root in ("fs", "https", "http", "child_process", "net", "axios"):
                        resolved_op = f"{root}.{method}"
                    else:
                        if canonical_hint not in ("process.env", "base64.encode", "fetch", "eval"):
                            continue

                order += 1
                start = max(0, line_idx - 4)
                end = min(len(lines), line_idx + 4)
                context = "\n".join(lines[start:end])

                candidates.append(
                    CandidateOperation(
                        operation=resolved_op,
                        raw_call=expr.split("(")[0],
                        code=expr,
                        line=line_idx,
                        col=m.start(),
                        exec_order=order,
                        context=context,
                    )
                )

    candidates.sort(key=lambda c: (c.line, c.col))
    return candidates


def inspect_npm_package_json(pkg_dir: Path) -> dict:
    """Inspect package.json for install-time hooks (preinstall/install/postinstall)."""
    pkg_json = pkg_dir / "package.json"
    if not pkg_json.exists():
        return {"present": False, "install_hooks": {}}

    raw = pkg_json.read_text(encoding="utf-8", errors="ignore").strip()
    if not raw:
        return {"present": True, "install_hooks": {}, "error": "empty package.json"}

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return {"present": True, "install_hooks": {}, "error": "invalid package.json"}

    scripts = data.get("scripts", {})
    hooks = {
        k: v for k, v in scripts.items()
        if k in ("preinstall", "install", "postinstall", "prepare")
    }
    return {
        "present": True,
        "name": data.get("name", pkg_dir.name),
        "version": data.get("version", "unknown"),
        "description": data.get("description", ""),
        "install_hooks": hooks,
    }