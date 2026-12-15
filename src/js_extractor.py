import base64
import json
import re
from pathlib import Path

from .extractor import CandidateOperation

RE_JS_HEX_ESC = re.compile(r"\\x([0-9a-fA-F]{2})")
RE_JS_UNI_ESC = re.compile(r"\\u([0-9a-fA-F]{4})")
RE_JS_STR_CONCAT = re.compile(r"(['\"])([^'\"]+)\1\s*\+\s*(['\"])([^'\"]+)\3")
RE_JS_B64_FROM = re.compile(
    r"Buffer\.from\(\s*['\"]([A-Za-z0-9+/=]{8,})['\"]\s*,\s*['\"]base64['\"]\s*\)\.toString\([^)]*\)"
)


def decode_and_deminify_js(source_code: str) -> str:
    """
    Pre-analysis JS/TS deobfuscator & de-minifier (Ext #4 v3):
    1. Decodes hex (\\xHH) and Unicode (\\uHHHH) string escapes.
    2. Folds static string concatenations ('child_' + 'process') & static Buffer.from(..., 'base64').
    3. Splits single-line minified/bundled JS into readable statements so line-based extractors see every call.
    """
    js = RE_JS_HEX_ESC.sub(lambda m: chr(int(m.group(1), 16)), source_code)
    js = RE_JS_UNI_ESC.sub(lambda m: chr(int(m.group(1), 16)), js)

    def _b64_repl(m: re.Match) -> str:
        try:
            decoded = base64.b64decode(m.group(1)).decode("utf-8", errors="ignore")
            return f"'{decoded}'" if decoded and decoded.isprintable() else m.group(0)
        except Exception:
            return m.group(0)

    js = RE_JS_B64_FROM.sub(_b64_repl, js)

    for _ in range(4):
        new_js = RE_JS_STR_CONCAT.sub(lambda m: f"'{m.group(2)}{m.group(4)}'", js)
        if new_js == js:
            break
        js = new_js

    if js.count("\n") <= 2 and len(js) > 160:
        js = js.replace(";", ";\n").replace("{", "{\n").replace("}", "\n}\n")
    return js


JS_PATTERNS = [
    (r"\bprocess\.env(?:\.[A-Za-z0-9_]+|\[['\"][^'\"]+['\"]\])?", "process.env"),
    (r"\b(?:fs|[a-zA-Z_$][\w$]*)\.(?:readFileSync|readFile|readdirSync)\s*\([^)]*\)", "fs.readFile"),
    (r"\b(?:child_process|[a-zA-Z_$][\w$]*)\.(?:execSync|exec|spawn|spawnSync)\s*\([^)]*\)", "child_process.exec"),
    (r"\b(?:execSync|exec|spawn|spawnSync)\s*\([^)]*\)", "child_process.exec"),
    (r"\b(?:https?|axios|[a-zA-Z_$][\w$]*)\.(?:request|get|post)\s*\([^)]*\)", "http.request"),
    (r"\bfetch\s*\([^)]*\)", "fetch"),
    (r"\bBuffer\.from\s*\([^)]*\)\.toString\s*\(\s*['\"]base64['\"]\s*\)", "base64.encode"),
    (r"\b(?:net|[a-zA-Z_$][\w$]*)\.connect\s*\([^)]*\)", "net.connect"),
    (r"\beval\s*\([^)]*\)", "eval"),
    (r"\bFunction\s*\([^)]*\)", "eval"),
]


def _extract_require_aliases(source_code: str) -> tuple[dict[str, str], dict[str, str]]:
    """Resolve require(), ESM import, and destructured imports like const { execSync } = require('child_process')."""
    mod_aliases: dict[str, str] = {}
    fn_aliases: dict[str, str] = {}

    for match in re.finditer(
        r"(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*require\(\s*['\"]([^'\"]+)['\"]\s*\)",
        source_code,
    ):
        mod_aliases[match.group(1)] = match.group(2)

    for match in re.finditer(
        r"(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\(\s*['\"]([^'\"]+)['\"]\s*\)",
        source_code,
    ):
        mod_name = match.group(2)
        for item in match.group(1).split(","):
            part = item.strip()
            if not part:
                continue
            if ":" in part:
                orig, alias = [x.strip() for x in part.split(":", 1)]
                fn_aliases[alias] = f"{mod_name}.{orig}"
            else:
                fn_aliases[part] = f"{mod_name}.{part}"

    for match in re.finditer(
        r"import\s+(?:\*\s+as\s+)?([a-zA-Z_$][\w$]*)\s+from\s+['\"]([^'\"]+)['\"]",
        source_code,
    ):
        mod_aliases[match.group(1)] = match.group(2)

    return mod_aliases, fn_aliases


def extract_js_candidates(source_code: str) -> list[CandidateOperation]:
    """Extract security-relevant JavaScript/TypeScript operations after decoding & de-minifying (Ext #4 v3)."""
    prepared = decode_and_deminify_js(source_code)
    lines = prepared.splitlines()
    mod_aliases, fn_aliases = _extract_require_aliases(prepared)
    candidates = []
    seen_spans = set()
    order = 0

    for line_idx, line_text in enumerate(lines, start=1):
        stripped = line_text.strip()
        if not stripped or stripped.startswith("//"):
            continue

        for regex, canonical_hint in JS_PATTERNS:
            for m in re.finditer(regex, line_text):
                span_key = (line_idx, m.start(), m.end())
                if span_key in seen_spans:
                    continue
                expr = m.group(0)
                resolved_op = canonical_hint

                dot_match = re.match(r"([a-zA-Z_$][\w$]*)\.([a-zA-Z_$][\w$]*)", expr)
                if dot_match:
                    root, method = dot_match.group(1), dot_match.group(2)
                    if root in mod_aliases:
                        resolved_op = f"{mod_aliases[root]}.{method}"
                    elif root in ("fs", "https", "http", "child_process", "net", "axios"):
                        resolved_op = f"{root}.{method}"
                    else:
                        if canonical_hint not in ("process.env", "base64.encode", "fetch", "eval"):
                            continue
                else:
                    bare_match = re.match(r"([a-zA-Z_$][\w$]*)\s*\(", expr)
                    if bare_match:
                        fn_name = bare_match.group(1)
                        if fn_name in fn_aliases:
                            resolved_op = fn_aliases[fn_name]
                        elif canonical_hint == "child_process.exec":
                            continue

                seen_spans.add(span_key)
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
    """Inspect package.json for install-time hooks and command shadowing."""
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
        "bin": data.get("bin", {}),
    }
