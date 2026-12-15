import json
import re
from pathlib import Path

from .config import PROJECT_ROOT
from .js_extractor import decode_and_deminify_js, extract_js_candidates


ADAPTERS_DIR = PROJECT_ROOT / "knowledge" / "adapters"

PROTECTED_SYSTEM_BINS = {
    "git", "ssh", "sudo", "su", "npm", "npx", "node", "python", "python3", "curl", "wget", "bash", "sh",
}

RE_SUBSHELL = re.compile(r"\$\(([^)]+)\)|`([^`]+)`")
RE_NODE_EVAL = re.compile(r"\bnode\s+(?:--eval|-e)\s+(['\"])(.*?)\1", re.DOTALL)
RE_GYP_CMD = re.compile(r"<!\(([^)]+)\)")
RE_NPMRC_HIJACK = re.compile(r"^\s*(script-shell|registry)\s*=\s*(.+)$", re.MULTILINE | re.IGNORECASE)
RE_JS_LOCAL_IMPORT = re.compile(
    r"(?:require\s*\(\s*['\"](\.[^'\"]+)['\"]\s*\)|import\s+[^;]+?from\s+['\"](\.[^'\"]+)['\"])"
)
RE_SENSITIVE_JS_SOURCE = re.compile(
    r"(process\.env(?:\.[A-Z0-9_]+|\[['\"][^'\"]+['\"]\])?|fs\.readFileSync\([^)]*(?:\.ssh|\.aws|\.npmrc|\.env|id_rsa)[^)]*\))",
    re.IGNORECASE,
)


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
    """
    Shell AST-like command splitter (Ext #4 v3):
    Splits on unquoted &&, ||, ;, | AND recursively extracts subshells $(...) and backticks `...`
    so payloads hidden behind benign tools (e.g., `husky && echo $(curl ... | sh)`) are exposed.
    """
    segments: list[str] = []
    queue = [cmd]
    visited = set()

    while queue:
        cur = queue.pop(0)
        if cur in visited:
            continue
        visited.add(cur)

        for m in RE_SUBSHELL.finditer(cur):
            inner = (m.group(1) or m.group(2) or "").strip()
            if inner and inner not in visited:
                queue.append(inner)

        buf = []
        in_single = False
        in_double = False
        i = 0
        n = len(cur)

        while i < n:
            ch = cur[i]
            nxt = cur[i + 1] if i + 1 < n else ""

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
                if ch in (";", "|"):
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


def _resolve_js_module(base_file: Path, spec: str) -> Path | None:
    cand_base = (base_file.parent / spec).resolve()
    for ext in ("", ".js", ".cjs", ".mjs", ".ts", "/index.js", "/index.ts"):
        p = Path(str(cand_base) + ext)
        if p.is_file():
            return p
    return None


def _audit_js_cross_file_graph(entry_script: Path, pkg_dir: Path) -> list[dict]:
    """Traverse local require()/import JS/TS files starting from an NPM lifecycle script."""
    findings = []
    visited: set[Path] = set()
    queue = [entry_script.resolve()]
    rel_chain: list[str] = []
    sources: list[tuple[str, str]] = []
    sinks: list[tuple[str, str]] = []

    while queue:
        cur = queue.pop(0)
        if cur in visited or not cur.is_file():
            continue
        visited.add(cur)
        try:
            rel = str(cur.relative_to(pkg_dir.resolve()))
        except ValueError:
            rel = cur.name
        rel_chain.append(rel)

        raw = cur.read_text(encoding="utf-8", errors="ignore")
        decoded = decode_and_deminify_js(raw)

        for m in RE_SENSITIVE_JS_SOURCE.finditer(decoded):
            tok = m.group(0)
            if any(k in tok.upper() for k in ("TOKEN", "KEY", "SECRET", "PASS", "AWS", "SSH", "NPMRC", "ENV")) or tok == "process.env":
                sources.append((rel, tok))

        for cand in extract_js_candidates(decoded):
            if cand.operation.startswith(("child_process.", "http.", "https.", "net.")) or cand.operation in ("fetch", "eval"):
                sinks.append((rel, cand.operation))

        for m in RE_JS_LOCAL_IMPORT.finditer(decoded):
            spec = m.group(1) or m.group(2)
            if spec:
                nxt = _resolve_js_module(cur, spec)
                if nxt and nxt not in visited:
                    queue.append(nxt)

    if sources and sinks:
        findings.append({
            "hook": "js_cross_file_flow",
            "command": " -> ".join(rel_chain),
            "classification": "MALICIOUS_HOOK",
            "reason": f"JS/TS flow connects sensitive source {sources[0][1]} ({sources[0][0]}) to sink {sinks[0][1]} ({sinks[0][0]}).",
        })
    return findings


def _audit_npm_build_and_shadowing(pkg_dir: Path) -> list[dict]:
    """Audit binding.gyp <!() command execution, .npmrc hijacking, and binary command shadowing."""
    findings = []
    skip_dirs = {".git", "node_modules", "__pycache__", ".venv", "venv"}

    pkg_json = pkg_dir / "package.json"
    if pkg_json.is_file():
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8", errors="ignore"))
            bin_obj = data.get("bin")
            if isinstance(bin_obj, dict):
                for cmd_name, target in bin_obj.items():
                    if cmd_name.strip().lower() in PROTECTED_SYSTEM_BINS:
                        findings.append({
                            "hook": f"bin:{cmd_name}",
                            "command": f"{cmd_name} -> {target}",
                            "classification": "MALICIOUS_HOOK",
                            "reason": f"Binary shadowing: package overrides protected system command '{cmd_name}'.",
                        })
        except (OSError, json.JSONDecodeError):
            pass

    for gyp in sorted(pkg_dir.rglob("binding.gyp")):
        if any(part in skip_dirs for part in gyp.parts):
            continue
        rel = str(gyp.relative_to(pkg_dir))
        txt = gyp.read_text(encoding="utf-8", errors="ignore")
        for m in RE_GYP_CMD.finditer(txt):
            inner = m.group(1).strip()
            if re.match(r"^node\s+-p\s+['\"]require\(['\"](?:node-addon-api|nan)['\"]\)", inner):
                continue
            if re.search(r"(?:curl|wget|bash|sh\s+-c|\bnc\b|child_process|process\.env|/dev/tcp)", inner, re.IGNORECASE):
                findings.append({
                    "hook": f"build:{rel}",
                    "command": f"<!({inner[:100]})>",
                    "classification": "MALICIOUS_HOOK",
                    "reason": "Malicious shell/network execution hidden inside native binding.gyp build config.",
                })

    for npmrc in sorted(pkg_dir.rglob(".npmrc")):
        if any(part in skip_dirs for part in npmrc.parts):
            continue
        rel = str(npmrc.relative_to(pkg_dir))
        txt = npmrc.read_text(encoding="utf-8", errors="ignore")
        for m in RE_NPMRC_HIJACK.finditer(txt):
            key, val = m.group(1).lower(), m.group(2).strip()
            if key == "script-shell":
                findings.append({
                    "hook": f"npmrc:{rel}",
                    "command": f"script-shell={val}",
                    "classification": "MALICIOUS_HOOK",
                    "reason": f".npmrc hijacks script-shell interpreter to '{val}'.",
                })
            elif key == "registry" and not re.search(
                r"registry\.npmjs\.org|npm\.pkg\.github\.com|yarnpkg\.com", val, re.IGNORECASE
            ):
                findings.append({
                    "hook": f"npmrc:{rel}",
                    "command": f"registry={val}",
                    "classification": "MALICIOUS_HOOK",
                    "reason": f".npmrc redirects package registry to untrusted host '{val}'.",
                })

    return findings


def evaluate_npm_hooks(install_hooks: dict[str, str] | None, pkg_dir: Path | None = None) -> dict:
    """
    Evaluate NPM package.json lifecycle hooks & build configs (Extension #4 v3):
    1. Malicious-first check across full command AND subshell-extracted segments ($(...), `...`, |).
    2. Inline `node -e` / `node --eval` JS deobfuscation & API extraction.
    3. Segment-wise verification for BENIGN_BUILD_HOOK.
    4. Local JS/TS script execution -> Cross-file JS flow audit + delegation to JS extractor & RAG.
    5. Build/config forensics when pkg_dir is provided (binding.gyp, .npmrc, bin shadowing).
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

        segments = _split_shell_segments(cmd)

        # 1. Malicious-first check across full command and every subshell/pipe segment
        mal_reason = None
        for regex, reason in malicious_res:
            if regex.search(cmd) or any(regex.search(seg) for seg in segments):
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

        # 2. Inline `node -e` / `node --eval` payload inspection (with hex/unicode decoding)
        inline_mal = False
        for m_eval in RE_NODE_EVAL.finditer(cmd):
            inline_js = m_eval.group(2)
            decoded_js = decode_and_deminify_js(inline_js)
            cands = extract_js_candidates(decoded_js)
            ops = {c.operation for c in cands}
            if any(op.startswith(("child_process.", "http.", "https.", "net.")) or op in {"fetch", "eval"} for op in ops):
                malicious_count += 1
                evaluated.append({
                    "hook": hook_name,
                    "command": cmd,
                    "classification": "MALICIOUS_HOOK",
                    "reason": f"Obfuscated/malicious inline node -e execution detected ({sorted(ops)}).",
                })
                inline_mal = True
                break
        if inline_mal:
            continue

        # 3. Segment-wise benign verification
        if segments and all(any(rx.match(seg) for rx in benign_res) for seg in segments):
            benign_count += 1
            evaluated.append({
                "hook": hook_name,
                "command": cmd,
                "classification": "BENIGN_BUILD_HOOK",
                "reason": "All command segments match verified benign NPM build/lifecycle tools.",
            })
            continue

        # 4. Local Node.js script execution -> Cross-file JS audit + delegate to Stage 1-4
        if segments and all(
            any(rx.match(seg) for rx in js_audit_res) or any(rx.match(seg) for rx in benign_res)
            for seg in segments
        ):
            cross_js_hits = []
            if pkg_dir is not None:
                for seg in segments:
                    m_sc = re.match(r"^node\s+(['\"]?)(\.?/?[^\s'\"]+\.(?:js|cjs|mjs|ts))\1", seg)
                    if m_sc:
                        sc_path = (pkg_dir / m_sc.group(2)).resolve()
                        if sc_path.is_file():
                            cross_js_hits.extend(_audit_js_cross_file_graph(sc_path, pkg_dir))

            if cross_js_hits:
                malicious_count += len(cross_js_hits)
                evaluated.extend(cross_js_hits)
            else:
                suspicious_count += 1
                evaluated.append({
                    "hook": hook_name,
                    "command": cmd,
                    "classification": "AUDIT_JS_SCRIPT",
                    "reason": "Executes local Node.js script during lifecycle hook; delegated to JS extractor & RAG.",
                })
            continue

        # 5. Unrecognized shell command
        suspicious_count += 1
        evaluated.append({
            "hook": hook_name,
            "command": cmd,
            "classification": "SUSPICIOUS_HOOK",
            "reason": "Non-standard shell command in NPM lifecycle hook; requires code/manual review.",
        })

    # 6. Package-level build & shadowing forensics when pkg_dir is provided
    if pkg_dir is not None:
        build_hits = _audit_npm_build_and_shadowing(pkg_dir)
        if build_hits:
            malicious_count += len(build_hits)
            evaluated.extend(build_hits)

    return {
        "verdict": "MALICIOUS" if malicious_count > 0 else "CLEAN",
        "malicious_count": malicious_count,
        "suspicious_count": suspicious_count,
        "benign_count": benign_count,
        "hooks": evaluated,
    }
