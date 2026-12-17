import json
from datetime import datetime
from pathlib import Path

from .code_sanitizer import sanitize_js_code, sanitize_python_code, sanitize_readme
from .config import PROJECT_ROOT
from .cross_file_analyzer import build_cross_file_flows
from .ecosystem_adapter import evaluate_npm_hooks, get_ecosystem_rag_rules
from .extractor import extract_candidates
from .js_extractor import extract_js_candidates, inspect_npm_package_json
from .llm_mapper import GeminiBehaviorMapper
from .pattern_matcher import detect_obfuscated_exec, match_patterns
from .rag_verifier import KnowledgeDrivenVerifier
from .supply_chain_auditor import audit_package_supply_chain


PRIORITY_NAMES = {"setup.py", "pre_install.py", "__init__.py", "index.js", "install.js", "postinstall.js"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "tests", "test", "docs"}


def detect_ecosystem(pkg_dir: Path) -> str:
    if (pkg_dir / "package.json").exists():
        return "npm"
    return "pypi"


def read_readme_summary(pkg_dir: Path, max_chars: int = 800) -> str:
    for name in ("README.md", "README.rst", "README.txt", "readme.md"):
        p = pkg_dir / name
        if p.exists():
            return p.read_text(encoding="utf-8", errors="ignore")[:max_chars].strip()
    return ""


def collect_target_files(pkg_dir: Path, ecosystem: str, max_files: int = 10) -> list[Path]:
    ext = ".js" if ecosystem == "npm" else ".py"
    found = []
    for path in pkg_dir.rglob(f"*{ext}"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        size_limit = 500_000 if path.name in PRIORITY_NAMES else 150_000
        if path.stat().st_size > size_limit:
            continue
        found.append(path)

    found.sort(key=lambda p: (0 if p.name in PRIORITY_NAMES else 1, len(p.parts), p.name))
    return found[:max_files]


def analyze_package(
    package_path: str | Path,
    ecosystem: str = "auto",
    force_llm: bool = False,
    max_files: int = 10,
) -> dict:
    pkg_dir = Path(package_path)
    if not pkg_dir.is_dir():
        raise NotADirectoryError(f"Package directory not found: {package_path}")

    eco = detect_ecosystem(pkg_dir) if ecosystem == "auto" else ecosystem
    raw_readme = read_readme_summary(pkg_dir)
    readme_present = bool(raw_readme)
    readme_text = raw_readme
    injection_findings = []

    if readme_text:
        readme_san = sanitize_readme(readme_text)
        readme_text = readme_san["sanitized_text"]
        injection_findings.extend(readme_san["findings"])

    npm_meta = inspect_npm_package_json(pkg_dir) if eco == "npm" else None

    # Extension #4: Ecosystem-Specific Adapter (NPM lifecycle hooks & RAG rules)
    ecosystem_rules = get_ecosystem_rag_rules(eco)
    npm_hook_audit = (
        evaluate_npm_hooks(npm_meta.get("install_hooks", {}), pkg_dir=pkg_dir)
        if (eco == "npm" and npm_meta)
        else None
    )

    target_files = collect_target_files(pkg_dir, eco, max_files=max_files)
    if eco == "pypi":
        existing_set = set(target_files)
        extra_suspicious = []
        for pf in sorted(pkg_dir.rglob("*.py")):
            if pf in existing_set or any(part in SKIP_DIRS for part in pf.relative_to(pkg_dir).parts):
                continue
            try:
                txt = pf.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if any(tok in txt for tok in ("b64decode", "Fernet", "__pyarmor__", "pyarmor_runtime")):
                extra_suspicious.append(pf)
        target_files.extend(extra_suspicious[:3])

    mapper = GeminiBehaviorMapper(force_llm=force_llm)
    verifier = KnowledgeDrivenVerifier()

    print("=" * 80)
    print(f"MINI-PYGUARD PACKAGE ANALYZER | {pkg_dir.name} ({eco.upper()})")
    print("=" * 80)
    if readme_present:
        print(f"[README.md] Loaded ({len(raw_readme)} chars -> {len(readme_text)} chars after sanitization)")
    if injection_findings:
        print(f"[PROMPT SANITIZER] Redacted {len(injection_findings)} injection line(s) from README.md!")
    if npm_hook_audit and npm_hook_audit["hooks"]:
        print(f"[NPM ADAPTER] Evaluated {len(npm_hook_audit['hooks'])} lifecycle hook(s):")
        for h in npm_hook_audit["hooks"]:
            print(f"  - [{h['classification']}] {h['hook']}: `{h['command']}` ({h['reason']})")
    if ecosystem_rules:
        print(f"[ECOSYSTEM ADAPTER] Loaded {len(ecosystem_rules)} {eco.upper()}-specific RAG distinction rule(s).")

    # Stage 0: Supply-Chain Blind-Spot Audit (Extension #1)
    supply_chain = audit_package_supply_chain(pkg_dir, eco)
    if supply_chain["total_findings"] == 0:
        print("[SUPPLY-CHAIN AUDIT] Clean (no dependency confusion, remote repo, or binary payloads).")
    else:
        print(
            f"[SUPPLY-CHAIN AUDIT] Found {supply_chain['total_findings']} issue(s) "
            f"(HIGH={supply_chain['high_severity_count']}, MEDIUM={supply_chain['medium_severity_count']}):"
        )
        for f in supply_chain["findings"]:
            print(f"  - [{f['severity']:<6}] ({f['category']}) {f['file']} -> {f['evidence']}")

    print(f"[SCANNER] Selected {len(target_files)} source files for analysis.\n")

    file_results = []
    file_triples_map: dict[str, list[dict]] = {}
    file_sanitized_code_map: dict[str, str] = {}
    package_verdict = (
        "MALICIOUS"
        if (
            supply_chain["supply_chain_verdict"] == "MALICIOUS"
            or (npm_hook_audit and npm_hook_audit["verdict"] == "MALICIOUS")
        )
        else "BENIGN"
    )

    for fpath in target_files:
        rel_path = str(fpath.relative_to(pkg_dir))
        code = fpath.read_text(encoding="utf-8", errors="ignore")

        # Fast-path static check for obfuscated dynamic execution (Fernet/Base64/zlib + exec)
        obf_hits = detect_obfuscated_exec(code) if eco == "pypi" else []
        
        if obf_hits:
            package_verdict = "MALICIOUS"
            file_triples_map[rel_path] = []
            file_results.append({
                "file": rel_path,
                "triples": [],
                "sequence": obf_hits[0]["sequence"],
                "matched_patterns": [h["name"] for h in obf_hits],
                "verdict": "MALICIOUS",
                "confidence": 1.0,
                "decision_path": "Deterministic Obfuscated Exec Detection",
                "reasoning": obf_hits[0]["description"],
            })
            print(f"  [MALICIOUS] {rel_path:<35} | Obfuscated Exec ({obf_hits[0]['name']})")
            continue

        try:
            candidates = (
                extract_js_candidates(code) if eco == "npm" else extract_candidates(code)
            )
        except SyntaxError:
            if obf_hits:
                package_verdict = "MALICIOUS"
                file_results.append({
                    "file": rel_path,
                    "triples": [],
                    "sequence": obf_hits[0]["sequence"],
                    "matched_patterns": [h["name"] for h in obf_hits],
                    "verdict": "MALICIOUS",
                    "confidence": 1.0,
                    "decision_path": "Deterministic Obfuscated Exec Detection",
                    "reasoning": obf_hits[0]["description"],
                })
                print(f"  [MALICIOUS] {rel_path:<35} | Obfuscated Exec ({obf_hits[0]['name']})")
            else:
                print(f"  [SKIP] SyntaxError in {rel_path}")
            continue

        # Extension #2: AST / Comment Sanitization before LLM reasoning
        san_res = (
            sanitize_js_code(code, source_label=rel_path)
            if eco == "npm"
            else sanitize_python_code(code, source_label=rel_path)
        )
        sanitized_code = san_res["sanitized_code"]
        file_sanitized_code_map[rel_path] = sanitized_code

        if san_res["injection_detected"]:
            injection_findings.extend(san_res["findings"])
            print(
                f"  [SANITIZER] Stripped {len(san_res['findings'])} prompt injection attempt(s) "
                f"in {rel_path} (comments={san_res['removed_comment_lines']}, "
                f"docstrings={san_res['removed_docstrings']})"
            )

        if not candidates and not obf_hits:
            file_triples_map[rel_path] = []
            file_results.append({
                "file": rel_path,
                "actions": [],
                "verdict": "BENIGN",
                "decision_path": "No Sensitive APIs",
            })
            print(f"  [OK] {rel_path:<35} -> BENIGN (no sensitive APIs)")
            continue

        context_wrapper = sanitized_code
        if readme_text:
            context_wrapper = (
                f"# Package README excerpt (sanitized):\n"
                f"# {readme_text[:300]}\n\n{sanitized_code}"
            )

        triples = []
        action_sequence = []
        for cand in candidates:
            mapped = mapper.map_candidate(cand, full_source=context_wrapper)
            action_sequence.append(mapped["action"])
            triples.append({
                "line": cand.line,
                "operation": cand.operation,
                "triple": [mapped["action"], mapped["object"], mapped["intention"]],
            })

        file_triples_map[rel_path] = triples

        matches = obf_hits + match_patterns(action_sequence)
        decision = verifier.verify_justifiable_matches(
            source_code=context_wrapper,
            action_sequence=action_sequence or (obf_hits[0]["sequence"] if obf_hits else []),
            matched_patterns=matches,
            ecosystem_rules=ecosystem_rules,
        )

        if decision["verdict"] == "MALICIOUS":
            package_verdict = "MALICIOUS"

        file_results.append({
            "file": rel_path,
            "triples": triples,
            "sequence": action_sequence,
            "matched_patterns": [m["name"] for m in matches],
            "verdict": decision["verdict"],
            "confidence": decision["confidence"],
            "decision_path": decision["decision_path"],
            "reasoning": decision["reasoning"],
        })

        print(
            f"  [{decision['verdict']:<9}] {rel_path:<35} "
            f"| {len(action_sequence)} actions | {decision['decision_path']}"
        )

    # Extension #3: Cross-File Inter-Procedural Stitching (PyPI)
    cross_file_results = []
    if eco == "pypi" and len(target_files) >= 2:
        flows = build_cross_file_flows(
            pkg_dir=pkg_dir,
            target_files=target_files,
            file_triples_map=file_triples_map,
            file_sanitized_code_map=file_sanitized_code_map,
        )
        if flows:
            print(f"\n[CROSS-FILE ANALYZER] Detected {len(flows)} multi-file execution flow(s):")
            for flow in flows:
                seq = flow["stitched_sequence"]
                stitched_code = flow["stitched_source"]
                if readme_text:
                    stitched_code = (
                        f"# Package README excerpt (sanitized):\n"
                        f"# {readme_text[:300]}\n\n{stitched_code}"
                    )

                matches = match_patterns(seq)
                decision = verifier.verify_justifiable_matches(
                    source_code=stitched_code,
                    action_sequence=seq,
                    matched_patterns=matches,
                    ecosystem_rules=ecosystem_rules,
                )
                if decision["verdict"] == "MALICIOUS":
                    package_verdict = "MALICIOUS"

                cross_file_results.append({
                    "entrypoint": flow["entrypoint"],
                    "involved_files": flow["involved_files"],
                    "call_chain": flow["call_chain"],
                    "stitched_sequence": seq,
                    "matched_patterns": [m["name"] for m in matches],
                    "verdict": decision["verdict"],
                    "confidence": decision["confidence"],
                    "decision_path": decision["decision_path"],
                    "reasoning": decision["reasoning"],
                })
                print(
                    f"  [{decision['verdict']:<9}] Entry={flow['entrypoint']} "
                    f"({len(flow['involved_files'])} files) | {' -> '.join(seq)}"
                )
                print(f"             Call Chain: {' ; '.join(flow['call_chain']) or 'module-level import'}")

    report = {
        "package_name": pkg_dir.name,
        "ecosystem": eco,
        "analysis_timestamp": datetime.now().isoformat(timespec="seconds"),
        "readme_present": readme_present,
        "npm_install_hooks": npm_meta.get("install_hooks", {}) if npm_meta else {},
        "ecosystem_adapter_audit": npm_hook_audit,
        "supply_chain_audit": supply_chain,
        "prompt_injection_audit": {
            "detected": len(injection_findings) > 0,
            "total_attempts": len(injection_findings),
            "findings": injection_findings,
        },
        "total_files_analyzed": len(file_results),
        "cross_file_analysis": cross_file_results,
        "package_verdict": package_verdict,
        "file_results": file_results,
    }

    out_dir = PROJECT_ROOT / "output"
    out_dir.mkdir(exist_ok=True)
    out_path = out_dir / f"{pkg_dir.name}_analysis_result.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("\n" + "=" * 80)
    print(f"FINAL PACKAGE VERDICT : {package_verdict}")
    print(f"REPORT SAVED TO       : {out_path}")
    print("=" * 80)
    return report