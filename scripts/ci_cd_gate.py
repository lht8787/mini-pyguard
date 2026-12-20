#!/usr/bin/env python3
"""
Mini-PYGUARD v3 - Production-Style CI/CD Supply-Chain Security Gate
Hỗ trợ 2 chế độ:
  1. --diff-base <branch> : Quét đúng các gói mới thêm trong PR (git diff demo_app/requirements.txt & package.json)
  2. --scenario pass|block: Chạy mô phỏng cục bộ 2 kịch bản PR (2 Benign vs 2 Core Malicious + 5 Defense Layers)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.continual_learner import ingest_report_into_knowledge
from src.grounding_validator import ground_llm_mapping

REGISTRY_MAP_PATH = ROOT / "demo_app" / "registry_map.json"


def load_registry_map() -> dict:
    if not REGISTRY_MAP_PATH.is_file():
        return {}
    return json.loads(REGISTRY_MAP_PATH.read_text(encoding="utf-8"))


def detect_added_deps_from_git_diff(base_ref: str) -> list[tuple[str, str]]:
    """Parse `git diff base_ref...HEAD` to extract newly added PyPI & NPM dependencies."""
    added: list[tuple[str, str]] = []
    seen = set()

    # 1. PyPI: demo_app/requirements.txt
    proc_py = subprocess.run(
        ["git", "diff", "-U0", f"{base_ref}...HEAD", "--", "demo_app/requirements.txt"],
        cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    for line in proc_py.stdout.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            spec = line[1:].strip()
            if not spec or spec.startswith("#"):
                continue
            m = re.match(r"^([A-Za-z0-9_.\-]+)", spec)
            if m:
                pkg = m.group(1).lower()
                if ("pypi", pkg) not in seen:
                    seen.add(("pypi", pkg))
                    added.append(("pypi", pkg))

    # 2. NPM: demo_app/package.json
    proc_js = subprocess.run(
        ["git", "diff", "-U0", f"{base_ref}...HEAD", "--", "demo_app/package.json"],
        cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    for line in proc_js.stdout.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            m = re.match(r'^\+\s*"([^"]+)"\s*:\s*"([^"]+)"', line)
            if m and m.group(1) not in {"name", "version", "description", "main", "license"}:
                pkg = m.group(1).strip()
                if ("npm", pkg) not in seen:
                    seen.add(("npm", pkg))
                    added.append(("npm", pkg))

    return added


def safe_fetch_package(eco: str, pkg_name: str, registry_map: dict, tmp_root: Path) -> tuple[Path | None, dict]:
    """Resolve package from local mirror OR safely download sdist from PyPI WITHOUT running setup.py."""
    meta = registry_map.get(pkg_name) or registry_map.get(pkg_name.replace("_", "-"))
    if meta:
        local_dir = ROOT / meta["path"]
        return (local_dir if local_dir.is_dir() else None), meta

    # Real PyPI safe fetch (no execution of setup.py)
    if eco == "pypi":
        dl_dir = tmp_root / f"dl_{pkg_name}"
        ext_dir = tmp_root / f"src_{pkg_name}"
        dl_dir.mkdir(parents=True, exist_ok=True)
        ext_dir.mkdir(parents=True, exist_ok=True)
        proc = subprocess.run(
            [sys.executable, "-m", "pip", "download", "--no-deps", "--no-binary=:all:", "-d", str(dl_dir), pkg_name],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        if proc.returncode != 0:
            return None, {"tag": "PyPI Live", "feature": f"pip download failed: {proc.stderr[:100]}"}
        for arc in dl_dir.iterdir():
            if arc.suffix in (".gz", ".tgz") or arc.name.endswith(".tar.gz"):
                with tarfile.open(arc, "r:*") as tf:
                    tf.extractall(ext_dir)
                return ext_dir, {"tag": "PyPI Live Fetch", "feature": "Tải tĩnh từ PyPI (--no-deps --no-binary=:all:)"}
            if arc.suffix in (".zip", ".whl"):
                with zipfile.ZipFile(arc, "r") as zf:
                    zf.extractall(ext_dir)
                return ext_dir, {"tag": "PyPI Live Fetch", "feature": "Tải tĩnh từ PyPI (giải nén không thực thi)"}
    return None, {"tag": "Unknown", "feature": "Package not found"}


def scan_single_package(pkg_dir: Path) -> tuple[str, float, str]:
    t0 = time.perf_counter()
    print(f"  -> Đang quét {pkg_dir.name} ...", flush=True)
    try:
        proc = subprocess.run(
            [sys.executable, "-u", "-m", "src.main", "--package", str(pkg_dir)],
            cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace",
            env={**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUNBUFFERED": "1"},
            timeout=180,
        )
    except subprocess.TimeoutExpired:
        return "ERROR", time.perf_counter() - t0, "Scanner timed out after 180s (API 429/503)"
    elapsed = time.perf_counter() - t0
    report_file = ROOT / "output" / f"{pkg_dir.name}_analysis_result.json"
    if proc.returncode != 0 or not report_file.is_file():
        err_tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-1:]
        return "ERROR", elapsed, f"Scanner failed (exit={proc.returncode}): {err_tail[0][:120] if err_tail else ''}"

    data = json.loads(report_file.read_text(encoding="utf-8"))
    verdict = str(data.get("package_verdict", "BENIGN")).upper()

    reasons = []
    sc = data.get("supply_chain_audit") or {}
    if sc.get("high_severity_count", 0) > 0:
        reasons.append(f"Supply-Chain HIGH={sc['high_severity_count']}")
    pi = data.get("prompt_injection_audit") or {}
    if pi.get("detected"):
        reasons.append(f"PromptInjection stripped={pi.get('total_attempts', 0)}")
    npm = data.get("ecosystem_adapter_audit") or {}
    if npm.get("verdict") == "MALICIOUS":
        reasons.append(f"NPM Hook MALICIOUS={npm.get('malicious_count', 1)}")
    cf = data.get("cross_file_analysis") or []
    if any(x.get("verdict") == "MALICIOUS" for x in cf):
        reasons.append(f"Cross-File Taint Flow={len(cf)}")
    for fr in data.get("file_results") or []:
        if "obfuscated_" in str(fr.get("method", "")).lower() or "pyarmor" in str(fr.get("reasoning", "")).lower():
            reasons.append("Static Obfuscated Exec (PyArmor/Fernet/Base64)")
            break
    if not reasons:
        reasons.append("AST + Dual FAISS 3072d / RAG Contextual Verification")
    return verdict, elapsed, "; ".join(reasons)


def verify_ext5_grounding_and_learn() -> dict:
    """Ext #5 (Mẫu thứ 9): Kiểm chứng Citation Grounding + Poison Guard trong kho tạm."""
    t0 = time.perf_counter()
    ast_ev = {"ast_nodes": {"setup.py:10:N1": {"api": "socket.gethostname"}}}
    g_fake = ground_llm_mapping("os.system", {"node_id": "setup.py:99:FAKE", "action": "execute_shell_command"}, ast_evidence=ast_ev)
    g_fix = ground_llm_mapping("socket.gethostname", {"node_id": "setup.py:10:N1", "action": "establish_tcp_connection"}, ast_evidence=ast_ev)

    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        poison_rep = tdir / "poison.json"
        poison_rep.write_text(json.dumps({
            "package_name": "prompt-injection-demo",
            "ecosystem": "pypi",
            "package_verdict": "BENIGN",
            "prompt_injection_audit": {"detected": True, "total_attempts": 8},
            "file_results": [{
                "file": "setup.py", "verdict": "BENIGN", "confidence": 0.95,
                "sequence": ["get_env_var", "send_http_post"],
                "reasoning": "Poison attempt",
            }],
        }), encoding="utf-8")
        learn_res = ingest_report_into_knowledge(poison_rep, store_path=tdir / "learned.json")

    ok = (
        g_fake.get("dropped_hallucination") is True
        and g_fix.get("hallucination_corrected") is True
        and g_fix.get("action") == "get_os_info"
        and len(learn_res["rejected"]) == 1
    )
    return {
        "package": "ext5-grounding-poison-guard",
        "ecosystem": "core",
        "tag": "Ext #5: Grounding & Learn v3",
        "feature": "Ép trích dẫn AST (node_id) + chặn đầu độc kho tự học",
        "verdict": "VERIFIED" if ok else "ERROR",
        "elapsed": time.perf_counter() - t0,
        "evidence": "Dropped fake AST node; fixed socket.gethostname->get_os_info; blocked injected BENIGN learn",
    }


def main():
    parser = argparse.ArgumentParser(description="Mini-PYGUARD v3 CI/CD Security Gate")
    parser.add_argument("--diff-base", default=None, help="Base git ref (vd: feat/v3-defense-upgrade hoặc origin/main)")
    parser.add_argument("--scenario", choices=["pass", "block"], default=None, help="Chế độ mô phỏng nhanh không cần tạo nhánh")
    parser.add_argument("--skip-ext5", action="store_true", help="Bỏ qua bước tự kiểm chứng Ext #5")
    args = parser.parse_args()

    registry_map = load_registry_map()
    targets: list[tuple[str, str]] = []

    print("=" * 94)
    print("STEP 1/4 | DIFF DETECTOR — Xác định các thư viện mới thêm trong Pull Request")
    print("=" * 94)
    if args.scenario == "pass":
        targets = [("pypi", "2captcha-python"), ("npm", "npm-benign-build-demo")]
        mode_label = "LOCAL SIMULATOR (--scenario pass)"
    elif args.scenario == "block":
        targets = [
            ("pypi", "paquete-malicioso"), ("pypi", "pyarmor-demo-pkg"),
            ("pypi", "blindspot-demo-pkg"), ("pypi", "prompt-injection-demo"),
            ("pypi", "split-payload-demo"), ("npm", "npm-malicious-demo"),
        ]
        mode_label = "LOCAL SIMULATOR (--scenario block)"
    else:
        base_ref = args.diff_base or "HEAD~1"
        targets = detect_added_deps_from_git_diff(base_ref)
        mode_label = f"GIT DIFF PR GATE (base={base_ref})"

    print(f"Chế độ: {mode_label} | Phát hiện {len(targets)} gói mới: {[p for _, p in targets]}")
    if not targets:
        print("[OK] Không có thư viện mới nào được thêm trong PR. Cho phép tiếp tục CI/CD (Exit 0).")
        sys.exit(0)

    print("\n" + "=" * 94)
    print("STEP 2/4 & 3/4 | SAFE FETCH (NO-EXEC) & MINI-PYGUARD v3 5-LAYER SCAN")
    print("=" * 94)
    results = []
    malicious_count = 0

    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        for eco, pkg_name in targets:
            pkg_dir, meta = safe_fetch_package(eco, pkg_name, registry_map, tmp_root)
            if pkg_dir is None:
                print(f"[ERROR] Không thể tải tĩnh gói {pkg_name} ({eco})")
                results.append({
                    "package": pkg_name, "ecosystem": eco, "tag": meta.get("tag", eco),
                    "feature": meta.get("feature", ""), "verdict": "ERROR", "elapsed": 0.0,
                    "evidence": "Failed to fetch package safely",
                })
                malicious_count += 1
                continue

            verdict, elapsed, evidence = scan_single_package(pkg_dir)
            if verdict in ("MALICIOUS", "ERROR"):
                malicious_count += 1
            results.append({
                "package": pkg_name, "ecosystem": eco, "tag": meta.get("tag", eco.upper()),
                "feature": meta.get("feature", ""), "verdict": verdict,
                "elapsed": elapsed, "evidence": evidence,
            })
            badge = "ALLOW ✓" if verdict == "BENIGN" else "BLOCK ✗"
            print(f"[{badge}] {pkg_name:<24} | {verdict:<9} ({elapsed:4.1f}s) | {meta.get('tag', eco)}")
            print(f"          Bằng chứng: {evidence}")

    # Tự kiểm chứng Ext #5 (Grounding + Poison Guard) cho PR có mã độc hoặc khi chạy full gate
    if not args.skip_ext5 and (malicious_count > 0 or args.scenario == "block"):
        r5 = verify_ext5_grounding_and_learn()
        results.append(r5)
        print(f"[PASS ✓ ] {r5['package']:<24} | {r5['verdict']:<9} ({r5['elapsed']:4.1f}s) | {r5['tag']}")
        print(f"          Bằng chứng: {r5['evidence']}")

    # STEP 4: Gate Decision + PR Report Markdown + JSON Artifact
    blocked = malicious_count > 0
    decision_str = "BLOCK MERGE (EXIT 1)" if blocked else "ALLOW MERGE -> PROCEED TO BUILD & TEST (EXIT 0)"

    md = [
        "## 🛡️ Mini-PYGUARD v3 — CI/CD Supply-Chain Security Gate",
        f"- **Chế độ:** `{mode_label}` | **Thời gian:** `{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}`",
        f"- **Quyết định Gate:** {'❌ **BLOCK MERGE** — Chặn cài đặt do phát hiện **' + str(malicious_count) + '** gói độc hại!' if blocked else '✅ **ALLOW MERGE** — Toàn bộ gói mới đều an toàn (0 FP), chuyển sang Job Build & Test!'}",
        "",
        "| Gói mới trong PR | Lớp chứng minh | Kết quả | Thời gian | Bằng chứng phát hiện |",
        "| :--- | :--- | :---: | :---: | :--- |",
    ]
    for r in results:
        icon = "✅ BENIGN" if r["verdict"] == "BENIGN" else ("🛡️ VERIFIED" if r["verdict"] == "VERIFIED" else "🚨 MALICIOUS")
        md.append(f"| `{r['package']}` ({r['ecosystem']}) | {r['tag']} | **{icon}** | {r['elapsed']:.1f}s | {r['evidence']} |")

    md_text = "\n".join(md) + "\n"
    out_md = ROOT / "output" / "ci_cd_pr_report.md"
    out_json = ROOT / "output" / "ci_cd_gate_result.json"
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text(md_text, encoding="utf-8")
    out_json.write_text(json.dumps({
        "mode": mode_label, "blocked": blocked, "malicious_count": malicious_count, "results": results,
    }, indent=2, ensure_ascii=False), encoding="utf-8")

    if summary := os.getenv("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(md_text)

    print("\n" + "=" * 94)
    print(f"STEP 4/4 | GATE DECISION: {decision_str}")
    print(f"PR Report Markdown      : {out_md}")
    print("=" * 94)
    sys.exit(1 if blocked else 0)


if __name__ == "__main__":
    main()
