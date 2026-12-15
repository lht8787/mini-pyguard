import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SUITES = [
    ("Ext #1: Supply-Chain Blind-Spot Audit (v2)", "scripts/test_ext1_supply_chain.py", "20/20"),
    ("Ext #1: Supply-Chain Recursive & Binary (v3)", "scripts/test_ext1_v3_upgrade.py", "10/10"),
    ("Ext #2: AST Sanitizer & Prompt Hardening (v2)", "scripts/test_ext2_sanitizer.py", "20/20"),
    ("Ext #2: Py2 Fallback & Identifier Guard (v3)", "scripts/test_ext2_v3_upgrade.py", "10/10"),
    ("Ext #3: Cross-File Inter-Procedural (v2)", "scripts/test_ext3_cross_file.py", "20/20"),
    ("Ext #3: Reflection, ConstProp & Taint (v3)", "scripts/test_ext3_v3_upgrade.py", "10/10"),
    ("Ext #4: NPM Ecosystem Adapter (v2)", "scripts/test_ext4_npm_adapter.py", "20/20"),
    ("Ext #4: NPM Subshell, JS De-Minify & Build (v3)", "scripts/test_ext4_v3_upgrade.py", "10/10"),
    ("Ext #5: AST Grounding & Learning (v2)", "scripts/test_ext5_grounding_learning.py", "20/20"),
    ("Ext #5: Citation Grounding, RRF & Quarantine (v3)", "scripts/test_ext5_v3_upgrade.py", "10/10"),
]


def main():
    print("=" * 96)
    print("MINI-PYGUARD v3 | FULL 5-EXTENSION HARDENING SUITE (150 SCENARIOS: 100 BASE + 50 V3 UPGRADE)")
    print("=" * 96)

    summary_lines = []
    all_ok = True

    for label, rel_script, expected_ratio in SUITES:
        script_path = ROOT / rel_script
        proc = subprocess.run(
            [sys.executable, str(script_path)],
            cwd=str(ROOT),
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        result_line = ""
        for line in proc.stdout.splitlines():
            if "RESULT:" in line:
                result_line = line.strip()
                break

        ok = proc.returncode == 0 and expected_ratio in result_line
        if not ok:
            all_ok = False
        summary_lines.append((label, result_line or f"EXIT={proc.returncode}", ok))

    for label, res_line, ok in summary_lines:
        tag = "PASS" if ok else "FAIL"
        print(f"[{tag}] {label:<49} | {res_line}")

    print("=" * 96)
    print("OVERALL STATUS:", "150/150 PASSED (ALL 5 EXTENSIONS v2 + v3 VERIFIED)" if all_ok else "SOME TESTS FAILED")
    print("=" * 96)
    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
