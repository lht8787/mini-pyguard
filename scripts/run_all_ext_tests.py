import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SUITES = [
    ("Ext #1: Supply-Chain Blind-Spot Audit", "scripts/test_ext1_supply_chain.py"),
    ("Ext #2: AST Sanitizer & Prompt Hardening", "scripts/test_ext2_sanitizer.py"),
    ("Ext #3: Cross-File Inter-Procedural Analysis", "scripts/test_ext3_cross_file.py"),
    ("Ext #4: NPM Ecosystem Adapter", "scripts/test_ext4_npm_adapter.py"),
    ("Ext #5: AST Grounding & Continual Learning", "scripts/test_ext5_grounding_learning.py"),
]


def main():
    print("=" * 84)
    print("MINI-PYGUARD | 5-EXTENSION HARDENING SUITE (100 REAL-WORLD SCENARIOS)")
    print("=" * 84)

    summary_lines = []
    all_ok = True

    for label, rel_script in SUITES:
        script_path = ROOT / rel_script
        proc = subprocess.run(
            [sys.executable, str(script_path)],
            cwd=str(ROOT),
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

        ok = proc.returncode == 0 and "20/20" in result_line
        if not ok:
            all_ok = False
        summary_lines.append((label, result_line or f"EXIT={proc.returncode}", ok))

    for label, res_line, ok in summary_lines:
        tag = "PASS" if ok else "FAIL"
        print(f"[{tag}] {label:<44} | {res_line}")

    print("=" * 84)
    print("OVERALL STATUS:", "100/100 PASSED (ALL 5 EXTENSIONS VERIFIED)" if all_ok else "SOME TESTS FAILED")
    print("=" * 84)
    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()