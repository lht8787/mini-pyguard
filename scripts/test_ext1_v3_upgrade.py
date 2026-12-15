#!/usr/bin/env python3
"""10 new v3 upgrade scenarios for Ext #1 (Supply-Chain Auditor) — targets v2 blind spots."""
import random
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.supply_chain_auditor import audit_package_supply_chain


def _make_pkg(root: Path, name: str, files: dict) -> Path:
    d = root / name
    d.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        fp = d / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            fp.write_bytes(content)
        else:
            fp.write_text(content, encoding="utf-8")
    return d


def main():
    mock_registry = {
        "helper-mid": {"maintainer_age_days": 450, "dependencies": ["hijacked-leaf==15.0.0"]},
        "hijacked-leaf": {"maintainer_age_days": 3, "version_jump_major": 12, "recent_maintainer_change": True},
        "requests": {"maintainer_age_days": 3200, "dependencies": ["urllib3>=2.0"]},
        "urllib3": {"maintainer_age_days": 3500, "dependencies": []},
    }
    resolver = lambda name, _eco: mock_registry.get(name.lower(), {})

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        rng = random.Random(2026)
        packed_pyd = b"MZ" + bytes(rng.getrandbits(8) for _ in range(1024))
        mal_so = b"\x7fELF" + b"\x00" * 64 + b"system\x00popen\x00http://c2.attacker.invalid/beacon\x00/bin/sh\x00"
        clean_so = b"\x7fELF" + b"\x00" * 64 + b"PyInit_fastmath\x00sin\x00cos\x00https://github.com/org/fastmath\x00"
        clean_node = b"\x7fELF" + b"\x00" * 64 + b"napi_register_module_v1\x00https://nodejs.org/api/n-api\x00"

        cases = [
            ("V3-E1-01", "Enterprise Private Namespace Conflict (Dependency Confusion)", "pypi", "MALICIOUS",
             _make_pkg(root, "c01", {"setup.py": "from setuptools import setup\nsetup(name='acme-internal-billing', version='1.0.0')\n"}),
             {"private_namespaces": {"acme-internal"}}),

            ("V3-E1-02", "Unicode Homoglyph Impersonation (Cyrillic 'e' in requ\u0435sts)", "pypi", "MALICIOUS",
             _make_pkg(root, "c02", {"setup.py": "from setuptools import setup\nsetup(name='requ\u0435sts', version='2.31.0')\n"}),
             {}),

            ("V3-E1-03", "Damerau-Levenshtein Transposition Typosquatting (reqeusts)", "pypi", "MALICIOUS",
             _make_pkg(root, "c03", {"setup.py": "from setuptools import setup\nsetup(name='reqeusts', version='1.0.0')\n"}),
             {}),

            ("V3-E1-04", "High-Version Dependency Confusion Inside requirements.txt (999.0.1)", "pypi", "MALICIOUS",
             _make_pkg(root, "c04", {"requirements.txt": "my-corp-helper==999.0.1\n"}),
             {}),

            ("V3-E1-05", "Transitive Dep Reputation Anomaly at depth=2 (new maintainer + major jump)", "pypi", "MALICIOUS",
             _make_pkg(root, "c05", {"setup.py": "from setuptools import setup\nsetup(name='clean-app', version='1.0.0', install_requires=['helper-mid==1.0.0'])\n"}),
             {"registry_resolver": resolver, "max_depth": 2}),

            ("V3-E1-06", "Malicious C-Extension .so (ELF + system/popen + C2 URL)", "pypi", "MALICIOUS",
             _make_pkg(root, "c06", {"setup.py": "from setuptools import setup\nsetup(name='fast-net', version='1.0.0')\n", "fast_net/_core.so": mal_so}),
             {}),

            ("V3-E1-07", "Packed High-Entropy C-Extension .pyd (Entropy > 7.2)", "pypi", "MALICIOUS",
             _make_pkg(root, "c07", {"setup.py": "from setuptools import setup\nsetup(name='accel-lib', version='1.0.0')\n", "accel/_native.pyd": packed_pyd}),
             {}),

            ("V3-E1-08", "Benign C-Extension .so (Clean Math Symbols & GitHub URL)", "pypi", "CLEAN",
             _make_pkg(root, "c08", {"setup.py": "from setuptools import setup\nsetup(name='fastmath-pkg', version='1.0.0')\n", "fastmath/_math.so": clean_so}),
             {}),

            ("V3-E1-09", "Benign NPM Native Addon .node (Clean N-API Symbols)", "npm", "CLEAN",
             _make_pkg(root, "c09", {"package.json": '{"name": "fast-addon", "version": "1.0.0"}', "build/Release/addon.node": clean_node}),
             {}),

            ("V3-E1-10", "Benign Python 2 setup.py + Clean Transitive Deps (depth=2)", "pypi", "CLEAN",
             _make_pkg(root, "c10", {"setup.py": "from setuptools import setup\nprint 'building'\nsetup(name='legacy-clean', version='1.2.0', install_requires=['requests>=2.31'])\n"}),
             {"registry_resolver": resolver, "max_depth": 2}),
        ]

        tp = tn = fp = fn = 0
        for cid, desc, eco, expected, pdir, kwargs in cases:
            res = audit_package_supply_chain(pdir, eco, **kwargs)
            got = res["supply_chain_verdict"]
            ok = got == expected
            if expected == "MALICIOUS" and got == "MALICIOUS":
                tp += 1
            elif expected == "CLEAN" and got == "CLEAN":
                tn += 1
            elif expected == "CLEAN" and got == "MALICIOUS":
                fp += 1
            else:
                fn += 1
            print(f"[{'PASS' if ok else 'FAIL'}] {cid} | Exp={expected:<9} Got={got:<9} | {desc}")

        total = len(cases)
        passed = tp + tn
        print(f"EXT #1 v3 UPGRADE RESULT: {passed}/{total} ({passed/total*100:.2f}%) | TP={tp} TN={tn} FP={fp} FN={fn}")
        sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
