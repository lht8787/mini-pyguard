import argparse
import json
import subprocess
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.package_analyzer import analyze_package  # noqa: E402

RAW_BASE = "https://raw.githubusercontent.com/lxyeternal/PyGuard/v3.0.0/Dataset/PyPI/Experiment"

OBF_BENIGN_FILES = [
    "002e12f445670b7a82db22a4fb9eb4d545d0f520.tgz",
    "005454a11b0d055c2eb0edfdc2f9e547d183c59c.tgz",
    "00e0c6562b03aaffb53544c8886132ad6552a50b.tgz",
    "0103bc8555e95739b739aa66487b0e4e9dd2f0a0.tgz",
    "0110cb17e869216201b5b16ea03ac8306af33a7f.tgz",
    "012549a4ce5947c96fd5fbd62e2c833f3d5a5e7d.tgz",
    "0148a111d3c3104df7bd381a9a041543a97260bd.tgz",
    "01c10cc83fc297a3ce8cbda813a7481620968237.tgz",
    "01d448470e1d4b9a1d6f1b788079968dbbb57365.tgz",
    "02b37a6f965c2351abcd67284053108f22db63ed.tgz",
]

OBF_MALWARE_FILES = [
    # 10 gói đầu
    "008f15d3819d147bcd1e705879a2b53d9c13359f.tgz",
    "0111d9b71e4cbaada1c90b167fd270c9a723d521.tgz",
    "011bbb5c6814ca4f1a3752587d0c554ae64e30cf.tgz",
    "0126face981d1841447510ee59ee6f70f2c4b318.tgz",
    "019a0463bb0d4ef55fdd4462274a68cf57020b75.tgz",
    "01bca208d2af4981d44b939b48e203d56b8de7de.tgz",
    "01d48191d3a73f3aedce5edf48ae78856502a9f8.tgz",
    "01e390532dedbe2ad9c7d96aeea68d6add5a8f64.tgz",
    "024c54f5211331f748db339ca7c35fc6bf7a9138.tgz",
    "02677c86aed30819336f60a71c1e6d74c339f76a.tgz",
    # 10 gói bổ sung
    "03301cf643755f0d198e2c17ef0717189497389e.tgz",
    "0360504b45d3f3c1edb83331ddb51cd6794aa298.tgz",
    "03d6fc45973f4b21605b044d864c42f1c5fc8fcf.tgz",
    "04468dcf404fcc587d1f16444863b09003b7dcd8.tgz",
    "047f81d74411c0007b7d311490b7a481972f4f73.tgz",
    "04ffcda04bcaddf20cc80a015babda8321e54175.tgz",
    "051fb5bef676fb6b6e61fe5647cdff33a2357e93.tgz",
    "0545ec0db4ec21e9a33f25d70dc89819f6c1d62c.tgz",
    "057ff23e4ebb5a3ab6ef9e93f22523856797999b.tgz",
    "05a27b1240870a57f3a9aad0e7c667112996d433.tgz",
]

EVAL_BENIGN_PKGS = [
    "colorclass==2.2.2",
    "webencodings==0.5.1",
    "mnemonic==0.21",
    "paho-mqtt==2.1.0",
    "pytest-sugar==1.0.0",
    "addict==2.4.0",
    "a2wsgi==1.10.8",
    "pytz-deprecation-shim==0.1.0.post0",
    "click-default-group-wheel==1.2.3",
    "about-time==4.2.1",
]


def safe_extract_tgz(tgz_path: Path, dest_dir: Path) -> None:
    """Giải nén tĩnh an toàn (chống Path Traversal), tuyệt đối không thực thi mã."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tgz_path, "r:*") as tar:
        for member in tar.getmembers():
            member_path = (dest_dir / member.name).resolve()
            if not str(member_path).startswith(str(dest_dir.resolve())):
                continue
            tar.extract(member, dest_dir)


def download_obfuscation_group(group: str, files: list[str], base_dir: Path, limit: int) -> list[tuple[Path, str, str]]:
    items = []
    expected = "MALICIOUS" if group == "Malware" else "BENIGN"
    group_dir = base_dir / f"obfuscation_{group.lower()}"
    group_dir.mkdir(parents=True, exist_ok=True)

    for fname in files[:limit]:
        pkg_dir = group_dir / fname.replace(".tgz", "")
        tgz_path = group_dir / fname
        if not pkg_dir.exists():
            url = f"{RAW_BASE}/Obfuscation/{group}/{fname}"
            print(f"[DOWNLOAD] Obfuscation/{group}/{fname}")
            try:
                urllib.request.urlretrieve(url, tgz_path)
                safe_extract_tgz(tgz_path, pkg_dir)
                tgz_path.unlink(missing_ok=True)
            except Exception as exc:
                print(f"  [WARN] Lỗi tải/giải nén {fname}: {exc}")
                tgz_path.unlink(missing_ok=True)
                continue
        items.append((pkg_dir, expected, f"Obfuscation/{group}"))
    return items


def download_eval_benign(base_dir: Path, limit: int) -> list[tuple[Path, str, str]]:
    items = []
    group_dir = base_dir / "eval_benign"
    group_dir.mkdir(parents=True, exist_ok=True)

    for spec in EVAL_BENIGN_PKGS[:limit]:
        pkg_name = spec.split("==")[0]
        pkg_dir = group_dir / pkg_name
        if not pkg_dir.exists():
            print(f"[PIP DOWNLOAD] {spec}")
            dl_dir = group_dir / f"_tmp_{pkg_name}"
            dl_dir.mkdir(exist_ok=True)
            subprocess.run(
                [sys.executable, "-m", "pip", "download", "--no-deps", "--no-binary", ":all:", "-d", str(dl_dir), spec],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            archives = list(dl_dir.glob("*.tar.gz")) + list(dl_dir.glob("*.tgz"))
            if archives:
                safe_extract_tgz(archives[0], pkg_dir)
                archives[0].unlink(missing_ok=True)
            if dl_dir.exists():
                for f in dl_dir.glob("*"):
                    f.unlink(missing_ok=True)
                dl_dir.rmdir()
        if pkg_dir.exists():
            items.append((pkg_dir, "BENIGN", "Evaluation/Benign"))
    return items


def main():
    parser = argparse.ArgumentParser(description="Benchmark Mini-PYGUARD (40 balanced PyPI packages)")
    parser.add_argument("--benign-limit", type=int, default=10, help="Số gói mỗi nhóm Benign (mặc định: 10 x 2 = 20)")
    parser.add_argument("--malware-limit", type=int, default=20, help="Số gói Obfuscation Malware (mặc định: 20)")
    parser.add_argument("--delay", type=float, default=4.0, help="Giây nghỉ giữa mỗi gói")
    parser.add_argument("--resume", action="store_true", help="Tái sử dụng báo cáo JSON đã chạy trong output/")
    args = parser.parse_args()

    bench_dir = ROOT / "benchmark_packages"
    targets = []
    targets += download_obfuscation_group("Benign", OBF_BENIGN_FILES, bench_dir, args.benign_limit)
    targets += download_eval_benign(bench_dir, args.benign_limit)
    targets += download_obfuscation_group("Malware", OBF_MALWARE_FILES, bench_dir, args.malware_limit)

    tp = tn = fp = fn = errors = 0
    results = []

    for idx, (pkg_path, expected, category) in enumerate(targets, 1):
        cached_report = ROOT / "output" / f"{pkg_path.name}_analysis_result.json"
        if args.resume and cached_report.exists():
            report = json.loads(cached_report.read_text(encoding="utf-8"))
            predicted = report.get("package_verdict", "BENIGN").upper()
            ok = predicted == expected
            print(f"[{idx}/{len(targets)}] (CACHED | {category}) Expected={expected} | Predicted={predicted} | {pkg_path.name}")
            if expected == "MALICIOUS" and predicted == "MALICIOUS":
                tp += 1
            elif expected == "BENIGN" and predicted == "BENIGN":
                tn += 1
            elif expected == "BENIGN" and predicted == "MALICIOUS":
                fp += 1
            else:
                fn += 1
            results.append({
                "category": category,
                "package": pkg_path.name,
                "expected": expected,
                "predicted": predicted,
                "correct": ok,
            })
            continue

        print(f"\n[{idx}/{len(targets)}] ({category}) Expected={expected} | {pkg_path.name}")
        try:
            report = analyze_package(str(pkg_path), ecosystem="pypi", force_llm=False)
            predicted = report.get("package_verdict", "BENIGN").upper()
            ok = predicted == expected
            if expected == "MALICIOUS" and predicted == "MALICIOUS":
                tp += 1
            elif expected == "BENIGN" and predicted == "BENIGN":
                tn += 1
            elif expected == "BENIGN" and predicted == "MALICIOUS":
                fp += 1
            else:
                fn += 1
            results.append({
                "category": category,
                "package": pkg_path.name,
                "expected": expected,
                "predicted": predicted,
                "correct": ok,
            })
        except Exception as exc:
            errors += 1
            print(f"  [ERROR] {exc}")
            results.append({
                "category": category,
                "package": pkg_path.name,
                "expected": expected,
                "predicted": "ERROR",
                "error": str(exc),
            })
        if args.delay > 0 and idx < len(targets):
            time.sleep(args.delay)

    total = tp + tn + fp + fn
    acc = (tp + tn) / total * 100 if total else 0.0
    prec = tp / (tp + fp) * 100 if (tp + fp) else 0.0
    rec = tp / (tp + fn) * 100 if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0

    summary = {
        "total_evaluated": total,
        "errors": errors,
        "TP": tp, "TN": tn, "FP": fp, "FN": fn,
        "accuracy": round(acc, 2),
        "precision": round(prec, 2),
        "recall": round(rec, 2),
        "f1_score": round(f1, 2),
        "details": results,
    }
    out_file = ROOT / "output" / "benchmark_summary.json"
    out_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print("\n" + "=" * 78)
    print(f"BENCHMARK SUMMARY ({total} packages | {errors} errors)")
    print(f"TP={tp}  TN={tn}  FP={fp}  FN={fn}")
    print(f"Accuracy={acc:.2f}% | Precision={prec:.2f}% | Recall={rec:.2f}% | F1={f1:.2f}%")
    print(f"Saved detailed report to: {out_file}")
    print("=" * 78)


if __name__ == "__main__":
    main()