#!/usr/bin/env python3
"""Chuẩn bị 11 mẫu mới từ dataset của bài báo gốc & chạy benchmark nâng lên 50 mẫu."""
import json, os, re, shutil, subprocess, sys, tarfile, time, zipfile
from pathlib import Path
import requests

ROOT = Path(__file__).resolve().parent.parent
OBF_BASE = ROOT / "_paper_obf/Dataset/PyPI/Experiment/Obfuscation"
DEST = ROOT / "real_packages/benchmark_extra_11"
DEST_MAL = DEST / "malicious"
DEST_BEN = DEST / "benign"
DEST_MAL.mkdir(parents=True, exist_ok=True)
DEST_BEN.mkdir(parents=True, exist_ok=True)

MALWARE_PICKS = [
    ("019a0463bb0d4ef55fdd4462274a68cf57020b75.tgz", "reverse_shell_rce", "Reverse Shell / RCE"),
    ("0678fc4274afe271e03abb55de20db2a8a641eb6.tgz", "webhook_stealer",   "Discord/Telegram Webhook Stealer"),
    ("08031aeeadd477893072e7adf51d9794fbebae12.tgz", "stage2_dropper",    "Stage-2 Dropper"),
    ("07cc7f3b1f469975f4ce0b625591f7afd8ab1ffe.tgz", "base64_xor_exec",   "Base64/XOR + exec"),
    ("13c250e41e089e8e1552d546e00af33effb41a52.tgz", "marshal_zlib_exec", "Typosquatting + marshal/zlib exec (jeIlyfish)"),
]

PYPI_BENIGN_CANDIDATES = [
    ("http-scanner", "0.1.5", "PyPI Latest/Benign (HTTP Scanner)"),
    ("rpi-metrics-server", "1.0.0", "PyPI Latest/Benign (System Metrics HTTP)"),
    ("neatfile", "3.0.0", "PyPI Latest/Benign (File Utility)"),
    ("sqlcompose", "0.0.0", "PyPI Latest/Benign (SQL Utility)"),
]

NPM_BENIGN_CANDIDATES = [
    ("apify-google-auth", "0.6.0", "NPM Benign (Google OAuth API)"),
    ("dmx-websocket", "2.0.1", "NPM Benign (WebSocket)"),
    ("js-compress", "1.0.1", "NPM Benign (JS Compress)"),
    ("imagemin-pngquant", "10.0.0", "NPM Benign (Build/Image Wrapper)"),
]


def safe_extract_tar(archive_path: Path, target_dir: Path) -> Path:
    if target_dir.exists():
        shutil.rmtree(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "r:*") as tf:
        for m in tf.getmembers():
            if not (m.isfile() or m.isdir()):
                continue
            out = (target_dir / m.name).resolve()
            if not str(out).startswith(str(target_dir.resolve())):
                continue
            tf.extract(m, target_dir)
    # Nếu bên trong chỉ có 1 thư mục con duy nhất thì trỏ thẳng vào nó
    subs = [p for p in target_dir.iterdir() if p.is_dir()]
    if len(subs) == 1 and not any(p.is_file() for p in target_dir.iterdir()):
        return subs[0]
    return target_dir


def pick_2_obf_benign() -> list[tuple[Path, str]]:
    picked = []
    for tgz in sorted((OBF_BASE / "Benign").glob("*.tgz")):
        try:
            with tarfile.open(tgz, "r:gz") as tf:
                py_files = [m for m in tf.getmembers() if m.isfile() and m.name.endswith(".py")]
                total_py = sum(m.size for m in py_files)
                if 1 <= len(py_files) <= 12 and 400 <= total_py <= 40_000:
                    pkg_name = tgz.stem[:12]
                    for m in tf.getmembers():
                        if m.isfile() and m.name.endswith("PKG-INFO"):
                            txt = tf.extractfile(m).read().decode("utf-8", errors="ignore")
                            nm = re.search(r"^Name:\s*(.+)$", txt, re.M)
                            if nm:
                                pkg_name = re.sub(r"[^a-zA-Z0-9_.-]+", "_", nm.group(1).strip())
                    picked.append((tgz, pkg_name))
                    if len(picked) == 2:
                        break
        except Exception:
            continue
    return picked


def fetch_pypi_benign(name: str, ver: str, out_base: Path) -> Path | None:
    tmp = out_base / f"_dl_{name}"
    if tmp.exists():
        shutil.rmtree(tmp)
    tmp.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, "-m", "pip", "download", "--no-deps", "--no-binary=:all:", f"{name}=={ver}", "-d", str(tmp)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        shutil.rmtree(tmp, ignore_errors=True)
        return None
    archives = list(tmp.glob("*.tar.gz")) + list(tmp.glob("*.tgz")) + list(tmp.glob("*.zip"))
    if not archives:
        shutil.rmtree(tmp, ignore_errors=True)
        return None
    arch = archives[0]
    dst = out_base / f"pypi_latest_{name}-{ver}"
    if arch.suffix == ".zip":
        if dst.exists():
            shutil.rmtree(dst)
        dst.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(arch) as zf:
            zf.extractall(dst)
        subs = [p for p in dst.iterdir() if p.is_dir()]
        res = subs[0] if len(subs) == 1 else dst
    else:
        res = safe_extract_tar(arch, dst)
    shutil.rmtree(tmp, ignore_errors=True)
    return res


def fetch_npm_benign(name: str, ver: str, out_base: Path) -> Path | None:
    try:
        meta = requests.get(f"https://registry.npmjs.org/{name}/{ver}", timeout=20)
        if meta.status_code != 200:
            return None
        tb_url = meta.json().get("dist", {}).get("tarball")
        if not tb_url:
            return None
        resp = requests.get(tb_url, timeout=30)
        if resp.status_code != 200:
            return None
        tmp_tgz = out_base / f"_tmp_{name}.tgz"
        tmp_tgz.write_bytes(resp.content)
        dst = out_base / f"npm_benign_{name}-{ver}"
        res = safe_extract_tar(tmp_tgz, dst)
        tmp_tgz.unlink(missing_ok=True)
        return res
    except Exception:
        return None


def main():
    samples = []

    print("=== 1. CHUẨN BỊ 5 MẪU MALICIOUS TỪ OBFUSCATION/MALWARE ===")
    for fname, tag, desc in MALWARE_PICKS:
        src = OBF_BASE / "Malware" / fname
        if not src.is_file():
            print(f"[WARN] Thiếu {src}")
            continue
        dst = safe_extract_tar(src, DEST_MAL / f"obf_mal_{tag}_{fname[:8]}")
        samples.append({"name": dst.name, "path": str(dst), "label": "MALICIOUS", "ecosystem": "pypi", "category": desc})
        print(f"  [+] {dst.name} ({desc})")

    print("\n=== 2. CHUẨN BỊ 2 MẪU BENIGN TỪ OBFUSCATION/BENIGN ===")
    for tgz, pname in pick_2_obf_benign():
        dst = safe_extract_tar(tgz, DEST_BEN / f"obf_ben_{pname}_{tgz.stem[:6]}")
        samples.append({"name": dst.name, "path": str(dst), "label": "BENIGN", "ecosystem": "pypi", "category": "PyPI Obfuscation/Benign"})
        print(f"  [+] {dst.name}")

    print("\n=== 3. TẢI TĨNH 2 MẪU BENIGN TỪ PYPI LATEST/BENIGN ===")
    got_pypi = 0
    for name, ver, desc in PYPI_BENIGN_CANDIDATES:
        if got_pypi == 2:
            break
        res = fetch_pypi_benign(name, ver, DEST_BEN)
        if res:
            samples.append({"name": f"{name}-{ver}", "path": str(res), "label": "BENIGN", "ecosystem": "pypi", "category": desc})
            print(f"  [+] {name}=={ver} -> {res.name}")
            got_pypi += 1

    print("\n=== 4. TẢI TĨNH 2 MẪU BENIGN TỪ NPM/BENIGN ===")
    got_npm = 0
    for name, ver, desc in NPM_BENIGN_CANDIDATES:
        if got_npm == 2:
            break
        res = fetch_npm_benign(name, ver, DEST_BEN)
        if res:
            samples.append({"name": f"{name}-{ver}", "path": str(res), "label": "BENIGN", "ecosystem": "npm", "category": desc})
            print(f"  [+] {name}@{ver} -> {res.name}")
            got_npm += 1

    manifest_path = DEST / "manifest_11.json"
    manifest_path.write_text(json.dumps(samples, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n[+] Đã chuẩn bị xong {len(samples)}/11 mẫu -> {manifest_path}")

    print("\n=== 5. CHẠY QUÉT MINI-PYGUARD v3 TRÊN 11 MẪU MỚI ===")
    results = []
    tp = tn = fp = fn = err = 0
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"

    for idx, s in enumerate(samples, 1):
        t0 = time.time()
        print(f"\n[{idx:02d}/{len(samples)}] Quét {s['name']} ({s['ecosystem'].upper()} | Expected: {s['label']})...")
        proc = subprocess.run(
            [sys.executable, "-u", "-m", "src.main", "--package", s["path"], "--ecosystem", s["ecosystem"]],
            capture_output=True, text=True, timeout=180, env=env,
        )
        dt = round(time.time() - t0, 1)
        out_txt = (proc.stdout or "") + "\n" + (proc.stderr or "")
        m = re.search(r"FINAL PACKAGE VERDICT\s*:\s*(\w+)", out_txt)
        verdict = m.group(1).upper() if m else "ERROR"
        ok = verdict == s["label"]
        if verdict == "ERROR":
            err += 1
        elif s["label"] == "MALICIOUS" and verdict == "MALICIOUS":
            tp += 1
        elif s["label"] == "BENIGN" and verdict == "BENIGN":
            tn += 1
        elif s["label"] == "BENIGN" and verdict == "MALICIOUS":
            fp += 1
        else:
            fn += 1
        status = "PASS" if ok else "FAIL"
        print(f"    -> [{status}] Predicted={verdict} | Expected={s['label']} | Time={dt}s")
        results.append({**s, "predicted": verdict, "correct": ok, "seconds": dt})

    # Cộng gộp với 39 mẫu trước đó (TP=20, TN=19, FP=0, FN=0)
    tot_tp, tot_tn, tot_fp, tot_fn = 20 + tp, 19 + tn, 0 + fp, 0 + fn
    tot = tot_tp + tot_tn + tot_fp + tot_fn
    acc = (tot_tp + tot_tn) / tot * 100 if tot else 0.0
    prec = tot_tp / (tot_tp + tot_fp) * 100 if (tot_tp + tot_fp) else 0.0
    rec = tot_tp / (tot_tp + tot_fn) * 100 if (tot_tp + tot_fn) else 0.0

    summary = {
        "extra_11": {"TP": tp, "TN": tn, "FP": fp, "FN": fn, "ERROR": err, "results": results},
        "combined_50": {
            "total": tot, "TP": tot_tp, "TN": tot_tn, "FP": tot_fp, "FN": tot_fn,
            "accuracy": round(acc, 2), "precision": round(prec, 2), "recall": round(rec, 2),
        },
    }
    out_json = ROOT / "output/benchmark_50_summary.json"
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    print("\n" + "=" * 80)
    print(f"KẾT QUẢ 11 MẪU MỚI : TP={tp}, TN={tn}, FP={fp}, FN={fn}, ERROR={err}")
    print(f"TỔNG HỢP 50 MẪU    : TP={tot_tp}, TN={tot_tn}, FP={tot_fp}, FN={tot_fn} | Acc={acc:.2f}% | Prec={prec:.2f}% | Rec={rec:.2f}%")
    print(f"Đã lưu báo cáo tại : {out_json}")
    print("=" * 80)


if __name__ == "__main__":
    main()
