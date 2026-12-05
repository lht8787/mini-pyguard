import json
from datetime import datetime
from pathlib import Path

from .config import PROJECT_ROOT


LEARNED_CASES_PATH = PROJECT_ROOT / "knowledge" / "learned_cases.json"


def load_learned_cases() -> list[dict]:
    """Load all previously learned verified cases from knowledge/learned_cases.json."""
    if not LEARNED_CASES_PATH.exists():
        return []
    try:
        data = json.loads(LEARNED_CASES_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except json.JSONDecodeError:
        return []


def save_learned_cases(cases: list[dict]) -> None:
    LEARNED_CASES_PATH.parent.mkdir(parents=True, exist_ok=True)
    LEARNED_CASES_PATH.write_text(json.dumps(cases, indent=2), encoding="utf-8")


def ingest_report_into_knowledge(
    report_path: str | Path,
    override_label: str | None = None,
) -> dict:
    """
    Continual Learning Ingestion (Extension #5B):
    Extract verified behavioral cases from a package analysis JSON report
    and persist them into knowledge/learned_cases.json (deduplicated by case_id).
    """
    rpath = Path(report_path)
    if not rpath.exists():
        raise FileNotFoundError(f"Analysis report not found: {report_path}")

    report = json.loads(rpath.read_text(encoding="utf-8"))
    pkg_name = report.get("package_name", rpath.stem)
    ecosystem = report.get("ecosystem", "pypi")
    pkg_verdict = (override_label or report.get("package_verdict", "BENIGN")).strip().upper()
    if pkg_verdict not in ("BENIGN", "MALICIOUS"):
        raise ValueError(f"Invalid label '{pkg_verdict}'. Must be BENIGN or MALICIOUS.")

    existing = load_learned_cases()
    existing_by_id = {c["case_id"]: idx for idx, c in enumerate(existing)}

    added = []
    updated = []

    # 1. Extract file-level behavioral sequences
    for f_res in report.get("file_results", []):
        seq = f_res.get("sequence") or []
        if not seq:
            continue

        file_label = (override_label or f_res.get("verdict") or pkg_verdict).strip().upper()
        case_id = f"{pkg_name}::{f_res['file']}"

        # Build compact code/behavior summary for FAISS code-embedding index
        ops_summary = "\n".join(
            f"# line {t['line']}: {t['operation']} -> {t['triple']}"
            for t in f_res.get("triples", [])
        )
        reasoning = f_res.get("reasoning", "")
        code_summary = (
            f"# Learned Package: {pkg_name} ({ecosystem}) | File: {f_res['file']}\n"
            f"# Reasoning: {reasoning}\n"
            f"{ops_summary}"
        )

        entry = {
            "case_id": case_id,
            "package": pkg_name,
            "file": f"{pkg_name}/{f_res['file']}",
            "ecosystem": ecosystem,
            "label": file_label,
            "sequence": seq,
            "code_summary": code_summary,
            "learned_at": datetime.now().isoformat(timespec="seconds"),
        }

        if case_id in existing_by_id:
            existing[existing_by_id[case_id]] = entry
            updated.append(case_id)
        else:
            existing.append(entry)
            existing_by_id[case_id] = len(existing) - 1
            added.append(case_id)

    # 2. Extract cross-file stitched flows (if any)
    for idx, cf in enumerate(report.get("cross_file_analysis", []), start=1):
        seq = cf.get("stitched_sequence") or []
        if not seq:
            continue

        cf_label = (override_label or cf.get("verdict") or pkg_verdict).strip().upper()
        case_id = f"{pkg_name}::cross_file_{idx}"
        code_summary = (
            f"# Cross-file Flow ({pkg_name}): {' ; '.join(cf.get('call_chain', []))}\n"
            f"# Reasoning: {cf.get('reasoning', '')}\n"
            f"# Sequence: {' -> '.join(seq)}"
        )

        entry = {
            "case_id": case_id,
            "package": pkg_name,
            "file": f"{pkg_name}/[cross-file:{cf.get('entrypoint', 'entry')}]",
            "ecosystem": ecosystem,
            "label": cf_label,
            "sequence": seq,
            "code_summary": code_summary,
            "learned_at": datetime.now().isoformat(timespec="seconds"),
        }

        if case_id in existing_by_id:
            existing[existing_by_id[case_id]] = entry
            updated.append(case_id)
        else:
            existing.append(entry)
            existing_by_id[case_id] = len(existing) - 1
            added.append(case_id)

    save_learned_cases(existing)

    return {
        "package": pkg_name,
        "added": added,
        "updated": updated,
        "total_learned_cases": len(existing),
        "store_path": str(LEARNED_CASES_PATH),
    }