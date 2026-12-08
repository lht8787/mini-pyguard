import json
from datetime import datetime
from pathlib import Path

from .config import PROJECT_ROOT


LEARNED_CASES_PATH = PROJECT_ROOT / "knowledge" / "learned_cases.json"
DEFAULT_MIN_CONFIDENCE = 0.75


def load_learned_cases(store_path: Path | None = None) -> list[dict]:
    """Load all previously learned verified cases from knowledge/learned_cases.json."""
    target = store_path or LEARNED_CASES_PATH
    if not target.exists():
        return []
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def save_learned_cases(cases: list[dict], store_path: Path | None = None) -> None:
    """Atomically persist learned cases so crashes never corrupt the knowledge store."""
    target = store_path or LEARNED_CASES_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_suffix(target.suffix + ".tmp")
    tmp_path.write_text(json.dumps(cases, indent=2), encoding="utf-8")
    tmp_path.replace(target)


def ingest_report_into_knowledge(
    report_path: str | Path,
    override_label: str | None = None,
    min_confidence: float = DEFAULT_MIN_CONFIDENCE,
    allow_injected_benign: bool = False,
    store_path: Path | None = None,
) -> dict:
    """
    Continual Learning Ingestion (Extension #5B) with KB Poisoning Guards:
    1. Schema & JSON integrity validation before modifying knowledge/learned_cases.json.
    2. Prompt-Injection Poison Guard: blocks auto-ingesting BENIGN verdicts from
       prompt-injected packages unless manually verified via override_label.
    3. Confidence Gate: rejects uncertain predictions (< min_confidence) unless overridden.
    4. Idempotent Deduplication: skips unchanged cases and only updates genuine label/sequence changes.
    """
    rpath = Path(report_path)
    if not rpath.exists():
        raise FileNotFoundError(f"Analysis report not found: {report_path}")

    try:
        report = json.loads(rpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Corrupt or unreadable JSON report '{report_path}': {exc}") from exc

    if not isinstance(report, dict):
        raise ValueError("Analysis report root must be a JSON object.")

    if "file_results" not in report and "cross_file_analysis" not in report:
        raise ValueError(
            "Invalid analysis report schema: missing 'file_results' and 'cross_file_analysis'."
        )

    pkg_name = str(report.get("package_name") or rpath.stem).strip()
    ecosystem = str(report.get("ecosystem") or "pypi").strip().lower()
    pkg_verdict = str(override_label or report.get("package_verdict") or "BENIGN").strip().upper()
    if pkg_verdict not in ("BENIGN", "MALICIOUS"):
        raise ValueError(f"Invalid label '{pkg_verdict}'. Must be BENIGN or MALICIOUS.")

    inj_audit = report.get("prompt_injection_audit") or {}
    injection_detected = bool(
        isinstance(inj_audit, dict)
        and (inj_audit.get("detected") or (inj_audit.get("total_attempts", 0) or 0) > 0)
    )

    target_store = store_path or LEARNED_CASES_PATH
    existing = load_learned_cases(target_store)
    existing_by_id = {
        c["case_id"]: idx
        for idx, c in enumerate(existing)
        if isinstance(c, dict) and "case_id" in c
    }

    added: list[str] = []
    updated: list[str] = []
    skipped: list[dict] = []
    rejected: list[dict] = []

    def _process_candidate(
        case_id: str,
        display_file: str,
        seq: list,
        raw_label: str,
        confidence_val,
        code_summary: str,
    ) -> None:
        clean_seq = [str(a).strip() for a in (seq or []) if str(a).strip()]
        if not clean_seq:
            skipped.append({"case_id": case_id, "reason": "empty_action_sequence"})
            return

        label = str(raw_label).strip().upper()
        if label not in ("BENIGN", "MALICIOUS"):
            rejected.append({"case_id": case_id, "reason": f"invalid_label:{label}"})
            return

        # Guard 1: Prompt-Injection Indirect KB Poisoning protection
        if injection_detected and label == "BENIGN" and not override_label and not allow_injected_benign:
            rejected.append({
                "case_id": case_id,
                "reason": "prompt_injection_poison_guard",
            })
            return

        # Guard 2: Minimum confidence gate (bypassed when analyst explicitly sets override_label)
        conf_score = 1.0
        if confidence_val is not None:
            try:
                conf_score = float(confidence_val)
            except (TypeError, ValueError):
                conf_score = 0.0
        if not override_label and conf_score < min_confidence:
            rejected.append({
                "case_id": case_id,
                "reason": f"low_confidence:{conf_score:.2f}<{min_confidence:.2f}",
            })
            return

        entry = {
            "case_id": case_id,
            "package": pkg_name,
            "file": display_file,
            "ecosystem": ecosystem,
            "label": label,
            "confidence": round(conf_score, 4),
            "sequence": clean_seq,
            "code_summary": code_summary,
            "learned_at": datetime.now().isoformat(timespec="seconds"),
        }

        # Guard 3: Idempotent deduplication vs. genuine verdict/sequence update
        if case_id in existing_by_id:
            old_entry = existing[existing_by_id[case_id]]
            if (
                old_entry.get("label") == label
                and old_entry.get("sequence") == clean_seq
            ):
                skipped.append({"case_id": case_id, "reason": "duplicate_unchanged"})
                return
            existing[existing_by_id[case_id]] = entry
            updated.append(case_id)
        else:
            existing.append(entry)
            existing_by_id[case_id] = len(existing) - 1
            added.append(case_id)

    # 1. Extract file-level behavioral sequences
    for f_res in report.get("file_results") or []:
        if not isinstance(f_res, dict) or "file" not in f_res:
            continue
        case_id = f"{pkg_name}::{f_res['file']}"
        seq = f_res.get("sequence") or f_res.get("actions") or []
        file_label = override_label or f_res.get("verdict") or pkg_verdict

        ops_summary = "\n".join(
            f"# line {t.get('line', 0)}: {t.get('operation', '')} -> {t.get('triple', [])}"
            for t in (f_res.get("triples") or [])
            if isinstance(t, dict)
        )
        reasoning = f_res.get("reasoning", "")
        code_summary = (
            f"# Learned Package: {pkg_name} ({ecosystem}) | File: {f_res['file']}\n"
            f"# Reasoning: {reasoning}\n"
            f"{ops_summary}"
        )

        _process_candidate(
            case_id=case_id,
            display_file=f"{pkg_name}/{f_res['file']}",
            seq=seq,
            raw_label=file_label,
            confidence_val=f_res.get("confidence"),
            code_summary=code_summary,
        )

    # 2. Extract cross-file stitched flows (if any)
    for idx, cf in enumerate(report.get("cross_file_analysis") or [], start=1):
        if not isinstance(cf, dict):
            continue
        case_id = f"{pkg_name}::cross_file_{idx}"
        seq = cf.get("stitched_sequence") or []
        cf_label = override_label or cf.get("verdict") or pkg_verdict

        code_summary = (
            f"# Cross-file Flow ({pkg_name}): {' ; '.join(cf.get('call_chain', []))}\n"
            f"# Reasoning: {cf.get('reasoning', '')}\n"
            f"# Sequence: {' -> '.join(seq)}"
        )

        _process_candidate(
            case_id=case_id,
            display_file=f"{pkg_name}/[cross-file:{cf.get('entrypoint', 'entry')}]",
            seq=seq,
            raw_label=cf_label,
            confidence_val=cf.get("confidence"),
            code_summary=code_summary,
        )

    if added or updated:
        save_learned_cases(existing, target_store)

    return {
        "package": pkg_name,
        "added": added,
        "updated": updated,
        "skipped": skipped,
        "rejected": rejected,
        "total_learned_cases": len(existing),
        "store_path": str(target_store),
    }