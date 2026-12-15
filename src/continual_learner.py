"""
Extension #5B (v3): Hybrid Incremental Retrieval (BM25 + Semantic Cosine + RRF) & Quarantined Self-Learning.
Nâng cấp vượt giới hạn v2:
1. Truy xuất lai tăng dần (BM25 trên chữ ký API/chuỗi hành vi + Vector Cosine + Reciprocal Rank Fusion RRF).
2. Contradiction Gate (Cổng mâu thuẫn nhãn): phát hiện ca BENIGN có chuỗi hành vi trùng khớp cụm MALICIOUS ->
   tự động đưa vào vùng cách ly `quarantined_cases.json` chờ chuyên gia duyệt (`approve_quarantined_case`).
3. Golden Benchmark Gate & Auto-Rollback: kiểm thử hồi quy tự động trên tập Golden trước khi chốt; sụt F1 -> rollback.
"""
from __future__ import annotations

import copy
import json
import math
import re
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from .config import PROJECT_ROOT


LEARNED_CASES_PATH = PROJECT_ROOT / "knowledge" / "learned_cases.json"
QUARANTINE_CASES_PATH = PROJECT_ROOT / "knowledge" / "quarantined_cases.json"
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


def _tokenize_sig(text: str) -> list[str]:
    return re.findall(r"[a-zA-Z0-9_.:/-]+", (text or "").lower())


def _sequence_jaccard(seq_a: list[str], seq_b: list[str]) -> float:
    sa, sb = set(seq_a), set(seq_b)
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


def _cosine_vec(v1: list[float], v2: list[float]) -> float:
    if not v1 or not v2 or len(v1) != len(v2):
        return 0.0
    dot = sum(a * b for a, b in zip(v1, v2))
    n1 = math.sqrt(sum(a * a for a in v1))
    n2 = math.sqrt(sum(b * b for b in v2))
    return dot / (n1 * n2) if n1 > 0 and n2 > 0 else 0.0


def hybrid_search_learned_cases(
    query_sequence: list[str],
    query_vector: list[float] | None = None,
    cases: list[dict] | None = None,
    store_path: Path | None = None,
    top_k: int = 5,
    rrf_k: int = 60,
) -> list[dict[str, Any]]:
    """
    Hybrid Incremental Retrieval combining BM25 over API action signatures +
    Vector Cosine Similarity via Reciprocal Rank Fusion (RRF).
    """
    corpus = cases if cases is not None else load_learned_cases(store_path)
    if not corpus:
        return []

    q_sig = " ".join(query_sequence)
    q_toks = _tokenize_sig(q_sig)
    docs = [(idx, _tokenize_sig(" ".join(c.get("sequence") or []) + " " + str(c.get("code_summary") or ""))) for idx, c in enumerate(corpus)]

    avgdl = (sum(len(t) for _, t in docs) / len(docs)) or 1.0
    df: Counter[str] = Counter()
    for _, toks in docs:
        for t in set(toks):
            df[t] += 1

    N = len(docs)
    k1, b = 1.5, 0.75
    bm25_scores: dict[int, float] = {}
    for idx, toks in docs:
        tf = Counter(toks)
        dl = len(toks) or 1
        sc = 0.0
        for qt in q_toks:
            if tf[qt] == 0:
                continue
            idf = math.log(1.0 + (N - df[qt] + 0.5) / (df[qt] + 0.5))
            sc += idf * (tf[qt] * (k1 + 1.0)) / (tf[qt] + k1 * (1.0 - b + b * dl / avgdl))
        bm25_scores[idx] = sc

    bm25_ranked = sorted([(i, s) for i, s in bm25_scores.items() if s > 0.0], key=lambda x: x[1], reverse=True)
    bm25_rank = {i: r + 1 for r, (i, _) in enumerate(bm25_ranked)}

    vec_scores: dict[int, float] = {}
    for idx, c in enumerate(corpus):
        cvec = c.get("vector")
        if query_vector and isinstance(cvec, list):
            vec_scores[idx] = _cosine_vec(query_vector, cvec)
        else:
            vec_scores[idx] = _sequence_jaccard(query_sequence, c.get("sequence") or [])

    vec_ranked = sorted(vec_scores.items(), key=lambda x: x[1], reverse=True)
    vec_rank = {i: r + 1 for r, (i, _) in enumerate(vec_ranked)}

    fused: list[dict[str, Any]] = []
    for idx, c in enumerate(corpus):
        b_term = (1.0 / (rrf_k + bm25_rank[idx])) if idx in bm25_rank else 0.0
        v_term = 1.0 / (rrf_k + vec_rank[idx])
        rrf = v_term + b_term
        fused.append({
            "case_id": c.get("case_id"),
            "label": c.get("label"),
            "sequence": c.get("sequence", []),
            "rrf_score": round(rrf, 6),
            "bm25_score": round(bm25_scores.get(idx, 0.0), 4),
            "sim_score": round(vec_scores.get(idx, 0.0), 4),
        })

    fused.sort(key=lambda x: (x["rrf_score"], x["bm25_score"], x["sim_score"]), reverse=True)
    return fused[:top_k]


def _default_quarantine_path(store_path: Path) -> Path:
    if store_path == LEARNED_CASES_PATH:
        return QUARANTINE_CASES_PATH
    return store_path.with_name(f"{store_path.stem}_quarantine.json")


def approve_quarantined_case(
    case_id: str,
    store_path: Path | None = None,
    quarantine_path: Path | None = None,
) -> dict[str, Any]:
    """Analyst approval workflow (`--approve`) to promote a quarantined case into learned_cases.json."""
    target_store = store_path or LEARNED_CASES_PATH
    q_store = quarantine_path or _default_quarantine_path(target_store)
    quarantined = load_learned_cases(q_store)
    remaining = []
    approved_entry = None

    for item in quarantined:
        if isinstance(item, dict) and item.get("case_id") == case_id:
            approved_entry = dict(item)
            approved_entry.pop("quarantine_reason", None)
            approved_entry["approved_at"] = datetime.now().isoformat(timespec="seconds")
        else:
            remaining.append(item)

    if approved_entry is None:
        return {"status": "NOT_FOUND", "case_id": case_id}

    save_learned_cases(remaining, q_store)
    committed = load_learned_cases(target_store)
    committed = [c for c in committed if c.get("case_id") != case_id]
    committed.append(approved_entry)
    save_learned_cases(committed, target_store)
    return {
        "status": "APPROVED_AND_COMMITTED",
        "case_id": case_id,
        "total_learned_cases": len(committed),
    }


def ingest_report_into_knowledge(
    report_path: str | Path,
    override_label: str | None = None,
    min_confidence: float = DEFAULT_MIN_CONFIDENCE,
    allow_injected_benign: bool = False,
    store_path: Path | None = None,
    quarantine_contradictions: bool = True,
    golden_evaluator: Callable[[list[dict]], float] | None = None,
    min_golden_f1: float = 0.85,
) -> dict:
    """
    Continual Learning Ingestion (Extension #5B v3) with 4 Poisoning & Drift Guards:
    1. Schema & JSON integrity validation.
    2. Prompt-Injection Poison Guard: blocks auto-ingesting BENIGN verdicts from prompt-injected packages.
    3. Confidence Gate: rejects uncertain predictions (< min_confidence) unless overridden.
    4. Contradiction Gate: routes BENIGN candidates whose behavioral sequence closely matches existing
       MALICIOUS cases (>= 0.80 Jaccard) into quarantine pending human `--approve`.
    5. Golden Benchmark Regression Gate: evaluates `golden_evaluator` post-ingestion and auto-rolls back
       if F1 drops below `min_golden_f1`.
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
    q_store = _default_quarantine_path(target_store)
    existing = load_learned_cases(target_store)
    snapshot = copy.deepcopy(existing)
    existing_by_id = {
        c["case_id"]: idx
        for idx, c in enumerate(existing)
        if isinstance(c, dict) and "case_id" in c
    }

    added: list[str] = []
    updated: list[str] = []
    skipped: list[dict] = []
    rejected: list[dict] = []
    quarantined: list[dict] = []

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

        # Guard 2: Minimum confidence gate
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

        # Guard 3: Contradiction Gate (BENIGN candidate overlapping known MALICIOUS cluster)
        if quarantine_contradictions and not override_label and label == "BENIGN":
            contradicting = [
                c["case_id"]
                for c in existing
                if isinstance(c, dict)
                and c.get("label") == "MALICIOUS"
                and _sequence_jaccard(clean_seq, c.get("sequence") or []) >= 0.80
            ]
            if contradicting:
                q_entry = {**entry, "quarantine_reason": f"contradicts_malicious_cases:{contradicting[:3]}"}
                q_list = [q for q in load_learned_cases(q_store) if q.get("case_id") != case_id]
                q_list.append(q_entry)
                save_learned_cases(q_list, q_store)
                quarantined.append({"case_id": case_id, "reason": q_entry["quarantine_reason"]})
                return

        # Guard 4: Idempotent deduplication vs. genuine verdict/sequence update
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

    # 2. Extract cross-file stitched flows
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

    rolled_back = False
    golden_f1 = None
    if added or updated:
        if golden_evaluator is not None:
            golden_f1 = float(golden_evaluator(existing))
            if golden_f1 < min_golden_f1:
                existing = snapshot
                rolled_back = True
                rejected.extend({"case_id": cid, "reason": f"golden_regression_rollback:{golden_f1:.4f}"} for cid in added + updated)
                added.clear()
                updated.clear()
        if not rolled_back:
            save_learned_cases(existing, target_store)

    return {
        "package": pkg_name,
        "added": added,
        "updated": updated,
        "skipped": skipped,
        "rejected": rejected,
        "quarantined": quarantined,
        "rolled_back": rolled_back,
        "golden_f1": golden_f1,
        "total_learned_cases": len(existing),
        "store_path": str(target_store),
    }
