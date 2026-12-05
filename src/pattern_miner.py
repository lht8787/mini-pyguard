import json
from collections import defaultdict
from pathlib import Path

from .config import PROJECT_ROOT
from .continual_learner import load_learned_cases
from .extractor import extract_candidates
from .llm_mapper import GeminiBehaviorMapper
from .pattern_matcher import is_subsequence


def _prefixspan_rec(prefix, projected_db, min_support, max_len, results):
    if len(prefix) >= max_len:
        return

    item_counts = defaultdict(int)
    for seq, pos in projected_db:
        seen = set()
        for idx in range(pos, len(seq)):
            item = seq[idx]
            if item not in seen:
                seen.add(item)
                item_counts[item] += 1

    for item, count in item_counts.items():
        if count >= min_support:
            new_prefix = prefix + (item,)
            results.append((list(new_prefix), count))

            new_proj = []
            for seq, pos in projected_db:
                for idx in range(pos, len(seq)):
                    if seq[idx] == item:
                        new_proj.append((seq, idx + 1))
                        break
            _prefixspan_rec(new_prefix, new_proj, min_support, max_len, results)


def run_prefixspan(sequences: list[list[str]], min_support: int, max_len: int = 5) -> list[list[str]]:
    """Pure-Python PrefixSpan sequential pattern mining."""
    projected = [(seq, 0) for seq in sequences if seq]
    raw_results = []
    _prefixspan_rec((), projected, min_support, max_len, raw_results)
    unique_patterns = []
    seen = set()
    for pat, _ in raw_results:
        key = tuple(pat)
        if key not in seen:
            seen.add(key)
            unique_patterns.append(pat)
    return unique_patterns


def covered_indices(pattern: list[str], indexed_seqs: dict[int, list[str]]) -> set[int]:
    return {idx for idx, seq in indexed_seqs.items() if is_subsequence(pattern, seq)}


def hierarchical_pattern_mining(
    benign_seqs: list[list[str]],
    malicious_seqs: list[list[str]],
    support_levels: list[int] | None = None,
    tau: float = 0.75,
) -> dict:
    """
    Implements Algorithm 1 (Hierarchical Sequence Pattern Mining) from PYGUARD Section 3.4:
      Phase 1: Deterministic Patterns (malicious_only / benign_only)
      Phase 2: Justifiable Patterns (MaxCoverageRatio >= tau)
      Phase 3: Greedy Set Cover Pattern Merge
    """
    if support_levels is None:
        support_levels = [5, 3, 2, 1]

    all_benign = {i: seq for i, seq in enumerate(benign_seqs)}
    offset = len(benign_seqs)
    all_malicious = {offset + i: seq for i, seq in enumerate(malicious_seqs)}
    all_seqs = {**all_benign, **all_malicious}

    rem_b = dict(all_benign)
    rem_m = dict(all_malicious)

    p_det = []
    seen_det = set()

    # ---------------- Phase 1: Deterministic Pattern Mining ----------------
    for s in support_levels:
        combined = list(rem_b.values()) + list(rem_m.values())
        if len(combined) < s:
            continue
        candidates = run_prefixspan(combined, min_support=s)

        newly_covered_b = set()
        newly_covered_m = set()

        for pat in candidates:
            key = tuple(pat)
            if key in seen_det:
                continue
            cov_b = covered_indices(pat, rem_b)
            cov_m = covered_indices(pat, rem_m)

            if cov_b and not cov_m:
                seen_det.add(key)
                p_det.append({
                    "sequence": pat,
                    "pattern_type": "deterministic",
                    "classification": "benign_only",
                    "support_level": s,
                })
                newly_covered_b |= cov_b
            elif cov_m and not cov_b:
                seen_det.add(key)
                p_det.append({
                    "sequence": pat,
                    "pattern_type": "deterministic",
                    "classification": "malicious_only",
                    "support_level": s,
                })
                newly_covered_m |= cov_m

        for idx in newly_covered_b:
            rem_b.pop(idx, None)
        for idx in newly_covered_m:
            rem_m.pop(idx, None)

    # ---------------- Phase 2: Justifiable Pattern Mining ----------------
    p_just = []
    seen_just = set()

    for s in support_levels:
        combined = list(rem_b.values()) + list(rem_m.values())
        if len(combined) < s:
            continue
        candidates = run_prefixspan(combined, min_support=s)

        for pat in candidates:
            key = tuple(pat)
            if key in seen_det or key in seen_just:
                continue
            cov_b = covered_indices(pat, rem_b)
            cov_m = covered_indices(pat, rem_m)
            total = len(cov_b) + len(cov_m)
            if total == 0:
                continue

            ratio = max(len(cov_b), len(cov_m)) / total
            if ratio >= tau:
                seen_just.add(key)
                dominant = "malicious_dominant" if len(cov_m) >= len(cov_b) else "benign_dominant"
                p_just.append({
                    "sequence": pat,
                    "pattern_type": "justifiable",
                    "classification": dominant,
                    "bias_ratio": round(ratio, 3),
                    "support_level": s,
                })

    # ---------------- Phase 3: Greedy Set Cover Merge ----------------
    pool = p_det + p_just
    covered = set()
    all_indices = set(all_seqs.keys())
    p_opt = []

    while covered != all_indices and pool:
        best_pat = None
        best_gain = set()

        for pat in pool:
            cov = covered_indices(pat["sequence"], all_seqs)
            gain = cov - covered
            if len(gain) > len(best_gain):
                best_gain = gain
                best_pat = pat

        if not best_pat or not best_gain:
            break

        p_opt.append(best_pat)
        covered |= best_gain
        pool.remove(best_pat)

    coverage_pct = (len(covered) / len(all_indices) * 100.0) if all_indices else 0.0
    return {
        "total_benign_sequences": len(benign_seqs),
        "total_malicious_sequences": len(malicious_seqs),
        "raw_deterministic_count": len(p_det),
        "raw_justifiable_count": len(p_just),
        "optimized_pattern_count": len(p_opt),
        "coverage_percent": round(coverage_pct, 2),
        "optimized_patterns": p_opt,
    }


def mine_from_samples_dir(
    samples_dir: str | Path = "samples",
    output_path: str | Path | None = None,
    include_learned: bool = True,
) -> dict:
    """Extract sequences from samples/ (+ learned_cases.json) and run Algorithm 1."""
    mapper = GeminiBehaviorMapper(force_llm=False)
    benign_seqs = []
    malicious_seqs = []

    for py_file in sorted(Path(samples_dir).glob("*.py")):
        code = py_file.read_text(encoding="utf-8")
        cands = extract_candidates(code)
        seq = [mapper.map_candidate(c, full_source=code)["action"] for c in cands]
        if not seq:
            continue

        is_mal = "malicious" in py_file.name.lower()
        if is_mal:
            malicious_seqs.append(seq)
        else:
            benign_seqs.append(seq)

    # Extension #5B: Include verified Continual Learning cases
    learned_count = 0
    if include_learned:
        for case in load_learned_cases():
            seq = case.get("sequence") or []
            if not seq:
                continue
            learned_count += 1
            if str(case.get("label", "")).upper() == "MALICIOUS":
                malicious_seqs.append(seq)
            else:
                benign_seqs.append(seq)

    report = hierarchical_pattern_mining(benign_seqs, malicious_seqs)
    report["learned_cases_included"] = learned_count
    out_file = Path(output_path) if output_path else (PROJECT_ROOT / "knowledge" / "mined_patterns.json")
    out_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report