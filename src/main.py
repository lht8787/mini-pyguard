import argparse
from pathlib import Path

from .continual_learner import ingest_report_into_knowledge
from .extractor import extract_candidates
from .llm_mapper import GeminiBehaviorMapper
from .package_analyzer import analyze_package
from .pattern_matcher import match_patterns
from .pattern_miner import mine_from_samples_dir
from .rag_verifier import KnowledgeDrivenVerifier
from .vector_store import PyGuardVectorStore


def analyze_file(file_path: str | Path, force_llm: bool = False) -> dict:
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")

    source_code = path.read_text(encoding="utf-8")

    print("=" * 78)
    print(f"MINI-PYGUARD | ANALYZING: {path.name}")
    print("=" * 78)

    candidates = extract_candidates(source_code)
    print(
        f"\n[STAGE 1: AST CONTEXT & ALIAS EXTRACTOR] "
        f"Found {len(candidates)} candidate operations."
    )

    if not candidates:
        print("No sensitive operations found. Verdict: BENIGN")
        return {
            "file": path.name,
            "sequence": [],
            "verdict": "BENIGN",
            "path": "No Sensitive APIs",
        }

    mapper = GeminiBehaviorMapper(force_llm=force_llm)
    action_sequence = []

    print("\n" + "-" * 78)
    print("[STAGE 2: LLM SEMANTIC BEHAVIORAL ABSTRACTION (CONTRIBUTION 2)]")
    print("-" * 78)

    for index, candidate in enumerate(candidates, start=1):
        result = mapper.map_candidate(candidate, full_source=source_code)
        action = result.get("action")
        if action:
            action_sequence.append(action)

        alias_note = (
            f" (resolved from alias {candidate.raw_call})"
            if candidate.raw_call != candidate.operation
            else ""
        )
        print(f"[{index}] Line {candidate.line}: {candidate.operation}{alias_note}")
        print(f"    Code       : {candidate.code}")
        print(
            f"    Triple     : ({action}, {result.get('object')}, {result.get('intention')})"
        )
        print(f"    Category   : {result.get('category')}")
        print(f"    Description: {result.get('description')}")
        print(
            f"    Source     : {result.get('mapping_source')} "
            f"(conf={result.get('confidence'):.2f})"
        )
        if result.get("hallucination_corrected"):
            print(
                f"    Grounding  : Corrected {result.get('original_llm_action')!r} -> {action!r}"
            )

    print("\n" + "-" * 78)
    print("[STAGE 3: ABSTRACTED ACTION SEQUENCE & PATTERN MATCHING]")
    print("-" * 78)
    print("Sequence : " + " -> ".join(action_sequence))

    matches = match_patterns(action_sequence)
    if not matches:
        print("Patterns : No known suspicious pattern matched.")
    else:
        for match in matches:
            p_type = match.get("pattern_type", "justifiable").upper()
            print(
                f"Matched  : [{p_type}] {match['name']} "
                f"({' -> '.join(match['sequence'])})"
            )

    print("\n" + "-" * 78)
    print("[STAGE 4: KNOWLEDGE-DRIVEN CONTEXTUAL REASONING (CONTRIBUTION 3)]")
    print("-" * 78)

    verifier = KnowledgeDrivenVerifier()
    final_decision = verifier.verify_justifiable_matches(
        source_code=source_code,
        action_sequence=action_sequence,
        matched_patterns=matches,
    )

    print(
        f"Final Verdict : {final_decision['verdict']} "
        f"(Confidence: {final_decision['confidence']:.2f})"
    )
    print(f"Decision Path : {final_decision['decision_path']}")
    print(f"Triggered Rule: {final_decision['triggered_pattern']}")
    print(f"Explanation   : {final_decision['reasoning']}\n")

    return {
        "file": path.name,
        "sequence": action_sequence,
        "verdict": final_decision["verdict"],
        "path": final_decision["decision_path"],
    }


def main():
    parser = argparse.ArgumentParser(
        description="Mini-PYGUARD Full Prototype (PrefixSpan + FAISS + Package/NPM + 5 Extensions)"
    )
    parser.add_argument("file", nargs="?", help="Single Python file to analyze")
    parser.add_argument("--force-llm", action="store_true", help="Force Gemini for all operations")
    parser.add_argument("--all-samples", action="store_true", help="Analyze all files in samples/")
    parser.add_argument("--mine-patterns", action="store_true", help="Run PrefixSpan (Algorithm 1) on samples/ + learned cases")
    parser.add_argument("--build-faiss", action="store_true", help="Build dual FAISS Vector Store from samples/ + learned cases")
    parser.add_argument("--package", help="Path to an unpacked PyPI or NPM package directory")
    parser.add_argument(
        "--ecosystem",
        choices=["auto", "pypi", "npm"],
        default="auto",
        help="Target package ecosystem (default: auto)",
    )
    parser.add_argument(
        "--learn",
        help="Path to an analysis JSON report in output/ to ingest into Continual Learning (auto-updates FAISS & PrefixSpan)",
    )
    parser.add_argument(
        "--label",
        choices=["BENIGN", "MALICIOUS"],
        default=None,
        help="Optional analyst override label when using --learn",
    )

    args = parser.parse_args()

    if args.learn:
        print("=" * 78)
        print("CONTINUAL LEARNING LOOP (EXTENSION #5B)")
        print("=" * 78)
        ingest = ingest_report_into_knowledge(args.learn, override_label=args.label)
        print(f"[1/3] Ingested report : {ingest['package']}")
        print(f"      Added cases     : {len(ingest['added'])} {ingest['added']}")
        print(f"      Updated cases   : {len(ingest['updated'])} {ingest['updated']}")
        print(f"      Total learned   : {ingest['total_learned_cases']} (saved to knowledge/learned_cases.json)")

        store = PyGuardVectorStore()
        total_faiss = store.build_from_samples("samples", include_learned=True)
        print(
            f"[2/3] Rebuilt FAISS   : {total_faiss} total cases "
            f"(dim={store.dim}, backend={store.backend})"
        )

        report = mine_from_samples_dir("samples", include_learned=True)
        print(
            f"[3/3] Re-mined PrefixSpan: {report['total_benign_sequences']} benign / "
            f"{report['total_malicious_sequences']} malicious "
            f"(included {report['learned_cases_included']} learned) -> "
            f"{report['optimized_pattern_count']} P_opt patterns "
            f"(Coverage: {report['coverage_percent']}%)"
        )
        print("=" * 78)
        return

    if args.mine_patterns:
        report = mine_from_samples_dir("samples", include_learned=True)
        print("=" * 78)
        print("PREFIXSPAN HIERARCHICAL PATTERN MINING (ALGORITHM 1)")
        print("=" * 78)
        print(f"Benign sequences    : {report['total_benign_sequences']}")
        print(f"Malicious sequences : {report['total_malicious_sequences']}")
        print(f"Learned included    : {report.get('learned_cases_included', 0)}")
        print(f"Phase 1 (Det) raw   : {report['raw_deterministic_count']} patterns")
        print(f"Phase 2 (Just) raw  : {report['raw_justifiable_count']} patterns")
        print(f"Phase 3 (P_opt)     : {report['optimized_pattern_count']} patterns (Coverage: {report['coverage_percent']}%)")
        for idx, pat in enumerate(report["optimized_patterns"], start=1):
            print(f"  [{idx}] [{pat['pattern_type'].upper()} - {pat['classification']}] {' -> '.join(pat['sequence'])}")
        print("\nSaved to knowledge/mined_patterns.json")
        return

    if args.build_faiss:
        store = PyGuardVectorStore()
        count = store.build_from_samples("samples", include_learned=True)
        print(f"[SUCCESS] Built dual FAISS Vector Store ({count} cases, dim={store.dim}, backend={store.backend})")
        print(f"Saved indices to {store.store_dir}")
        return

    if args.package:
        analyze_package(args.package, ecosystem=args.ecosystem, force_llm=args.force_llm)
        return

    if args.all_samples:
        samples_dir = Path("samples")
        results = []
        for py_file in sorted(samples_dir.glob("*.py")):
            res = analyze_file(py_file, force_llm=args.force_llm)
            results.append(res)

        print("\n" + "=" * 95)
        print(
            f"{'SAMPLE FILE':<36} | {'VERDICT':<10} | "
            f"{'DECISION PATH':<32} | {'LENGTH'}"
        )
        print("=" * 95)
        for r in results:
            print(
                f"{r['file']:<36} | {r['verdict']:<10} | "
                f"{r['path']:<32} | {len(r['sequence'])} actions"
            )
        print("=" * 95)
    elif args.file:
        analyze_file(args.file, force_llm=args.force_llm)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()