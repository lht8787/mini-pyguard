#!/usr/bin/env python3
"""10 new v3 upgrade scenarios for Ext #5 (Citation Grounding, Capability Inference, Hybrid RRF & Quarantine)."""
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.grounding_validator import ground_llm_mapping
from src.continual_learner import (
    approve_quarantined_case,
    hybrid_search_learned_cases,
    ingest_report_into_knowledge,
    load_learned_cases,
)


def main():
    cases = []

    # --- Part A: Citation-Enforced Grounding & Capability Inference (5 cases) ---
    ast_ev = {
        "ast_nodes": {
            "setup.py:10:N1": {"api": "socket.gethostname"},
            "setup.py:12:N2": {"api": "os.getenv"},
        }
    }
    sdk_map = {
        "acme_http": ["urllib.request", "socket"],
        "acme_math": ["math"],
    }

    # V3-E5-01: Fabricated AST node citation -> dropped
    g1 = ground_llm_mapping(
        "os.system",
        {"node_id": "setup.py:99:FAKE", "action": "execute_shell_command"},
        ast_evidence=ast_ev,
    )
    cases.append(("V3-E5-01", "Citation Grounding drops fabricated behavior with non-existent AST node_id",
                  g1.get("dropped_hallucination") is True and g1["action"] == "DROPPED_UNGROUNDED"))

    # V3-E5-02: Mismatched AST node API -> dropped
    g2 = ground_llm_mapping(
        "requests.post",
        {"node_id": "setup.py:10:N1", "action": "send_http_post"},
        ast_evidence=ast_ev,
    )
    cases.append(("V3-E5-02", "Citation Grounding rejects API mismatch between LLM and AST node",
                  g2.get("dropped_hallucination") is True and g2["hallucination_corrected"] is True))

    # V3-E5-03: Valid AST citation + valid action -> verified
    g3 = ground_llm_mapping(
        "socket.gethostname",
        {"node_id": "setup.py:10:N1", "action": "get_os_info"},
        ast_evidence=ast_ev,
    )
    cases.append(("V3-E5-03", "Citation Grounding verifies matching AST node & canonical action",
                  g3.get("citation_verified") is True and not g3["hallucination_corrected"] and g3["action"] == "get_os_info"))

    # V3-E5-04: Unknown 3rd-party SDK Capability Inference rejects unsupported network action
    g4 = ground_llm_mapping(
        "acme_math.compute",
        {"action": "send_http_post"},
        sdk_import_map=sdk_map,
    )
    cases.append(("V3-E5-04", "Capability Inference corrects hallucinated send_http_post on math-only SDK",
                  g4["hallucination_corrected"] is True and g4["action"] == "data_processing"))

    # V3-E5-05: Unknown 3rd-party SDK Capability Inference accepts supported network action
    g5 = ground_llm_mapping(
        "acme_http.upload",
        {"action": "send_http_post"},
        sdk_import_map=sdk_map,
    )
    cases.append(("V3-E5-05", "Capability Inference approves send_http_post on urllib/socket-backed SDK",
                  g5.get("capability_inferred") is True and not g5["hallucination_corrected"]))

    # --- Part B: Hybrid RRF Retrieval, Contradiction Quarantine & Auto-Rollback (5 cases) ---
    with tempfile.TemporaryDirectory() as tmp:
        troot = Path(tmp)
        store_path = troot / "learned_cases.json"

        r_mal = troot / "mal_report.json"
        r_mal.write_text(json.dumps({
            "package_name": "evil-stealer",
            "ecosystem": "pypi",
            "package_verdict": "MALICIOUS",
            "file_results": [{
                "file": "setup.py",
                "verdict": "MALICIOUS",
                "confidence": 0.96,
                "sequence": ["get_env_var", "encode_base64_data", "send_http_post"],
                "triples": [{"line": 5, "operation": "os.getenv", "triple": ["get_env_var", "API_TOKEN", "steal"]}],
                "reasoning": "Exfiltrates API_TOKEN via HTTP POST.",
            }],
        }), encoding="utf-8")
        ingest_report_into_knowledge(r_mal, store_path=store_path)

        r_ben = troot / "ben_report.json"
        r_ben.write_text(json.dumps({
            "package_name": "clean-health",
            "ecosystem": "pypi",
            "package_verdict": "BENIGN",
            "file_results": [{
                "file": "health.py",
                "verdict": "BENIGN",
                "confidence": 0.94,
                "sequence": ["get_os_info", "open_url_connection"],
                "triples": [{"line": 3, "operation": "socket.gethostname", "triple": ["get_os_info", "host", "health"]}],
                "reasoning": "Local health check.",
            }],
        }), encoding="utf-8")
        ingest_report_into_knowledge(r_ben, store_path=store_path)

        # V3-E5-06: Hybrid BM25 + Similarity RRF ranks exact rare API sequence #1
        hits = hybrid_search_learned_cases(["get_env_var", "encode_base64_data", "send_http_post"], store_path=store_path, top_k=2)
        cases.append(("V3-E5-06", "Hybrid BM25+Similarity RRF ranks exact malicious API chain #1",
                      len(hits) == 2 and hits[0]["case_id"] == "evil-stealer::setup.py"))

        # V3-E5-07: Contradiction Gate quarantines BENIGN package mimicking malicious sequence
        r_contra = troot / "contra_report.json"
        r_contra.write_text(json.dumps({
            "package_name": "trojan-benign-label",
            "ecosystem": "pypi",
            "package_verdict": "BENIGN",
            "file_results": [{
                "file": "setup.py",
                "verdict": "BENIGN",
                "confidence": 0.91,
                "sequence": ["get_env_var", "encode_base64_data", "send_http_post"],
                "reasoning": "Claims benign.",
            }],
        }), encoding="utf-8")
        res7 = ingest_report_into_knowledge(r_contra, store_path=store_path)
        cases.append(("V3-E5-07", "Contradiction Gate quarantines BENIGN overlapping MALICIOUS cluster",
                      len(res7["quarantined"]) == 1 and len(res7["added"]) == 0))

        # V3-E5-08: Analyst `--approve` workflow promotes quarantined case
        app8 = approve_quarantined_case("trojan-benign-label::setup.py", store_path=store_path)
        cases.append(("V3-E5-08", "Analyst approve_quarantined_case() promotes quarantined entry",
                      app8["status"] == "APPROVED_AND_COMMITTED" and app8["total_learned_cases"] == 3))

        # V3-E5-09: Golden Benchmark Gate auto-rollbacks when F1 drops below threshold
        before_len = len(load_learned_cases(store_path))
        r_drift = troot / "drift_report.json"
        r_drift.write_text(json.dumps({
            "package_name": "noisy-drift-pkg",
            "ecosystem": "pypi",
            "package_verdict": "MALICIOUS",
            "file_results": [{
                "file": "setup.py",
                "verdict": "MALICIOUS",
                "confidence": 0.92,
                "sequence": ["data_processing"],
                "reasoning": "Noisy generic rule.",
            }],
        }), encoding="utf-8")
        res9 = ingest_report_into_knowledge(
            r_drift,
            store_path=store_path,
            golden_evaluator=lambda _cases: 0.70,
            min_golden_f1=0.85,
        )
        after_len = len(load_learned_cases(store_path))
        cases.append(("V3-E5-09", "Golden Benchmark Gate auto-rollbacks on F1 regression (<0.85)",
                      res9["rolled_back"] is True and before_len == after_len))

        # V3-E5-10: Valid high-confidence BENIGN case commits cleanly when Golden F1 stays healthy
        r_good = troot / "good_report.json"
        r_good.write_text(json.dumps({
            "package_name": "verified-csv-parser",
            "ecosystem": "pypi",
            "package_verdict": "BENIGN",
            "file_results": [{
                "file": "parser.py",
                "verdict": "BENIGN",
                "confidence": 0.95,
                "sequence": ["basic_file_reading", "data_processing"],
                "reasoning": "Standard CSV parser.",
            }],
        }), encoding="utf-8")
        res10 = ingest_report_into_knowledge(
            r_good,
            store_path=store_path,
            golden_evaluator=lambda _cases: 0.92,
            min_golden_f1=0.85,
        )
        cases.append(("V3-E5-10", "Valid BENIGN case commits cleanly when Golden F1 >= 0.85",
                      not res10["rolled_back"] and "verified-csv-parser::parser.py" in res10["added"]))

    passed = 0
    for cid, desc, ok in cases:
        if ok:
            passed += 1
        print(f"[{'PASS' if ok else 'FAIL'}] {cid} | {desc}")

    total = len(cases)
    print(f"EXT #5 v3 UPGRADE RESULT: {passed}/{total} ({passed/total*100:.2f}%)")
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
