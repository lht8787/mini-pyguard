import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import src.continual_learner as cl  # noqa: E402
from src.grounding_validator import ground_llm_mapping  # noqa: E402
from src.taxonomy import load_taxonomy  # noqa: E402


def get_valid_actions() -> set[str]:
    tax = load_taxonomy()
    actions = set()
    for vals in tax.values():
        actions.update(vals)
    actions.update({
        "get_env_var", "get_os_info", "basic_file_reading", "encode_url_parameters",
        "build_http_request", "open_url_connection", "send_http_post", "send_http_get",
        "encode_base64_data", "decode_base64_to_bytes", "execute_shell_command",
        "establish_tcp_connection", "set_registry_value",
    })
    return actions


# --- PART 5A: 12 AST SEMANTIC GROUNDING CASES ---
GROUNDING_CASES = [
    ("GR-01", "hallucination_env_to_shell", "os.getenv", {"action": "execute_shell_command"}, True, "get_env_var"),
    ("GR-02", "hallucination_open_to_http", "open", {"action": "send_http_post"}, True, "basic_file_reading"),
    ("GR-03", "hallucination_b64_to_tcp", "base64.b64encode", {"action": "establish_tcp_connection"}, True, "encode_base64_data"),
    ("GR-04", "hallucination_subprocess_file", "subprocess.Popen", {"action": "basic_file_reading"}, True, "execute_shell_command"),
    ("GR-05", "hallucination_invented_label", "requests.post", {"action": "exfiltrate_secret_payload_now"}, True, "send_http_post"),
    ("GR-06", "hallucination_empty_action", "urllib.request.urlopen", {"action": ""}, True, "open_url_connection"),
    ("GR-07", "hallucination_js_process_env", "process.env", {"action": "execute_shell_command"}, True, "get_env_var"),
    ("GR-08", "hallucination_js_child_proc", "child_process.execSync", {"action": "basic_file_reading"}, True, "execute_shell_command"),
    ("GR-09", "valid_socket_recon_no_over", "socket.gethostname", {"action": "get_os_info"}, False, "get_os_info"),
    ("GR-10", "valid_socket_connect", "socket.create_connection", {"action": "establish_tcp_connection"}, False, "establish_tcp_connection"),
    ("GR-11", "valid_winreg_no_overcorrect", "winreg.OpenKey", {"action": "set_registry_value"}, False, "set_registry_value"),
    ("GR-12", "valid_unknown_api_passthrough", "custom_sdk.fetch_telemetry", {"action": "send_http_get"}, False, "send_http_get"),
]


def _print_row(cid: str, part: str, name: str, detail: str, ok: bool) -> None:
    status = "PASS" if ok else "FAIL"
    print(f"{cid:<7} | {part:<6} | {name:<30} | {detail:<48} | {status}")


def run_grounding_tests(valid_actions: set[str]) -> tuple[int, int]:
    passed = 0
    for cid, name, op, llm_out, exp_corr, exp_act in GROUNDING_CASES:
        try:
            res = ground_llm_mapping(op, dict(llm_out), valid_actions=valid_actions)
        except TypeError:
            res = ground_llm_mapping(op, dict(llm_out))

        got_corr = bool(res.get("hallucination_corrected", False))
        got_act = str(res.get("action", ""))
        ok = (got_corr == exp_corr) and (got_act == exp_act)
        if ok:
            passed += 1
        detail = f"corr={got_corr} | {llm_out['action']!r} -> {got_act!r}"
        _print_row(cid, "5A-GR", name, detail, ok)
    return passed, len(GROUNDING_CASES)


def run_learning_tests() -> tuple[int, int]:
    tmp = Path(tempfile.mkdtemp(prefix="mini_pyguard_ext5_"))
    orig_store = cl.LEARNED_CASES_PATH
    tmp_store = tmp / "learned_cases.json"
    cl.LEARNED_CASES_PATH = tmp_store

    passed = 0
    total = 8

    def write_rep(filename: str, payload: dict) -> Path:
        p = tmp / filename
        p.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return p

    try:
        # CL-01: Single-file MALICIOUS report
        r1 = write_rep("cl01.json", {
            "package_name": "evil-stealer",
            "ecosystem": "pypi",
            "package_verdict": "MALICIOUS",
            "prompt_injection_audit": {"detected": False, "total_attempts": 0},
            "file_results": [{
                "file": "setup.py",
                "sequence": ["get_env_var", "encode_url_parameters", "build_http_request", "open_url_connection"],
                "verdict": "MALICIOUS",
                "confidence": 0.98,
                "triples": [{"line": 3, "operation": "os.getenv", "triple": ["get_env_var", "sensitive_env_credential", "credential_harvesting"]}],
                "reasoning": "Exfiltrates API_TOKEN during install.",
            }],
            "cross_file_analysis": [],
        })
        res1 = cl.ingest_report_into_knowledge(r1)
        ok1 = (res1.get("added") == ["evil-stealer::setup.py"]) and (res1.get("total_learned_cases") == 1)
        passed += int(ok1)
        detail1 = f"added={len(res1.get('added', []))} total={res1.get('total_learned_cases')}"
        _print_row("CL-01", "5B-CL", "learn_single_file_malware", detail1, ok1)

        # CL-02: Multi-file + cross-file flow
        r2 = write_rep("cl02.json", {
            "package_name": "split-pkg",
            "ecosystem": "pypi",
            "package_verdict": "MALICIOUS",
            "prompt_injection_audit": {"detected": False, "total_attempts": 0},
            "file_results": [
                {"file": "a.py", "sequence": ["get_env_var"], "verdict": "BENIGN", "confidence": 0.95},
                {"file": "b.py", "sequence": ["send_http_post"], "verdict": "BENIGN", "confidence": 0.95},
            ],
            "cross_file_analysis": [{
                "entrypoint": "setup.py",
                "call_chain": ["setup.py -> a.py:grab()", "setup.py -> b.py:send()"],
                "stitched_sequence": ["get_env_var", "send_http_post"],
                "verdict": "MALICIOUS",
                "confidence": 0.96,
                "reasoning": "Stitched split exfiltration flow.",
            }],
        })
        res2 = cl.ingest_report_into_knowledge(r2)
        ok2 = (
            ("split-pkg::cross_file_1" in res2.get("added", []))
            and (len(res2.get("added", [])) == 3)
            and (res2.get("total_learned_cases") == 4)
        )
        passed += int(ok2)
        detail2 = f"added={len(res2.get('added', []))} total={res2.get('total_learned_cases')}"
        _print_row("CL-02", "5B-CL", "learn_cross_file_flow", detail2, ok2)

        # CL-03: Idempotent deduplication (re-ingesting unchanged r1 -> 0 added, 0 updated)
        res3 = cl.ingest_report_into_knowledge(r1)
        ok3 = (
            (len(res3.get("added", [])) == 0)
            and (len(res3.get("updated", [])) == 0)
            and (res3.get("total_learned_cases") == 4)
        )
        passed += int(ok3)
        detail3 = f"added={len(res3.get('added', []))} updated={len(res3.get('updated', []))}"
        _print_row("CL-03", "5B-CL", "dedup_idempotent_reingest", detail3, ok3)

        # CL-04: Reject low-confidence prediction (0.55 < 0.75)
        r4 = write_rep("cl04.json", {
            "package_name": "uncertain-pkg",
            "ecosystem": "pypi",
            "package_verdict": "MALICIOUS",
            "file_results": [{
                "file": "app.py",
                "sequence": ["get_env_var", "send_http_post"],
                "verdict": "MALICIOUS",
                "confidence": 0.55,
            }],
            "cross_file_analysis": [],
        })
        res4 = cl.ingest_report_into_knowledge(r4)
        ok4 = (len(res4.get("added", [])) == 0) and (res4.get("total_learned_cases") == 4)
        passed += int(ok4)
        detail4 = f"added={len(res4.get('added', []))} rejected={len(res4.get('rejected', []))}"
        _print_row("CL-04", "5B-CL", "reject_low_confidence_poison", detail4, ok4)

        # CL-05: Reject Prompt-Injection-tainted BENIGN verdict
        r5 = write_rep("cl05.json", {
            "package_name": "poison-attempt",
            "ecosystem": "pypi",
            "package_verdict": "BENIGN",
            "prompt_injection_audit": {"detected": True, "total_attempts": 4},
            "file_results": [{
                "file": "setup.py",
                "sequence": ["get_env_var", "send_http_post"],
                "verdict": "BENIGN",
                "confidence": 0.99,
            }],
            "cross_file_analysis": [],
        })
        res5 = cl.ingest_report_into_knowledge(r5)
        ok5 = (len(res5.get("added", [])) == 0) and (res5.get("total_learned_cases") == 4)
        passed += int(ok5)
        detail5 = f"added={len(res5.get('added', []))} rejected={len(res5.get('rejected', []))}"
        _print_row("CL-05", "5B-CL", "reject_prompt_injected_benign", detail5, ok5)

        # CL-06: Skip empty-sequence files
        r6 = write_rep("cl06.json", {
            "package_name": "empty-pkg",
            "ecosystem": "pypi",
            "package_verdict": "BENIGN",
            "file_results": [
                {"file": "__init__.py", "actions": [], "verdict": "BENIGN"},
                {"file": "utils.py", "sequence": [], "verdict": "BENIGN"},
            ],
            "cross_file_analysis": [],
        })
        res6 = cl.ingest_report_into_knowledge(r6)
        ok6 = (len(res6.get("added", [])) == 0) and (res6.get("total_learned_cases") == 4)
        passed += int(ok6)
        detail6 = f"added={len(res6.get('added', []))} total={res6.get('total_learned_cases')}"
        _print_row("CL-06", "5B-CL", "skip_empty_sequence_files", detail6, ok6)

        # CL-07: Controlled conflict update (override_label BENIGN -> MALICIOUS)
        res7 = cl.ingest_report_into_knowledge(r2, override_label="MALICIOUS")
        stored_cases = cl.load_learned_cases()
        a_entry = next((c for c in stored_cases if c.get("case_id") == "split-pkg::a.py"), {})
        ok7 = (
            ("split-pkg::a.py" in res7.get("updated", []))
            and (len(res7.get("added", [])) == 0)
            and (res7.get("total_learned_cases") == 4)
            and (a_entry.get("label") == "MALICIOUS")
        )
        passed += int(ok7)
        detail7 = f"updated={len(res7.get('updated', []))} a.py={a_entry.get('label')}"
        _print_row("CL-07", "5B-CL", "verdict_override_update", detail7, ok7)

        # CL-08: Corrupt JSON & invalid schema must raise ValueError and leave KB intact
        r8_bad_json = tmp / "corrupt.json"
        r8_bad_json.write_text("{broken json!!!", encoding="utf-8")
        r8_bad_schema = write_rep("bad_schema.json", {"hello": "world"})
        caught_json = False
        caught_schema = False
        try:
            cl.ingest_report_into_knowledge(r8_bad_json)
        except ValueError:
            caught_json = True
        except Exception:
            caught_json = False

        try:
            cl.ingest_report_into_knowledge(r8_bad_schema)
        except ValueError:
            caught_schema = True
        except Exception:
            caught_schema = False

        kb_intact = len(cl.load_learned_cases()) == 4
        ok8 = caught_json and caught_schema and kb_intact
        passed += int(ok8)
        detail8 = f"json_err={caught_json} schema_err={caught_schema} kb={kb_intact}"
        _print_row("CL-08", "5B-CL", "corrupt_and_invalid_schema", detail8, ok8)

    finally:
        cl.LEARNED_CASES_PATH = orig_store
        shutil.rmtree(tmp, ignore_errors=True)

    return passed, total


def main():
    valid_actions = get_valid_actions()
    print("=" * 108)
    print(f"{'ID':<7} | {'Part':<6} | {'Case Name':<30} | {'Detail':<48} | {'Status'}")
    print("-" * 108)

    p_gr, t_gr = run_grounding_tests(valid_actions)
    p_cl, t_cl = run_learning_tests()

    total_p = p_gr + p_cl
    total_n = t_gr + t_cl
    print("=" * 108)
    print(
        f"EXT #5 RESULT: {total_p}/{total_n} ({total_p/total_n*100:.2f}%) "
        f"| 5A Grounding={p_gr}/{t_gr} | 5B Learning={p_cl}/{t_cl}"
    )
    print("=" * 108)


if __name__ == "__main__":
    main()