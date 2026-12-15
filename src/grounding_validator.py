"""
Extension #5A (v3): Citation-Enforced AST Semantic Grounding & SDK Capability Inference.
Nâng cấp vượt giới hạn v2:
1. Kiểm chứng trích dẫn AST bắt buộc (Citation-Enforced Grounding): bác bỏ hành vi AI bịa đặt không gắn với nút AST hợp lệ.
2. Suy diễn năng lực SDK bên thứ ba (Capability Inference): kiểm tra import tầng dưới của SDK lạ thay vì passthrough mù quáng.
3. Bảo toàn toàn bộ từ điển ánh xạ chính xác theo API & tiền tố module (không sửa quá tay).
"""
from __future__ import annotations

# Exact operation-level semantic families (evaluated BEFORE module prefixes)
EXACT_API_FAMILIES: dict[str, tuple[set[str], str]] = {
    # Environment variables (Python + JS/NPM)
    "os.getenv": ({"get_env_var"}, "get_env_var"),
    "os.environ.get": ({"get_env_var"}, "get_env_var"),
    "os.environ": ({"get_env_var"}, "get_env_var"),
    "process.env": ({"get_env_var"}, "get_env_var"),
    # Host / OS / Network reconnaissance via socket (fixes benchmark over-correction)
    "socket.gethostname": ({"get_os_info", "get_network_info", "get_host_info"}, "get_os_info"),
    "socket.gethostbyname": ({"get_os_info", "get_network_info", "dns_lookup", "resolve_hostname"}, "get_os_info"),
    "socket.getfqdn": ({"get_os_info", "get_network_info"}, "get_os_info"),
    "socket.inet_ntoa": ({"get_os_info", "get_network_info", "encode_url_parameters"}, "get_os_info"),
    "socket.if_nameindex": ({"get_os_info", "get_network_info"}, "get_os_info"),
    # Actual TCP / socket connections
    "socket.create_connection": ({"establish_tcp_connection", "create_http_connection"}, "establish_tcp_connection"),
    "socket.socket": ({"establish_tcp_connection", "create_http_connection"}, "establish_tcp_connection"),
    "net.connect": ({"establish_tcp_connection"}, "establish_tcp_connection"),
    "net.createConnection": ({"establish_tcp_connection"}, "establish_tcp_connection"),
    # File I/O (Python + JS)
    "open": ({"basic_file_reading", "basic_file_writing", "write_file", "read_file"}, "basic_file_reading"),
    "pathlib.Path.read_text": ({"basic_file_reading", "read_file"}, "basic_file_reading"),
    "pathlib.Path.write_text": ({"basic_file_writing", "write_file"}, "basic_file_writing"),
    "fs.readFileSync": ({"basic_file_reading", "read_file"}, "basic_file_reading"),
    "fs.readFile": ({"basic_file_reading", "read_file"}, "basic_file_reading"),
    # Encoding / Decoding
    "base64.b64encode": ({"encode_base64_data"}, "encode_base64_data"),
    "base64.b64decode": ({"decode_base64_to_bytes"}, "decode_base64_to_bytes"),
    "urllib.parse.urlencode": ({"encode_url_parameters"}, "encode_url_parameters"),
    # HTTP requests (Python + JS)
    "urllib.request.Request": ({"build_http_request"}, "build_http_request"),
    "urllib.request.urlopen": (
        {"open_url_connection", "send_http_get", "send_http_post", "download_file_url"},
        "open_url_connection",
    ),
    "requests.post": ({"send_http_post", "open_url_connection"}, "send_http_post"),
    "requests.get": ({"send_http_get", "open_url_connection", "download_file_url"}, "send_http_get"),
    "axios.post": ({"send_http_post", "open_url_connection"}, "send_http_post"),
    "axios.get": ({"send_http_get", "open_url_connection"}, "send_http_get"),
    "fetch": ({"send_http_post", "send_http_get", "open_url_connection"}, "open_url_connection"),
    "https.request": ({"send_http_post", "send_http_get", "open_url_connection", "create_http_connection"}, "open_url_connection"),
    "http.request": ({"send_http_post", "send_http_get", "open_url_connection", "create_http_connection"}, "open_url_connection"),
    # Shell / Process / Dynamic execution (Python + JS)
    "os.system": ({"execute_shell_command", "create_child_process"}, "execute_shell_command"),
    "os.popen": ({"execute_shell_command", "create_child_process"}, "execute_shell_command"),
    "subprocess.run": ({"execute_shell_command", "create_child_process"}, "execute_shell_command"),
    "subprocess.Popen": ({"execute_shell_command", "create_child_process"}, "execute_shell_command"),
    "subprocess.check_output": ({"execute_shell_command", "create_child_process"}, "execute_shell_command"),
    "subprocess.call": ({"execute_shell_command", "create_child_process"}, "execute_shell_command"),
    "child_process.exec": ({"execute_shell_command", "create_child_process"}, "execute_shell_command"),
    "child_process.execSync": ({"execute_shell_command", "create_child_process"}, "execute_shell_command"),
    "child_process.spawn": ({"execute_shell_command", "create_child_process"}, "execute_shell_command"),
    "eval": ({"dynamic_code_execution", "execute_shell_command"}, "dynamic_code_execution"),
    "exec": ({"dynamic_code_execution", "execute_shell_command"}, "dynamic_code_execution"),
    # Windows Registry
    "winreg.OpenKey": ({"set_registry_value", "read_registry_value", "get_os_info"}, "set_registry_value"),
    "winreg.SetValueEx": ({"set_registry_value"}, "set_registry_value"),
    "winreg.QueryValueEx": ({"set_registry_value", "read_registry_value", "get_os_info"}, "get_os_info"),
}

PREFIX_API_FAMILIES: list[tuple[str, set[str], str]] = [
    ("subprocess.", {"execute_shell_command", "create_child_process"}, "execute_shell_command"),
    ("child_process.", {"execute_shell_command", "create_child_process"}, "execute_shell_command"),
    (
        "requests.",
        {"send_http_post", "send_http_get", "open_url_connection", "build_http_request", "create_http_connection", "download_file_url"},
        "open_url_connection",
    ),
    (
        "urllib.request.",
        {"open_url_connection", "build_http_request", "download_file_url", "send_http_get", "send_http_post"},
        "open_url_connection",
    ),
    ("urllib.parse.", {"encode_url_parameters"}, "encode_url_parameters"),
    ("base64.", {"encode_base64_data", "decode_base64_to_bytes"}, "encode_base64_data"),
    ("winreg.", {"set_registry_value", "read_registry_value", "get_os_info"}, "set_registry_value"),
    ("hashlib.", {"create_md5_hash"}, "create_md5_hash"),
    ("threading.", {"create_thread"}, "create_thread"),
    ("platform.", {"get_os_info"}, "get_os_info"),
]

# Underlying stdlib module -> inferred canonical capabilities for unknown 3rd-party SDKs
UNDERLYING_MODULE_CAPABILITIES: dict[str, tuple[set[str], str]] = {
    "subprocess": ({"execute_shell_command", "create_child_process"}, "execute_shell_command"),
    "os": ({"get_env_var", "get_os_info", "execute_shell_command", "basic_file_reading"}, "get_os_info"),
    "socket": ({"establish_tcp_connection", "create_http_connection", "get_os_info", "get_network_info"}, "get_network_info"),
    "urllib": ({"open_url_connection", "send_http_get", "send_http_post", "build_http_request"}, "open_url_connection"),
    "requests": ({"open_url_connection", "send_http_get", "send_http_post"}, "open_url_connection"),
    "httpx": ({"open_url_connection", "send_http_get", "send_http_post"}, "open_url_connection"),
    "pathlib": ({"basic_file_reading", "basic_file_writing", "read_file", "write_file"}, "basic_file_reading"),
    "shutil": ({"basic_file_reading", "basic_file_writing"}, "basic_file_writing"),
    "math": ({"compute_math", "data_processing"}, "data_processing"),
    "json": ({"data_processing", "encode_url_parameters"}, "data_processing"),
}


def _lookup_family(operation: str) -> tuple[set[str], str] | None:
    op = (operation or "").strip()
    if op in EXACT_API_FAMILIES:
        return EXACT_API_FAMILIES[op]
    for prefix, allowed, fallback in PREFIX_API_FAMILIES:
        if op.startswith(prefix):
            return (allowed, fallback)
    return None


def _pick_valid_fallback(fallback: str, allowed: set[str], valid_actions: set[str] | None) -> str:
    if not valid_actions:
        return fallback
    if fallback in valid_actions:
        return fallback
    for cand in sorted(allowed):
        if cand in valid_actions:
            return cand
    return fallback


def infer_sdk_capabilities(sdk_imports: list[str] | None) -> tuple[set[str], str | None]:
    """Infer allowed actions for an unknown 3rd-party SDK from its underlying imported modules."""
    allowed: set[str] = set()
    default_fb: str | None = None
    for mod in sdk_imports or []:
        root = str(mod).split(".")[0].strip()
        if root in UNDERLYING_MODULE_CAPABILITIES:
            m_allowed, m_fb = UNDERLYING_MODULE_CAPABILITIES[root]
            allowed.update(m_allowed)
            if default_fb is None:
                default_fb = m_fb
    return allowed, default_fb


def ground_llm_mapping(
    operation: str,
    mapped_result: dict,
    valid_actions: set[str] | None = None,
    ast_evidence: dict | None = None,
    sdk_import_map: dict[str, list[str]] | None = None,
) -> dict:
    """
    Validate and ground an LLM-predicted behavioral action against (Ext #5A v3):
    0. Mandatory AST Node Citation check when `ast_evidence` is supplied (drops fabricated citations).
    1. Canonical taxonomy.json action set (rejects empty/invented labels).
    2. Exact AST semantic API family (prevents semantic drift & coarse-prefix over-correction).
    3. Unknown 3rd-party SDK Capability Inference via `sdk_import_map`.
    """
    result = dict(mapped_result or {})
    raw_action = result.get("action")
    llm_action = str(raw_action).strip() if raw_action is not None else ""
    norm_action = llm_action.lower()

    if valid_actions and llm_action not in valid_actions and norm_action in valid_actions:
        llm_action = norm_action
        result["action"] = norm_action

    # Layer 0 (v3): Citation-Enforced Grounding against AST node inventory
    if ast_evidence is not None:
        cited_id = str(result.get("node_id") or ast_evidence.get("cited_node_id") or "").strip()
        ast_nodes = ast_evidence.get("ast_nodes") or {}
        if not cited_id or cited_id not in ast_nodes:
            result["original_llm_action"] = raw_action
            result["action"] = "DROPPED_UNGROUNDED"
            result["hallucination_corrected"] = True
            result["citation_verified"] = False
            result["dropped_hallucination"] = True
            result["grounding_reason"] = (
                f"Citation check failed: node_id {cited_id!r} does not exist in extracted AST nodes."
            )
            return result
        cited_api = str(ast_nodes[cited_id].get("api") or "").strip()
        if cited_api and operation and cited_api != operation:
            result["original_llm_action"] = raw_action
            result["action"] = "DROPPED_UNGROUNDED"
            result["hallucination_corrected"] = True
            result["citation_verified"] = False
            result["dropped_hallucination"] = True
            result["grounding_reason"] = (
                f"Citation mismatch: node '{cited_id}' points to '{cited_api}', not '{operation}'."
            )
            return result
        result["citation_verified"] = True

    family = _lookup_family(operation)

    # Layer 1: Reject missing or out-of-taxonomy actions
    out_of_taxonomy = (not llm_action) or (valid_actions is not None and llm_action not in valid_actions)
    if out_of_taxonomy:
        if family is not None:
            allowed, fallback = family
            corrected = _pick_valid_fallback(fallback, allowed, valid_actions)
            result["original_llm_action"] = raw_action
            result["action"] = corrected
            result["hallucination_corrected"] = True
            result["grounding_reason"] = (
                f"action {raw_action!r} is missing or outside taxonomy.json for '{operation}'; "
                f"grounded to '{corrected}'"
            )
            return result
        if valid_actions:
            tokens = set(norm_action.split("_"))
            best = max(valid_actions, key=lambda a: len(tokens & set(a.lower().split("_"))))
            result["original_llm_action"] = raw_action
            result["action"] = best
            result["hallucination_corrected"] = True
            result["grounding_reason"] = (
                f"action {raw_action!r} is outside taxonomy.json; snapped to closest valid action '{best}'"
            )
            return result

    # Layer 2: Enforce AST semantic family compatibility
    if family is not None:
        allowed, fallback = family
        if llm_action not in allowed:
            corrected = _pick_valid_fallback(fallback, allowed, valid_actions)
            result["original_llm_action"] = raw_action
            result["action"] = corrected
            result["hallucination_corrected"] = True
            result["grounding_reason"] = (
                f"action '{llm_action}' violates AST semantic family for '{operation}'"
            )
            return result
        result.setdefault("hallucination_corrected", False)
        return result

    # Layer 3 (v3): Capability Inference for unknown 3rd-party SDKs
    if sdk_import_map is not None:
        sdk_root = (operation or "").split(".")[0].strip()
        if sdk_root in sdk_import_map and sdk_import_map[sdk_root]:
            inferred_allowed, inferred_fb = infer_sdk_capabilities(sdk_import_map[sdk_root])
            result["capability_inferred"] = True
            if inferred_allowed and llm_action not in inferred_allowed:
                corrected = _pick_valid_fallback(inferred_fb or "data_processing", inferred_allowed, valid_actions)
                result["original_llm_action"] = raw_action
                result["action"] = corrected
                result["hallucination_corrected"] = True
                result["grounding_reason"] = (
                    f"SDK '{sdk_root}' underlying imports {sdk_import_map[sdk_root]} cannot perform "
                    f"'{llm_action}'; grounded to '{corrected}'."
                )
                return result
        else:
            result["unverified_external_api"] = True

    result.setdefault("hallucination_corrected", False)
    return result
