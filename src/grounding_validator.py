"""
Extension #5A: AST Semantic Grounding Validator.
Prevents LLM action hallucinations while avoiding coarse-prefix over-correction
(e.g., distinguishes socket.gethostname recon from socket.create_connection TCP).
"""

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
    "fetch": ({"send_http_post", "send_http_get", "open_url_connection"}, "open_url_connection"),
    "https.request": ({"send_http_post", "send_http_get", "open_url_connection", "create_http_connection"}, "open_url_connection"),
    "http.request": ({"send_http_post", "send_http_get", "open_url_connection", "create_http_connection"}, "open_url_connection"),
    # Shell / Process execution (Python + JS)
    "os.system": ({"execute_shell_command", "create_child_process"}, "execute_shell_command"),
    "os.popen": ({"execute_shell_command", "create_child_process"}, "execute_shell_command"),
    "subprocess.run": ({"execute_shell_command", "create_child_process"}, "execute_shell_command"),
    "subprocess.Popen": ({"execute_shell_command", "create_child_process"}, "execute_shell_command"),
    "subprocess.check_output": ({"execute_shell_command", "create_child_process"}, "execute_shell_command"),
    "subprocess.call": ({"execute_shell_command", "create_child_process"}, "execute_shell_command"),
    "child_process.exec": ({"execute_shell_command", "create_child_process"}, "execute_shell_command"),
    "child_process.execSync": ({"execute_shell_command", "create_child_process"}, "execute_shell_command"),
    "child_process.spawn": ({"execute_shell_command", "create_child_process"}, "execute_shell_command"),
    # Windows Registry (fixes benchmark over-correction on winreg.OpenKey)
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


def ground_llm_mapping(
    operation: str,
    mapped_result: dict,
    valid_actions: set[str] | None = None,
) -> dict:
    """
    Validate and ground an LLM-predicted behavioral action against:
    1. Canonical taxonomy.json action set (rejects empty/invented labels).
    2. Exact AST semantic API family (prevents semantic drift & coarse-prefix over-correction).
    """
    result = dict(mapped_result or {})
    raw_action = result.get("action")
    llm_action = str(raw_action).strip() if raw_action is not None else ""
    norm_action = llm_action.lower()

    if valid_actions and llm_action not in valid_actions and norm_action in valid_actions:
        llm_action = norm_action
        result["action"] = norm_action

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