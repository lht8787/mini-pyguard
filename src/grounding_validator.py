import json
from pathlib import Path

from .config import PROJECT_ROOT


# Semantic grounding rules: AST operation prefix -> (allowed action keywords, safe fallback action)
AST_OPERATION_FAMILIES = [
    (
        ("os.getenv", "os.environ", "process.env"),
        ("env", "environment", "config"),
        "get_env_var",
    ),
    (
        ("requests.post", "urllib.request.urlopen", "http.request", "https.request", "fetch"),
        ("http", "post", "get", "request", "network", "url", "send", "exfiltrat"),
        "send_http_post",
    ),
    (
        ("requests.get",),
        ("http", "get", "request", "network", "download"),
        "send_http_get",
    ),
    (
        ("urllib.parse.urlencode",),
        ("encode", "url", "param", "serialize"),
        "encode_url_parameters",
    ),
    (
        ("urllib.request.Request",),
        ("http", "build", "request", "url"),
        "build_http_request",
    ),
    (
        ("base64.b64encode", "base64.encode"),
        ("base64", "encode", "obfuscat"),
        "encode_base64_data",
    ),
    (
        ("base64.b64decode", "base64.decode"),
        ("base64", "decode", "deobfuscat"),
        "decode_base64_data",
    ),
    (
        ("socket.", "net.connect"),
        ("tcp", "socket", "connect", "network", "ip", "host"),
        "establish_tcp_connection",
    ),
    (
        ("subprocess.", "os.system", "os.popen", "child_process."),
        ("command", "shell", "exec", "process", "system"),
        "execute_shell_command",
    ),
    (
        ("open", "Path.read_text", "fs.readFile"),
        ("file", "read", "write", "path", "disk"),
        "basic_file_reading",
    ),
    (
        ("eval", "exec", "compile"),
        ("exec", "eval", "dynamic", "code", "payload"),
        "execute_dynamic_code",
    ),
]


def load_valid_actions() -> set[str]:
    """Load all canonical action names from knowledge/taxonomy.json."""
    tax_path = PROJECT_ROOT / "knowledge" / "taxonomy.json"
    if not tax_path.exists():
        return set()
    data = json.loads(tax_path.read_text(encoding="utf-8"))

    valid = set()
    if isinstance(data, dict):
        # Supports both {"actions": [...]} and category-nested dict formats
        if "actions" in data and isinstance(data["actions"], list):
            for item in data["actions"]:
                if isinstance(item, str):
                    valid.add(item)
                elif isinstance(item, dict) and "name" in item:
                    valid.add(item["name"])
        else:
            for val in data.values():
                if isinstance(val, list):
                    for item in val:
                        if isinstance(item, str):
                            valid.add(item)
                        elif isinstance(item, dict) and "name" in item:
                            valid.add(item["name"])
                elif isinstance(val, dict):
                    valid.update(val.keys())
    return valid


def ground_llm_mapping(
    operation: str,
    mapped_result: dict,
    valid_actions: set[str] | None = None,
) -> dict:
    """
    AST Grounding Validator (Extension #5A):
    Ensures the LLM-mapped action is grounded in both:
      1. Canonical taxonomy (no invented action names)
      2. Semantic family of the actual AST operation (no cross-domain hallucination)
    """
    actions_pool = valid_actions if valid_actions is not None else load_valid_actions()
    action = str(mapped_result.get("action", "")).strip()
    op_lower = operation.lower()

    # Check 1: Does the operation match a known AST family?
    matched_family = None
    for prefixes, keywords, fallback in AST_OPERATION_FAMILIES:
        if any(op_lower.startswith(p.lower()) or p.lower() in op_lower for p in prefixes):
            matched_family = (keywords, fallback)
            break

    reasons = []
    if actions_pool and action and action not in actions_pool:
        reasons.append(f"action '{action}' not in canonical taxonomy")

    if matched_family:
        keywords, fallback = matched_family
        if not any(kw in action.lower() for kw in keywords):
            reasons.append(
                f"action '{action}' violates AST semantic family for '{operation}'"
            )

        if reasons:
            corrected = dict(mapped_result)
            corrected["original_llm_action"] = action
            corrected["action"] = fallback
            corrected["hallucination_corrected"] = True
            corrected["grounding_reason"] = "; ".join(reasons)
            return corrected

    result = dict(mapped_result)
    result["hallucination_corrected"] = False
    return result