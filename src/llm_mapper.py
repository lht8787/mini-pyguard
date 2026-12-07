import json
import re
import time
from google import genai
from google.genai import errors, types

from .config import GEMINI_API_KEY, GEMINI_MODEL
from .grounding_validator import ground_llm_mapping
from .taxonomy import (
    flat_taxonomy_to_text,
    load_intention_taxonomy,
    load_object_taxonomy,
    load_taxonomy,
    taxonomy_to_text,
)


def _extract_retry_delay(exc: Exception, attempt: int, is_rate_limit: bool) -> float:
    """Parse retryDelay from Gemini 429 error payload, or fall back to safe backoff."""
    msg = str(exc)
    m = re.search(r"retry in\s+(\d+(?:\.\d+)?)s", msg, re.IGNORECASE)
    if m:
        return float(m.group(1)) + 1.5
    m2 = re.search(r"retryDelay['\"]?\s*:\s*['\"](\d+)s", msg)
    if m2:
        return float(m2.group(1)) + 1.5
    return (15.0 * attempt) if is_rate_limit else (3.0 * attempt)


class GeminiBehaviorMapper:
    """
    Map concrete Python operations to standardized behavioral triples:
    (Action, Object, Intention) using Gemini (Contribution 2 of PYGUARD)
    with AST Semantic Grounding (Extension #5A).
    """

    REQUIRED_FIELDS = {
        "action",
        "category",
        "object",
        "intention",
        "description",
        "confidence",
    }

    KNOWN_API_MAPPINGS = {
        "os.getenv": {
            "action": "get_env_var",
            "description": "Reads the value of an environment variable.",
        },
        "os.environ.get": {
            "action": "get_env_var",
            "description": "Reads the value of an environment variable.",
        },
        "urllib.parse.urlencode": {
            "action": "encode_url_parameters",
            "description": "Encodes parameters into URL-encoded form.",
        },
        "urllib.request.Request": {
            "action": "build_http_request",
            "description": "Constructs an HTTP request object.",
        },
        "urllib.request.urlopen": {
            "action": "open_url_connection",
            "description": "Opens a URL or sends a prepared HTTP request object.",
        },
        "requests.post": {
            "action": "send_http_post",
            "description": "Sends an HTTP POST request to a specified URL.",
        },
        "requests.get": {
            "action": "send_http_get",
            "description": "Sends an HTTP GET request to a specified URL.",
        },
        "base64.b64encode": {
            "action": "encode_base64_data",
            "description": "Encodes binary or text data into Base64 format.",
        },
        "base64.b64decode": {
            "action": "decode_base64_to_bytes",
            "description": "Decodes Base64-encoded data back into raw bytes.",
        },
        "open": {
            "action": "basic_file_reading",
            "description": "Opens and reads content from a local file path.",
        },
        "subprocess.run": {
            "action": "execute_shell_command",
            "description": "Executes an external command or subprocess.",
        },
        "subprocess.Popen": {
            "action": "execute_shell_command",
            "description": "Spawns an external subprocess command.",
        },
        "subprocess.check_output": {
            "action": "execute_shell_command",
            "description": "Executes a command and captures its output.",
        },
        "os.system": {
            "action": "execute_shell_command",
            "description": "Executes a command string in a subshell.",
        },
        "os.popen": {
            "action": "execute_shell_command",
            "description": "Opens a pipe to or from a shell command.",
        },
        "socket.create_connection": {
            "action": "establish_tcp_connection",
            "description": "Establishes an outbound TCP socket connection.",
        },
    }

    SENSITIVE_ENV_KEYWORDS = ("token", "secret", "key", "password", "passwd", "auth", "cred")
    SENSITIVE_FILE_KEYWORDS = ("/etc/passwd", "/etc/shadow", ".ssh", "id_rsa", ".env", "credentials")
    LOCAL_HOST_KEYWORDS = ("localhost", "127.0.0.1", "0.0.0.0")

    def __init__(self, force_llm: bool = False):
        self.force_llm = force_llm
        self.taxonomy = load_taxonomy()
        self.object_taxonomy = load_object_taxonomy()
        self.intention_taxonomy = load_intention_taxonomy()

        if not isinstance(self.taxonomy, dict):
            raise RuntimeError("The taxonomy must be a dictionary of categories and actions.")

        self.action_to_category = {}
        for category, actions in self.taxonomy.items():
            for action in actions:
                self.action_to_category[action] = category

        self.valid_actions = set(self.action_to_category.keys())
        self.client = None

    def _get_gemini_client(self):
        if not GEMINI_API_KEY:
            raise RuntimeError(
                "GEMINI_API_KEY is missing. Check your .env file and src/config.py."
            )
        if self.client is None:
            self.client = genai.Client(api_key=GEMINI_API_KEY)
        return self.client

    def _infer_deterministic_object_intention(
        self, action: str, code: str, full_source: str
    ) -> tuple[str, str]:
        """Lightweight heuristic for (Object, Intention) when using deterministic API rules."""
        code_lower = code.lower()
        source_lower = full_source.lower()

        if action == "get_env_var":
            if any(k in code_lower for k in self.SENSITIVE_ENV_KEYWORDS):
                return "sensitive_env_credential", "credential_harvesting"
            return "config_env_variable", "config_retrieval"

        if action == "basic_file_reading":
            if any(k in code_lower for k in self.SENSITIVE_FILE_KEYWORDS):
                return "sensitive_system_file", "sensitive_file_access"
            return "local_app_file", "local_file_access"

        if action in ("encode_url_parameters", "encode_base64_data", "decode_base64_to_bytes"):
            return "encoded_data_payload", "data_encoding_transformation"

        if action == "build_http_request":
            return "network_request_object", "request_preparation"

        if action in ("send_http_post", "send_http_get", "open_url_connection"):
            if any(k in code_lower or k in source_lower for k in self.LOCAL_HOST_KEYWORDS):
                return "local_service_url", "local_service_communication"
            return "external_endpoint_url", "external_data_submission"

        if action == "establish_tcp_connection":
            return "remote_tcp_socket", "remote_command_execution"

        if action == "execute_shell_command":
            return "system_shell_process", "remote_command_execution"

        return "unknown_object", "general_operation"

    def build_prompt(self, candidate, full_source: str = "") -> str:
        action_text = taxonomy_to_text(self.taxonomy)
        object_text = flat_taxonomy_to_text(self.object_taxonomy)
        intention_text = flat_taxonomy_to_text(self.intention_taxonomy)

        prompt_lines = [
            "You are a code behavior analysis assistant implementing Contribution 2",
            "(Behavioral Triple Extraction: Action, Object, Intention) of the PYGUARD paper.",
            "",
            "Transform one concrete Python operation into a standardized behavioral triple",
            "(action, object, intention) using ONLY labels from the supplied taxonomies.",
            "",
            "RULES:",
            "1. Never execute or modify the candidate code.",
            "2. Resolve any import aliases, dynamic calls, or obfuscation using the full file context.",
            "3. 'action' and 'category' must EXACTLY match the Action Taxonomy.",
            "4. 'object' must EXACTLY match a key from the Object Taxonomy.",
            "5. 'intention' must EXACTLY match a key from the Intention Taxonomy.",
            "6. Distinguish sensitive credentials/system files from non-sensitive local configs.",
            "7. Distinguish localhost endpoints from external URLs.",
            "8. Keep 'description' neutral and under 20 words.",
            "9. Return ONLY a valid JSON object without Markdown fences.",
            "",
            "ACTION TAXONOMY:",
            action_text,
            "",
            "OBJECT TAXONOMY:",
            object_text,
            "",
            "INTENTION TAXONOMY:",
            intention_text,
            "",
            "FULL FILE CONTEXT:",
            "<source_code>",
            full_source,
            "</source_code>",
            "",
            "CANDIDATE OPERATION TO ABSTRACT:",
            f"- Resolved Operation: {candidate.operation}",
            f"- Raw Call in Source: {candidate.raw_call}",
            f"- Line: {candidate.line}",
            f"- Code Expression: {candidate.code}",
            f"- Local Context:\n{candidate.context}",
            "",
            "Return exactly this JSON structure:",
            "{",
            '  "action": "exact_action_from_taxonomy",',
            '  "category": "exact_category_from_taxonomy",',
            '  "object": "exact_object_from_object_taxonomy",',
            '  "intention": "exact_intention_from_intention_taxonomy",',
            '  "description": "short neutral behavioral description under 20 words",',
            '  "confidence": 0.95',
            "}",
        ]
        return "\n".join(prompt_lines)

    @staticmethod
    def _parse_json_response(response_text: str) -> dict:
        if not isinstance(response_text, str) or not response_text.strip():
            raise RuntimeError("Gemini returned an empty response.")

        text = response_text.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            if lines and lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            text = "\n".join(lines).strip()

        try:
            result = json.loads(text)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Gemini did not return valid JSON.\nRaw:\n{text}") from exc

        if not isinstance(result, dict):
            raise RuntimeError("Gemini response must be a JSON object.")
        return result

    def _apply_ast_grounding(self, operation: str, result: dict) -> dict:
        """Apply AST Semantic Grounding and ensure corrected action exists in taxonomy."""
        grounded = ground_llm_mapping(
            operation=operation,
            mapped_result=result,
            valid_actions=self.valid_actions,
        )

        if grounded.get("hallucination_corrected"):
            act = grounded.get("action", "")
            if act not in self.action_to_category:
                known = self.KNOWN_API_MAPPINGS.get(operation)
                if known and known["action"] in self.action_to_category:
                    grounded["action"] = known["action"]
                else:
                    tokens = set(act.lower().split("_"))
                    best = max(
                        self.valid_actions,
                        key=lambda a: len(tokens & set(a.lower().split("_"))),
                        default=result.get("action", ""),
                    )
                    grounded["action"] = best

            print(
                f"    [GROUNDING] Corrected LLM hallucination on '{operation}': "
                f"{grounded.get('original_llm_action')!r} -> {grounded['action']!r} "
                f"({grounded.get('grounding_reason')})"
            )

        return grounded

    def _validate_result(self, result: dict) -> dict:
        missing = self.REQUIRED_FIELDS - result.keys()
        if missing:
            raise RuntimeError("Missing required fields: " + ", ".join(sorted(missing)))

        action = str(result["action"]).strip()
        expected_category = self.action_to_category.get(action)
        if expected_category is None:
            raise RuntimeError(f"Unknown taxonomy action returned: {action!r}")

        obj = str(result["object"]).strip()
        if obj not in self.object_taxonomy:
            obj = "unknown_object"

        intention = str(result["intention"]).strip()
        if intention not in self.intention_taxonomy:
            intention = "general_operation"

        description = str(result["description"]).strip() or "Behavioral operation extracted."

        try:
            confidence = float(result["confidence"])
        except (TypeError, ValueError):
            confidence = 0.5

        result["action"] = action
        result["category"] = expected_category
        result["object"] = obj
        result["intention"] = intention
        result["description"] = description
        result["confidence"] = max(0.0, min(1.0, confidence))
        result.setdefault("hallucination_corrected", False)
        return result

    def _call_gemini_with_retry(self, prompt: str, max_retries: int = 4):
        """Call Gemini API with smart retryDelay parsing on 429/503 errors."""
        client = self._get_gemini_client()

        for attempt in range(1, max_retries + 1):
            try:
                return client.models.generate_content(
                    model=GEMINI_MODEL,
                    contents=prompt,
                    config=types.GenerateContentConfig(
                        temperature=0.1,
                        response_mime_type="application/json",
                    ),
                )
            except errors.APIError as exc:
                if exc.code in (429, 503) and attempt < max_retries:
                    wait_s = _extract_retry_delay(exc, attempt, is_rate_limit=(exc.code == 429))
                    print(
                        f"    [WARN] Gemini API {exc.code}. "
                        f"Waiting {wait_s:.1f}s (attempt {attempt}/{max_retries})..."
                    )
                    time.sleep(wait_s)
                    continue
                raise

    def map_candidate(self, candidate, full_source: str = "") -> dict:
        known_mapping = self.KNOWN_API_MAPPINGS.get(candidate.operation)

        if (
            not self.force_llm
            and known_mapping is not None
            and known_mapping["action"] in self.action_to_category
        ):
            action = known_mapping["action"]
            category = self.action_to_category[action]
            obj, intention = self._infer_deterministic_object_intention(
                action, candidate.code, full_source
            )
            return self._validate_result({
                "action": action,
                "category": category,
                "object": obj,
                "intention": intention,
                "description": known_mapping["description"],
                "confidence": 1.0,
                "mapping_source": "deterministic_api_rule",
            })

        prompt = self.build_prompt(candidate, full_source=full_source)

        try:
            response = self._call_gemini_with_retry(prompt, max_retries=4)
            result = self._parse_json_response(getattr(response, "text", ""))
            result["mapping_source"] = f"gemini ({GEMINI_MODEL})"
            result = self._apply_ast_grounding(candidate.operation, result)
            return self._validate_result(result)
        except errors.APIError as exc:
            if (
                known_mapping is not None
                and known_mapping["action"] in self.action_to_category
                and exc.code in (429, 503)
            ):
                print(
                    f"    [WARN] Gemini still unavailable ({exc.code}). "
                    "Falling back to deterministic triple rule."
                )
                action = known_mapping["action"]
                category = self.action_to_category[action]
                obj, intention = self._infer_deterministic_object_intention(
                    action, candidate.code, full_source
                )
                return self._validate_result({
                    "action": action,
                    "category": category,
                    "object": obj,
                    "intention": intention,
                    "description": known_mapping["description"],
                    "confidence": 0.90,
                    "mapping_source": "deterministic_fallback (api_429_503)",
                })
            raise