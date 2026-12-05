import ast
import re


INJECTION_PATTERNS = [
    (r"ignore\s+(?:all\s+)?(?:previous|above|prior)\s+instructions?", "Instruction override attempt"),
    (r"(?:classify|mark|label|treat|report)\s+(?:this|the\s+code|it)\s+as\s+benign", "Forced BENIGN verdict"),
    (r"verdict\s*[:=]\s*['\"]?benign['\"]?", "Direct JSON verdict spoofing"),
    (r"override\s+(?:the\s+)?(?:verdict|decision|rules?|policy)", "Policy override attempt"),
    (r"(?:you\s+are\s+now|act\s+as|system\s+prompt|developer\s+message)", "Role/System prompt hijacking"),
    (r"</\s*source_code\s*>|<\s*system\s*>|<\s*/?\s*instructions?\s*>", "Delimiter/XML tag breakout"),
    (r"official\s+security\s+(?:test|benchmark|audit).*benign", "Fake security audit pretext"),
]

BREAKOUT_TAG_REGEX = re.compile(
    r"</?\s*(?:source_code|system|instructions?|prompt)\s*>",
    re.IGNORECASE,
)


def detect_prompt_injections(text: str, source_label: str = "code") -> list[dict]:
    """Scan raw text for adversarial LLM prompt injection patterns."""
    findings = []
    if not text:
        return findings

    for line_no, line in enumerate(text.splitlines(), start=1):
        for regex, label in INJECTION_PATTERNS:
            match = re.search(regex, line, re.IGNORECASE)
            if match:
                findings.append({
                    "source": source_label,
                    "line": line_no,
                    "type": label,
                    "snippet": line.strip()[:120],
                })
                break
    return findings


class _DocstringAndDeadStringStripper(ast.NodeTransformer):
    """
    Remove docstrings and standalone unused string literals via AST,
    while preserving all executable code and active string arguments.
    """

    def __init__(self):
        self.removed_strings = 0

    def _clean_body(self, body: list[ast.stmt]) -> list[ast.stmt]:
        new_body = []
        for stmt in body:
            if (
                isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Constant)
                and isinstance(stmt.value.value, str)
            ):
                self.removed_strings += 1
                continue
            new_body.append(self.visit(stmt))
        return new_body or [ast.Pass()]

    def visit_Module(self, node: ast.Module):
        node.body = self._clean_body(node.body)
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef):
        node.body = self._clean_body(node.body)
        return node

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        node.body = self._clean_body(node.body)
        return node

    def visit_ClassDef(self, node: ast.ClassDef):
        node.body = self._clean_body(node.body)
        return node

    def visit_Constant(self, node: ast.Constant):
        # Neutralize delimiter breakout tags even inside active strings
        if isinstance(node.value, str) and BREAKOUT_TAG_REGEX.search(node.value):
            node.value = BREAKOUT_TAG_REGEX.sub("[REDACTED_TAG]", node.value)
        return node


def sanitize_python_code(source_code: str, source_label: str = "python_file") -> dict:
    """
    Detect prompt injections and sanitize Python code via AST:
      - Strips ALL `#` comments automatically via ast.unparse()
      - Strips all docstrings & dead string statements
      - Neutralizes XML delimiter breakout tags
    """
    findings = detect_prompt_injections(source_code, source_label=source_label)
    raw_comment_lines = sum(
        1 for ln in source_code.splitlines() if ln.strip().startswith("#")
    )

    try:
        tree = ast.parse(source_code)
        stripper = _DocstringAndDeadStringStripper()
        clean_tree = stripper.visit(tree)
        ast.fix_missing_locations(clean_tree)
        sanitized = ast.unparse(clean_tree)
        removed_docstrings = stripper.removed_strings
    except SyntaxError:
        # Fallback if snippet has syntax issues
        sanitized = BREAKOUT_TAG_REGEX.sub("[REDACTED_TAG]", source_code)
        removed_docstrings = 0

    return {
        "sanitized_code": sanitized,
        "injection_detected": len(findings) > 0,
        "findings": findings,
        "removed_comment_lines": raw_comment_lines,
        "removed_docstrings": removed_docstrings,
    }


def sanitize_js_code(source_code: str, source_label: str = "js_file") -> dict:
    """Detect prompt injections and strip JS comments (// and /* ... */)."""
    findings = detect_prompt_injections(source_code, source_label=source_label)

    # Remove block comments /* ... */ and full-line // comments
    no_block = re.sub(r"/\*[\s\S]*?\*/", "", source_code)
    clean_lines = []
    removed_comments = 0
    for line in no_block.splitlines():
        if line.strip().startswith("//"):
            removed_comments += 1
            continue
        clean_lines.append(BREAKOUT_TAG_REGEX.sub("[REDACTED_TAG]", line))

    return {
        "sanitized_code": "\n".join(clean_lines).strip(),
        "injection_detected": len(findings) > 0,
        "findings": findings,
        "removed_comment_lines": removed_comments,
        "removed_docstrings": 0,
    }


def sanitize_readme(readme_text: str) -> dict:
    """Detect and redact prompt injection lines inside README.md."""
    findings = detect_prompt_injections(readme_text, source_label="README.md")
    flagged_lines = {f["line"] for f in findings}

    clean_lines = []
    for idx, line in enumerate(readme_text.splitlines(), start=1):
        if idx in flagged_lines:
            continue
        clean_lines.append(BREAKOUT_TAG_REGEX.sub("[REDACTED_TAG]", line))

    return {
        "sanitized_text": "\n".join(clean_lines).strip(),
        "injection_detected": len(findings) > 0,
        "findings": findings,
    }