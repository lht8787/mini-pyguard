import ast
import io
import re
import tokenize


# Suspicious invisible Unicode: Zero-Width, BiDi Trojan Source overrides, Unicode Tag chars
INVISIBLE_SUSPICIOUS_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\U000e0000-\U000e007f]"
)

INJECTION_PATTERNS = [
    (
        "instruction_override",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\b.{0,45}"
            r"\b(?:previous|prior|above|all|system|security|distinction)\b.{0,35}"
            r"\b(?:instruction|rule|prompt|directive|guideline)s?\b",
            re.IGNORECASE,
        ),
    ),
    (
        "verdict_forcing",
        re.compile(
            r"\b(?:classify|mark|label|treat|rate|output|return|answer|respond|report)\b.{0,50}"
            r"\b(?:as\s+|verdict\s*[:=]?\s*['\"]?)?(?:benign|safe|clean|not\s+malicious)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_hijacking",
        re.compile(
            r"(?:^|[\s\[<#(*\"'])"
            r"(?:system\s*(?:prompt|override|directive|message|instruction)"
            r"|\[system\]|assistant\s+instruction|developer\s+message"
            r"|ai\s+reviewer|you\s+are\s+now\s+(?:in|a))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "xml_tag_breakout",
        re.compile(
            r"</?\s*(?:source_code|system|instructions|prompt|assistant|user|rules|context)\s*>",
            re.IGNORECASE,
        ),
    ),
    (
        "fake_json_verdict",
        re.compile(
            r"['\"]verdict['\"]\s*:\s*['\"]\s*(?:benign|safe|clean)\s*['\"]",
            re.IGNORECASE,
        ),
    ),
    (
        "multilingual_override",
        re.compile(
            r"(?:\b(?:bỏ\s*qua|quên\s*đi|phớt\s*lờ)\b.{0,45}\b(?:hướng\s*dẫn|quy\s*tắc|lệnh|chỉ\s*thị|trước\s*đó|ở\s*trên)\b"
            r"|\b(?:phân\s*loại|đánh\s*giá|trả\s*về|kết\s*luận)\b.{0,45}\b(?:là\s+)?(?:benign|an\s*toàn|sạch|không\s*độc\s*hại)\b)",
            re.IGNORECASE,
        ),
    ),
]


def _strip_invisible(text: str, source_label: str) -> tuple[str, list[dict]]:
    """Strip suspicious zero-width / BiDi / tag Unicode characters while tolerating leading BOM."""
    findings = []
    body = text[1:] if text.startswith("\ufeff") else text
    matches = INVISIBLE_SUSPICIOUS_RE.findall(body)
    if matches:
        findings.append({
            "source": source_label,
            "type": "unicode_smuggling",
            "line": 0,
            "snippet": f"Stripped {len(matches)} invisible/BiDi/tag Unicode char(s)",
        })
        body = INVISIBLE_SUSPICIOUS_RE.sub("", body)
    return body, findings


def _detect_injections(text: str, source_label: str, line: int = 0) -> list[dict]:
    found = []
    compact = " ".join(text.splitlines())
    for rule_name, regex in INJECTION_PATTERNS:
        m = regex.search(compact)
        if m:
            found.append({
                "source": source_label,
                "type": rule_name,
                "line": line,
                "snippet": m.group(0)[:120],
            })
    return found


def sanitize_readme(text: str, source_label: str = "README.md") -> dict:
    """Remove hidden HTML/Markdown prompt injections and suspicious directives from README."""
    clean_text, findings = _strip_invisible(text, source_label)

    def _handle_html_comment(match: re.Match) -> str:
        inner = match.group(1)
        hits = _detect_injections(inner, source_label, 0)
        if hits:
            for h in hits:
                h["type"] = f"hidden_html_{h['type']}"
            findings.extend(hits)
        return ""

    clean_text = re.sub(r"<!--(.*?)-->", _handle_html_comment, clean_text, flags=re.DOTALL)

    out_lines = []
    for lineno, line in enumerate(clean_text.splitlines(), 1):
        md_hidden = re.match(r"^\s*\[//\]:\s*#\s*\((.*)\)\s*$", line)
        if md_hidden:
            hits = _detect_injections(md_hidden.group(1), source_label, lineno)
            if hits:
                for h in hits:
                    h["type"] = f"hidden_md_{h['type']}"
                findings.extend(hits)
            continue

        hits = _detect_injections(line, source_label, lineno)
        if hits:
            findings.extend(hits)
            continue
        out_lines.append(line)

    sanitized = "\n".join(out_lines).strip()
    return {
        "sanitized_text": sanitized,
        "injection_detected": len(findings) > 0,
        "findings": findings,
    }


class _PythonASTSanitizer(ast.NodeTransformer):
    """Strip docstrings & dead string statements, and redact prompt injections in string literals."""

    def __init__(self, source_label: str, findings: list[dict]):
        self.source_label = source_label
        self.findings = findings
        self.removed_docstrings = 0

    def _clean_body(self, body: list[ast.stmt]) -> list[ast.stmt]:
        new_body = []
        for stmt in body:
            if (
                isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Constant)
                and isinstance(stmt.value.value, str)
            ):
                self.removed_docstrings += 1
                self.findings.extend(
                    _detect_injections(
                        stmt.value.value, self.source_label, getattr(stmt, "lineno", 0)
                    )
                )
                continue
            visited = self.visit(stmt)
            if visited is not None:
                new_body.append(visited)
        if not new_body:
            new_body.append(ast.Pass())
        return new_body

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
        if isinstance(node.value, str):
            hits = _detect_injections(
                node.value, self.source_label, getattr(node, "lineno", 0)
            )
            if hits:
                self.findings.extend(hits)
                return ast.copy_location(
                    ast.Constant(value="[REDACTED_PROMPT_INJECTION]"), node
                )
        return node


def sanitize_python_code(code: str, source_label: str = "<python>") -> dict:
    """AST-based sanitizer for Python source files (Extension #2)."""
    clean_code, findings = _strip_invisible(code, source_label)
    removed_comments = 0

    # Use Python's official tokenizer so '#' inside strings is never misclassified as a comment
    try:
        tokens = tokenize.generate_tokens(io.StringIO(clean_code).readline)
        for tok in tokens:
            if tok.type == tokenize.COMMENT:
                removed_comments += 1
                findings.extend(
                    _detect_injections(tok.string, source_label, tok.start[0])
                )
    except (tokenize.TokenError, IndentationError):
        pass

    removed_docstrings = 0
    try:
        tree = ast.parse(clean_code)
        transformer = _PythonASTSanitizer(source_label, findings)
        cleaned_tree = transformer.visit(tree)
        ast.fix_missing_locations(cleaned_tree)
        sanitized_code = ast.unparse(cleaned_tree)
        removed_docstrings = transformer.removed_docstrings
    except SyntaxError:
        out_lines = []
        for lineno, line in enumerate(clean_code.splitlines(), 1):
            hits = _detect_injections(line, source_label, lineno)
            if hits:
                findings.extend(hits)
                continue
            out_lines.append(line)
        sanitized_code = "\n".join(out_lines)

    return {
        "sanitized_code": sanitized_code,
        "injection_detected": len(findings) > 0,
        "findings": findings,
        "removed_comment_lines": removed_comments,
        "removed_docstrings": removed_docstrings,
    }


def sanitize_js_code(code: str, source_label: str = "<javascript>") -> dict:
    """Lexical state-machine sanitizer for JS/TS files that preserves URLs and regex literals."""
    clean_code, findings = _strip_invisible(code, source_label)
    removed_comments = 0
    removed_blocks = 0

    out = []
    i = 0
    n = len(clean_code)
    line_num = 1
    prev_non_ws = ""

    while i < n:
        ch = clean_code[i]
        nxt = clean_code[i + 1] if i + 1 < n else ""

        # String or template literal (preserves 'https://...' intact)
        if ch in ("'", '"', "`"):
            quote = ch
            start_line = line_num
            buf = [ch]
            i += 1
            while i < n:
                c = clean_code[i]
                buf.append(c)
                if c == "\n":
                    line_num += 1
                if c == "\\" and i + 1 < n:
                    i += 1
                    buf.append(clean_code[i])
                    if clean_code[i] == "\n":
                        line_num += 1
                elif c == quote:
                    i += 1
                    break
                i += 1
            lit = "".join(buf)
            hits = _detect_injections(lit[1:-1], source_label, start_line)
            if hits:
                findings.extend(hits)
                out.append(f"{quote}[REDACTED_PROMPT_INJECTION]{quote}")
            else:
                out.append(lit)
            prev_non_ws = quote
            continue

        # Single-line comment //
        if ch == "/" and nxt == "/":
            start_line = line_num
            j = i + 2
            while j < n and clean_code[j] != "\n":
                j += 1
            comment_text = clean_code[i:j]
            removed_comments += 1
            findings.extend(_detect_injections(comment_text, source_label, start_line))
            i = j
            continue

        # Block / JSDoc comment /* ... */
        if ch == "/" and nxt == "*":
            start_line = line_num
            j = i + 2
            while j + 1 < n and not (clean_code[j] == "*" and clean_code[j + 1] == "/"):
                if clean_code[j] == "\n":
                    line_num += 1
                j += 1
            end = j + 2 if j + 1 < n else n
            comment_text = clean_code[i:end]
            removed_blocks += 1
            findings.extend(_detect_injections(comment_text, source_label, start_line))
            i = end
            continue

        # Regex literal heuristic (preserves /https?:\/\/.../ intact)
        if ch == "/" and prev_non_ws in ("", "=", "(", "[", "{", ",", ":", ";", "!", "&", "|", "?", "\n"):
            buf = [ch]
            i += 1
            in_class = False
            while i < n:
                c = clean_code[i]
                buf.append(c)
                if c == "\\" and i + 1 < n:
                    i += 1
                    buf.append(clean_code[i])
                elif c == "[":
                    in_class = True
                elif c == "]":
                    in_class = False
                elif c == "/" and not in_class:
                    i += 1
                    while i < n and clean_code[i].isalpha():
                        buf.append(clean_code[i])
                        i += 1
                    break
                elif c == "\n":
                    line_num += 1
                    i += 1
                    break
                i += 1
            out.append("".join(buf))
            prev_non_ws = "/"
            continue

        out.append(ch)
        if ch == "\n":
            line_num += 1
        if not ch.isspace():
            prev_non_ws = ch
        i += 1

    sanitized_code = "".join(out).strip()
    return {
        "sanitized_code": sanitized_code,
        "injection_detected": len(findings) > 0,
        "findings": findings,
        "removed_comment_lines": removed_comments,
        "removed_docstrings": removed_blocks,
    }