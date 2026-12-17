import ast
import base64
from dataclasses import dataclass
from typing import Any

from .code_sanitizer import convert_py2_to_py3_light


@dataclass
class CandidateOperation:
    operation: str
    raw_call: str
    code: str
    line: int
    col: int
    exec_order: int
    context: str


INTERESTING_PREFIXES = (
    "os.", "requests.", "urllib.", "subprocess.", "socket.",
    "base64.", "pathlib.", "shutil.", "hashlib.", "sqlite3.",
    "winreg.", "threading.", "multiprocessing.",
    "platform.", "psutil.", "pty.", "httpx.", "importlib.",
    "ctypes.", "builtins.",
)

BUILTIN_INTERESTING = {
    "open",
    "exec",
    "eval",
    "compile",
    "__import__",
    "getattr",
    "__subclasses__",
}

FILE_READ_METHODS = {"open", "read", "readlines", "read_text", "read_bytes"}
FILE_WRITE_METHODS = {"write", "writelines", "write_text", "write_bytes"}
IGNORED_CHAIN_METHODS = {"encode", "decode", "strip", "split", "join", "format"}


def _attr_chain(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        left = _attr_chain(node.value)
        return f"{left}.{node.attr}" if left else node.attr
    return ""


def eval_const_expr(node: ast.AST, const_env: dict[str, Any]) -> Any:
    """
    Local Constant Propagation & Deobfuscation (Ext #3 v3):
    Folds '+', ''.join([...]), XOR generator expressions, slice reversal [::-1],
    chr(), bytes.fromhex(), base64.b64decode(), and .decode().
    """
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name) and node.id in const_env:
        return const_env[node.id]
    if isinstance(node, ast.List):
        vals = [eval_const_expr(e, const_env) for e in node.elts]
        return vals if all(v is not None for v in vals) else None
    if isinstance(node, ast.Tuple):
        vals = [eval_const_expr(e, const_env) for e in node.elts]
        return tuple(vals) if all(v is not None for v in vals) else None
    if isinstance(node, ast.UnaryOp):
        v = eval_const_expr(node.operand, const_env)
        if isinstance(v, (int, float)):
            if isinstance(node.op, ast.USub):
                return -v
            if isinstance(node.op, ast.UAdd):
                return +v
            if isinstance(node.op, ast.Invert) and isinstance(v, int):
                return ~v
    if isinstance(node, ast.BinOp):
        l = eval_const_expr(node.left, const_env)
        r = eval_const_expr(node.right, const_env)
        if isinstance(node.op, ast.Add) and isinstance(l, str) and isinstance(r, str):
            return l + r
        if isinstance(node.op, ast.BitXor) and isinstance(l, int) and isinstance(r, int):
            return l ^ r
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
        base_val = eval_const_expr(node.value, const_env)
        step = eval_const_expr(node.slice.step, const_env) if node.slice.step else None
        if isinstance(base_val, str) and step == -1 and node.slice.lower is None and node.slice.upper is None:
            return base_val[::-1]
    if isinstance(node, ast.Call):
        fn = _attr_chain(node.func)
        if fn == "chr" and len(node.args) == 1:
            v = eval_const_expr(node.args[0], const_env)
            if isinstance(v, int) and 0 <= v <= 0x10FFFF:
                return chr(v)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "join" and len(node.args) == 1:
            sep = eval_const_expr(node.func.value, const_env)
            arg_val = eval_const_expr(node.args[0], const_env)
            if isinstance(sep, str) and isinstance(arg_val, (list, tuple)) and all(isinstance(x, str) for x in arg_val):
                return sep.join(arg_val)
            if isinstance(sep, str) and isinstance(node.args[0], ast.GeneratorExp):
                gen = node.args[0]
                if len(gen.generators) == 1:
                    g = gen.generators[0]
                    seq = eval_const_expr(g.iter, const_env)
                    if isinstance(seq, (list, tuple)) and isinstance(g.target, ast.Name):
                        chars = []
                        for item in seq:
                            local_env = dict(const_env)
                            local_env[g.target.id] = item
                            cval = eval_const_expr(gen.elt, local_env)
                            if isinstance(cval, str):
                                chars.append(cval)
                        if len(chars) == len(seq):
                            return sep.join(chars)
        if fn in ("base64.b64decode", "b64decode") and node.args:
            v = eval_const_expr(node.args[0], const_env)
            if isinstance(v, (str, bytes)):
                try:
                    raw = v.encode("utf-8") if isinstance(v, str) else v
                    return base64.b64decode(raw).decode("utf-8", errors="ignore")
                except Exception:
                    return None
        if fn == "bytes.fromhex" and node.args:
            v = eval_const_expr(node.args[0], const_env)
            if isinstance(v, str):
                try:
                    return bytes.fromhex(v).decode("utf-8", errors="ignore")
                except Exception:
                    return None
        if isinstance(node.func, ast.Attribute) and node.func.attr == "decode":
            inner = eval_const_expr(node.func.value, const_env)
            if isinstance(inner, str):
                return inner
    return None


class AliasAwareVisitor(ast.NodeVisitor):
    """
    AST Visitor v3: resolves import aliases, local constant propagation,
    dynamic reflection (getattr/__import__/importlib/globals/__subclasses__),
    and preserves true execution order.
    """

    def __init__(self, source_code: str):
        self.source_code = source_code
        self.lines = source_code.splitlines()
        self.aliases: dict[str, str] = {}
        self.const_env: dict[str, Any] = {}
        self.candidates: list[CandidateOperation] = []
        self._order_counter = 0

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            asname = alias.asname or alias.name
            self.aliases[asname] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        module = node.module or ""
        for alias in node.names:
            asname = alias.asname or alias.name
            full_target = f"{module}.{alias.name}" if module else alias.name
            self.aliases[asname] = full_target
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign):
        cval = eval_const_expr(node.value, self.const_env)
        for tgt in node.targets:
            if not isinstance(tgt, ast.Name):
                continue
            if cval is not None:
                self.const_env[tgt.id] = cval

            if isinstance(node.value, ast.Call):
                r_fn, _ = self._resolve_call_name(node.value.func)
                if r_fn in ("__import__", "importlib.import_module") and node.value.args:
                    mod_val = eval_const_expr(node.value.args[0], self.const_env)
                    if isinstance(mod_val, str) and mod_val:
                        self.aliases[tgt.id] = mod_val
                elif r_fn == "getattr" and len(node.value.args) >= 2:
                    attr_val = eval_const_expr(node.value.args[1], self.const_env)
                    if isinstance(attr_val, str) and attr_val:
                        base_mod = ast.unparse(node.value.args[0])
                        base_res = self.aliases.get(base_mod, base_mod)
                        if base_res in ("__builtins__", "builtins"):
                            self.aliases[tgt.id] = attr_val
                        else:
                            self.aliases[tgt.id] = f"{base_res}.{attr_val}"

            elif isinstance(node.value, ast.Subscript):
                key_val = eval_const_expr(node.value.slice, self.const_env)
                if isinstance(key_val, str) and key_val:
                    is_globals_call = (
                        isinstance(node.value.value, ast.Call)
                        and _attr_chain(node.value.value.func) in ("globals", "locals", "vars")
                    )
                    is_builtins_dict = _attr_chain(node.value.value) in ("__builtins__", "builtins.__dict__")
                    if is_globals_call or is_builtins_dict:
                        self.aliases[tgt.id] = key_val

        self.generic_visit(node)

    def _resolve_call_name(self, func_node: ast.AST) -> tuple[str | None, str | None]:
        """Return (resolved_canonical_name, raw_call_name)."""
        if isinstance(func_node, ast.Name):
            raw = func_node.id
            resolved = self.aliases.get(raw, raw)
            return resolved, raw

        if isinstance(func_node, ast.Call):
            inner_res, _ = self._resolve_call_name(func_node.func)
            if inner_res == "getattr" and len(func_node.args) >= 2:
                attr_val = eval_const_expr(func_node.args[1], self.const_env)
                if isinstance(attr_val, str) and attr_val:
                    base_mod = ast.unparse(func_node.args[0])
                    base_res = self.aliases.get(base_mod, base_mod)
                    resolved = attr_val if base_res in ("__builtins__", "builtins") else f"{base_res}.{attr_val}"
                    return resolved, f"getattr({base_mod}, {attr_val!r})"

        if isinstance(func_node, ast.Subscript):
            key_val = eval_const_expr(func_node.slice, self.const_env)
            if isinstance(key_val, str) and key_val:
                is_globals_call = (
                    isinstance(func_node.value, ast.Call)
                    and _attr_chain(func_node.value.func) in ("globals", "locals", "vars")
                )
                is_builtins_dict = _attr_chain(func_node.value) in ("__builtins__", "builtins.__dict__")
                if is_globals_call or is_builtins_dict:
                    return key_val, f"reflection[{key_val!r}]"

        if isinstance(func_node, ast.Attribute):
            if isinstance(func_node.value, ast.Call):
                inner_res, _ = self._resolve_call_name(func_node.value.func)
                if inner_res in ("__import__", "importlib.import_module") and func_node.value.args:
                    mod_val = eval_const_expr(func_node.value.args[0], self.const_env)
                    if isinstance(mod_val, str) and mod_val:
                        resolved = f"{mod_val}.{func_node.attr}"
                        return resolved, f"__import__({mod_val!r}).{func_node.attr}"

            if func_node.attr == "__subclasses__":
                return "__subclasses__", "__subclasses__"

            parts = []
            current = func_node
            while isinstance(current, ast.Attribute):
                parts.append(current.attr)
                current = current.value

            if isinstance(current, ast.Name):
                parts.append(current.id)
                raw_parts = list(reversed(parts))
                raw_name = ".".join(raw_parts)

                root = raw_parts[0]
                if root in self.aliases:
                    resolved_root = self.aliases[root]
                    resolved_name = ".".join([resolved_root] + raw_parts[1:])
                else:
                    resolved_name = raw_name
                return resolved_name, raw_name

            if isinstance(current, ast.Call):
                inner_resolved, _ = self._resolve_call_name(current.func)
                attr_chain = ".".join(reversed(parts))
                if inner_resolved:
                    return f"{inner_resolved}().{attr_chain}", attr_chain
                return attr_chain, attr_chain

        return None, None

    def visit_Subscript(self, node: ast.Subscript):
        """Capture sensitive dict-style accesses like os.environ['COMPUTERNAME']."""
        self.generic_visit(node)
        chain = _attr_chain(node.value)
        if chain:
            parts = chain.split(".")
            if parts[0] in self.aliases:
                parts[0] = self.aliases[parts[0]]
            resolved = ".".join(parts)
            if resolved == "os.environ":
                self._order_counter += 1
                line_number = getattr(node, "lineno", 1)
                col_offset = getattr(node, "col_offset", 0)
                self.candidates.append(
                    CandidateOperation(
                        operation="os.environ",
                        raw_call="os.environ",
                        code=ast.unparse(node),
                        line=line_number,
                        col=col_offset,
                        exec_order=self._order_counter,
                        context=self._extract_context(line_number),
                    )
                )

    def _extract_context(self, line_number: int) -> str:
        start = max(0, line_number - 4)
        end = min(len(self.lines), line_number + 4)
        return "\n".join(self.lines[start:end])

    def visit_Call(self, node: ast.Call):
        for arg in node.args:
            self.visit(arg)
        for kw in node.keywords:
            self.visit(kw.value)

        if isinstance(node.func, ast.Attribute):
            self.visit(node.func.value)

        resolved_name, raw_name = self._resolve_call_name(node.func)

        if resolved_name == "getattr" and len(node.args) >= 2:
            target_mod = ast.unparse(node.args[0])
            target_mod_resolved = self.aliases.get(target_mod, target_mod)
            attr_val = eval_const_expr(node.args[1], self.const_env)
            if isinstance(attr_val, str) and attr_val:
                if target_mod_resolved in ("__builtins__", "builtins"):
                    resolved_name = attr_val
                else:
                    resolved_name = f"{target_mod_resolved}.{attr_val}"
                raw_name = f"getattr({target_mod}, {attr_val!r})"

        if resolved_name and is_interesting_call(resolved_name):
            self._order_counter += 1
            line_number = getattr(node, "lineno", 1)
            col_offset = getattr(node, "col_offset", 0)
            self.candidates.append(
                CandidateOperation(
                    operation=resolved_name,
                    raw_call=raw_name or resolved_name,
                    code=ast.unparse(node),
                    line=line_number,
                    col=col_offset,
                    exec_order=self._order_counter,
                    context=self._extract_context(line_number),
                )
            )


def is_interesting_call(call_name: str) -> bool:
    """Return True for supported API prefixes, built-ins, reflection primitives, or file methods."""
    final_method = call_name.rsplit(".", 1)[-1]

    if "()." in call_name and final_method in IGNORED_CHAIN_METHODS:
        return False

    if call_name in ("pathlib.Path", "Path"):
        return False

    if call_name.startswith(INTERESTING_PREFIXES):
        return True

    if call_name in BUILTIN_INTERESTING:
        return True

    if final_method in FILE_READ_METHODS or final_method in FILE_WRITE_METHODS:
        return True

    return False



_FALLBACK_API_PATTERNS = [
    (r"\bos\.environ\s*\[[^\]]+\]", "os.environ"),
    (r"\b(?:os\.getenv|os\.environ\.get)\s*\(", "os.getenv"),
    (r"\bos\.(?:system|popen)\s*\(", "os.system"),
    (r"\bsubprocess\.(?:Popen|run|call|check_output|check_call)\s*\(", "subprocess.Popen"),
    (r"\bbase64\.(?:b64decode|b64encode)\s*\(", "base64.b64decode"),
    (r"\burllib\.request\.urlopen\s*\(", "urllib.request.urlopen"),
    (r"\burllib\.request\.Request\s*\(", "urllib.request.Request"),
    (r"\brequests\.(?:post|get|put|request)\s*\(", "requests.post"),
    (r"\bsocket\.(?:socket|create_connection)\s*\(", "socket.socket"),
    (r"\b(?:exec|eval|__import__)\s*\(", "exec"),
]


def _extract_candidates_fallback(source_code: str) -> list[CandidateOperation]:
    """Regex/line-based fallback when obfuscated/broken Python causes SyntaxError."""
    import re as _re
    lines = source_code.splitlines()
    candidates: list[CandidateOperation] = []
    order = 0
    for lineno, line in enumerate(lines, 1):
        code_part = line.split("#", 1)[0]
        if not code_part.strip():
            continue
        for pat, default_op in _FALLBACK_API_PATTERNS:
            for m in _re.finditer(pat, code_part):
                raw_txt = m.group(0).rstrip("(").strip()
                op = raw_txt if raw_txt.startswith(("os.", "subprocess.", "base64.", "urllib.", "requests.", "socket.")) else default_op
                if op.startswith("os.environ["):
                    op = "os.environ"
                order += 1
                start = max(0, lineno - 4)
                end = min(len(lines), lineno + 4)
                candidates.append(
                    CandidateOperation(
                        operation=op,
                        raw_call=raw_txt,
                        code=code_part.strip()[:200],
                        line=lineno,
                        col=m.start(),
                        exec_order=order,
                        context="\n".join(lines[start:end]),
                    )
                )
    candidates.sort(key=lambda c: (c.line, c.col))
    return candidates


def extract_candidates(source_code: str) -> list[CandidateOperation]:
    """
    Extract candidate API calls in true execution order with alias resolution,
    Python 2 syntax recovery, constant propagation, and dynamic reflection resolution.
    """
    try:
        tree = ast.parse(source_code)
    except SyntaxError:
        converted = convert_py2_to_py3_light(source_code)
        try:
            tree = ast.parse(converted)
            source_code = converted
        except SyntaxError:
            return _extract_candidates_fallback(source_code)

    visitor = AliasAwareVisitor(source_code)
    visitor.visit(tree)

    filtered = []
    for cand in visitor.candidates:
        if (
            filtered
            and filtered[-1].line == cand.line
            and filtered[-1].operation == "open"
            and cand.operation.startswith("open().")
        ):
            filtered[-1] = cand
            filtered[-1].operation = "open"
        else:
            filtered.append(cand)

    return filtered
