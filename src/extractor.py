import ast
from dataclasses import dataclass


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
    "platform.", "psutil.", "pty.", "httpx.",
)

BUILTIN_INTERESTING = {
    "open",
    "exec",
    "eval",
    "compile",
    "__import__",
    "getattr",
}

FILE_READ_METHODS = {"open", "read", "readlines", "read_text", "read_bytes"}
FILE_WRITE_METHODS = {"write", "writelines", "write_text", "write_bytes"}


class AliasAwareVisitor(ast.NodeVisitor):
    """
    AST Visitor that resolves import aliases, variable aliases,
    and preserves execution order (inner arguments before outer calls).
    """

    def __init__(self, source_code: str):
        self.source_code = source_code
        self.lines = source_code.splitlines()
        self.aliases = {}  # alias_name -> canonical_module_or_func
        self.candidates = []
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

    def _resolve_call_name(self, func_node) -> tuple[str | None, str | None]:
        """Return (resolved_canonical_name, raw_call_name)."""
        if isinstance(func_node, ast.Name):
            raw = func_node.id
            resolved = self.aliases.get(raw, raw)
            return resolved, raw

        if isinstance(func_node, ast.Attribute):
            parts = []
            current = func_node
            while isinstance(current, ast.Attribute):
                parts.append(current.attr)
                current = current.value

            if isinstance(current, ast.Name):
                parts.append(current.id)
                raw_parts = list(reversed(parts))
                raw_name = ".".join(raw_parts)

                # Resolve prefix alias (e.g., u.urlopen -> urllib.request.urlopen)
                root = raw_parts[0]
                if root in self.aliases:
                    resolved_root = self.aliases[root]
                    resolved_name = ".".join([resolved_root] + raw_parts[1:])
                else:
                    resolved_name = raw_name
                return resolved_name, raw_name

            # Handle chained calls like open('/etc/passwd').readlines() or Path('x').read_text()
            if isinstance(current, ast.Call):
                inner_resolved, _ = self._resolve_call_name(current.func)
                attr_chain = ".".join(reversed(parts))
                if inner_resolved:
                    return f"{inner_resolved}().{attr_chain}", attr_chain
                return attr_chain, attr_chain

        return None, None

    def _extract_context(self, line_number: int) -> str:
        start = max(0, line_number - 4)
        end = min(len(self.lines), line_number + 4)
        return "\n".join(self.lines[start:end])

    def visit_Call(self, node: ast.Call):
        # 1. Visit arguments first so nested calls (e.g., urlopen(Request(...)))
        # are recorded in actual execution order!
        for arg in node.args:
            self.visit(arg)
        for kw in node.keywords:
            self.visit(kw.value)

        # Also visit the base object if this is a chained method call like open(...).read()
        if isinstance(node.func, ast.Attribute):
            self.visit(node.func.value)

        # 2. Now process the current Call node
        resolved_name, raw_name = self._resolve_call_name(node.func)

        # Special handling for obfuscated getattr(module, 'method')(...)
        if resolved_name == "getattr" and len(node.args) >= 2:
            target_mod = ast.unparse(node.args[0])
            target_Mod_resolved = self.aliases.get(target_mod, target_mod)
            if isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                resolved_name = f"{target_Mod_resolved}.{node.args[1].value}"
                raw_name = f"getattr({target_mod}, {node.args[1].value!r})"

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

IGNORED_CHAIN_METHODS = {"encode", "decode", "strip", "split", "join", "format"}


def is_interesting_call(call_name: str) -> bool:
    """Return True for supported API prefixes, built-ins, or file methods."""
    final_method = call_name.rsplit(".", 1)[-1]

    # Ignore standard string/bytes encoding helper methods on chained calls
    # e.g., urlencode(...).encode('utf-8') or b64encode(...).decode('utf-8')
    if "()." in call_name and final_method in IGNORED_CHAIN_METHODS:
        return False

    # Constructing a Path('settings.ini') object alone is not a file I/O operation
    if call_name in ("pathlib.Path", "Path"):
        return False

    if call_name.startswith(INTERESTING_PREFIXES):
        return True

    if call_name in BUILTIN_INTERESTING:
        return True

    if final_method in FILE_READ_METHODS or final_method in FILE_WRITE_METHODS:
        return True

    return False


def extract_candidates(source_code: str) -> list[CandidateOperation]:
    """
    Extract candidate API calls in true execution order with alias resolution.
    """
    tree = ast.parse(source_code)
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