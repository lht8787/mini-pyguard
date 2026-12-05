import ast
from pathlib import Path


def _module_candidates_for_path(rel_path: Path) -> set[str]:
    """Generate possible Python import names for a relative file path."""
    parts = list(rel_path.with_suffix("").parts)
    if not parts:
        return set()
    if parts[-1] == "__init__":
        parts = parts[:-1]
    if not parts:
        return set()

    names = {".".join(parts), parts[-1]}
    if len(parts) >= 2:
        names.add(".".join(parts[-2:]))
    return names


def _resolve_import_target(
    module_name: str,
    current_rel: Path,
    module_to_file: dict[str, str],
) -> str | None:
    """Resolve an import string to a known local relative file path."""
    if not module_name:
        return None
    if module_name in module_to_file:
        return module_to_file[module_name]

    # Try resolving relative to current file's directory
    parent_parts = list(current_rel.parent.parts)
    if parent_parts and parent_parts != ["."]:
        scoped = ".".join(parent_parts + [module_name])
        if scoped in module_to_file:
            return module_to_file[scoped]

    tail = module_name.split(".")[-1]
    return module_to_file.get(tail)


class _FileGraphInfo:
    """AST metadata for one Python file: imports, functions, and calls."""

    def __init__(self, rel_path: str, tree: ast.AST, triples: list[dict]):
        self.rel_path = rel_path
        self.tree = tree
        self.triples = triples

        # Maps alias -> (target_file, target_func_or_None)
        self.imported_symbols: dict[str, tuple[str, str | None]] = {}
        self.imported_modules: list[str] = []

        # Maps func_name -> ast.FunctionDef / AsyncFunctionDef
        self.functions: dict[str, ast.AST] = {}
        self.func_ranges: dict[str, tuple[int, int]] = {}

        for node in getattr(tree, "body", []):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions[node.name] = node
                end_line = getattr(node, "end_lineno", node.lineno)
                self.func_ranges[node.name] = (node.lineno, end_line)

    def actions_in_range(self, start_line: int, end_line: int) -> list[dict]:
        return [
            t for t in self.triples
            if start_line <= t["line"] <= end_line
        ]

    def module_level_actions(self) -> list[dict]:
        """Actions executed at import/top-level (outside any def)."""
        results = []
        for t in self.triples:
            in_func = any(s <= t["line"] <= e for s, e in self.func_ranges.values())
            if not in_func:
                results.append(t)
        return results


def _collect_calls_post_order(node: ast.AST) -> list[tuple[str, int]]:
    """
    Extract call targets in execution order (inner arguments evaluated before outer call).
    Returns list of (callee_name, lineno).
    """
    calls: list[tuple[str, int]] = []

    class _Visitor(ast.NodeVisitor):
        def visit_FunctionDef(self, n):
            # Do not descend into nested function bodies when walking top-level
            if n is node:
                for stmt in n.body:
                    self.visit(stmt)

        def visit_AsyncFunctionDef(self, n):
            if n is node:
                for stmt in n.body:
                    self.visit(stmt)

        def visit_Call(self, n):
            for arg in n.args:
                self.visit(arg)
            for kw in n.keywords:
                self.visit(kw.value)

            name = _call_name(n.func)
            if name:
                calls.append((name, getattr(n, "lineno", 0)))

    _Visitor().visit(node)
    return calls


def _call_name(func_node: ast.AST) -> str:
    if isinstance(func_node, ast.Name):
        return func_node.id
    if isinstance(func_node, ast.Attribute):
        base = _call_name(func_node.value)
        return f"{base}.{func_node.attr}" if base else func_node.attr
    return ""


def build_cross_file_flows(
    pkg_dir: Path,
    target_files: list[Path],
    file_triples_map: dict[str, list[dict]],
    file_sanitized_code_map: dict[str, str],
) -> list[dict]:
    """
    Build AST-based cross-file call flows starting from package entrypoints.
    Returns stitched flows that span >= 2 distinct files and >= 2 actions.
    """
    module_to_file: dict[str, str] = {}
    parsed_files: dict[str, _FileGraphInfo] = {}

    for fpath in target_files:
        rel_p = fpath.relative_to(pkg_dir)
        rel_str = str(rel_p)
        code = fpath.read_text(encoding="utf-8", errors="ignore")
        try:
            tree = ast.parse(code)
        except SyntaxError:
            continue

        for mod_name in _module_candidates_for_path(rel_p):
            module_to_file[mod_name] = rel_str

        parsed_files[rel_str] = _FileGraphInfo(
            rel_path=rel_str,
            tree=tree,
            triples=file_triples_map.get(rel_str, []),
        )

    # Resolve imports between local files
    for rel_str, info in parsed_files.items():
        rel_p = Path(rel_str)
        for node in ast.walk(info.tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    target = _resolve_import_target(alias.name, rel_p, module_to_file)
                    if target and target != rel_str:
                        local_name = alias.asname or alias.name.split(".")[0]
                        info.imported_symbols[local_name] = (target, None)
                        if target not in info.imported_modules:
                            info.imported_modules.append(target)

            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                target_mod_file = _resolve_import_target(mod, rel_p, module_to_file)
                for alias in node.names:
                    local_name = alias.asname or alias.name
                    if target_mod_file and target_mod_file != rel_str:
                        info.imported_symbols[local_name] = (target_mod_file, alias.name)
                        if target_mod_file not in info.imported_modules:
                            info.imported_modules.append(target_mod_file)
                    else:
                        # Handle `from . import submodule`
                        sub_target = _resolve_import_target(alias.name, rel_p, module_to_file)
                        if sub_target and sub_target != rel_str:
                            info.imported_symbols[local_name] = (sub_target, None)
                            if sub_target not in info.imported_modules:
                                info.imported_modules.append(sub_target)

    def trace_scope(
        file_key: str,
        func_name: str | None,
        visited: set[tuple[str, str | None]],
        collected_steps: list[dict],
        call_chain: list[str],
    ):
        state = (file_key, func_name)
        if state in visited or file_key not in parsed_files:
            return
        visited.add(state)

        info = parsed_files[file_key]

        if func_name is None:
            # Top-level module execution: include imported module top-levels + own top-level
            for imp_file in info.imported_modules:
                for t in parsed_files[imp_file].module_level_actions():
                    collected_steps.append({"file": imp_file, **t})

            scope_node = info.tree
            local_actions = info.module_level_actions()
        else:
            if func_name not in info.functions:
                return
            scope_node = info.functions[func_name]
            start_l, end_l = info.func_ranges[func_name]
            local_actions = info.actions_in_range(start_l, end_l)

        # Build a timeline of (lineno, kind, payload) to preserve execution order
        events: list[tuple[int, int, str, object]] = []
        for idx, act in enumerate(local_actions):
            events.append((act["line"], idx, "action", act))

        calls = _collect_calls_post_order(scope_node)
        for idx, (callee, lineno) in enumerate(calls):
            events.append((lineno, idx, "call", callee))

        events.sort(key=lambda x: (x[0], 0 if x[2] == "call" else 1, x[1]))

        for _, _, kind, payload in events:
            if kind == "action":
                collected_steps.append({"file": file_key, **payload})
            else:
                callee = str(payload)
                parts = callee.split(".")
                root = parts[0]

                # Case 1: Direct call to an imported function (`get_secret()`)
                if callee in info.imported_symbols:
                    tgt_file, tgt_func = info.imported_symbols[callee]
                    if tgt_func:
                        call_chain.append(f"{file_key} -> {tgt_file}:{tgt_func}()")
                        trace_scope(tgt_file, tgt_func, visited, collected_steps, call_chain)
                # Case 2: Call via imported module alias (`collector.get_secret()`)
                elif len(parts) >= 2 and root in info.imported_symbols:
                    tgt_file, tgt_func = info.imported_symbols[root]
                    if tgt_func is None:
                        method = parts[1]
                        call_chain.append(f"{file_key} -> {tgt_file}:{method}()")
                        trace_scope(tgt_file, method, visited, collected_steps, call_chain)
                # Case 3: Call to a local function in the same file
                elif callee in info.functions:
                    trace_scope(file_key, callee, visited, collected_steps, call_chain)

    # Identify entrypoints: files that import at least one other local file
    entrypoints = [
        rel_str for rel_str, info in parsed_files.items()
        if info.imported_modules
    ]
    # Prioritize setup.py and __init__.py first
    entrypoints.sort(key=lambda name: (0 if Path(name).name in ("setup.py", "__init__.py") else 1, name))

    stitched_flows = []
    seen_signatures = set()

    for entry in entrypoints:
        steps: list[dict] = []
        chain: list[str] = []
        trace_scope(entry, None, set(), steps, chain)

        involved_files = list(dict.fromkeys([entry] + [s["file"] for s in steps]))
        if len(involved_files) < 2 or len(steps) < 2:
            continue

        sequence = [s["triple"][0] for s in steps]
        sig = (tuple(involved_files), tuple(sequence))
        if sig in seen_signatures:
            continue
        seen_signatures.add(sig)

        # Build combined sanitized source code across all involved files for RAG reasoning
        code_sections = []
        for f in involved_files:
            code_sections.append(
                f"# ===== FILE: {f} =====\n"
                f"{file_sanitized_code_map.get(f, '').strip()}"
            )

        stitched_flows.append({
            "entrypoint": entry,
            "involved_files": involved_files,
            "call_chain": chain,
            "stitched_sequence": sequence,
            "stitched_triples": steps,
            "stitched_source": "\n\n".join(code_sections),
        })

    return stitched_flows