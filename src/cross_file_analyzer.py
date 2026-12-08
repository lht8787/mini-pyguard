import ast
from pathlib import Path


def _build_module_index(pkg_dir: Path, target_files: list[Path]) -> tuple[dict[str, str], dict[str, str]]:
    """
    Build mappings:
    - mod_to_rel: dotted module name -> relative file path (supports root, src/, and archive-nested layouts)
    - rel_to_mod: relative file path -> canonical dotted module name
    """
    mod_to_rel: dict[str, str] = {}
    rel_to_mod: dict[str, str] = {}

    for fpath in target_files:
        rel_path = str(fpath.relative_to(pkg_dir))
        parts = list(fpath.relative_to(pkg_dir).parts)
        if not parts:
            continue

        stem_parts = parts[:-1] + [Path(parts[-1]).stem]

        candidate_prefixes = [stem_parts]
        # PEP 517 src/ layout (e.g., src/mypkg/mod.py -> mypkg.mod)
        if len(stem_parts) >= 2 and stem_parts[0] == "src":
            candidate_prefixes.append(stem_parts[1:])
        # 1-level extracted archive directory wrapper (e.g., mypkg-1.0/mypkg/mod.py)
        if len(stem_parts) >= 2:
            candidate_prefixes.append(stem_parts[1:])
            if len(stem_parts) >= 3 and stem_parts[1] == "src":
                candidate_prefixes.append(stem_parts[2:])

        canonical = None
        for p_list in candidate_prefixes:
            mod_name = ".".join(p_list[:-1]) if p_list[-1] == "__init__" else ".".join(p_list)
            if not mod_name:
                continue
            if canonical is None:
                canonical = mod_name
            mod_to_rel.setdefault(mod_name, rel_path)

        if canonical:
            rel_to_mod[rel_path] = canonical

    return mod_to_rel, rel_to_mod


def _resolve_relative_module(current_rel: str, current_mod: str, level: int, module: str | None) -> str:
    """Resolve relative imports (e.g., from .grab import f, from ..net.out import push)."""
    is_pkg_init = Path(current_rel).name == "__init__.py"
    parts = current_mod.split(".") if current_mod else []
    if not is_pkg_init and parts:
        parts = parts[:-1]
    up = max(0, level - 1)
    if up > 0:
        parts = parts[:-up] if up <= len(parts) else []
    if module:
        parts.extend(module.split("."))
    return ".".join(p for p in parts if p)


class _FileASTInfo:
    """Function-scoped AST summary of a single Python file for inter-procedural stitching."""

    def __init__(self, rel_path: str, mod_name: str, tree: ast.AST, triples: list[dict]):
        self.rel_path = rel_path
        self.mod_name = mod_name
        self.tree = tree
        self.triples = triples
        self.imports: dict[str, tuple[str, str | None]] = {}
        self.star_imports: list[str] = []
        self.dynamic_imports: list[tuple[str, int, str]] = []
        self.func_defs: dict[str, ast.AST] = {}
        self.class_defs: dict[str, ast.ClassDef] = {}
        self.func_ranges: list[tuple[str, int, int]] = []
        self.scope_triples: dict[str, list[dict]] = {"<module>": []}
        self.scope_events: dict[str, list[tuple[int, str, object]]] = {"<module>": []}
        self.var_types: dict[str, dict[str, tuple[str, str | None]]] = {"<module>": {}}
        self.cmdclass_targets: list[str] = []

        self._parse()

    def _parse(self):
        # 1. Index classes & functions with exact line ranges
        for node in self.tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.func_defs[node.name] = node
                self.func_ranges.append((node.name, node.lineno, getattr(node, "end_lineno", node.lineno)))
                self.scope_triples.setdefault(node.name, [])
                self.scope_events.setdefault(node.name, [])
                self.var_types.setdefault(node.name, {})
            elif isinstance(node, ast.ClassDef):
                self.class_defs[node.name] = node
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        qname = f"{node.name}.{item.name}"
                        self.func_defs[qname] = item
                        self.func_ranges.append((qname, item.lineno, getattr(item, "end_lineno", item.lineno)))
                        self.scope_triples.setdefault(qname, [])
                        self.scope_events.setdefault(qname, [])
                        self.var_types.setdefault(qname, {})

        # 2. Attribute each behavioral triple to its exact enclosing function/method (or <module>)
        for tr in self.triples:
            line = int(tr.get("line", 0) or 0)
            assigned_scope = "<module>"
            for scope_name, start_l, end_l in self.func_ranges:
                if start_l <= line <= end_l:
                    assigned_scope = scope_name
                    break
            self.scope_triples.setdefault(assigned_scope, []).append(tr)
            self.scope_events.setdefault(assigned_scope, []).append((line, "triple", tr))

        # 3. Walk statements per scope in execution order
        self._walk_stmts(self.tree.body, "<module>")
        for scope_name, fnode in self.func_defs.items():
            self._walk_stmts(fnode.body, scope_name)

        # Sort events chronologically by source line
        for scope_name in self.scope_events:
            self.scope_events[scope_name].sort(key=lambda e: e[0])

    def _record_import(self, node: ast.stmt, scope: str):
        lineno = getattr(node, "lineno", 0)
        if isinstance(node, ast.Import):
            for alias in node.names:
                local_name = alias.asname or alias.name.split(".")[0]
                self.imports[local_name] = (alias.name, None)
                if alias.asname is None and "." in alias.name:
                    self.imports[alias.name] = (alias.name, None)
                self.scope_events[scope].append((lineno, "import_mod", alias.name))
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 0:
                base_mod = _resolve_relative_module(self.rel_path, self.mod_name, node.level, node.module)
            else:
                base_mod = node.module or ""
            for alias in node.names:
                if alias.name == "*":
                    if base_mod:
                        self.star_imports.append(base_mod)
                        self.scope_events[scope].append((lineno, "import_mod", base_mod))
                    continue
                local_name = alias.asname or alias.name
                self.imports[local_name] = (base_mod, alias.name)
                if base_mod:
                    self.scope_events[scope].append((lineno, "import_mod", f"{base_mod}.{alias.name}"))
                    self.scope_events[scope].append((lineno, "import_mod", base_mod))

    def _extract_attr_chain(self, expr: ast.AST) -> str | None:
        if isinstance(expr, ast.Name):
            return expr.id
        if isinstance(expr, ast.Attribute):
            left = self._extract_attr_chain(expr.value)
            return f"{left}.{expr.attr}" if left else None
        return None

    def _walk_expr(self, expr: ast.AST, scope: str, lineno: int):
        if expr is None:
            return
        if isinstance(expr, ast.Call):
            # Evaluate arguments first (inner-to-outer call order)
            for arg in expr.args:
                self._walk_expr(arg, scope, getattr(arg, "lineno", lineno))
            for kw in expr.keywords:
                if kw.arg == "cmdclass" and isinstance(kw.value, ast.Dict):
                    for v in kw.value.values:
                        if isinstance(v, ast.Name):
                            self.cmdclass_targets.append(v.id)
                            self.scope_events[scope].append((lineno, "cmdclass", v.id))
                self._walk_expr(kw.value, scope, getattr(kw.value, "lineno", lineno))

            callee_chain = self._extract_attr_chain(expr.func)
            if callee_chain in ("importlib.import_module", "import_module", "__import__"):
                if expr.args and isinstance(expr.args[0], ast.Constant) and isinstance(expr.args[0].value, str):
                    target_mod = expr.args[0].value
                    self.dynamic_imports.append((scope, lineno, target_mod))
                    self.scope_events[scope].append((lineno, "import_mod", target_mod))
                    return

            # Chained instantiation call: Sender().dispatch(data)
            if isinstance(expr.func, ast.Attribute) and isinstance(expr.func.value, ast.Call):
                inner_callee = self._extract_attr_chain(expr.func.value.func)
                if inner_callee:
                    self.scope_events[scope].append((lineno, "call", f"{inner_callee}.{expr.func.attr}"))
                    return

            if callee_chain:
                self.scope_events[scope].append((lineno, "call", callee_chain))
            else:
                self._walk_expr(expr.func, scope, lineno)
            return

        # Track function references stored in collections (e.g., pipeline = [f1, f2])
        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            for elt in expr.elts:
                if isinstance(elt, ast.Name):
                    self.scope_events[scope].append((getattr(elt, "lineno", lineno), "ref", elt.id))
                elif isinstance(elt, ast.Attribute):
                    chain = self._extract_attr_chain(elt)
                    if chain:
                        self.scope_events[scope].append((getattr(elt, "lineno", lineno), "ref", chain))
                else:
                    self._walk_expr(elt, scope, getattr(elt, "lineno", lineno))
            return

        if isinstance(expr, ast.Dict):
            for k, v in zip(expr.keys, expr.values):
                if k is not None:
                    self._walk_expr(k, scope, getattr(k, "lineno", lineno))
                if isinstance(v, ast.Name):
                    self.scope_events[scope].append((getattr(v, "lineno", lineno), "ref", v.id))
                else:
                    self._walk_expr(v, scope, getattr(v, "lineno", lineno))
            return

        for child in ast.iter_child_nodes(expr):
            self._walk_expr(child, scope, getattr(child, "lineno", lineno))

    def _walk_stmts(self, stmts: list[ast.stmt], scope: str):
        for stmt in stmts:
            lineno = getattr(stmt, "lineno", 0)
            if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                self._record_import(stmt, scope)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            elif isinstance(stmt, ast.Assign):
                if isinstance(stmt.value, ast.Call):
                    callee = self._extract_attr_chain(stmt.value.func)
                    if callee in ("importlib.import_module", "import_module", "__import__"):
                        if (
                            stmt.value.args
                            and isinstance(stmt.value.args[0], ast.Constant)
                            and isinstance(stmt.value.args[0].value, str)
                        ):
                            t_mod = stmt.value.args[0].value
                            for tgt in stmt.targets:
                                if isinstance(tgt, ast.Name):
                                    self.imports[tgt.id] = (t_mod, None)
                    elif callee:
                        for tgt in stmt.targets:
                            if isinstance(tgt, ast.Name):
                                self.var_types[scope][tgt.id] = (callee, None)
                self._walk_expr(stmt.value, scope, lineno)
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                self._walk_expr(stmt.value, scope, lineno)
            elif isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
                if isinstance(stmt, (ast.For, ast.AsyncFor)):
                    self._walk_expr(stmt.iter, scope, lineno)
                elif isinstance(stmt, (ast.If, ast.While)):
                    self._walk_expr(stmt.test, scope, lineno)
                elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                    for item in stmt.items:
                        self._walk_expr(item.context_expr, scope, lineno)
                self._walk_stmts(stmt.body, scope)
                if hasattr(stmt, "orelse") and stmt.orelse:
                    self._walk_stmts(stmt.orelse, scope)
            elif isinstance(stmt, ast.Try):
                self._walk_stmts(stmt.body, scope)
                for h in stmt.handlers:
                    self._walk_stmts(h.body, scope)
                if stmt.orelse:
                    self._walk_stmts(stmt.orelse, scope)
                if stmt.finalbody:
                    self._walk_stmts(stmt.finalbody, scope)
            else:
                self._walk_expr(stmt, scope, lineno)


def build_cross_file_flows(
    pkg_dir: Path,
    target_files: list[Path],
    file_triples_map: dict[str, list[dict]],
    file_sanitized_code_map: dict[str, str],
) -> list[dict]:
    """
    Extension #3: Inter-Procedural Cross-File Call Graph & Action Stitcher.
    Reuses Stage 2 behavioral triples without extra LLM calls, while keeping
    sanitized source code for Stage 4 RAG verification.
    """
    mod_to_rel, rel_to_mod = _build_module_index(pkg_dir, target_files)
    file_infos: dict[str, _FileASTInfo] = {}

    for fpath in target_files:
        rel_path = str(fpath.relative_to(pkg_dir))
        # Parse raw source first so AST line ranges align 100% with extractor cand.line
        tree = None
        try:
            raw_code = fpath.read_text(encoding="utf-8", errors="ignore")
            tree = ast.parse(raw_code)
        except (OSError, SyntaxError):
            san_code = file_sanitized_code_map.get(rel_path)
            if san_code:
                try:
                    tree = ast.parse(san_code)
                except SyntaxError:
                    tree = None

        if tree is None:
            continue

        file_infos[rel_path] = _FileASTInfo(
            rel_path=rel_path,
            mod_name=rel_to_mod.get(rel_path, Path(rel_path).stem),
            tree=tree,
            triples=file_triples_map.get(rel_path, []),
        )

    def resolve_mod(mod_str: str) -> str | None:
        if mod_str in mod_to_rel:
            return mod_to_rel[mod_str]
        for m, r in mod_to_rel.items():
            if m.endswith(f".{mod_str}"):
                return r
        return None

    def resolve_symbol_in_file(rel: str, symbol: str, depth: int = 0) -> tuple[str, str] | None:
        """Resolve a function/class inside target file, following barrel __init__.py re-exports."""
        if depth > 4 or rel not in file_infos:
            return None
        info = file_infos[rel]
        if symbol in info.func_defs:
            return (rel, symbol)
        if symbol in info.class_defs:
            return (rel, symbol)
        if symbol in info.imports:
            t_mod, t_sym = info.imports[symbol]
            if t_sym:
                sub_rel = resolve_mod(f"{t_mod}.{t_sym}") if t_mod else resolve_mod(t_sym)
                if sub_rel:
                    return (sub_rel, "<module>")
                mod_rel = resolve_mod(t_mod)
                if mod_rel:
                    return resolve_symbol_in_file(mod_rel, t_sym, depth + 1)
            else:
                mod_rel = resolve_mod(t_mod)
                if mod_rel:
                    return (mod_rel, "<module>")
        for smod in info.star_imports:
            srel = resolve_mod(smod)
            if srel and srel != rel:
                res = resolve_symbol_in_file(srel, symbol, depth + 1)
                if res:
                    return res
        return None

    def resolve_call(caller_rel: str, caller_scope: str, expr_name: str) -> list[tuple[str, str, str]]:
        info = file_infos[caller_rel]
        parts = expr_name.split(".")

        # 1. Local function
        if len(parts) == 1 and parts[0] in info.func_defs:
            return [(caller_rel, parts[0], f"{caller_rel}:{parts[0]}()")]

        # 2. Local class instantiation or self.method
        if len(parts) == 1 and parts[0] in info.class_defs:
            init_q = f"{parts[0]}.__init__"
            if init_q in info.func_defs:
                return [(caller_rel, init_q, f"{caller_rel}:{init_q}()")]
            return []

        if len(parts) == 2 and parts[0] == "self" and "." in caller_scope:
            cls_name = caller_scope.split(".")[0]
            qname = f"{cls_name}.{parts[1]}"
            if qname in info.func_defs:
                return [(caller_rel, qname, f"{caller_rel}:{qname}()")]

        # 3. Local instance variable bound to a class: c = Collector(); c.grab()
        var_map = {**info.var_types.get("<module>", {}), **info.var_types.get(caller_scope, {})}
        if len(parts) == 2 and parts[0] in var_map:
            cls_expr = var_map[parts[0]][0]
            return resolve_call(caller_rel, caller_scope, f"{cls_expr}.{parts[1]}")

        # 4. Direct imported symbol (from pkg.a import grab [as g])
        if len(parts) == 1 and parts[0] in info.imports:
            t_mod, t_sym = info.imports[parts[0]]
            if t_sym:
                mod_rel = resolve_mod(t_mod)
                if mod_rel:
                    found = resolve_symbol_in_file(mod_rel, t_sym)
                    if found:
                        t_rel, t_sc = found
                        if t_sc in file_infos[t_rel].class_defs:
                            init_q = f"{t_sc}.__init__"
                            if init_q in file_infos[t_rel].func_defs:
                                return [(t_rel, init_q, f"{t_rel}:{init_q}()")]
                            return []
                        return [(t_rel, t_sc, f"{t_rel}:{t_sc}()")]
            return []

        # 5. Star-imported symbol
        if len(parts) == 1:
            for smod in info.star_imports:
                srel = resolve_mod(smod)
                if srel:
                    found = resolve_symbol_in_file(srel, parts[0])
                    if found:
                        t_rel, t_sc = found
                        return [(t_rel, t_sc, f"{t_rel}:{t_sc}()")]

        # 6. Dotted call (mod.func, pkg.mod.func, ImportedClass.method)
        if len(parts) >= 2:
            for split_i in range(len(parts) - 1, 0, -1):
                prefix = ".".join(parts[:split_i])
                rest = parts[split_i:]
                if prefix in info.imports:
                    t_mod, t_sym = info.imports[prefix]
                    if t_sym:
                        sub_rel = resolve_mod(f"{t_mod}.{t_sym}") if t_mod else resolve_mod(t_sym)
                        if sub_rel:
                            if len(rest) == 1:
                                found = resolve_symbol_in_file(sub_rel, rest[0])
                                if found:
                                    return [(found[0], found[1], f"{found[0]}:{found[1]}()")]
                            elif len(rest) == 2:
                                found = resolve_symbol_in_file(sub_rel, f"{rest[0]}.{rest[1]}")
                                if found:
                                    return [(found[0], found[1], f"{found[0]}:{found[1]}()")]
                        mod_rel = resolve_mod(t_mod)
                        if mod_rel and len(rest) == 1:
                            found = resolve_symbol_in_file(mod_rel, t_sym)
                            if found:
                                c_rel, c_name = found
                                qm = f"{c_name}.{rest[0]}"
                                if qm in file_infos[c_rel].func_defs:
                                    return [(c_rel, qm, f"{c_rel}:{qm}()")]
                    else:
                        mod_rel = resolve_mod(t_mod)
                        if mod_rel:
                            if len(rest) == 1:
                                found = resolve_symbol_in_file(mod_rel, rest[0])
                                if found:
                                    return [(found[0], found[1], f"{found[0]}:{found[1]}()")]
                            elif len(rest) == 2:
                                found = resolve_symbol_in_file(mod_rel, f"{rest[0]}.{rest[1]}")
                                if found:
                                    return [(found[0], found[1], f"{found[0]}:{found[1]}()")]
                        sub_mod = ".".join([t_mod] + rest[:-1])
                        sub_rel = resolve_mod(sub_mod)
                        if sub_rel:
                            found = resolve_symbol_in_file(sub_rel, rest[-1])
                            if found:
                                return [(found[0], found[1], f"{found[0]}:{found[1]}()")]

            if len(parts) == 2 and f"{parts[0]}.{parts[1]}" in info.func_defs:
                q = f"{parts[0]}.{parts[1]}"
                return [(caller_rel, q, f"{caller_rel}:{q}()")]

        return []

    def execute_scope(
        rel: str,
        scope: str,
        active_stack: set[tuple[str, str]],
        imported_modules_done: set[str],
        stitched_actions: list[str],
        involved_files: list[str],
        call_chain: list[str],
    ):
        state = (rel, scope)
        if state in active_stack or rel not in file_infos:
            return
        active_stack.add(state)
        info = file_infos[rel]

        if rel not in involved_files:
            involved_files.append(rel)

        for _lineno, kind, data in info.scope_events.get(scope, []):
            if kind == "triple":
                stitched_actions.append(data["triple"][0])

            elif kind == "import_mod":
                target_rel = resolve_mod(str(data))
                if target_rel and target_rel != rel and target_rel not in imported_modules_done:
                    imported_modules_done.add(target_rel)
                    if file_infos[target_rel].scope_events.get("<module>"):
                        execute_scope(
                            target_rel, "<module>", active_stack, imported_modules_done,
                            stitched_actions, involved_files, call_chain,
                        )

            elif kind == "cmdclass":
                cls_name = str(data)
                if cls_name in info.class_defs:
                    for m_name in ("run", "finalize_options", "initialize_options"):
                        qname = f"{cls_name}.{m_name}"
                        if qname in info.func_defs:
                            call_chain.append(f"{rel} -> cmdclass:{qname}()")
                            execute_scope(
                                rel, qname, active_stack, imported_modules_done,
                                stitched_actions, involved_files, call_chain,
                            )

            elif kind in ("call", "ref"):
                targets = resolve_call(rel, scope, str(data))
                for t_rel, t_scope, label in targets:
                    if t_rel != rel:
                        edge = f"{rel} -> {label}"
                        if edge not in call_chain:
                            call_chain.append(edge)
                    execute_scope(
                        t_rel, t_scope, active_stack, imported_modules_done,
                        stitched_actions, involved_files, call_chain,
                    )

        active_stack.remove(state)

    priority_names = {"setup.py", "pre_install.py", "__init__.py", "__main__.py"}
    entrypoints = []
    for fpath in target_files:
        rel_path = str(fpath.relative_to(pkg_dir))
        if rel_path not in file_infos:
            continue
        info = file_infos[rel_path]
        has_local_import = (
            any(
                resolve_mod(m) not in (None, rel_path)
                or (s and resolve_mod(f"{m}.{s}") not in (None, rel_path))
                for m, s in info.imports.values()
            )
            or any(resolve_mod(sm) not in (None, rel_path) for sm in info.star_imports)
            or bool(info.dynamic_imports)
        )
        if fpath.name in priority_names or has_local_import:
            entrypoints.append(rel_path)

    flows = []
    seen_signatures = set()

    for entry_rel in entrypoints:
        stitched_actions: list[str] = []
        involved_files: list[str] = []
        call_chain: list[str] = []
        imported_done: set[str] = {entry_rel}
        active_stack: set[tuple[str, str]] = set()

        execute_scope(
            entry_rel, "<module>", active_stack, imported_done,
            stitched_actions, involved_files, call_chain,
        )

        contributing_files = []
        for f in involved_files:
            if f == entry_rel:
                contributing_files.append(f)
            elif any(f in edge for edge in call_chain) or bool(file_infos[f].scope_triples.get("<module>")):
                contributing_files.append(f)

        if len(contributing_files) < 2 or not stitched_actions:
            continue

        sig = (tuple(contributing_files), tuple(stitched_actions))
        if sig in seen_signatures:
            continue
        seen_signatures.add(sig)

        # Always assemble stitched_source from SANITIZED code to preserve Extension #2
        stitched_parts = []
        for rel in contributing_files:
            src = file_sanitized_code_map.get(rel, "")
            stitched_parts.append(f"# ===== FILE: {rel} =====\n{src}")

        flows.append({
            "entrypoint": entry_rel,
            "involved_files": contributing_files,
            "call_chain": call_chain,
            "stitched_sequence": stitched_actions,
            "stitched_source": "\n\n".join(stitched_parts),
        })

    return flows