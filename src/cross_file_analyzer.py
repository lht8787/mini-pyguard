import ast
from pathlib import Path
from typing import Any

from .code_sanitizer import convert_py2_to_py3_light
from .extractor import eval_const_expr

SENSITIVE_ENV_KEYWORDS = ("TOKEN", "KEY", "SECRET", "PASS", "AWS", "CRED", "AUTH", "NPM_TOKEN", "GITHUB")
SENSITIVE_FILE_KEYWORDS = (".ssh", ".aws", ".env", "id_rsa", "credentials", "cookies", "passwd", "shadow")
TAINT_SINK_APIS = {
    "requests.post", "requests.get", "urllib.request.urlopen", "urlopen",
    "socket.socket.sendall", "socket.socket.send", "subprocess.Popen",
    "subprocess.run", "subprocess.call", "os.system", "os.popen", "eval", "exec",
}


def _parse_python_tolerant(raw_code: str) -> ast.AST | None:
    try:
        return ast.parse(raw_code)
    except SyntaxError:
        try:
            return ast.parse(convert_py2_to_py3_light(raw_code))
        except SyntaxError:
            return None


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
        if len(stem_parts) >= 2 and stem_parts[0] == "src":
            candidate_prefixes.append(stem_parts[1:])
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
    """Function-scoped AST summary v3: constant propagation, obfuscated dynamic imports/getattr & taint."""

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
        self.const_envs: dict[str, dict[str, Any]] = {"<module>": {}}
        self.cmdclass_targets: list[str] = []
        self.scope_returns_source: dict[str, str] = {}
        self.scope_sinks_param: dict[str, str] = {}

        self._parse()

    def _parse(self):
        for node in self.tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.func_defs[node.name] = node
                self.func_ranges.append((node.name, node.lineno, getattr(node, "end_lineno", node.lineno)))
                self.scope_triples.setdefault(node.name, [])
                self.scope_events.setdefault(node.name, [])
                self.var_types.setdefault(node.name, {})
                self.const_envs.setdefault(node.name, {})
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
                        self.const_envs.setdefault(qname, {})

        for tr in self.triples:
            line = int(tr.get("line", 0) or 0)
            assigned_scope = "<module>"
            for scope_name, start_l, end_l in self.func_ranges:
                if start_l <= line <= end_l:
                    assigned_scope = scope_name
                    break
            self.scope_triples.setdefault(assigned_scope, []).append(tr)
            self.scope_events.setdefault(assigned_scope, []).append((line, "triple", tr))

        self._walk_stmts(self.tree.body, "<module>")
        for scope_name, fnode in self.func_defs.items():
            self._walk_stmts(fnode.body, scope_name)
            self._summarize_scope_taint(scope_name, fnode)

        for scope_name in self.scope_events:
            self.scope_events[scope_name].sort(key=lambda e: e[0])

    def _expand_api(self, name: str) -> str:
        parts = name.split(".")
        if parts and parts[0] in self.imports:
            mod, sym = self.imports[parts[0]]
            repl = f"{mod}.{sym}" if (mod and sym) else (mod or sym or parts[0])
            parts[0] = repl
        return ".".join(parts)

    def _summarize_scope_taint(self, scope_name: str, fnode: ast.AST):
        cenv = {**self.const_envs.get("<module>", {}), **self.const_envs.get(scope_name, {})}
        params = {a.arg for a in getattr(fnode, "args", ast.arguments(posonlyargs=[], args=[], kwonlyargs=[], kw_defaults=[], defaults=[])).args}
        params.discard("self")
        tainted_locals: dict[str, str] = {}

        for node in ast.walk(fnode):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                vname = node.targets[0].id
                if isinstance(node.value, ast.Call):
                    chain = self._extract_attr_chain(node.value.func) or ""
                    full_api = self._expand_api(chain)
                    arg_vals = " ".join(str(eval_const_expr(a, cenv) or "") for a in node.value.args)
                    if full_api in ("os.getenv", "os.environ.get") and any(k in arg_vals.upper() for k in SENSITIVE_ENV_KEYWORDS):
                        tainted_locals[vname] = f"{full_api}({arg_vals.strip()})"
                    elif full_api in ("open", "pathlib.Path.read_text") and any(k in arg_vals.lower() for k in SENSITIVE_FILE_KEYWORDS):
                        tainted_locals[vname] = f"{full_api}({arg_vals.strip()})"
                    else:
                        used = {n.id for n in ast.walk(node.value) if isinstance(n, ast.Name)}
                        for u in used:
                            if u in tainted_locals:
                                tainted_locals[vname] = tainted_locals[u]
                                break
                            if u in params:
                                params.add(vname)
                                break
                else:
                    used = {n.id for n in ast.walk(node.value) if isinstance(n, ast.Name)}
                    for u in used:
                        if u in tainted_locals:
                            tainted_locals[vname] = tainted_locals[u]
                            break
                        if u in params:
                            params.add(vname)
                            break

            if isinstance(node, ast.Call):
                chain = self._extract_attr_chain(node.func) or ""
                full_api = self._expand_api(chain)
                if full_api in TAINT_SINK_APIS:
                    used_args = {n.id for a in node.args for n in ast.walk(a) if isinstance(n, ast.Name)}
                    for kw in node.keywords:
                        used_args.update(n.id for n in ast.walk(kw.value) if isinstance(n, ast.Name))
                    if used_args & params:
                        self.scope_sinks_param[scope_name] = full_api

            if isinstance(node, ast.Return) and node.value is not None:
                if isinstance(node.value, ast.Call):
                    chain = self._extract_attr_chain(node.value.func) or ""
                    full_api = self._expand_api(chain)
                    arg_vals = " ".join(str(eval_const_expr(a, cenv) or "") for a in node.value.args)
                    if full_api in ("os.getenv", "os.environ.get") and any(k in arg_vals.upper() for k in SENSITIVE_ENV_KEYWORDS):
                        self.scope_returns_source[scope_name] = f"{full_api}({arg_vals.strip()})"
                    elif full_api in ("open", "pathlib.Path.read_text") and any(k in arg_vals.lower() for k in SENSITIVE_FILE_KEYWORDS):
                        self.scope_returns_source[scope_name] = f"{full_api}({arg_vals.strip()})"
                rnames = {n.id for n in ast.walk(node.value) if isinstance(n, ast.Name)}
                for rn in rnames:
                    if rn in tainted_locals:
                        self.scope_returns_source[scope_name] = tainted_locals[rn]
                        break

    def _scope_const_env(self, scope: str) -> dict[str, Any]:
        return {**self.const_envs.get("<module>", {}), **self.const_envs.get(scope, {})}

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
        cenv = self._scope_const_env(scope)

        if isinstance(expr, ast.Call):
            for arg in expr.args:
                self._walk_expr(arg, scope, getattr(arg, "lineno", lineno))
            for kw in expr.keywords:
                if kw.arg == "cmdclass" and isinstance(kw.value, ast.Dict):
                    for v in kw.value.values:
                        if isinstance(v, ast.Name):
                            self.cmdclass_targets.append(v.id)
                            self.scope_events[scope].append((lineno, "cmdclass", v.id))
                self._walk_expr(kw.value, scope, getattr(kw.value, "lineno", lineno))

            if isinstance(expr.func, ast.Call):
                inner_callee = self._extract_attr_chain(expr.func.func)
                if inner_callee == "getattr" and len(expr.func.args) >= 2:
                    base_chain = self._extract_attr_chain(expr.func.args[0])
                    attr_val = eval_const_expr(expr.func.args[1], cenv)
                    if base_chain and isinstance(attr_val, str) and attr_val:
                        self.scope_events[scope].append((lineno, "call", f"{base_chain}.{attr_val}"))
                        return

            if isinstance(expr.func, ast.Attribute) and isinstance(expr.func.value, ast.Call):
                inner_callee = self._extract_attr_chain(expr.func.value.func)
                if inner_callee in ("importlib.import_module", "import_module", "__import__") and expr.func.value.args:
                    mod_val = eval_const_expr(expr.func.value.args[0], cenv)
                    if isinstance(mod_val, str) and mod_val:
                        self.dynamic_imports.append((scope, lineno, mod_val))
                        self.scope_events[scope].append((lineno, "import_mod", mod_val))
                        self.scope_events[scope].append((lineno, "call", f"{mod_val}.{expr.func.attr}"))
                        return

                if inner_callee:
                    self.scope_events[scope].append((lineno, "call", f"{inner_callee}.{expr.func.attr}"))
                    return

            callee_chain = self._extract_attr_chain(expr.func)
            if callee_chain in ("importlib.import_module", "import_module", "__import__"):
                if expr.args:
                    target_mod = eval_const_expr(expr.args[0], cenv)
                    if isinstance(target_mod, str) and target_mod:
                        self.dynamic_imports.append((scope, lineno, target_mod))
                        self.scope_events[scope].append((lineno, "import_mod", target_mod))
                        return

            if callee_chain:
                self.scope_events[scope].append((lineno, "call", callee_chain))
            else:
                self._walk_expr(expr.func, scope, lineno)
            return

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
                cenv = self._scope_const_env(scope)
                cval = eval_const_expr(stmt.value, cenv)
                if cval is not None:
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name):
                            self.const_envs.setdefault(scope, {})[tgt.id] = cval

                if isinstance(stmt.value, ast.Call):
                    callee = self._extract_attr_chain(stmt.value.func)
                    if callee in ("importlib.import_module", "import_module", "__import__") and stmt.value.args:
                        t_mod = eval_const_expr(stmt.value.args[0], cenv)
                        if isinstance(t_mod, str) and t_mod:
                            for tgt in stmt.targets:
                                if isinstance(tgt, ast.Name):
                                    self.imports[tgt.id] = (t_mod, None)
                    elif callee == "getattr" and len(stmt.value.args) >= 2:
                        base_chain = self._extract_attr_chain(stmt.value.args[0])
                        attr_val = eval_const_expr(stmt.value.args[1], cenv)
                        if base_chain and isinstance(attr_val, str) and attr_val:
                            t_mod = self.imports[base_chain][0] if base_chain in self.imports else base_chain
                            for tgt in stmt.targets:
                                if isinstance(tgt, ast.Name):
                                    self.imports[tgt.id] = (t_mod, attr_val)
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


def collect_reachable_python_files(pkg_dir: Path, max_fallback: int = 20) -> tuple[list[Path], int]:
    """
    Entry-Point Reachability Pruning (Ext #3 v3):
    BFS from setup.py / pre_install.py / __init__.py / __main__.py so decoy file floods
    cannot evict real execution targets. Returns (reachable_files, pruned_decoy_count).
    """
    skip = {".git", "node_modules", "__pycache__", ".venv", "venv", "tests", "test", "docs"}
    all_py = sorted(
        p for p in pkg_dir.rglob("*.py")
        if p.is_file() and not any(part in skip for part in p.relative_to(pkg_dir).parts)
    )
    if not all_py:
        return [], 0

    mod_to_rel, rel_to_mod = _build_module_index(pkg_dir, all_py)
    rel_to_path = {str(p.relative_to(pkg_dir)): p for p in all_py}

    infos: dict[str, _FileASTInfo] = {}
    for p in all_py:
        rel = str(p.relative_to(pkg_dir))
        tree = _parse_python_tolerant(p.read_text(encoding="utf-8", errors="ignore"))
        if tree is not None:
            infos[rel] = _FileASTInfo(rel, rel_to_mod.get(rel, p.stem), tree, [])

    entry_names = {"setup.py", "pre_install.py", "__init__.py", "__main__.py"}
    seeds = [str(p.relative_to(pkg_dir)) for p in all_py if p.name in entry_names]
    if not seeds:
        return all_py[:max_fallback], max(0, len(all_py) - max_fallback)

    def resolve_m(mstr: str) -> str | None:
        if mstr in mod_to_rel:
            return mod_to_rel[mstr]
        for k, v in mod_to_rel.items():
            if k.endswith(f".{mstr}"):
                return v
        return None

    visited: list[str] = []
    seen: set[str] = set()
    queue = list(seeds)
    while queue:
        cur = queue.pop(0)
        if cur in seen or cur not in rel_to_path:
            continue
        seen.add(cur)
        visited.append(cur)
        info = infos.get(cur)
        if not info:
            continue
        cand_mods: list[str] = []
        for m, sym in info.imports.values():
            if m:
                cand_mods.append(m)
            if m and sym:
                cand_mods.append(f"{m}.{sym}")
        cand_mods.extend(info.star_imports)
        cand_mods.extend(m for _, _, m in info.dynamic_imports)

        for cm in cand_mods:
            parts = cm.split(".")
            for i in range(len(parts), 0, -1):
                hit = resolve_m(".".join(parts[:i]))
                if hit and hit not in seen:
                    queue.append(hit)
                    break

    reachable_paths = [rel_to_path[r] for r in visited]
    pruned = max(0, len(all_py) - len(reachable_paths))
    return reachable_paths, pruned


def build_cross_file_flows(
    pkg_dir: Path,
    target_files: list[Path],
    file_triples_map: dict[str, list[dict]],
    file_sanitized_code_map: dict[str, str],
) -> list[dict]:
    """
    Extension #3 v3: Inter-Procedural Cross-File Call Graph, Constant Propagation,
    Dynamic Reflection Stitching & Source-to-Sink Taint Flows.
    """
    mod_to_rel, rel_to_mod = _build_module_index(pkg_dir, target_files)
    file_infos: dict[str, _FileASTInfo] = {}

    for fpath in target_files:
        rel_path = str(fpath.relative_to(pkg_dir))
        tree = None
        try:
            raw_code = fpath.read_text(encoding="utf-8", errors="ignore")
            tree = _parse_python_tolerant(raw_code)
        except OSError:
            tree = None

        if tree is None:
            san_code = file_sanitized_code_map.get(rel_path)
            if san_code:
                tree = _parse_python_tolerant(san_code)

        if tree is None:
            continue

        file_infos[rel_path] = _FileASTInfo(
            rel_path=rel_path,
            mod_name=rel_to_mod.get(rel_path, Path(rel_path).stem),
            tree=tree,
            triples=file_triples_map.get(rel_path, []),
        )

    def resolve_mod(mod_str: str) -> str | None:
        if mod_str in mod_to_rel and mod_to_rel[mod_str] in file_infos:
            return mod_to_rel[mod_str]
        for m, r in mod_to_rel.items():
            if m.endswith(f".{mod_str}") and r in file_infos:
                return r
        return None

    def resolve_symbol_in_file(rel: str, symbol: str, depth: int = 0) -> tuple[str, str] | None:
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

        if len(parts) == 1 and parts[0] in info.func_defs:
            return [(caller_rel, parts[0], f"{caller_rel}:{parts[0]}()")]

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

        var_map = {**info.var_types.get("<module>", {}), **info.var_types.get(caller_scope, {})}
        if len(parts) == 2 and parts[0] in var_map:
            cls_expr = var_map[parts[0]][0]
            return resolve_call(caller_rel, caller_scope, f"{cls_expr}.{parts[1]}")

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

        if len(parts) == 1:
            for smod in info.star_imports:
                srel = resolve_mod(smod)
                if srel:
                    found = resolve_symbol_in_file(srel, parts[0])
                    if found:
                        t_rel, t_sc = found
                        return [(t_rel, t_sc, f"{t_rel}:{t_sc}()")]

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

            mod_prefix = ".".join(parts[:-1])
            mod_rel = resolve_mod(mod_prefix)
            if mod_rel:
                found = resolve_symbol_in_file(mod_rel, parts[-1])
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
        taint_sources: list[tuple[str, str]],
        taint_sinks: list[tuple[str, str]],
    ):
        state = (rel, scope)
        if state in active_stack or rel not in file_infos:
            return
        active_stack.add(state)
        info = file_infos[rel]

        if rel not in involved_files:
            involved_files.append(rel)

        if scope in info.scope_returns_source:
            taint_sources.append((f"{rel}:{scope}", info.scope_returns_source[scope]))
        if scope in info.scope_sinks_param:
            taint_sinks.append((f"{rel}:{scope}", info.scope_sinks_param[scope]))

        for _lineno, kind, data in info.scope_events.get(scope, []):
            if kind == "triple":
                stitched_actions.append(data["triple"][0])

            elif kind == "import_mod":
                target_rel = resolve_mod(str(data))
                if target_rel and target_rel != rel and target_rel not in imported_modules_done and target_rel in file_infos:
                    imported_modules_done.add(target_rel)
                    if file_infos[target_rel].scope_events.get("<module>"):
                        execute_scope(
                            target_rel, "<module>", active_stack, imported_modules_done,
                            stitched_actions, involved_files, call_chain, taint_sources, taint_sinks,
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
                                stitched_actions, involved_files, call_chain, taint_sources, taint_sinks,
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
                        stitched_actions, involved_files, call_chain, taint_sources, taint_sinks,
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
        taint_sources: list[tuple[str, str]] = []
        taint_sinks: list[tuple[str, str]] = []
        imported_done: set[str] = {entry_rel}
        active_stack: set[tuple[str, str]] = set()

        execute_scope(
            entry_rel, "<module>", active_stack, imported_done,
            stitched_actions, involved_files, call_chain, taint_sources, taint_sinks,
        )

        contributing_files = []
        for f in involved_files:
            if f == entry_rel:
                contributing_files.append(f)
            elif any(f in edge for edge in call_chain) or bool(file_infos[f].scope_triples.get("<module>")):
                contributing_files.append(f)

        taint_pairs = [
            {"source_scope": s_sc, "source": s_api, "sink_scope": k_sc, "sink": k_api}
            for s_sc, s_api in taint_sources
            for k_sc, k_api in taint_sinks
        ]

        if len(contributing_files) < 2 or (not stitched_actions and not taint_pairs):
            continue

        sig = (tuple(contributing_files), tuple(stitched_actions), len(taint_pairs) > 0)
        if sig in seen_signatures:
            continue
        seen_signatures.add(sig)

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
            "taint_flows": taint_pairs,
            "has_taint_flow": len(taint_pairs) > 0,
        })

    return flows
