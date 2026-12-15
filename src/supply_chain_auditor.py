import ast
import json
import math
import os
import re
import unicodedata
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Optional

try:
    import tomllib
except ImportError:
    tomllib = None

# Top popular PyPI & NPM packages for typosquatting, homoglyph & combosquatting checks
POPULAR_PYPI = {
    "requests", "urllib3", "boto3", "numpy", "pandas", "scipy", "pillow",
    "colorama", "cryptography", "pyyaml", "flask", "django", "fastapi",
    "setuptools", "wheel", "pip", "beautifulsoup4", "scikit-learn",
    "tensorflow", "torch", "aiohttp", "httpx", "pydantic", "paramiko",
}

POPULAR_NPM = {
    "lodash", "express", "axios", "react", "chalk", "commander", "moment",
    "webpack", "typescript", "eslint", "dotenv", "uuid", "async", "bluebird",
}

# Known legitimate ecosystem packages that share a prefix/suffix with popular libraries
KNOWN_LEGIT_PACKAGES = {
    "requests-oauthlib", "requests-toolbelt", "requests-mock", "requests-cache",
    "django-rest-framework", "flask-cors", "flask-sqlalchemy", "pytest-sugar",
    "urllib3-secure-extra", "boto3-stubs", "pydantic-settings",
}

SUSPICIOUS_COMBO_AFFIXES = (
    "-parser", "-helper", "-utils", "-util", "-client", "-sdk", "-api",
    "-lib", "-core", "-extra", "-pro", "-dev", "-cli", "-tool",
)

# Unicode confusables (Cyrillic / Greek / mathematical lookalikes) -> ASCII
CONFUSABLE_MAP = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "ⅼ": "l", "ı": "i",
    "ο": "o", "α": "a", "ρ": "p", "ε": "e", "τ": "t", "κ": "k", "ν": "v",
    "𝟎": "0", "𝟏": "1",
})

DANGEROUS_EXTENSIONS = {
    ".sh", ".bash", ".zsh", ".bat", ".cmd", ".ps1", ".vbs",
    ".exe", ".dll", ".so", ".dylib", ".elf", ".scr", ".jar",
}

NATIVE_EXTENSION_WHITELIST = {".so", ".pyd", ".dylib", ".node"}
STANDALONE_BINARY_EXTS = {".exe", ".dll", ".elf", ".scr"}
TEXT_SCRIPT_EXTENSIONS = {".sh", ".bash", ".zsh", ".bat", ".cmd", ".ps1", ".vbs"}
DOC_OR_TEST_DIRS = {"docs", "doc", "tests", "test", "examples"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}

MAGIC_SIGNATURES = [
    (b"\x7fELF", "ELF binary executable/shared library"),
    (b"MZ", "Windows PE executable/DLL"),
    (b"\xfe\xed\xfa\xce", "Mach-O 32-bit binary"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit binary"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit binary (LE)"),
]

# Static binary forensics for compiled C-extensions (.so/.pyd/.dylib/.node)
DANGEROUS_BINARY_SYMBOLS = {
    "system", "popen", "execve", "execl", "execvp", "WinExec", "ShellExecuteA",
    "ShellExecuteW", "CreateProcessA", "CreateProcessW", "VirtualAlloc",
    "InternetOpenUrlA", "URLDownloadToFileA",
}

BINARY_SUSPICIOUS_STR_RE = re.compile(
    r"(https?://[A-Za-z0-9._-]+(?::\d+)?/[A-Za-z0-9._/?=&%-]+|/bin/(?:sh|bash)|"
    r"cmd\.exe|powershell(?:\.exe)?|\.ssh/id_rsa|\.aws/credentials|"
    r"curl\s+[^\s]+|wget\s+[^\s]+)",
    re.IGNORECASE,
)

BINARY_BENIGN_URL_RE = re.compile(
    r"https?://(?:github\.com|pypi\.org|python\.org|nodejs\.org|docs\.|www\.w3\.org|"
    r"schemas\.|localhost|127\.0\.0\.1)",
    re.IGNORECASE,
)

SCRIPT_MALICIOUS_PATTERNS = [
    (r"(?:curl|wget)\s+[^\n|]+\|\s*(?:sh|bash|python|perl)", "Remote download-and-execute pipe"),
    (r"/dev/tcp/\d{1,3}(?:\.\d{1,3}){3}/\d+", "Bash /dev/tcp reverse shell"),
    (r"powershell(?:\.exe)?[^\n]+(?:-enc|-encodedcommand|-e\s)", "Encoded PowerShell execution"),
    (r"(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)[^\n|]+\|\s*(?:iex|invoke-expression)", "PowerShell remote download-and-execute"),
    (r"base64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash)", "Base64 decoded shell execution"),
    (r"\b(?:nc|ncat|netcat)\s+[^\n]*-e\s+", "Netcat reverse shell"),
]

REMOTE_DEP_PATTERN = re.compile(
    r"(?:git\+https?://|git\+ssh://|https?://|svn\+|hg\+|bzr\+)",
    re.IGNORECASE,
)

PINNED_SAFE_GIT_PATTERN = re.compile(
    r"git\+https://(?:github\.com|gitlab\.com)/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+(?:\.git)?@[0-9a-f]{40}\b",
    re.IGNORECASE,
)

OFFICIAL_REGISTRY_URL_PATTERN = re.compile(
    r"https://(?:registry\.npmjs\.org|files\.pythonhosted\.org|pypi\.org)/",
    re.IGNORECASE,
)

HIGH_VERSION_PATTERN = re.compile(r"^(?:99|999|9999)(?:\.\d+)+")
DEP_VERSION_EXTRACT_RE = re.compile(r"(?:==|>=|~=|\^|@)\s*v?([0-9]+(?:\.[0-9]+)+)")


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _damerau_levenshtein(a: str, b: str) -> int:
    """Optimal String Alignment distance (catches adjacent character transpositions like reqeusts)."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > 2:
        return 3
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + cost)
    return d[la][lb]


def _extract_raw_pkg_name(dep_spec: str) -> str:
    """Extract package name preserving Unicode characters (for Homoglyph detection) and NPM scopes."""
    spec = dep_spec.strip()
    if spec.startswith("@"):
        # Scoped NPM package: @scope/name@^1.0.0
        if spec.count("@") >= 2:
            spec = spec[: spec.rfind("@")].strip()
    elif "@" in spec:
        spec = spec.split("@", 1)[0].strip()
    match = re.match(r"^([^\s=<>!~;,\[\]]+)", spec)
    return match.group(1) if match else ""


def _normalize_homoglyph(raw_name: str) -> tuple[str, bool]:
    has_non_ascii = any(ord(ch) > 127 for ch in raw_name)
    nfkc = unicodedata.normalize("NFKC", raw_name)
    mapped = nfkc.translate(CONFUSABLE_MAP).lower().replace("_", "-")
    return mapped, has_non_ascii


def _normalize_pkg_name(dep_spec: str) -> str:
    raw = _extract_raw_pkg_name(dep_spec)
    norm, _ = _normalize_homoglyph(raw)
    return norm


def _check_homoglyph(raw_name: str, ecosystem: str) -> str | None:
    if not raw_name:
        return None
    norm, has_non_ascii = _normalize_homoglyph(raw_name)
    if not has_non_ascii:
        return None
    popular = POPULAR_NPM if ecosystem == "npm" else POPULAR_PYPI
    if norm in popular:
        return norm
    for legit in popular:
        if len(norm) >= 4 and _damerau_levenshtein(norm, legit) == 1:
            return legit
    return None


def _check_typosquatting(pkg_name: str, ecosystem: str) -> str | None:
    if not pkg_name or len(pkg_name) < 4 or pkg_name in KNOWN_LEGIT_PACKAGES:
        return None
    popular = POPULAR_NPM if ecosystem == "npm" else POPULAR_PYPI
    if pkg_name in popular:
        return None
    for legit in popular:
        if _damerau_levenshtein(pkg_name, legit) == 1:
            return legit
    return None


def _check_combosquatting(pkg_name: str, ecosystem: str) -> str | None:
    """Detect suspicious combosquatting like 'pyyaml-parser' while skipping known legit extensions."""
    if not pkg_name or pkg_name in KNOWN_LEGIT_PACKAGES:
        return None
    popular = POPULAR_NPM if ecosystem == "npm" else POPULAR_PYPI
    if pkg_name in popular:
        return None
    for legit in popular:
        for affix in SUSPICIOUS_COMBO_AFFIXES:
            if pkg_name == f"{legit}{affix}":
                return legit
    return None


def _check_private_namespace(pkg_name: str, private_namespaces: set[str]) -> str | None:
    if not pkg_name or not private_namespaces:
        return None
    norm = pkg_name.lower().replace("_", "-")
    for ns in private_namespaces:
        ns_clean = ns.strip().lower().replace("_", "-")
        if ns_clean and (norm == ns_clean or norm.startswith(f"{ns_clean}-")):
            return ns
    return None


def _find_manifest(pkg_dir: Path, filename: str) -> Path | None:
    """Find manifest at package root or 1 level inside extracted archive folder."""
    direct = pkg_dir / filename
    if direct.is_file():
        return direct
    for child in pkg_dir.iterdir():
        if child.is_dir() and child.name not in SKIP_DIRS:
            nested = child / filename
            if nested.is_file():
                return nested
    return None


def _extract_setup_py_metadata(setup_py: Path) -> dict:
    """Statically parse setup(...) kwargs via AST, with regex fallback for Python 2 SyntaxError."""
    meta = {
        "name": "",
        "version": "",
        "author": "",
        "description": "",
        "install_requires": [],
        "dependency_links": [],
    }
    raw_text = setup_py.read_text(encoding="utf-8", errors="ignore")
    try:
        tree = ast.parse(raw_text)
    except SyntaxError:
        # Python 2 syntax fallback so Stage 0 never goes blind on legacy setup.py
        if m := re.search(r"\bname\s*=\s*['\"]([^'\"]+)['\"]", raw_text):
            meta["name"] = m.group(1)
        if m := re.search(r"\bversion\s*=\s*['\"]([^'\"]+)['\"]", raw_text):
            meta["version"] = m.group(1)
        if m := re.search(r"\bauthor\s*=\s*['\"]([^'\"]+)['\"]", raw_text):
            meta["author"] = m.group(1)
        for blk in re.findall(r"(?:install_requires|setup_requires)\s*=\s*\[([^\]]*)\]", raw_text, re.S):
            meta["install_requires"].extend(re.findall(r"['\"]([^'\"]+)['\"]", blk))
        for blk in re.findall(r"dependency_links\s*=\s*\[([^\]]*)\]", raw_text, re.S):
            meta["dependency_links"].extend(re.findall(r"['\"]([^'\"]+)['\"]", blk))
        return meta

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr

        if func_name != "setup":
            continue

        for kw in node.keywords:
            if kw.arg in ("name", "version", "author", "description") and isinstance(kw.value, ast.Constant):
                meta[kw.arg] = str(kw.value.value)
            elif kw.arg in ("install_requires", "setup_requires", "dependency_links"):
                if isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
                    vals = [
                        str(elt.value)
                        for elt in kw.value.elts
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                    ]
                    target_key = "dependency_links" if kw.arg == "dependency_links" else "install_requires"
                    meta[target_key].extend(vals)
    return meta


def _audit_single_dep(
    src_file: str,
    dep_spec: str,
    ecosystem: str,
    private_namespaces: set[str],
    depth: int = 1,
) -> list[dict]:
    findings = []
    if REMOTE_DEP_PATTERN.search(dep_spec):
        if OFFICIAL_REGISTRY_URL_PATTERN.search(dep_spec):
            pass
        elif PINNED_SAFE_GIT_PATTERN.search(dep_spec):
            findings.append({
                "category": "remote_repo_install",
                "severity": "MEDIUM",
                "file": src_file,
                "evidence": dep_spec,
                "description": "Commit-pinned HTTPS Git dependency (advisory; verify trusted repository).",
            })
        else:
            findings.append({
                "category": "remote_repo_install",
                "severity": "HIGH",
                "file": src_file,
                "evidence": dep_spec,
                "description": (
                    "Unpinned or unencrypted remote repository/URL dependency bypasses "
                    "official registry verification and enables payload substitution."
                ),
            })

    raw_dep = _extract_raw_pkg_name(dep_spec)
    norm_dep, _ = _normalize_homoglyph(raw_dep)

    # Check high version on declared dependency (e.g., private-sdk==999.0.1)
    if m_ver := DEP_VERSION_EXTRACT_RE.search(dep_spec):
        if HIGH_VERSION_PATTERN.match(m_ver.group(1)):
            findings.append({
                "category": "dependency_confusion",
                "severity": "HIGH",
                "file": src_file,
                "evidence": f"dependency '{dep_spec}' uses abnormal version {m_ver.group(1)} (depth={depth})",
                "description": "Abnormally high version pinned on dependency — Dependency Confusion indicator.",
            })

    # Check Enterprise Private Namespace Guard
    if ns := _check_private_namespace(norm_dep, private_namespaces):
        findings.append({
            "category": "dependency_confusion",
            "severity": "HIGH",
            "file": src_file,
            "evidence": f"dependency '{raw_dep}' collides with private namespace '{ns}' (depth={depth})",
            "description": "Protected enterprise internal namespace referenced without private index pinning.",
        })

    # Check Homoglyph impersonation on dependency
    if homo := _check_homoglyph(raw_dep, ecosystem):
        findings.append({
            "category": "homoglyph_impersonation",
            "severity": "HIGH",
            "file": src_file,
            "evidence": f"dependency '{raw_dep}' uses Unicode homoglyphs to spoof '{homo}'",
            "description": "Unicode confusable characters used to impersonate a popular dependency.",
        })
        return findings

    # Check Damerau-Levenshtein typosquatting
    typo_target = _check_typosquatting(norm_dep, ecosystem)
    if typo_target:
        findings.append({
            "category": "dependency_confusion",
            "severity": "HIGH",
            "file": src_file,
            "evidence": f"dependency '{dep_spec}' mimics popular package '{typo_target}'",
            "description": (
                "Suspicious typosquatted dependency declared in package metadata "
                "(potential indirect malicious dependency attack)."
            ),
        })

    return findings


def _audit_dependencies_and_metadata(
    pkg_dir: Path,
    ecosystem: str,
    registry_resolver: Optional[Callable[[str, str], dict[str, Any]]] = None,
    private_namespaces: Optional[set[str]] = None,
    max_depth: int = 2,
) -> list[dict]:
    findings = []
    deps: list[tuple[str, str]] = []
    pkg_name = pkg_dir.name
    pkg_version = ""
    pkg_author = ""

    priv_ns: set[str] = set(private_namespaces or set())
    env_ns = os.getenv("PYGUARD_PRIVATE_NAMESPACES", "").strip()
    if env_ns:
        priv_ns.update(x.strip() for x in env_ns.split(",") if x.strip())

    # 1. Inspect setup.py (PyPI)
    setup_py = _find_manifest(pkg_dir, "setup.py")
    if setup_py:
        rel_setup = str(setup_py.relative_to(pkg_dir))
        meta = _extract_setup_py_metadata(setup_py)
        if meta["name"]:
            pkg_name = meta["name"]
        if meta["version"]:
            pkg_version = meta["version"]
        if meta["author"]:
            pkg_author = meta["author"]
        for dep in meta["install_requires"]:
            deps.append((rel_setup, dep))
        for link in meta["dependency_links"]:
            findings.append({
                "category": "remote_repo_install",
                "severity": "HIGH",
                "file": rel_setup,
                "evidence": f"dependency_links={link}",
                "description": "Deprecated dependency_links used to pull code from an external remote source.",
            })

    # 2. Inspect pyproject.toml (PyPI)
    pyproject = _find_manifest(pkg_dir, "pyproject.toml")
    if pyproject and tomllib is not None:
        rel_pyp = str(pyproject.relative_to(pkg_dir))
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8", errors="ignore"))
            proj = data.get("project", {})
            pkg_name = proj.get("name", pkg_name)
            pkg_version = str(proj.get("version", pkg_version))
            if proj.get("authors"):
                pkg_author = str(proj["authors"])
            for dep in proj.get("dependencies", []):
                deps.append((rel_pyp, dep))
        except Exception:
            pass

    # 3. Inspect requirements.txt (PyPI)
    req_txt = _find_manifest(pkg_dir, "requirements.txt")
    if req_txt:
        rel_req = str(req_txt.relative_to(pkg_dir))
        for line in req_txt.read_text(encoding="utf-8", errors="ignore").splitlines():
            clean = line.strip()
            if clean and not clean.startswith("#"):
                deps.append((rel_req, clean))

    # 4. Inspect package.json (NPM)
    pkg_json = _find_manifest(pkg_dir, "package.json")
    if pkg_json:
        rel_pkg = str(pkg_json.relative_to(pkg_dir))
        raw = pkg_json.read_text(encoding="utf-8", errors="ignore").strip()
        if raw:
            try:
                data = json.loads(raw)
                pkg_name = data.get("name", pkg_name)
                pkg_version = str(data.get("version", pkg_version))
                pkg_author = str(data.get("author", pkg_author))
                for section in ("dependencies", "optionalDependencies"):
                    for d_name, d_ver in data.get(section, {}).items():
                        deps.append((rel_pkg, f"{d_name}@{d_ver}"))
            except json.JSONDecodeError:
                pass

    # Package-level Dependency Confusion (99.x / 999.x)
    if pkg_version and HIGH_VERSION_PATTERN.match(pkg_version.strip()):
        findings.append({
            "category": "dependency_confusion",
            "severity": "HIGH",
            "file": "package_metadata",
            "evidence": f"name={pkg_name}, version={pkg_version}",
            "description": (
                "Abnormally high version number (99.x/999.x) — classic Dependency Confusion "
                "tactic to force package managers to prefer a malicious public package over internal ones."
            ),
        })

    raw_pkg = _extract_raw_pkg_name(pkg_name)
    norm_pkg, _ = _normalize_homoglyph(raw_pkg)

    # Enterprise Private Namespace Guard on package name
    if ns := _check_private_namespace(norm_pkg, priv_ns):
        findings.append({
            "category": "dependency_confusion",
            "severity": "HIGH",
            "file": "package_metadata",
            "evidence": f"package '{pkg_name}' collides with enterprise private namespace '{ns}'",
            "description": "Public package name collides with a protected internal enterprise namespace.",
        })

    # Homoglyph impersonation on package name
    homo_pkg = _check_homoglyph(raw_pkg, ecosystem)
    if homo_pkg:
        findings.append({
            "category": "homoglyph_impersonation",
            "severity": "HIGH",
            "file": "package_metadata",
            "evidence": f"package '{pkg_name}' uses Unicode homoglyphs to spoof popular package '{homo_pkg}'",
            "description": "High-confidence homoglyph spoofing attack mimicking a popular library.",
        })
    else:
        # Damerau-Levenshtein typosquatting (distance = 1 -> HIGH)
        typo_pkg = _check_typosquatting(norm_pkg, ecosystem)
        if typo_pkg:
            findings.append({
                "category": "dependency_confusion",
                "severity": "HIGH",
                "file": "package_metadata",
                "evidence": f"package '{pkg_name}' is 1 edit away from popular package '{typo_pkg}'",
                "description": "High-confidence typosquatting package name mimicking a widely used library.",
            })

        # Combosquatting
        combo_pkg = _check_combosquatting(norm_pkg, ecosystem)
        if combo_pkg:
            sev = "HIGH" if not pkg_author.strip() else "MEDIUM"
            findings.append({
                "category": "dependency_confusion",
                "severity": sev,
                "file": "package_metadata",
                "evidence": f"package '{pkg_name}' combosquats popular package '{combo_pkg}' (author={pkg_author or 'empty'})",
                "description": "Potential combosquatting package name appending a generic affix to a popular library.",
            })

    # BFS Recursive Dependency Audit (depth <= max_depth) + Reputation Signals
    visited: set[str] = set()
    queue: list[tuple[str, str, int]] = [(src, spec, 1) for src, spec in deps]
    while queue:
        src_file, dep_spec, depth = queue.pop(0)
        findings.extend(_audit_single_dep(src_file, dep_spec, ecosystem, priv_ns, depth))

        if registry_resolver and depth <= max_depth and not REMOTE_DEP_PATTERN.search(dep_spec):
            dep_key = _normalize_pkg_name(dep_spec)
            if not dep_key or dep_key in visited:
                continue
            visited.add(dep_key)
            meta = registry_resolver(dep_key, ecosystem) or {}
            age_days = meta.get("maintainer_age_days")
            ver_jump = meta.get("version_jump_major", 0)
            changed_owner = meta.get("recent_maintainer_change", False)

            if age_days is not None and age_days < 14 and (ver_jump >= 10 or changed_owner):
                findings.append({
                    "category": "transitive_supply_chain_risk",
                    "severity": "HIGH",
                    "file": f"transitive(depth={depth}):{dep_key}",
                    "evidence": f"maintainer_age={age_days}d, major_jump={ver_jump}, owner_changed={changed_owner}",
                    "description": (
                        f"Transitive dependency '{dep_key}' exhibits account-takeover or "
                        "freshly registered maintainer anomaly."
                    ),
                })
            if meta.get("has_install_hook_shell_download"):
                findings.append({
                    "category": "transitive_supply_chain_risk",
                    "severity": "HIGH",
                    "file": f"transitive(depth={depth}):{dep_key}",
                    "evidence": f"dependency '{dep_key}' declares remote shell execution during install",
                    "description": "Malicious install-time shell execution detected in transitive dependency.",
                })
            if depth < max_depth:
                for sub_dep in meta.get("dependencies", []):
                    queue.append((f"transitive(depth={depth}):{dep_key}", sub_dep, depth + 1))

    return findings


def _inspect_native_extension_forensics(path: Path, rel_path: str, desc: str) -> list[dict]:
    """Static forensics on compiled C-extensions (.so/.pyd/.dylib/.node): symbols, C2 strings & packed entropy."""
    forensic_findings = []
    try:
        with path.open("rb") as fh:
            raw = fh.read(2 * 1024 * 1024)  # Cap read at 2 MiB for safety/performance
    except OSError:
        return forensic_findings

    ascii_strings = [m.decode("ascii", errors="ignore") for m in re.findall(rb"[\x20-\x7e]{5,}", raw)]
    joined = "\n".join(ascii_strings)
    hit_symbols = sorted(
        sym for sym in DANGEROUS_BINARY_SYMBOLS if re.search(rf"\b{re.escape(sym)}\b", joined)
    )

    suspicious_indicators = []
    for s in ascii_strings:
        for m in BINARY_SUSPICIOUS_STR_RE.finditer(s):
            tok = m.group(0)
            if not BINARY_BENIGN_URL_RE.search(tok):
                suspicious_indicators.append(tok)

    ent = _shannon_entropy(raw)
    if ent > 7.2 and len(raw) >= 512:
        forensic_findings.append({
            "category": "packed_binary_payload",
            "severity": "HIGH",
            "file": rel_path,
            "evidence": f"Packed/encrypted native binary ({desc}) with Shannon entropy={ent:.2f} (>7.2)",
            "description": "Compiled native extension exhibits abnormally high entropy consistent with packing/encryption.",
        })

    if hit_symbols and suspicious_indicators:
        forensic_findings.append({
            "category": "malicious_native_extension",
            "severity": "HIGH",
            "file": rel_path,
            "evidence": f"Dangerous symbols {hit_symbols[:4]} + C2/shell strings {suspicious_indicators[:3]}",
            "description": "Compiled C-extension embeds both OS execution symbols and suspicious C2/shell indicators.",
        })
    elif suspicious_indicators:
        forensic_findings.append({
            "category": "malicious_native_extension",
            "severity": "HIGH",
            "file": rel_path,
            "evidence": f"Suspicious C2/shell strings embedded in native binary: {suspicious_indicators[:3]}",
            "description": "Compiled C-extension contains hardcoded C2 URL, shell, or credential paths.",
        })

    return forensic_findings


def _audit_non_python_payloads(pkg_dir: Path, ecosystem: str) -> list[dict]:
    """Detect malicious .pth hooks, embedded/disguised binaries, malicious C-extensions, and risky scripts."""
    findings = []
    expected_code_exts = {".py", ".pyi"} if ecosystem == "pypi" else {".js", ".mjs", ".cjs", ".ts"}

    for path in pkg_dir.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue

        rel_path = str(path.relative_to(pkg_dir))
        suffix = path.suffix.lower()
        in_doc_or_test = any(part.lower() in DOC_OR_TEST_DIRS for part in path.relative_to(pkg_dir).parts[:-1])

        # 1. Malicious .pth auto-execution startup hook
        if suffix == ".pth":
            content = path.read_text(encoding="utf-8", errors="ignore")
            for lineno, raw_line in enumerate(content.splitlines(), 1):
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if re.match(r"^import[\s\t]+", line) or re.search(r"\b(?:exec|eval|__import__)\s*\(", line):
                    findings.append({
                        "category": "malicious_pth_startup",
                        "severity": "HIGH",
                        "file": rel_path,
                        "evidence": f"Line {lineno}: executable Python statement in .pth startup file",
                        "description": (
                            "Executable code inside a .pth file runs automatically every time "
                            "the Python interpreter starts (site.py startup hook abuse)."
                        ),
                    })
                    break
            continue

        try:
            header = path.read_bytes()[:64]
        except OSError:
            continue

        # 2. Magic-byte detection + Static Forensics for C-extensions (.so/.pyd/.dylib/.node)
        for sig, desc in MAGIC_SIGNATURES:
            if header.startswith(sig):
                if suffix in NATIVE_EXTENSION_WHITELIST:
                    native_hits = _inspect_native_extension_forensics(path, rel_path, desc)
                    if native_hits:
                        findings.extend(native_hits)
                    else:
                        findings.append({
                            "category": "non_python_payload",
                            "severity": "MEDIUM",
                            "file": rel_path,
                            "evidence": f"Compiled C-extension ({suffix}): {desc}",
                            "description": "Legitimate-looking native extension binary; review source build provenance.",
                        })
                elif suffix in STANDALONE_BINARY_EXTS:
                    findings.append({
                        "category": "non_python_payload",
                        "severity": "HIGH",
                        "file": rel_path,
                        "evidence": f"Standalone executable binary ({suffix}): {desc}",
                        "description": "Standalone compiled executable bundled inside package archive.",
                    })
                else:
                    findings.append({
                        "category": "disguised_binary_payload",
                        "severity": "HIGH",
                        "file": rel_path,
                        "evidence": f"Magic bytes {sig!r} ({desc}) [DISGUISED EXTENSION: {suffix or 'none'}]",
                        "description": (
                            "Disguised compiled binary hidden inside a non-executable asset/media file. "
                            "Source-only code analyzers cannot inspect native binary payloads."
                        ),
                    })
                break

        # 3. Suspicious shell / PowerShell / batch scripts
        is_script = suffix in TEXT_SCRIPT_EXTENSIONS or (
            header.startswith(b"#!") and suffix not in expected_code_exts
        )
        if is_script:
            text = path.read_text(encoding="utf-8", errors="ignore")
            matched_rule = None
            for regex, label in SCRIPT_MALICIOUS_PATTERNS:
                m = re.search(regex, text, re.IGNORECASE)
                if m:
                    matched_rule = (label, m.group(0).strip())
                    break

            if matched_rule:
                findings.append({
                    "category": "non_python_payload",
                    "severity": "HIGH",
                    "file": rel_path,
                    "evidence": f"{matched_rule[0]}: {matched_rule[1]}",
                    "description": "Embedded non-Python script contains high-risk remote execution or reverse shell command.",
                })
            elif suffix in DANGEROUS_EXTENSIONS:
                sev = "LOW" if in_doc_or_test else "MEDIUM"
                findings.append({
                    "category": "non_python_payload",
                    "severity": sev,
                    "file": rel_path,
                    "evidence": f"Embedded script file ({suffix})" + (" [docs/tests]" if in_doc_or_test else ""),
                    "description": "Non-Python script bundled inside package; lower risk inside docs/tests.",
                })

    return findings


def audit_package_supply_chain(
    pkg_dir: Path,
    ecosystem: str,
    registry_resolver: Optional[Callable[[str, str], dict[str, Any]]] = None,
    private_namespaces: Optional[set[str]] = None,
    max_depth: int = 2,
) -> dict:
    """
    Run full Supply-Chain Blind-Spot Audit v3 (Extension #1):
    - Dependency Confusion (99.x on package & deps + Enterprise Private Namespace Guard)
    - Unicode Homoglyph, Damerau-Levenshtein Typosquatting & Combosquatting
    - Recursive Transitive Dependency & Reputation Audit (depth <= max_depth)
    - Malicious .pth Startup Hooks
    - Binary Static Forensics for C-Extensions (.so/.pyd/.dylib/.node: symbols, C2 strings, packed entropy)
    """
    findings = []
    findings.extend(
        _audit_dependencies_and_metadata(
            pkg_dir,
            ecosystem,
            registry_resolver=registry_resolver,
            private_namespaces=private_namespaces,
            max_depth=max_depth,
        )
    )
    findings.extend(_audit_non_python_payloads(pkg_dir, ecosystem))

    high_count = sum(1 for f in findings if f["severity"] == "HIGH")
    med_count = sum(1 for f in findings if f["severity"] == "MEDIUM")
    low_count = sum(1 for f in findings if f["severity"] == "LOW")

    return {
        "total_findings": len(findings),
        "high_severity_count": high_count,
        "medium_severity_count": med_count,
        "low_severity_count": low_count,
        "supply_chain_verdict": "MALICIOUS" if high_count > 0 else "CLEAN",
        "findings": findings,
    }
