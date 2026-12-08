import ast
import json
import re
from pathlib import Path

try:
    import tomllib
except ImportError:
    tomllib = None

# Top popular PyPI & NPM packages for typosquatting & combosquatting checks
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

DANGEROUS_EXTENSIONS = {
    ".sh", ".bash", ".zsh", ".bat", ".cmd", ".ps1", ".vbs",
    ".exe", ".dll", ".so", ".dylib", ".elf", ".scr", ".jar",
}

NATIVE_EXTENSION_WHITELIST = {".so", ".pyd", ".dylib"}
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


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_pkg_name(dep_spec: str) -> str:
    """Extract base package name from a requirement spec like 'reqwests>=1.0' or 'foo @ git+...'."""
    spec = dep_spec.strip()
    if "@" in spec:
        spec = spec.split("@", 1)[0].strip()
    match = re.match(r"^([A-Za-z0-9_.\-]+)", spec)
    return match.group(1).lower().replace("_", "-") if match else ""


def _check_typosquatting(pkg_name: str, ecosystem: str) -> str | None:
    if not pkg_name or len(pkg_name) < 4 or pkg_name in KNOWN_LEGIT_PACKAGES:
        return None
    popular = POPULAR_NPM if ecosystem == "npm" else POPULAR_PYPI
    if pkg_name in popular:
        return None
    for legit in popular:
        if _levenshtein(pkg_name, legit) == 1:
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
    """Statically parse setup(...) kwargs from setup.py using AST without executing code."""
    meta = {
        "name": "",
        "version": "",
        "author": "",
        "description": "",
        "install_requires": [],
        "dependency_links": [],
    }
    try:
        tree = ast.parse(setup_py.read_text(encoding="utf-8", errors="ignore"))
    except SyntaxError:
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


def _audit_dependencies_and_metadata(pkg_dir: Path, ecosystem: str) -> list[dict]:
    findings = []
    deps = []
    pkg_name = pkg_dir.name
    pkg_version = ""
    pkg_author = ""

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

    # Check Dependency Confusion (99.x / 999.x)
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

    # Check package name for typosquatting (edit distance = 1 -> HIGH)
    norm_pkg = _normalize_pkg_name(pkg_name)
    typo_pkg = _check_typosquatting(norm_pkg, ecosystem)
    if typo_pkg:
        findings.append({
            "category": "dependency_confusion",
            "severity": "HIGH",
            "file": "package_metadata",
            "evidence": f"package '{pkg_name}' is 1 edit away from popular package '{typo_pkg}'",
            "description": "High-confidence typosquatting package name mimicking a widely used library.",
        })

    # Check package name for suspicious combosquatting (e.g., pyyaml-parser with missing author -> HIGH)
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

    # Check each declared dependency
    for src_file, dep_spec in deps:
        if REMOTE_DEP_PATTERN.search(dep_spec):
            if OFFICIAL_REGISTRY_URL_PATTERN.search(dep_spec):
                pass  # Official registry tarball URL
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

        norm_dep = _normalize_pkg_name(dep_spec)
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


def _audit_non_python_payloads(pkg_dir: Path, ecosystem: str) -> list[dict]:
    """Detect malicious .pth hooks, embedded/disguised binaries, and risky scripts."""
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

        # 1. Malicious .pth auto-execution startup hook (e.g., LiteLLM-style incident)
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

        # 2. Magic-byte detection (disguised media/assets like .wav/.png/.dat vs. legit C-extensions)
        for sig, desc in MAGIC_SIGNATURES:
            if header.startswith(sig):
                if suffix in NATIVE_EXTENSION_WHITELIST:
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

        # 3. Suspicious shell / PowerShell / batch scripts (or disguised shebang scripts)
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


def audit_package_supply_chain(pkg_dir: Path, ecosystem: str) -> dict:
    """
    Run full Supply-Chain Blind-Spot Audit (Extension #1 over PYGUARD Section 6.3 & 7):
    - Dependency Confusion, Typosquatting & Combosquatting
    - Remote Repository Installation (with commit-pinned HTTPS distinction)
    - Malicious .pth Startup Hooks
    - Embedded / Disguised Binary & Script Payloads
    """
    findings = []
    findings.extend(_audit_dependencies_and_metadata(pkg_dir, ecosystem))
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