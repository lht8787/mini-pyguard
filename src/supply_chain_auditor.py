import ast
import json
import re
from pathlib import Path

try:
    import tomllib
except ImportError:
    tomllib = None


# Top popular PyPI & NPM packages for lightweight typosquatting detection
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

DANGEROUS_EXTENSIONS = {
    ".sh", ".bash", ".zsh", ".bat", ".cmd", ".ps1", ".vbs",
    ".exe", ".dll", ".so", ".dylib", ".elf", ".scr", ".jar",
}

TEXT_SCRIPT_EXTENSIONS = {".sh", ".bash", ".zsh", ".bat", ".cmd", ".ps1", ".vbs"}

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
    (r"base64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash)", "Base64 decoded shell execution"),
    (r"\b(?:nc|ncat|netcat)\s+[^\n]*-e\s+", "Netcat reverse shell"),
]

REMOTE_DEP_PATTERN = re.compile(
    r"(?:git\+https?://|git\+ssh://|https?://|svn\+|hg\+|bzr\+)",
    re.IGNORECASE,
)

HIGH_VERSION_PATTERN = re.compile(r"^(?:99|999|9999)(?:\.\d+)+")

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}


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
    if not pkg_name or len(pkg_name) < 4:
        return None
    popular = POPULAR_NPM if ecosystem == "npm" else POPULAR_PYPI
    if pkg_name in popular:
        return None
    for legit in popular:
        if _levenshtein(pkg_name, legit) == 1:
            return legit
    return None


def _extract_setup_py_metadata(setup_py: Path) -> dict:
    """Statically parse setup(...) kwargs from setup.py using AST without executing code."""
    meta = {"name": "", "version": "", "install_requires": [], "dependency_links": []}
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
            if kw.arg in ("name", "version") and isinstance(kw.value, ast.Constant):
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

    # 1. Inspect setup.py (PyPI)
    setup_py = pkg_dir / "setup.py"
    if setup_py.exists():
        meta = _extract_setup_py_metadata(setup_py)
        if meta["name"]:
            pkg_name = meta["name"]
        if meta["version"]:
            pkg_version = meta["version"]
        for dep in meta["install_requires"]:
            deps.append(("setup.py", dep))
        for link in meta["dependency_links"]:
            findings.append({
                "category": "remote_repo_install",
                "severity": "HIGH",
                "file": "setup.py",
                "evidence": f"dependency_links={link}",
                "description": "Deprecated dependency_links used to pull code from an external remote source.",
            })

    # 2. Inspect pyproject.toml (PyPI)
    pyproject = pkg_dir / "pyproject.toml"
    if pyproject.exists() and tomllib is not None:
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8", errors="ignore"))
            proj = data.get("project", {})
            pkg_name = proj.get("name", pkg_name)
            pkg_version = str(proj.get("version", pkg_version))
            for dep in proj.get("dependencies", []):
                deps.append(("pyproject.toml", dep))
        except Exception:
            pass

    # 3. Inspect requirements.txt (PyPI)
    req_txt = pkg_dir / "requirements.txt"
    if req_txt.exists():
        for line in req_txt.read_text(encoding="utf-8", errors="ignore").splitlines():
            clean = line.strip()
            if clean and not clean.startswith("#"):
                deps.append(("requirements.txt", clean))

    # 4. Inspect package.json (NPM)
    pkg_json = pkg_dir / "package.json"
    if pkg_json.exists():
        raw = pkg_json.read_text(encoding="utf-8", errors="ignore").strip()
        if raw:
            try:
                data = json.loads(raw)
                pkg_name = data.get("name", pkg_name)
                pkg_version = str(data.get("version", pkg_version))
                for section in ("dependencies", "optionalDependencies"):
                    for d_name, d_ver in data.get(section, {}).items():
                        deps.append(("package.json", f"{d_name}@{d_ver}"))
            except json.JSONDecodeError:
                pass

    # Check package-level Dependency Confusion signals (abnormally high version like 99.99)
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

    # Check package name itself for typosquatting
    typo_pkg = _check_typosquatting(_normalize_pkg_name(pkg_name), ecosystem)
    if typo_pkg:
        findings.append({
            "category": "dependency_confusion",
            "severity": "MEDIUM",
            "file": "package_metadata",
            "evidence": f"package '{pkg_name}' is 1 edit away from popular package '{typo_pkg}'",
            "description": "Potential typosquatting package name mimicking a widely used library.",
        })

    # Check each declared dependency
    for src_file, dep_spec in deps:
        if REMOTE_DEP_PATTERN.search(dep_spec):
            findings.append({
                "category": "remote_repo_install",
                "severity": "HIGH",
                "file": src_file,
                "evidence": dep_spec,
                "description": (
                    "Direct remote repository or URL dependency bypasses official registry "
                    "verification and enables runtime payload delivery."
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
    """Detect embedded binaries, shell scripts, and disguised executable payloads."""
    findings = []
    expected_code_exts = {".py", ".pyi"} if ecosystem == "pypi" else {".js", ".mjs", ".cjs", ".ts"}

    for path in pkg_dir.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue

        rel_path = str(path.relative_to(pkg_dir))
        suffix = path.suffix.lower()

        try:
            header = path.read_bytes()[:64]
        except OSError:
            continue

        # 1. Magic-byte detection (catches both explicit and disguised binaries like fake .png/.dat)
        for sig, desc in MAGIC_SIGNATURES:
            if header.startswith(sig):
                is_disguised = suffix not in (".exe", ".dll", ".so", ".dylib", ".elf", ".pyd")
                findings.append({
                    "category": "non_python_payload",
                    "severity": "HIGH",
                    "file": rel_path,
                    "evidence": f"Magic bytes {sig!r} ({desc})" + (" [DISGUISED EXTENSION]" if is_disguised else ""),
                    "description": (
                        "Embedded compiled binary detected inside package archive. "
                        "Source-only code analyzers cannot inspect native binary payloads."
                    ),
                })
                break

        # 2. Suspicious shell / PowerShell / batch scripts (or disguised shebang scripts)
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
                findings.append({
                    "category": "non_python_payload",
                    "severity": "MEDIUM",
                    "file": rel_path,
                    "evidence": f"Embedded script file ({suffix})",
                    "description": "Non-Python executable script bundled inside package; requires manual review.",
                })

    return findings


def audit_package_supply_chain(pkg_dir: Path, ecosystem: str) -> dict:
    """
    Run full Supply-Chain Blind-Spot Audit (Extension #1 over PYGUARD Section 6.3 & 7):
      - Dependency Confusion & Typosquatting
      - Remote Repository Installation
      - Embedded Non-Python / Binary / Script Payloads
    """
    findings = []
    findings.extend(_audit_dependencies_and_metadata(pkg_dir, ecosystem))
    findings.extend(_audit_non_python_payloads(pkg_dir, ecosystem))

    high_count = sum(1 for f in findings if f["severity"] == "HIGH")
    med_count = sum(1 for f in findings if f["severity"] == "MEDIUM")

    return {
        "total_findings": len(findings),
        "high_severity_count": high_count,
        "medium_severity_count": med_count,
        "supply_chain_verdict": "MALICIOUS" if high_count > 0 else "CLEAN",
        "findings": findings,
    }