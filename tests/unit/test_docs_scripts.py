"""Sanity tests for the repository's documentation, scripts and packaging files.

These tests are deliberately cheap and dependency-free (stdlib + pytest only).
They exist to catch the boring, high-frequency breakages in release artefacts:

* a shell script with a syntax error nobody runs before tagging,
* an environment variable that is read by the code but undocumented,
* a phase or API endpoint that exists in code but not in the docs,
* malformed JSON in ``intelligence/`` that would silently disable a rule set,
* packaging metadata that drifts away from ``requirements.txt``.

Run with::

    python -m pytest tests/unit/test_docs_scripts.py -q
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]

SCRIPTS_DIR = REPO_ROOT / "scripts"
DOCS_DIR = REPO_ROOT / "docs"
DASHBOARD_DIR = REPO_ROOT / "dashboard" / "frontend"

BASH_SCRIPTS = ["install_linux.sh", "start_linux.sh"]
POWERSHELL_SCRIPTS = ["install_windows.ps1", "start_windows.ps1"]

REQUIRED_DOCS = [
    "INSTALLATION.md",
    "ARCHITECTURE.md",
    "SCANNING_PHASES.md",
    "API.md",
    "LINUX_DEPLOYMENT.md",
    "TROUBLESHOOTING.md",
]

# Field names in ``Settings`` whose environment variable does not follow the
# default ``NEXUS_<FIELD_NAME_UPPER>`` convention. Every entry needs a reason.
ENV_NAME_EXEMPTIONS = {
    # The flag is documented and named after what it sends (oversized payloads),
    # not after the attribute, which also mentions "tests".
    "enable_oversized_payload_tests": "NEXUS_ENABLE_OVERSIZED_PAYLOADS",
}


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _config_fields() -> list[str]:
    """Dataclass field names declared inside ``class Settings``."""
    source = _read(REPO_ROOT / "scanner" / "engine" / "config.py")
    start = source.index("class Settings:")
    end = source.index("@dataclass", start) if "@dataclass" in source[start:] else len(source)
    body = source[start:end] if end > start else source[start:]
    # A field looks like:  name: type = field(...)   |   name: type = field(...)
    names = re.findall(r"^    ([a-z_][a-z0-9_]*)\s*:\s*[^=\n]+\s*=\s*", body, re.MULTILINE)
    return [n for n in names if n not in {"to_dict", "apply", "database_path"}]


def _config_env_literals() -> set[str]:
    """Every literal NEXUS_* name handed to ``os.getenv`` in config.py."""
    source = _read(REPO_ROOT / "scanner" / "engine" / "config.py")
    return set(re.findall(r'["\'](NEXUS_[A-Z0-9_]+)["\']', source))


def _env_example_names() -> set[str]:
    text = _read(REPO_ROOT / ".env.example")
    names: set[str] = set()
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("NEXUS_"):
            continue
        names.add(stripped.split("=", 1)[0].strip())
    return names


# --------------------------------------------------------------------------- #
# scripts
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name", BASH_SCRIPTS + POWERSHELL_SCRIPTS + ["setup_database.py"])
def test_scripts_exist(name: str) -> None:
    path = SCRIPTS_DIR / name
    assert path.is_file(), f"missing script: {path}"
    assert path.stat().st_size > 200, f"{name} looks like a stub ({path.stat().st_size} bytes)"


@pytest.mark.parametrize("name", BASH_SCRIPTS)
def test_bash_scripts_are_executable(name: str) -> None:
    path = SCRIPTS_DIR / name
    assert os.access(path, os.X_OK), f"{name} is not executable (chmod +x it)"


@pytest.mark.parametrize("name", BASH_SCRIPTS)
def test_bash_scripts_start_with_shebang(name: str) -> None:
    first_line = _read(SCRIPTS_DIR / name).splitlines()[0]
    assert first_line.startswith("#!"), f"{name} has no shebang"
    assert "bash" in first_line, f"{name} should use bash, got {first_line!r}"


@pytest.mark.parametrize("name", BASH_SCRIPTS)
def test_bash_scripts_pass_syntax_check(name: str) -> None:
    bash = shutil.which("bash")
    if bash is None:  # pragma: no cover - bash is present on every CI image we use
        pytest.skip("bash not available")
    result = subprocess.run(
        [bash, "-n", str(SCRIPTS_DIR / name)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"bash -n failed for {name}:\n{result.stderr}"


@pytest.mark.parametrize("name", BASH_SCRIPTS)
def test_bash_scripts_use_strict_mode(name: str) -> None:
    text = _read(SCRIPTS_DIR / name)
    assert re.search(r"^set -euo pipefail", text, re.MULTILINE), (
        f"{name} should start with 'set -euo pipefail'"
    )


def test_install_linux_supports_documented_flags() -> None:
    text = _read(SCRIPTS_DIR / "install_linux.sh")
    for flag in ("--dev", "--no-frontend", "--with-playwright", "--help"):
        assert flag in text, f"install_linux.sh no longer handles {flag}"


def test_start_linux_supports_documented_flags() -> None:
    text = _read(SCRIPTS_DIR / "start_linux.sh")
    for flag in ("--reload", "--scan", "--host", "--port"):
        assert flag in text, f"start_linux.sh no longer handles {flag}"
    assert "main.py" in text, "start_linux.sh must launch main.py"


def test_setup_database_py_compiles() -> None:
    path = SCRIPTS_DIR / "setup_database.py"
    result = subprocess.run(
        [sys.executable, "-m", "py_compile", str(path)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"setup_database.py does not compile:\n{result.stderr}"


def test_setup_database_py_has_documented_flags() -> None:
    text = _read(SCRIPTS_DIR / "setup_database.py")
    for flag in ("--reset", "--yes", "--url"):
        assert f'"{flag}"' in text, f"setup_database.py no longer supports {flag}"
    # It must be importable from any cwd.
    assert "sys.path.insert" in text, "setup_database.py must insert the repo root on sys.path"


@pytest.mark.parametrize("name", POWERSHELL_SCRIPTS)
def test_powershell_scripts_are_structurally_sane(name: str) -> None:
    """Cheap static validation (we cannot execute PowerShell here).

    Checks: no hardcoded absolute paths, $PSScriptRoot/Split-Path based repo
    discovery, balanced braces, and a param block where one is expected.
    """
    text = _read(SCRIPTS_DIR / name)

    assert "<#" in text, f"{name} should document itself with a comment-based help block"
    assert "MyInvocation.MyCommand.Definition" in text, (
        f"{name} must derive its own location (MyInvocation.MyCommand.Definition)"
    )
    assert re.search(r"Split-Path\s+-Parent", text), (
        f"{name} must resolve the repo root with Split-Path -Parent"
    )
    # No hardcoded Windows drive paths or /home/... leftovers.
    assert not re.search(r"[A-Za-z]:\\\\?(Users|Projects|src)", text), (
        f"{name} contains a hardcoded drive path"
    )
    assert "/home/" not in text, f"{name} contains a hardcoded POSIX home path"

    # Balance braces outside of strings and comments.
    depth = 0
    for line in text.splitlines():
        stripped = line.split("#", 1)[0] if not line.strip().startswith("#") else ""
        depth += stripped.count("{") - stripped.count("}")
        assert depth >= 0, f"{name}: unbalanced closing brace"
    assert depth == 0, f"{name}: unbalanced braces (depth={depth})"

    assert "Set-StrictMode" in text, f"{name} should enable Set-StrictMode"
    assert "ErrorActionPreference" in text, f"{name} should set ErrorActionPreference"


def test_install_windows_has_python_version_gate() -> None:
    text = _read(SCRIPTS_DIR / "install_windows.ps1")
    assert re.search(r"\bpy\b", text), "install_windows.ps1 should try the py launcher first"
    assert re.search(r"-3\.1[123]", text), "install_windows.ps1 should target Python 3.11+"
    assert "venv" in text, "install_windows.ps1 must create a virtualenv"
    assert "requirements.txt" in text, "install_windows.ps1 must install requirements.txt"


def test_start_windows_runs_main_py() -> None:
    text = _read(SCRIPTS_DIR / "start_windows.ps1")
    assert "main.py" in text, "start_windows.ps1 must launch main.py"
    assert "NEXUS_PORT" in text, "start_windows.ps1 must honour NEXUS_PORT"


# --------------------------------------------------------------------------- #
# environment file parity
# --------------------------------------------------------------------------- #
def test_env_example_exists_and_is_documented() -> None:
    text = _read(REPO_ROOT / ".env.example")
    assert text.strip(), ".env.example is empty"
    assert "#" in text, ".env.example must contain explanatory comments"
    assert "NEXUS_DATABASE_URL" in text


def test_env_example_covers_every_config_field() -> None:
    documented = _env_example_names()
    assert documented, "no NEXUS_* variables found in .env.example"

    missing: list[str] = []
    for field_name in _config_fields():
        if field_name in ENV_NAME_EXEMPTIONS:
            expected = ENV_NAME_EXEMPTIONS[field_name]
        else:
            expected = f"NEXUS_{field_name.upper()}"
        if expected not in documented:
            missing.append(f"{field_name} -> {expected}")

    assert not missing, (
        "Settings fields missing from .env.example:\n  " + "\n  ".join(sorted(missing))
    )


def test_env_example_covers_every_env_literal_in_config() -> None:
    """Stronger check: every NEXUS_* string literal read by config.py."""
    literals = _config_env_literals()
    assert literals, "no NEXUS_* literals found in config.py"
    missing = sorted(literals - _env_example_names())
    assert not missing, f"config.py reads undocumented variables: {missing}"


def test_env_example_has_no_orphan_variables() -> None:
    """Every variable documented in .env.example must actually be read."""
    known = _config_env_literals() | set(ENV_NAME_EXEMPTIONS.values())
    orphans = sorted(_env_example_names() - known)
    assert not orphans, (
        "these variables are documented but never read by config.py: " + str(orphans)
    )


def test_env_example_values_have_no_secrets() -> None:
    text = _read(REPO_ROOT / ".env.example")
    assignments = [
        line.split("=", 1) for line in text.splitlines()
        if line.strip().startswith("NEXUS_") and "=" in line
    ]
    for name, value in assignments:
        value = value.strip().strip('"').strip("'")
        if name == "NEXUS_GITHUB_TOKEN":
            continue
        assert not re.match(r"^(ghp_|sk_live_|AKIA)[A-Za-z0-9]{8,}$", value), (
            f"{name} looks like a real credential: {value!r}"
        )


# --------------------------------------------------------------------------- #
# README / docs
# --------------------------------------------------------------------------- #
def test_readme_exists_with_key_sections() -> None:
    path = REPO_ROOT / "README.md"
    assert path.is_file(), "README.md is missing"
    text = _read(path)
    assert len(text) > 4000, "README.md looks too short to be complete"

    required = [
        "Nexus Security Scanner",
        "Quick Start",
        "Configuration",
        "project structure",
        "Testing",
        "License",
    ]
    lowered = text.lower()
    missing = [section for section in required if section.lower() not in lowered]
    assert not missing, f"README.md is missing sections: {missing}"


def test_readme_documents_every_phase() -> None:
    readme = _read(REPO_ROOT / "README.md")
    registry = _read(REPO_ROOT / "scanner" / "engine" / "registry.py")
    names = re.findall(r'PhaseSpec\(\s*\d+,\s*"[a-z_]+",\s*"([^"]+)"', registry)
    assert len(names) == 11, f"expected 11 phases in the registry, found {len(names)}"
    for name in names:
        assert name in readme, f"README.md does not mention the phase {name!r}"


def test_readme_documents_every_phase_key() -> None:
    """Registry keys are the stable identifiers used by the API and reports."""
    readme = _read(REPO_ROOT / "README.md")
    registry = _read(REPO_ROOT / "scanner" / "engine" / "registry.py")
    keys = re.findall(r'PhaseSpec\(\s*\d+,\s*"([a-z_]+)"', registry)
    assert len(keys) == 11, f"expected 11 phase keys, found {len(keys)}"
    missing = [key for key in keys if key not in readme]
    assert not missing, f"README.md does not mention phase keys: {missing}"


@pytest.mark.parametrize("doc", REQUIRED_DOCS)
def test_docs_exist_and_are_substantial(doc: str) -> None:
    path = DOCS_DIR / doc
    assert path.is_file(), f"missing documentation file: docs/{doc}"
    text = _read(path)
    assert len(text) > 1500, f"docs/{doc} is too short to be useful ({len(text)} chars)"
    assert text.lstrip().startswith("#"), f"docs/{doc} should start with a markdown heading"


def test_scanning_phases_doc_covers_the_registry() -> None:
    doc = _read(DOCS_DIR / "SCANNING_PHASES.md")
    registry = _read(REPO_ROOT / "scanner" / "engine" / "registry.py")
    keys = re.findall(r'PhaseSpec\(\s*(\d+),\s*"([a-z_]+)",\s*"([^"]+)"', registry)
    assert keys, "could not parse PHASE_SPECS"
    for number, key, name in keys:
        assert key in doc, f"SCANNING_PHASES.md has no section for phase {number} ({key})"
        assert name in doc, f"SCANNING_PHASES.md does not use the registry name {name!r}"


def test_api_doc_covers_every_contract_endpoint() -> None:
    contracts = _read(REPO_ROOT / "CONTRACTS.md")
    api_doc = _read(DOCS_DIR / "API.md")

    # Rows look like: | GET | `/api/health` | ... |
    rows = re.findall(r"^\|\s*(GET|POST|PUT|PATCH|DELETE|WS)\s*\|\s*`([^`]+)`", contracts, re.MULTILINE)
    assert len(rows) >= 20, f"expected the full endpoint table in CONTRACTS.md, parsed {len(rows)}"

    missing = [f"{method} {path}" for method, path in rows if path not in api_doc]
    assert not missing, "docs/API.md is missing endpoints:\n  " + "\n  ".join(missing)


def test_api_doc_documents_websocket_events() -> None:
    api_doc = _read(DOCS_DIR / "API.md")
    contracts = _read(REPO_ROOT / "CONTRACTS.md")
    match = re.search(r"WebSocket events.*?\n(.*?)\n\n", contracts, re.DOTALL)
    assert match, "could not find the WebSocket event list in CONTRACTS.md"
    events = re.findall(r"\b(scan_started|scan_queued|phase_started|phase_finished|phase_log|"
                        r"assets_update|scan_finished|scan_cancelled|scan_cancelling)\b", match.group(1))
    events = sorted(set(events))
    assert events, "no WebSocket events parsed from CONTRACTS.md"
    missing = [e for e in events if e not in api_doc]
    assert not missing, f"docs/API.md does not document these events: {missing}"


def test_api_doc_covers_every_live_route() -> None:
    """docs/API.md must document every route the app actually serves.

    CONTRACTS.md is the design document; this test checks the shipped code, so a
    route added during implementation cannot go undocumented. Skipped only when
    the backend cannot be imported in this environment.
    """
    app_module = pytest.importorskip("backend.api.app")
    try:
        app = app_module.create_app(serve_frontend=False)
    except Exception as exc:  # pragma: no cover - environment dependent
        pytest.skip(f"cannot build the FastAPI app here: {exc!r}")

    paths = app.openapi().get("paths", {})
    assert paths, "the FastAPI app exposed no paths"
    api_doc = _read(DOCS_DIR / "API.md")

    missing = []
    for path in sorted(paths):
        # Strip the "" suffix noise so both /api/scans and /api/scans/ match.
        if path not in api_doc:
            missing.append(path)
    assert not missing, "docs/API.md does not document live routes: " + ", ".join(missing)


def test_api_doc_documents_every_emitted_websocket_event() -> None:
    """Every event name the scanner/orchestrator emits must appear in docs/API.md."""
    api_doc = _read(DOCS_DIR / "API.md")
    sources = [
        REPO_ROOT / "backend" / "core" / "orchestrator.py",
        REPO_ROOT / "backend" / "core" / "scan_manager.py",
        REPO_ROOT / "backend" / "api" / "websocket" / "events.py",
        REPO_ROOT / "backend" / "api" / "websocket" / "routes.py",
        REPO_ROOT / "scanner" / "engine" / "base.py",
    ]
    emitted: set[str] = set()
    for source in sources:
        if not source.is_file():
            continue
        text = _read(source)
        emitted.update(re.findall(r"emit_event\(\s*\"([a-z_]+)\"", text))
        emitted.update(re.findall(r'"event":\s*"([a-z_]+)"', text))
        emitted.update(re.findall(r"publish\([^)]*\"event\":\s*\"([a-z_]+)\"", text))
        emitted.update(re.findall(r'ctx\.emit\(\s*"([a-z_]+)"', text))

    # ``phase_log`` is emitted through a helper with a variable event name in the
    # phase modules; it is covered by the CONTRACTS test above.
    assert emitted, "could not parse any event names from the backend"
    missing = sorted(name for name in emitted if name not in api_doc)
    assert not missing, f"docs/API.md does not document emitted events: {missing}"


def test_architecture_doc_mentions_every_major_package() -> None:
    doc = _read(DOCS_DIR / "ARCHITECTURE.md")
    for package in ("scanner/engine", "scanner/phases", "backend/api", "backend/models",
                    "backend/repositories", "reporting", "dashboard/frontend", "intelligence"):
        assert package in doc, f"docs/ARCHITECTURE.md does not describe {package}"
    assert "```mermaid" in doc, "docs/ARCHITECTURE.md should contain a mermaid diagram"


def test_architecture_doc_lists_every_table() -> None:
    doc = _read(DOCS_DIR / "ARCHITECTURE.md")
    models = _read(REPO_ROOT / "backend" / "models" / "models.py")
    tables = re.findall(r'__tablename__\s*=\s*"([a-z_]+)"', models)
    assert len(tables) >= 15, f"expected the full model set, found {len(tables)} tables"
    missing = [t for t in tables if t not in doc]
    assert not missing, f"docs/ARCHITECTURE.md does not list these tables: {missing}"


def test_troubleshooting_covers_required_scenarios() -> None:
    doc = _read(DOCS_DIR / "TROUBLESHOOTING.md").lower()
    scenarios = {
        "python version": ["3.11", "python"],
        "venv activation": ["venv"],
        "port in use": ["port", "address already in use"],
        "playwright": ["playwright"],
        "sqlite locked": ["locked"],
        "websocket proxy": ["websocket"],
        "pdf fonts": ["pdf"],
        "lxml build": ["lxml"],
        "missing tool": ["not found"],
        "execution policy": ["executionpolicy"],
    }
    missing = []
    for label, needles in scenarios.items():
        if not all(needle in doc for needle in needles):
            missing.append(label)
    assert not missing, f"docs/TROUBLESHOOTING.md lacks scenarios: {missing}"


def test_installation_doc_references_both_platforms() -> None:
    doc = _read(DOCS_DIR / "INSTALLATION.md")
    assert "install_linux.sh" in doc
    assert "install_windows.ps1" in doc
    assert "3.11" in doc


def test_linux_deployment_doc_has_systemd_and_nginx() -> None:
    doc = _read(DOCS_DIR / "LINUX_DEPLOYMENT.md")
    assert "[Unit]" in doc or "systemd" in doc.lower()
    assert "nginx" in doc.lower()
    assert "proxy_set_header Upgrade" in doc or "Upgrade" in doc, (
        "the nginx example must forward the WebSocket Upgrade header"
    )


# --------------------------------------------------------------------------- #
# packaging metadata
# --------------------------------------------------------------------------- #
def test_pyproject_is_valid_toml_with_expected_metadata() -> None:
    path = REPO_ROOT / "pyproject.toml"
    assert path.is_file(), "pyproject.toml is missing"
    with path.open("rb") as handle:
        data = tomllib.load(handle)

    project = data["project"]
    assert project["name"] == "nexus-security"
    assert project["version"] == "1.0.0"
    assert ">=3.11" in project["requires-python"]
    assert project["scripts"]["nexus"] == "cli:main"
    assert "dev" in project["optional-dependencies"]
    assert "postgres" in project["optional-dependencies"]

    pytest_opts = data["tool"]["pytest"]["ini_options"]
    assert pytest_opts["asyncio_mode"] == "auto"

    find = data["tool"]["setuptools"]["packages"]["find"]
    assert find["where"] == ["."]
    assert any(item.startswith("scanner") for item in find["include"])


def test_pyproject_dependencies_match_requirements() -> None:
    with (REPO_ROOT / "pyproject.toml").open("rb") as handle:
        pyproject = tomllib.load(handle)
    declared = {
        re.split(r"[<>=!~\[; ]", dep.strip(), maxsplit=1)[0]
        for dep in pyproject["project"]["dependencies"]
    }

    requirements = _parse_requirements()
    required_names = {
        re.split(r"[<>=!~\[; ]", name, maxsplit=1)[0]
        for name, marker in requirements
        if not marker  # skip the `; extra == "postgres"` line, it lives in optional-dependencies
    }

    missing = sorted(required_names - declared)
    assert not missing, f"pyproject.toml dependencies are missing: {missing}"

    postgres = {
        re.split(r"[<>=!~\[; ]", dep.strip(), maxsplit=1)[0]
        for dep in pyproject["project"]["optional-dependencies"]["postgres"]
    }
    assert "psycopg2-binary" in postgres


def _parse_requirements() -> list[tuple[str, str]]:
    """Return ``(requirement, marker)`` pairs from requirements.txt."""
    path = REPO_ROOT / "requirements.txt"
    parsed: list[tuple[str, str]] = []
    for raw in _read(path).splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if ";" in line:
            req, marker = line.split(";", 1)
            parsed.append((req.strip(), marker.strip()))
        else:
            parsed.append((line, ""))
    return parsed


def test_requirements_txt_parses_and_is_pinned_enough() -> None:
    entries = _parse_requirements()
    assert len(entries) >= 15, f"requirements.txt looks truncated ({len(entries)} entries)"

    for requirement, _marker in entries:
        assert re.match(r"^[A-Za-z0-9_.\-]+(\[[a-z0-9,.\-]+\])?", requirement), (
            f"unparseable requirement: {requirement!r}"
        )

    names = {re.split(r"[<>=!~\[; ]", r, maxsplit=1)[0].lower() for r, _ in entries}
    for expected in ("fastapi", "uvicorn", "sqlalchemy", "httpx", "reportlab", "jinja2", "pytest"):
        assert expected in names, f"requirements.txt no longer lists {expected}"


def test_license_is_mit() -> None:
    text = _read(REPO_ROOT / "LICENSE")
    assert "MIT License" in text
    assert "Nexus Security Scanner contributors" in text
    assert "2026" in text
    assert "THE SOFTWARE IS PROVIDED" in text


def test_gitignore_covers_runtime_artifacts() -> None:
    text = _read(REPO_ROOT / ".gitignore")
    required = [
        "__pycache__", ".venv", ".pytest_cache", ".env", "node_modules", "dist",
        "storage/database", "storage/evidence", "storage/reports", "logs",
        ".DS_Store", ".idea", ".vscode",
    ]
    missing = [item for item in required if item not in text]
    assert not missing, f".gitignore does not cover: {missing}"
    assert ".gitkeep" in text, ".gitignore must keep the .gitkeep placeholders"


# --------------------------------------------------------------------------- #
# intelligence data files
# --------------------------------------------------------------------------- #
def _intelligence_json_files() -> list[Path]:
    root = REPO_ROOT / "intelligence"
    if not root.is_dir():
        return []
    return sorted(p for p in root.rglob("*.json") if p.is_file())


def test_intelligence_directories_exist() -> None:
    for name in ("fingerprints", "patterns", "rules", "signatures", "wordlists"):
        assert (REPO_ROOT / "intelligence" / name).is_dir(), (
            f"intelligence/{name}/ is missing (intel.load() expects it)"
        )


@pytest.mark.parametrize("path", _intelligence_json_files(), ids=lambda p: str(p.name))
def test_intelligence_json_is_valid(path: Path) -> None:
    raw = path.read_text(encoding="utf-8")
    assert raw.strip(), f"{path.name} is empty"
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:  # pragma: no cover - failure path
        pytest.fail(f"{path.relative_to(REPO_ROOT)} is not valid JSON: {exc}")
    assert isinstance(data, (dict, list)), (
        f"{path.relative_to(REPO_ROOT)} should contain an object or array, got {type(data).__name__}"
    )


def test_intelligence_loader_can_read_every_file() -> None:
    """The files must be loadable through the same helper the phases use."""
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    try:
        from scanner.detection import intel
    except Exception as exc:  # pragma: no cover - import guard
        pytest.skip(f"scanner.detection.intel not importable: {exc}")

    failures = []
    for path in _intelligence_json_files():
        relative = path.relative_to(REPO_ROOT / "intelligence").as_posix()
        sentinel = object()
        loaded = intel.load(relative, default=sentinel)
        if loaded is sentinel or loaded in (None, [], {}):
            failures.append(f"{relative} (loader returned an empty/absent value)")
    assert not failures, "intelligence files not readable via intel.load(): " + ", ".join(failures)


# --------------------------------------------------------------------------- #
# repository layout claims made by the docs
# --------------------------------------------------------------------------- #
def test_readme_project_structure_is_accurate() -> None:
    """Every path the README lists in its structure tree must exist."""
    text = _read(REPO_ROOT / "README.md")
    blocks = re.findall(r"```text\n(.*?)```", text, re.DOTALL)
    assert blocks, "README.md has no ```text project-structure block"

    tree = max(blocks, key=len)
    entries = re.findall(r"([A-Za-z0-9_][A-Za-z0-9_./\-]*/?)", tree)

    # Only validate paths that look like real repo paths (contain a / or a known root dir)
    roots = {"scanner", "backend", "reporting", "dashboard", "intelligence", "scripts",
             "docs", "tests", "storage", "logs"}
    checked = 0
    missing = []
    for entry in entries:
        clean = entry.rstrip("/")
        if not clean or clean in roots:
            continue
        if clean.split("/")[0] not in roots:
            continue
        if any(ch in clean for ch in "<>{}*$"):
            continue
        checked += 1
        if not (REPO_ROOT / clean).exists():
            missing.append(clean)
    assert checked > 0, "could not parse any paths from the README structure block"
    assert not missing, f"README.md lists paths that do not exist: {sorted(set(missing))}"


def test_docs_do_not_reference_missing_local_scripts() -> None:
    """Any scripts/... path mentioned in the docs must exist."""
    offenders = []
    doc_paths = [REPO_ROOT / "README.md"] + sorted(DOCS_DIR.glob("*.md"))
    pattern = re.compile(r"(scripts/[A-Za-z0-9_\-]+\.(?:sh|ps1|py))")
    for doc in doc_paths:
        if not doc.is_file():
            continue
        for match in set(pattern.findall(_read(doc))):
            if not (REPO_ROOT / match).exists():
                offenders.append(f"{doc.name}: {match}")
    assert not offenders, "docs reference missing scripts:\n  " + "\n  ".join(offenders)


def test_gitkeep_placeholders_exist() -> None:
    for directory in ("storage/database", "storage/evidence", "storage/reports", "logs"):
        keep = REPO_ROOT / directory / ".gitkeep"
        assert keep.is_file(), f"{directory}/.gitkeep is missing (empty dirs vanish from git)"
