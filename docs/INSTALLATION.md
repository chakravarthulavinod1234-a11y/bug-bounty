# Installation

Two supported paths: the install scripts (recommended) and a manual setup. Both end up in the same
place — a `.venv`, the Python dependencies, `storage/` + `logs/`, an initialised database, and
(optionally) a built dashboard.

- [Requirements](#requirements)
- [Linux (Ubuntu / Debian / Kali)](#linux-ubuntu--debian--kali)
- [Windows](#windows)
- [Manual installation](#manual-installation)
- [Database setup](#database-setup)
- [Building the dashboard](#building-the-dashboard)
- [Optional: external recon tools](#optional-external-recon-tools)
- [Optional: headless browser rendering](#optional-headless-browser-rendering)
- [Verify the installation](#verify-the-installation)
- [Upgrading](#upgrading)
- [Uninstalling](#uninstalling)

---

## Requirements

| Component | Version | Needed for |
| --- | --- | --- |
| Python | **3.11+** (3.12 recommended) | everything |
| `pip` + `venv` | bundled with Python | everything |
| C build toolchain | `gcc`, `python3-dev`, `libxml2-dev`, `libxslt1-dev`, `libffi-dev`, `libssl-dev` | building `lxml`/`cryptography` wheels when no binary wheel is available |
| Node.js + npm | 18+ (20 LTS recommended) | building the dashboard only |
| Git | any | cloning, and the VCS metadata check |
| PostgreSQL | 13+ | production database (optional — SQLite works) |

Disk: ~400 MB for the virtualenv plus the dashboard build; scans add evidence and reports under
`storage/`. Memory: ~150 MB idle per server process.

---

## Linux (Ubuntu / Debian / Kali)

```bash
git clone <your-repo-url> nexus-security
cd nexus-security

bash scripts/install_linux.sh
```

The script is idempotent — re-run it any time. It:

1. Detects the distribution from `/etc/os-release` and reports what it found.
2. Installs missing system packages with `apt-get` **only if it can** (`sudo -n` succeeds, or you are
   root). If `sudo` needs a password it is not used, and the script warns instead of failing. Skip
   this entirely with `--no-system-packages`.
3. Finds a Python ≥ 3.11 (`python3.13`, `python3.12`, `python3.11`, `python3`, `python`; override with
   `PYTHON_BIN=…`) and refuses to continue with a clear upgrade recipe if none is new enough.
4. Creates `.venv` (or reuses a healthy one), upgrades pip/setuptools/wheel, installs
   `requirements.txt`.
5. Creates `storage/{database,evidence,reports}`, `logs/`, `.gitkeep` placeholders, and copies
   `.env.example` → `.env` if `.env` does not exist (never overwrites).
6. `chmod +x` on all `scripts/*.sh`.
7. Runs `scripts/setup_database.py` to create the schema.
8. Builds the dashboard when `dashboard/frontend/package.json` and `npm` are present
   (`npm ci || npm install`, then `npm run build`); otherwise notes it and continues.
9. Runs an import smoke test and prints a summary with the next commands.

### Flags

| Flag | Effect |
| --- | --- |
| `--dev` | Also installs `pytest`, `pytest-asyncio`, `pytest-cov` and does an editable install (`pip install -e .`) so `nexus` is on PATH |
| `--no-frontend` | Skips the dashboard build |
| `--with-playwright` | Installs Playwright and downloads Chromium (needed for `NEXUS_ENABLE_BROWSER_RENDERING`) |
| `--no-system-packages` | Skips `apt-get` entirely (Python-only install) |
| `--help` | Usage |

Environment overrides: `VENV_DIR` (virtualenv location), `PYTHON_BIN` (interpreter).

### Examples

```bash
bash scripts/install_linux.sh --dev --no-frontend      # backend/CLI work only
bash scripts/install_linux.sh --with-playwright        # full install for JS-heavy targets
PYTHON_BIN=python3.12 bash scripts/install_linux.sh    # pin the interpreter
VENV_DIR=/opt/nexus/venv bash scripts/install_linux.sh # virtualenv outside the repo
```

### Starting and using it

```bash
bash scripts/start_linux.sh                 # http://0.0.0.0:8000
bash scripts/start_linux.sh --reload        # development
bash scripts/start_linux.sh --host 127.0.0.1 --port 8080
bash scripts/start_linux.sh --scan http://127.0.0.1:8899 --wait
```

The start script loads `.env`, applies sane defaults, verifies the virtualenv and the interpreter,
and `exec`s `main.py`. It warns (not fails) when `dashboard/frontend/dist` is missing.

For a production deployment with systemd, nginx and PostgreSQL see
[LINUX_DEPLOYMENT.md](LINUX_DEPLOYMENT.md).

---

## Windows

Prerequisite: Python 3.11+ from [python.org](https://www.python.org/downloads/windows/) or
`winget install --id Python.Python.3.12 -e`, with **"Add python.exe to PATH"** ticked. Open a new
terminal afterwards so PATH refreshes.

```powershell
git clone <your-repo-url> nexus-security
cd nexus-security

powershell -ExecutionPolicy Bypass -File .\scripts\install_windows.ps1
powershell -ExecutionPolicy Bypass -File .\scripts\start_windows.ps1
```

The PowerShell scripts are 5.1-compatible and resolve every path from the script location
(`Split-Path -Parent $MyInvocation.MyCommand.Definition`) — you can run them from any working
directory, and the repository can live anywhere.

`install_windows.ps1` tries `py -3.13`, `py -3.12`, `py -3.11`, then `python`, then `python3`,
rejecting anything older than 3.11. It then mirrors the Linux installer: virtualenv, pip upgrade,
`requirements.txt`, directories, `.gitkeep` files, `.env`, database initialisation, optional npm
build, and an import smoke test.

| Flag | Effect |
| --- | --- |
| `-Dev` | Dev extras + editable install |
| `-NoFrontend` | Skip the dashboard build |
| `-WithPlaywright` | Playwright + Chromium |

`start_windows.ps1` accepts `-Host`, `-Port`, `-Reload`, `-Scan <url>`:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\start_windows.ps1 -Port 8080
powershell -ExecutionPolicy Bypass -File .\scripts\start_windows.ps1 -Scan http://127.0.0.1:8899
```

### If PowerShell refuses to run the scripts

```
... cannot be loaded because running scripts is disabled on this system ...
```

Fix it for your user only (no admin required):

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

Or bypass per invocation, as shown above (`-ExecutionPolicy Bypass`).

### Manual activation on Windows

```powershell
.\.venv\Scripts\Activate.ps1
# or, in cmd.exe:
.venv\Scripts\activate.bat
```

---

## Manual installation

If you prefer to control each step, this is exactly what the scripts do.

```bash
# 1. virtualenv
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\Activate.ps1

# 2. dependencies
python -m pip install --upgrade pip setuptools wheel
python -m pip install -r requirements.txt

# 3. state directories
mkdir -p storage/database storage/evidence storage/reports logs

# 4. configuration (optional — defaults work)
cp .env.example .env

# 5. database
python scripts/setup_database.py

# 6. optional dashboard
(cd dashboard/frontend && npm install && npm run build)

# 7. run
python main.py --host 0.0.0.0 --port 8000
```

For development also install the test tooling and the package in editable mode:

```bash
python -m pip install pytest pytest-asyncio pytest-cov
python -m pip install -e .
```

---

## Database setup

Default: SQLite at `storage/database/nexus.db` — nothing to configure.

```bash
.venv/bin/python scripts/setup_database.py                  # create/upgrade tables (safe to re-run)
.venv/bin/python scripts/setup_database.py --reset --yes     # drop everything and recreate
.venv/bin/python scripts/setup_database.py --url postgresql+psycopg2://nexus:pw@127.0.0.1/nexus
```

The script prints the resolved URL (credentials redacted), the target path, and the resulting table
list. It inserts the repository root on `sys.path`, so it works from any working directory.

### Using PostgreSQL

```bash
sudo -u postgres psql <<'SQL'
CREATE ROLE nexus LOGIN PASSWORD 'change-me';
CREATE DATABASE nexus OWNER nexus;
SQL

.venv/bin/python -m pip install psycopg2-binary
export NEXUS_DATABASE_URL='postgresql+psycopg2://nexus:change-me@127.0.0.1:5432/nexus'
.venv/bin/python scripts/setup_database.py
```

Alembic is configured (`alembic.ini`, `alembic/env.py`) if you prefer versioned migrations:
`.venv/bin/alembic upgrade head`.

---

## Building the dashboard

Required only for the web UI; the API, CLI and reports work without it.

```bash
cd dashboard/frontend
npm ci            # or: npm install
npm run build     # → dashboard/frontend/dist
```

With `NEXUS_SERVE_FRONTEND=true` (default) the API serves `dist/` at `/`. For development with hot
reload, run `npm run dev` and point its proxy at `http://127.0.0.1:8000` (see the Vite config in
`dashboard/frontend`). If `dist/` is missing at start-up, the server logs a warning and serves JSON
only — it does not fail.

---

## Optional: external recon tools

None are required. Each one improves a phase; the phase reports `partially_completed` with a
recorded limitation when its tool is absent. Install locations are read from
`NEXUS_*_PATH`, so `PATH` resolution is enough.

```bash
# ProjectDiscovery tools (Go required)
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest

# classic recon
sudo apt-get install -y nmap

# archive lookups
go install -v github.com/tomnomnom/waybackurls@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest

# amass (OWASP) — apt package or GitHub release
sudo apt-get install -y amass
```

After installing, confirm and re-detect from the UI (**Settings → Refresh tools**) or:

```bash
curl -s -X POST http://127.0.0.1:8000/api/tools/refresh | head
```

Detection also respects explicit paths, e.g. `NEXUS_SUBFINDER_PATH=/opt/go/bin/subfinder`.

---

## Optional: headless browser rendering

Needed only when `NEXUS_ENABLE_BROWSER_RENDERING=true` (JavaScript-heavy single-page apps).

```bash
.venv/bin/python -m pip install playwright
.venv/bin/python -m playwright install chromium
# Linux CI/containers may also need:
.venv/bin/python -m playwright install-deps chromium
```

Or install everything at once with `bash scripts/install_linux.sh --with-playwright`.

---

## Verify the installation

```bash
# 1. interpreter + package imports
.venv/bin/python -c "import fastapi, sqlalchemy, httpx; print('deps ok')"

# 2. database
.venv/bin/python scripts/setup_database.py

# 3. server health
bash scripts/start_linux.sh &
curl -s http://127.0.0.1:8000/api/health
# {"status":"ok","version":"1.0.0","database":"ok"}

# 4. phase registry
curl -s http://127.0.0.1:8000/api/phases | head -c 300

# 5. end-to-end scan against the bundled fixture
.venv/bin/python -m uvicorn tests.fixtures.testapp.app:app --host 127.0.0.1 --port 8899 &
.venv/bin/python cli.py scan --url http://127.0.0.1:8899 --wait

# 6. test suite
.venv/bin/python -m pytest -q
```

---

## Upgrading

```bash
cd nexus-security
git pull
bash scripts/install_linux.sh          # reuses .venv, updates deps, re-runs the schema bootstrap
bash scripts/start_linux.sh
```

The database bootstrap only adds missing tables/columns — your scans are preserved. To rebuild the
dashboard after a frontend change, re-run the installer (or `npm ci && npm run build`).

---

## Uninstalling

```bash
deactivate 2>/dev/null || true
rm -rf .venv dashboard/frontend/node_modules dashboard/frontend/dist
rm -rf storage logs            # WARNING: deletes the database, evidence and reports
```

Nothing is installed outside the repository (no system service, no global package) unless you created
one yourself — see [LINUX_DEPLOYMENT.md](LINUX_DEPLOYMENT.md).
