#!/usr/bin/env bash
# =============================================================================
# Nexus Security Scanner — Linux installer
#
#   bash scripts/install_linux.sh                 # standard install
#   bash scripts/install_linux.sh --dev           # + editable install and pytest
#   bash scripts/install_linux.sh --no-frontend   # skip the dashboard build
#   bash scripts/install_linux.sh --with-playwright
#
# Idempotent: safe to re-run. It never deletes the database or your .env file,
# and it never fails just because sudo is unavailable or a package is present.
# =============================================================================

set -euo pipefail

# --------------------------------------------------------------------------- #
# Locate the repository root (works from any cwd) and cd into it.
# --------------------------------------------------------------------------- #
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
cd "$REPO_ROOT"

VENV_DIR="${VENV_DIR:-$REPO_ROOT/.venv}"
PYTHON_BIN="${PYTHON_BIN:-}"

WITH_PLAYWRIGHT=0
DEV_MODE=0
BUILD_FRONTEND=1
SKIP_SYSTEM_PACKAGES=0

for arg in "$@"; do
  case "$arg" in
    --with-playwright) WITH_PLAYWRIGHT=1 ;;
    --dev) DEV_MODE=1 ;;
    --no-frontend) BUILD_FRONTEND=0 ;;
    --no-system-packages|--no-apt) SKIP_SYSTEM_PACKAGES=1 ;;
    -h|--help)
      cat <<'EOF'
Nexus Security Scanner — Linux installer

  --dev                Install in editable mode (-e .) plus dev/test extras.
  --no-frontend        Do not build the React dashboard.
  --with-playwright    Install Playwright and the Chromium browser.
  --no-system-packages Skip apt package installation (Python-only install).
  -h, --help           Show this help.

Environment overrides:
  VENV_DIR=<path>      Virtualenv location (default: <repo>/.venv)
  PYTHON_BIN=<path>    Python interpreter to use (default: auto-detect >= 3.11)
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $arg (try --help)" >&2
      exit 2
      ;;
  esac
done

# --------------------------------------------------------------------------- #
# Pretty output helpers
# --------------------------------------------------------------------------- #
if [ -t 1 ]; then
  C_RESET='\033[0m'; C_INFO='\033[1;34m'; C_OK='\033[1;32m'
  C_WARN='\033[1;33m'; C_ERR='\033[1;31m'; C_STEP='\033[1;36m'
else
  C_RESET=''; C_INFO=''; C_OK=''; C_WARN=''; C_ERR=''; C_STEP=''
fi

STEP_NO=0
step()  { STEP_NO=$((STEP_NO + 1)); printf "\n${C_STEP}[%d/9]${C_RESET} %s\n" "$STEP_NO" "$*"; }
info()  { printf "${C_INFO}  ->${C_RESET} %s\n" "$*"; }
ok()    { printf "${C_OK}  ok${C_RESET} %s\n" "$*"; }
warn()  { printf "${C_WARN}  warning:${C_RESET} %s\n" "$*" >&2; WARNINGS+=("$*"); }
fail()  { printf "${C_ERR}  error:${C_RESET} %s\n" "$*" >&2; }
die()   { fail "$*"; printf "\nInstallation failed. See docs/TROUBLESHOOTING.md\n" >&2; exit 1; }

WARNINGS=()
SKIPPED=()

printf "${C_INFO}"
cat <<'EOF'
 _   _ _____ __  __ _   _ ____
| \ | | ____|\ \/ /| | | / ___|
|  \| |  _|   \  / | | | \___ \
| |\  | |___  /  \ | |_| |___) |
|_| \_|_____|/_/\_\ \___/|____/    Security Scanner — installer
EOF
printf "${C_RESET}"

# --------------------------------------------------------------------------- #
# 1. Operating system detection
# --------------------------------------------------------------------------- #
step "Detecting operating system"

DISTRO_ID="unknown"
DISTRO_NAME="unknown"
DISTRO_LIKE=""
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  DISTRO_ID="${ID:-unknown}"
  DISTRO_NAME="${PRETTY_NAME:-${NAME:-unknown}}"
  DISTRO_LIKE="${ID_LIKE:-}"
fi
ARCH="$(uname -m 2>/dev/null || echo unknown)"
info "Distribution: $DISTRO_NAME (id=$DISTRO_ID, arch=$ARCH)"

case "$DISTRO_ID" in
  debian|ubuntu|kali|linuxmint|pop|raspbian|parrot)
    ok "Debian-family distribution detected (apt)" ;;
  *)
    case " $DISTRO_LIKE " in
      *debian*|*ubuntu*)
        ok "Debian-family (via ID_LIKE); will try apt" ;;
      *)
        warn "Untested distribution '$DISTRO_ID'. Continuing; install system packages manually if needed."
        ;;
    esac
    ;;
esac

HAS_APT=0
command -v apt-get >/dev/null 2>&1 && HAS_APT=1

SUDO=""
if [ "$(id -u)" -eq 0 ]; then
  SUDO=""
elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
  SUDO="sudo -n"
elif command -v sudo >/dev/null 2>&1; then
  # sudo exists but may prompt; only use it if we can actually authenticate.
  if sudo -v >/dev/null 2>&1; then SUDO="sudo"; else SUDO=""; fi
fi

# --------------------------------------------------------------------------- #
# 2. System packages (best effort — never fatal)
# --------------------------------------------------------------------------- #
step "Checking system packages"

SYS_PACKAGES=(
  python3-venv
  python3-dev
  build-essential
  libxml2-dev
  libxslt1-dev
  libffi-dev
  libssl-dev
  curl
  git
)

install_system_packages() {
  if [ "$SKIP_SYSTEM_PACKAGES" -eq 1 ]; then
    info "Skipped (--no-system-packages)."
    return 0
  fi
  if [ "$HAS_APT" -ne 1 ]; then
    warn "apt-get not found; install these manually if compilation fails: ${SYS_PACKAGES[*]}"
    return 0
  fi
  if [ -z "$SUDO" ] && [ "$(id -u)" -ne 0 ]; then
    warn "No usable sudo; skipping apt. Run 'sudo apt-get install -y ${SYS_PACKAGES[*]}' yourself if needed."
    return 0
  fi

  # Which of them are actually missing?
  local missing=()
  local pkg
  for pkg in "${SYS_PACKAGES[@]}"; do
    if ! dpkg -s "$pkg" >/dev/null 2>&1; then
      missing+=("$pkg")
    fi
  done

  if [ "${#missing[@]}" -eq 0 ]; then
    ok "All required system packages are already installed"
    return 0
  fi

  info "Installing: ${missing[*]}"
  # shellcheck disable=SC2086
  if $SUDO apt-get update -qq >/dev/null 2>&1 || true; then :; fi
  # shellcheck disable=SC2086
  if DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y -qq "${missing[@]}" >/dev/null 2>&1; then
    ok "System packages installed"
  else
    warn "apt-get install failed (offline mirror? no permission?). Continuing — Python deps may still build."
  fi
}

install_system_packages

# --------------------------------------------------------------------------- #
# 3. Python interpreter (>= 3.11)
# --------------------------------------------------------------------------- #
step "Locating Python >= 3.11"

py_version_ok() {
  "$1" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1
}

if [ -n "$PYTHON_BIN" ]; then
  command -v "$PYTHON_BIN" >/dev/null 2>&1 || die "PYTHON_BIN='$PYTHON_BIN' not found on PATH."
  py_version_ok "$PYTHON_BIN" || die "PYTHON_BIN='$PYTHON_BIN' is older than Python 3.11."
else
  for candidate in python3.13 python3.12 python3.11 python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 && py_version_ok "$candidate"; then
      PYTHON_BIN="$candidate"
      break
    fi
  done
fi

if [ -z "$PYTHON_BIN" ]; then
  CURRENT="$(python3 -c 'import sys; print(".".join(map(str, sys.version_info[:3])))' 2>/dev/null || echo 'not installed')"
  fail "Nexus requires Python >= 3.11 (found: $CURRENT)."
  cat >&2 <<EOF

Install a newer Python and re-run this script:

  Ubuntu / Debian (system python is usually new enough on 22.04+):
      sudo apt-get install -y python3 python3-venv python3-dev

  Ubuntu 20.04 or Debian 11 (Python 3.8/3.9) — use deadsnakes:
      sudo apt-get install -y software-properties-common
      sudo add-apt-repository -y ppa:deadsnakes/ppa
      sudo apt-get update
      sudo apt-get install -y python3.12 python3.12-venv python3.12-dev
      PYTHON_BIN=python3.12 bash scripts/install_linux.sh

  Kali:    sudo apt-get install -y python3 python3-venv python3-dev
  pyenv:   pyenv install 3.12 && PYTHON_BIN="\$(pyenv which python)" bash scripts/install_linux.sh
EOF
  exit 1
fi

PY_PATH="$(command -v "$PYTHON_BIN")"
PY_VER="$("$PY_PATH" -c 'import sys; print(".".join(map(str, sys.version_info[:3])))')"
ok "Using $PY_PATH (Python $PY_VER)"

if ! "$PY_PATH" -c 'import venv' >/dev/null 2>&1; then
  die "The venv module is missing for $PY_PATH. Install it (apt: python3-venv / python${PY_VER%.*}-venv) and re-run."
fi

# --------------------------------------------------------------------------- #
# 4. Virtual environment
# --------------------------------------------------------------------------- #
step "Creating virtual environment at ${VENV_DIR#"$REPO_ROOT"/}"

if [ -x "$VENV_DIR/bin/python" ]; then
  VENV_VER="$("$VENV_DIR/bin/python" -c 'import sys; print(".".join(map(str, sys.version_info[:3])))')"
  ok "Reusing existing virtualenv (Python $VENV_VER)"
elif [ -d "$VENV_DIR" ]; then
  warn "Directory $VENV_DIR exists but has no interpreter; recreating it."
  rm -rf "$VENV_DIR"
  "$PY_PATH" -m venv "$VENV_DIR" || die "venv creation failed (is python3-venv installed?)"
  ok "Virtualenv created"
else
  "$PY_PATH" -m venv "$VENV_DIR" || die "venv creation failed (is python3-venv installed?)"
  ok "Virtualenv created"
fi

VPY="$VENV_DIR/bin/python"
[ -x "$VPY" ] || die "Virtualenv interpreter missing at $VPY"

info "Upgrading pip / setuptools / wheel"
"$VPY" -m pip install --quiet --upgrade pip setuptools wheel \
  || warn "Could not upgrade pip (offline?). Continuing with the bundled version."
ok "$("$VPY" -m pip --version)"

# --------------------------------------------------------------------------- #
# 5. Python dependencies
# --------------------------------------------------------------------------- #
step "Installing Python dependencies"

if [ ! -f "$REPO_ROOT/requirements.txt" ]; then
  die "requirements.txt not found in $REPO_ROOT"
fi

info "pip install -r requirements.txt (this can take a few minutes)"
if "$VPY" -m pip install --quiet -r "$REPO_ROOT/requirements.txt"; then
  ok "Runtime dependencies installed"
else
  die "Dependency installation failed. Re-run with 'bash scripts/install_linux.sh' after fixing the error above."
fi

if [ "$DEV_MODE" -eq 1 ]; then
  info "Installing development extras (pytest, pytest-asyncio, pytest-cov)"
  "$VPY" -m pip install --quiet pytest pytest-asyncio pytest-cov \
    || warn "Could not install dev extras; pytest may be unavailable."
  if [ -f "$REPO_ROOT/pyproject.toml" ]; then
    info "Editable install of the nexus-security package"
    "$VPY" -m pip install --quiet -e "$REPO_ROOT" \
      || warn "Editable install failed (packaging metadata issue). The app still runs from the repo root."
  fi
  ok "Development environment ready"
fi

if [ "$WITH_PLAYWRIGHT" -eq 1 ]; then
  info "Installing Playwright + Chromium (headless browser rendering)"
  if "$VPY" -m pip install --quiet playwright; then
    if "$VPY" -m playwright install chromium >/dev/null 2>&1; then
      ok "Playwright Chromium installed"
      info "Enable it with NEXUS_ENABLE_BROWSER_RENDERING=true"
    else
      warn "Chromium download failed. Retry later with: .venv/bin/playwright install chromium"
    fi
  else
    warn "Playwright install failed; browser rendering will report 'unsupported'."
  fi
fi

# --------------------------------------------------------------------------- #
# 6. Directory structure, .env, permissions
# --------------------------------------------------------------------------- #
step "Preparing storage, logs and permissions"

for d in storage storage/database storage/evidence storage/reports logs; do
  mkdir -p "$REPO_ROOT/$d"
done
ok "storage/{database,evidence,reports} and logs/ are present"

# Keep the empty directories in git without committing runtime data.
for d in storage/database storage/evidence storage/reports logs; do
  [ -f "$REPO_ROOT/$d/.gitkeep" ] || : > "$REPO_ROOT/$d/.gitkeep"
done

if [ -f "$REPO_ROOT/.env.example" ] && [ ! -f "$REPO_ROOT/.env" ]; then
  cp "$REPO_ROOT/.env.example" "$REPO_ROOT/.env"
  ok "Created .env from .env.example (edit it to change defaults)"
else
  info ".env already present (left untouched) or .env.example missing"
fi

for script in "$REPO_ROOT"/scripts/*.sh; do
  [ -f "$script" ] || continue
  chmod +x "$script" 2>/dev/null || warn "Could not chmod +x $script"
done
ok "Shell scripts marked executable"

# --------------------------------------------------------------------------- #
# 7. Database initialisation
# --------------------------------------------------------------------------- #
step "Initialising the database"

if [ -f "$REPO_ROOT/scripts/setup_database.py" ]; then
  if "$VPY" "$REPO_ROOT/scripts/setup_database.py" --yes 2>&1 | sed 's/^/     /'; then
    ok "Database schema ready"
  else
    warn "Database initialisation failed. Run '.venv/bin/python scripts/setup_database.py' to see the error."
  fi
else
  warn "scripts/setup_database.py missing — skipping database creation."
fi

# --------------------------------------------------------------------------- #
# 8. Dashboard (optional)
# --------------------------------------------------------------------------- #
step "Building the dashboard"

FRONTEND_DIR="$REPO_ROOT/dashboard/frontend"
if [ "$BUILD_FRONTEND" -eq 0 ]; then
  SKIPPED+=("Frontend build (--no-frontend)")
  info "Skipped (--no-frontend). The API works without it."
elif [ ! -f "$FRONTEND_DIR/package.json" ]; then
  SKIPPED+=("Frontend build (dashboard/frontend/package.json not present)")
  warn "dashboard/frontend/package.json not found — dashboard source may not be built out yet."
elif ! command -v npm >/dev/null 2>&1; then
  SKIPPED+=("Frontend build (npm not installed)")
  warn "npm not found — install Node.js 18+ to build the dashboard:"
  warn "  sudo apt-get install -y nodejs npm   # or use nvm / NodeSource for Node 20+"
else
  NODE_VER="$(node --version 2>/dev/null || echo 'unknown')"
  info "node $NODE_VER / npm $(npm --version 2>/dev/null || echo unknown)"
  (
    cd "$FRONTEND_DIR"
    if [ -f package-lock.json ]; then
      npm ci --no-audit --no-fund || npm install --no-audit --no-fund
    else
      npm install --no-audit --no-fund
    fi
    npm run build
  ) && ok "Dashboard built into dashboard/frontend/dist" \
    || warn "Frontend build failed — the API still runs; fix the build and re-run with 'npm run build'."
fi

# --------------------------------------------------------------------------- #
# 9. Smoke test + summary
# --------------------------------------------------------------------------- #
step "Verifying the installation"

if "$VPY" - <<'PY' >/dev/null 2>&1
import fastapi, sqlalchemy, httpx, jinja2, reportlab, bs4  # noqa: F401
from scanner.engine.config import settings  # noqa: F401
PY
then
  ok "Core imports fine (fastapi, sqlalchemy, httpx, jinja2, reportlab, bs4, scanner.config)"
else
  warn "Import smoke test failed — run '.venv/bin/python -c \"from scanner.engine.config import settings\"' to diagnose."
fi

printf "\n${C_OK}%s${C_RESET}\n" "=========================================================================="
printf "${C_OK}%s${C_RESET}\n" " Nexus Security Scanner installed successfully"
printf "${C_OK}%s${C_RESET}\n" "=========================================================================="
printf "\n"
printf "  Repo root : %s\n" "$REPO_ROOT"
printf "  Virtualenv: %s (Python %s)\n" "$VENV_DIR" "$("$VPY" -c 'import sys;print(".".join(map(str,sys.version_info[:3])))')"
printf "  Database  : %s\n" "${NEXUS_DATABASE_URL:-sqlite:///storage/database/nexus.db}"
printf "  Mode      : %s\n" "$([ "$DEV_MODE" -eq 1 ] && echo 'development (--dev)' || echo 'standard')"

if [ "${#SKIPPED[@]}" -gt 0 ]; then
  printf "\n  Skipped:\n"
  for s in "${SKIPPED[@]}"; do printf "    - %s\n" "$s"; done
fi
if [ "${#WARNINGS[@]}" -gt 0 ]; then
  printf "\n  Warnings:\n"
  for w in "${WARNINGS[@]}"; do printf "    - %s\n" "$w"; done
fi

cat <<EOF

  Next steps
  ----------
    1. Start the server:
         bash scripts/start_linux.sh
    2. Open the dashboard:
         http://127.0.0.1:8000
    3. Run your first scan (a scan must be authorised by the target owner):
         .venv/bin/python cli.py scan --url https://your-target.example --wait
    4. Optional recon tooling (sharper results, never required):
         see docs/LINUX_DEPLOYMENT.md
    5. Run the test suite:
         .venv/bin/python -m pytest -q

  Activate the environment manually with:  source .venv/bin/activate
  Documentation: README.md, docs/INSTALLATION.md, docs/TROUBLESHOOTING.md
EOF

exit 0
