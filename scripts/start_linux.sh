#!/usr/bin/env bash
# =============================================================================
# Nexus Security Scanner — start the API server (and dashboard)
#
#   bash scripts/start_linux.sh                       # http://0.0.0.0:8000
#   bash scripts/start_linux.sh --reload              # dev auto-reload
#   bash scripts/start_linux.sh --port 9000 --host 127.0.0.1
#   bash scripts/start_linux.sh --scan https://example.com   # one-off CLI scan
#
# Environment: NEXUS_HOST, NEXUS_PORT, NEXUS_LOG_LEVEL (see .env.example)
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
cd "$REPO_ROOT"

VENV_DIR="${VENV_DIR:-$REPO_ROOT/.venv}"

# --------------------------------------------------------------------------- #
# Load .env (if present) without exporting unrelated shell state.
#
# `.env` is *not* a shell script: it is a KEY=VALUE file where values may contain
# spaces, parentheses, `#` or quotes (e.g. the default User-Agent string). A plain
# `. .env` would abort this script with a syntax error, so parse it line by line:
#   * blank lines and `#` comments are skipped,
#   * `export KEY=VALUE` is accepted,
#   * surrounding quotes are stripped,
#   * an existing (non-empty) environment variable always wins.
# --------------------------------------------------------------------------- #
load_env_file() {
  local file="$1" line key value
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"                       # tolerate CRLF files
    case "$line" in
      ''|'#'*) continue ;;
    esac
    line="${line#export }"
    case "$line" in
      *=*) ;;
      *) continue ;;
    esac
    key="${line%%=*}"
    value="${line#*=}"
    key="$(printf '%s' "$key" | tr -d '[:space:]')"
    case "$key" in
      ''|*[!A-Za-z0-9_]*) continue ;;
    esac
    # strip one layer of matching quotes
    case "$value" in
      \"*\") value="${value#\"}"; value="${value%\"}" ;;
      \'*\') value="${value#\'}"; value="${value%\'}" ;;
    esac
    if [ -z "${!key-}" ]; then
      export "$key=$value"
    fi
  done < "$file"
}

if [ -f "$REPO_ROOT/.env" ]; then
  load_env_file "$REPO_ROOT/.env"
fi

# Sane defaults, only if the environment did not provide them.
export NEXUS_HOST="${NEXUS_HOST:-0.0.0.0}"
export NEXUS_PORT="${NEXUS_PORT:-8000}"
export NEXUS_LOG_LEVEL="${NEXUS_LOG_LEVEL:-INFO}"
export NEXUS_SERVE_FRONTEND="${NEXUS_SERVE_FRONTEND:-true}"
export PYTHONUNBUFFERED=1

if [ -t 1 ]; then
  C_RESET='\033[0m'; C_INFO='\033[1;34m'; C_ERR='\033[1;31m'; C_WARN='\033[1;33m'
else
  C_RESET=''; C_INFO=''; C_ERR=''; C_WARN=''
fi
info() { printf "${C_INFO}  ->${C_RESET} %s\n" "$*"; }
warn() { printf "${C_WARN}  warning:${C_RESET} %s\n" "$*" >&2; }
die()  { printf "${C_ERR}  error:${C_RESET} %s\n" "$*" >&2; shift || true; exit 1; }

# --------------------------------------------------------------------------- #
# Virtualenv check
# --------------------------------------------------------------------------- #
VPY="$VENV_DIR/bin/python"
if [ ! -x "$VPY" ]; then
  printf "${C_ERR}No virtualenv found at %s${C_RESET}\n" "$VENV_DIR" >&2
  cat >&2 <<EOF

  Create it first:

      bash scripts/install_linux.sh

  Already installed into a custom location? Point at it explicitly:

      VENV_DIR=/path/to/venv bash scripts/start_linux.sh

EOF
  exit 1
fi

if ! "$VPY" -c 'import fastapi, uvicorn' >/dev/null 2>&1; then
  die "Python dependencies are missing from $VENV_DIR. Run: bash scripts/install_linux.sh"
fi

# --------------------------------------------------------------------------- #
# Argument handling
# --------------------------------------------------------------------------- #
RELOAD_ARGS=()
SCAN_URL=""
SCAN_ARGS=()
PASSTHROUGH=()

while [ "$#" -gt 0 ]; do
  case "$1" in
    --reload)
      RELOAD_ARGS=(--reload)
      shift
      ;;
    --host)
      [ "$#" -ge 2 ] || die "--host requires a value"
      export NEXUS_HOST="$2"; shift 2
      ;;
    --port|-p)
      [ "$#" -ge 2 ] || die "--port requires a value"
      export NEXUS_PORT="$2"; shift 2
      ;;
    --scan)
      [ "$#" -ge 2 ] || die "--scan requires a URL"
      SCAN_URL="$2"; shift 2
      ;;
    -h|--help)
      cat <<'EOF'
Nexus Security Scanner — start script

  bash scripts/start_linux.sh                       Start the API + dashboard
  bash scripts/start_linux.sh --reload              Dev mode with auto-reload
  bash scripts/start_linux.sh --host 127.0.0.1 --port 8080
  bash scripts/start_linux.sh --scan https://example.com

  --scan <URL>   Run a one-off CLI scan (forwards to cli.py) instead of the server.
  --reload       Start uvicorn with auto-reload (development only).
  --host/--port  Override NEXUS_HOST / NEXUS_PORT.
  Any other arguments are passed through to main.py or cli.py respectively.

Environment: NEXUS_HOST, NEXUS_PORT, NEXUS_LOG_LEVEL, NEXUS_DATABASE_URL
EOF
      exit 0
      ;;
    *)
      PASSTHROUGH+=("$1")
      shift
      ;;
  esac
done

# --------------------------------------------------------------------------- #
# One-off CLI scan mode
# --------------------------------------------------------------------------- #
if [ -n "$SCAN_URL" ]; then
  [ -f "$REPO_ROOT/cli.py" ] || die "cli.py not found in $REPO_ROOT"
  info "Running CLI scan against $SCAN_URL"
  exec "$VPY" "$REPO_ROOT/cli.py" scan --url "$SCAN_URL" "${PASSTHROUGH[@]+"${PASSTHROUGH[@]}"}"
fi

# Warn early about a missing dashboard bundle instead of failing later.
if [ "${NEXUS_SERVE_FRONTEND}" != "false" ] && [ ! -d "$REPO_ROOT/dashboard/frontend/dist" ]; then
  warn "dashboard/frontend/dist not found — the API will serve JSON only."
  warn "Build it with: cd dashboard/frontend && npm install && npm run build"
fi

[ -f "$REPO_ROOT/main.py" ] || die "main.py not found in $REPO_ROOT (is this the repo root?)"

# --------------------------------------------------------------------------- #
# Start the server
# --------------------------------------------------------------------------- #
printf "\n"
printf "  Nexus Security Scanner\n"
printf "  ---------------------------------------------------------------\n"
printf "  host        : %s\n" "$NEXUS_HOST"
printf "  port        : %s\n" "$NEXUS_PORT"
printf "  dashboard   : http://127.0.0.1:%s\n" "$NEXUS_PORT"
printf "  API docs    : http://127.0.0.1:%s/docs\n" "$NEXUS_PORT"
printf "  log level   : %s\n" "$NEXUS_LOG_LEVEL"
printf "  database    : %s\n" "${NEXUS_DATABASE_URL:-sqlite:///storage/database/nexus.db}"
printf "  virtualenv  : %s\n" "$VENV_DIR"
if [ "${#RELOAD_ARGS[@]}" -gt 0 ]; then
  printf "  auto-reload : enabled\n"
fi
printf "  ---------------------------------------------------------------\n\n"

exec "$VPY" "$REPO_ROOT/main.py" \
  --host "$NEXUS_HOST" \
  --port "$NEXUS_PORT" \
  ${RELOAD_ARGS[@]+"${RELOAD_ARGS[@]}"} \
  ${PASSTHROUGH[@]+"${PASSTHROUGH[@]}"}
