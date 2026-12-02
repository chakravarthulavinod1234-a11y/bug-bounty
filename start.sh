#!/usr/bin/env bash

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

echo ""
echo "=========================================="
echo "       NEXUS SECURITY SCANNER"
echo "=========================================="
echo ""

# Activate virtual environment
if [[ ! -f ".venv/bin/activate" ]]; then
    echo "[ERROR] Python virtual environment not found."
    exit 1
fi

source .venv/bin/activate
echo "[OK] Python environment activated"

# Build frontend if necessary
if [[ ! -f "dashboard/frontend/dist/index.html" ]]; then
    echo "[INFO] Building frontend..."

    if ! command -v npm >/dev/null 2>&1; then
        echo "[ERROR] npm is not installed."
        exit 1
    fi

    cd dashboard/frontend

    if [[ ! -d node_modules ]]; then
        npm install
    fi

    npm run build
    cd "$ROOT"
fi

echo "[OK] Frontend ready"

# Find an available port
PORT=8000

while (( PORT <= 8100 )); do
    if ! python - "$PORT" <<'PY'
import socket
import sys

port = int(sys.argv[1])
sock = socket.socket()
try:
    sock.bind(("127.0.0.1", port))
    print("available")
except OSError:
    sys.exit(1)
finally:
    sock.close()
PY
    then
        ((PORT+=1))
    else
        break
    fi
done

if (( PORT > 8100 )); then
    echo "[ERROR] No available port between 8000 and 8100."
    exit 1
fi

echo ""
echo "=========================================="
echo "       NEXUS IS STARTING"
echo "=========================================="
echo ""
echo " Dashboard : http://127.0.0.1:$PORT"
echo " API Docs  : http://127.0.0.1:$PORT/docs"
echo " API       : http://127.0.0.1:$PORT/api"
echo ""
echo " Press CTRL+C to stop Nexus."
echo "=========================================="
echo ""

exec python main.py --host 127.0.0.1 --port "$PORT"
