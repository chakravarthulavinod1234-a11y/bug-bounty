#!/usr/bin/env bash
# Serve the production build and assert that the SPA shell + assets load.
set -u
cd "$(dirname "$0")"
PORT="${1:-4173}"

setsid npx vite preview --port "$PORT" --host 127.0.0.1 > /tmp/nexus-preview.log 2>&1 &
PID=$!
trap 'kill -TERM -"$PID" 2>/dev/null || kill "$PID" 2>/dev/null; wait "$PID" 2>/dev/null' EXIT

ready=0
for _ in $(seq 1 30); do
  sleep 1
  if curl -sf -o /tmp/nexus-index.html "http://127.0.0.1:$PORT/"; then ready=1; break; fi
done
if [ "$ready" -ne 1 ]; then
  echo "FAIL: preview server did not become ready"
  sed -n '1,20p' /tmp/nexus-preview.log
  exit 1
fi

echo "GET / ->"
curl -s -o /tmp/nexus-index.html -w "  status=%{http_code} bytes=%{size_download} type=%{content_type}\n" "http://127.0.0.1:$PORT/"
grep -o '<title>[^<]*</title>' /tmp/nexus-index.html | sed 's/^/  /'
grep -o 'id="root"' /tmp/nexus-index.html | sed 's/^/  found /'

JS_ASSET=$(grep -o '/assets/index-[A-Za-z0-9_-]*\.js' /tmp/nexus-index.html | head -1)
CSS_ASSET=$(grep -o '/assets/index-[A-Za-z0-9_-]*\.css' /tmp/nexus-index.html | head -1)
echo "GET $JS_ASSET ->"
curl -s -o /dev/null -w "  status=%{http_code} bytes=%{size_download}\n" "http://127.0.0.1:$PORT$JS_ASSET"
echo "GET $CSS_ASSET ->"
curl -s -o /dev/null -w "  status=%{http_code} bytes=%{size_download}\n" "http://127.0.0.1:$PORT$CSS_ASSET"

echo "SPA deep routes (html5 history fallback) ->"
for route in scans assets endpoints vulnerabilities reports settings scan/new; do
  printf '  /%-16s ' "$route"
  curl -s -o /dev/null -w "status=%{http_code}\n" "http://127.0.0.1:$PORT/$route"
done

echo "dist listing:"
ls -la dist dist/assets
