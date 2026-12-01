# Troubleshooting

Symptom → cause → fix, in roughly the order people hit them. Commands assume you are in the
repository root with the virtualenv at `.venv`.

**First diagnosis for anything unexplained:**

```bash
.venv/bin/python -m pip list | head -20      # are deps installed at all?
.venv/bin/python -m pytest tests/unit -q     # do the basics work?
tail -50 logs/*.log                          # what did the server say?
curl -s http://127.0.0.1:8000/api/health     # is it even up?
```

- [Python version too old](#python-version-too-old)
- [venv: command not found / venv creation fails](#venv-command-not-found--venv-creation-fails)
- [Virtualenv activation does nothing / wrong python](#virtualenv-activation-does-nothing--wrong-python)
- [Port already in use](#port-already-in-use)
- [Playwright: Chromium not found](#playwright-chromium-not-found)
- [SQLite database is locked](#sqlite-database-is-locked)
- [WebSocket not connecting (behind a proxy)](#websocket-not-connecting-behind-a-proxy)
- [PDF has no text / missing fonts](#pdf-has-no-text--missing-fonts)
- [reportlab or lxml build errors](#reportlab-or-lxml-build-errors)
- [Optional tool not found / phase partially_completed](#optional-tool-not-found--phase-partially_completed)
- [Scans are very slow](#scans-are-very-slow)
- [DNS resolution failures](#dns-resolution-failures)
- [HTTP 429 from crt.sh or GitHub](#http-429-from-crtsh-or-github)
- [Permission denied on storage](#permission-denied-on-storage)
- [Windows: scripts blocked by the execution policy](#windows-scripts-are-blocked-by-the-execution-policy)
- [Dashboard shows a blank page](#dashboard-shows-a-blank-page)
- [Scan finishes instantly with zero findings](#scan-finishes-instantly-with-zero-findings)

---

## Python version too old

**Symptom**

```
Nexus requires Python >= 3.11 (found: 3.9.2).
```

or, later, `TypeError: unsupported operand type(s) for |: 'type' and 'NoneType'`, or
`SyntaxError` in a module that uses `X | None` annotations.

**Cause** — Ubuntu 20.04 ships Python 3.8, Debian 11 ships 3.9. Nexus uses modern typing syntax.

**Fix**

```bash
python3 --version

# Ubuntu 22.04+/Debian 12 already have 3.11+
sudo apt-get install -y python3 python3-venv python3-dev

# Older distributions: deadsnakes
sudo apt-get install -y software-properties-common
sudo add-apt-repository -y ppa:deadsnakes/ppa
sudo apt-get update
sudo apt-get install -y python3.12 python3.12-venv python3.12-dev

PYTHON_BIN=python3.12 bash scripts/install_linux.sh
```

Remove the stale virtualenv first if it was created with the old interpreter:

```bash
rm -rf .venv && PYTHON_BIN=python3.12 bash scripts/install_linux.sh
```

---

## `venv: command not found` / venv creation fails

**Symptom**

```
/usr/bin/python3.12: No module named venv
Error: [Errno 2] No such file or directory: '.../bin/python'
```

**Cause** — Debian/Ubuntu split `venv` into its own package.

**Fix**

```bash
sudo apt-get install -y python3-venv python3-dev
# version-specific package, if the above is not enough
sudo apt-get install -y python3.12-venv

python3 -m venv .venv
```

---

## Virtualenv activation does nothing / wrong python

**Symptom** — `source .venv/bin/activate` produces no error but `python -V` shows the system
interpreter, or `pip install` installs into the user site-packages.

**Cause** — activation did not run in the current shell (e.g. inside a subshell), or another
virtualenv is earlier on `PATH`.

**Fix**

```bash
deactivate 2>/dev/null || true
source .venv/bin/activate
which python && python -V          # must point at ./.venv/bin/python

# or skip activation entirely and use the interpreter directly
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pytest -q
```

Windows equivalent:

```powershell
.\.venv\Scripts\Activate.ps1
Get-Command python | Select-Object -ExpandProperty Source
```

If activation is blocked by policy see
[Windows execution policy](#windows-scripts-are-blocked-by-the-execution-policy).

---

## Port already in use

**Symptom**

```
ERROR:    [Errno 98] Address already in use
```

**Cause** — another Nexus instance, or another service, holds the port.

**Fix**

```bash
# who has it?
sudo ss -ltnp | grep ':8000'
sudo lsof -i :8000

# stop a previous Nexus
pkill -f 'main.py --host' || true

# or just use another port
bash scripts/start_linux.sh --port 8080
NEXUS_PORT=8080 bash scripts/start_linux.sh
```

Windows:

```powershell
netstat -ano | findstr :8000
taskkill /PID <pid> /F
```

If you use systemd, stop the unit instead of killing the process:
`sudo systemctl stop nexus`.

---

## Playwright: Chromium not found

**Symptom**

```
playwright._impl._errors.Error: Executable doesn't exist at
/root/.cache/ms-playwright/chromium-1091/chrome-linux/chrome
```

and Phase 3 reports `unsupported` / a limitation mentioning the browser.

**Cause** — the `playwright` Python package is installed but the browser binary is not.

**Fix**

```bash
.venv/bin/python -m pip install playwright
.venv/bin/python -m playwright install chromium

# containers/CI often also need the system libraries
.venv/bin/python -m playwright install-deps chromium
# or: sudo apt-get install -y libnss3 libatk1.0-0 libatk-bridge2.0-0 libcups2 \
#       libxkbcommon0 libxcomposite1 libxdamage1 libxfixes3 libxrandr2 libgbm1 libpango-1.0-0
```

Re-run the installer with the flag to do both steps at once:
`bash scripts/install_linux.sh --with-playwright`.

Then confirm:

```bash
.venv/bin/python -c "from playwright.sync_api import sync_playwright; \
p = sync_playwright().start(); b = p.chromium.launch(); print('chromium ok'); b.close(); p.stop()"
```

Set `NEXUS_ENABLE_BROWSER_RENDERING=true` for it to be used.

---

## SQLite database is locked

**Symptom**

```
sqlite3.OperationalError: database is locked
```

in the server log, or an API 500 while a scan is running.

**Cause** — SQLite allows a single writer. Concurrent scans, a second server process, or an external
`sqlite3` session holding a transaction all contend. WAL mode and a 30 s busy timeout are already
configured, so this usually only appears with several heavy scans at once.

**Fix**

```bash
# 1. is another server instance running?
pgrep -af 'main.py'
# 2. close stray sqlite3 shells / DB browsers on the file
sudo lsof storage/database/nexus.db

# 3. inspect and checkpoint the WAL
.venv/bin/python - <<'PY'
from sqlalchemy import create_engine, text
e = create_engine("sqlite:///storage/database/nexus.db")
with e.begin() as c:
    print(c.execute(text("PRAGMA journal_mode")).scalar())   # expect: wal
    c.execute(text("PRAGMA wal_checkpoint(TRUNCATE)"))
print("checkpointed")
PY
```

**Structural fix** — move to PostgreSQL for concurrent or long-running use:

```bash
sudo -u postgres psql -c "CREATE ROLE nexus LOGIN PASSWORD 'change-me';"
sudo -u postgres psql -c "CREATE DATABASE nexus OWNER nexus;"
.venv/bin/python -m pip install psycopg2-binary
NEXUS_DATABASE_URL='postgresql+psycopg2://nexus:change-me@127.0.0.1:5432/nexus' \
  .venv/bin/python scripts/setup_database.py
```

Running scans in parallel on one SQLite file is the usual trigger — queue them instead.

---

## WebSocket not connecting (behind a proxy)

**Symptom** — the dashboard's progress bar never moves although `GET /api/scans/{id}/progress`
returns data; the browser console shows
`WebSocket connection to 'wss://…/ws/scans/…' failed` or an immediate close after 101.

**Cause** — the proxy is not forwarding the HTTP upgrade, or it is timing out an idle connection.

**Fix (nginx)** — all three headers and a long read timeout are required:

```nginx
location /ws/ {
    proxy_pass http://127.0.0.1:8000;
    proxy_http_version 1.1;                          # <- required
    proxy_set_header Upgrade    $http_upgrade;       # <- required
    proxy_set_header Connection "upgrade";           # <- required
    proxy_set_header Host       $host;
    proxy_read_timeout 3600s;                        # idle scans
    proxy_buffering off;
}
```

```bash
sudo nginx -t && sudo systemctl reload nginx
```

**Apache**

```apache
ProxyPass        /ws/ ws://127.0.0.1:8000/ws/ retry=0
ProxyPassReverse /ws/ ws://127.0.0.1:8000/ws/
```

**Cloudflare / other CDNs** — WebSockets must be enabled for the zone (Cloudflare: Network →
WebSockets on).

**Verification**

```bash
# direct, bypassing the proxy
websocat ws://127.0.0.1:8000/ws/scans/<scan-id>
# through the proxy (wss if TLS)
websocat wss://nexus.example.com/ws/scans/<scan-id>
```

Expect `{"event":"connected",…}` immediately. If the direct connection works and the proxied one does
not, it is the proxy. Note the dashboard falls back to polling in some views; a dead socket is not
always visible as an error.

**Multi-worker note.** `EventBus` is in-process; with `--workers 4` a client may subscribe to a
worker that is not running the scan. Run one worker.

---

## PDF has no text / missing fonts

**Symptom** — the PDF downloads but shows boxes, blank glyphs, or text that cannot be selected;
non-ASCII characters (accents, CJK, em dashes) render as `?`.

**Cause** — ReportLab's built-in Type-1 fonts (Helvetica) cover Latin-1 only, and no Unicode-capable
font is registered.

**Fix**

```bash
# a) use the HTML report if you only need to read it
curl -s -o report.html "http://127.0.0.1:8000/api/scans/<id>/export/html"

# b) install a Unicode font and register it
sudo apt-get install -y fonts-dejavu-core
ls /usr/share/fonts/truetype/dejavu/      # DejaVuSans.ttf, DejaVuSans-Bold.ttf

.venv/bin/python - <<'PY'
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
pdfmetrics.registerFont(TTFont("DejaVu", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"))
print("font registered:", pdfmetrics.getFont("DejaVu").fontName)
PY
```

If the generator already registers a font, verify the path exists **for the service user** — a font
under `/root/.fonts` is invisible to a systemd service running as `nexus`. Put fonts in
`/usr/share/fonts/` (system-wide) instead.

**Verification**

```bash
# is there extractable text in the PDF?
pdftotext report.pdf - | head -20          # poppler-utils
```

---

## reportlab or lxml build errors

**Symptom**

```
error: command 'gcc' failed with exit code 1
fatal error: libxml/xmlversion.h: No such file or directory
fatal error: Python.h: No such file or directory
```

**Cause** — pip is compiling a source distribution because no binary wheel matched your
Python/architecture, and the C toolchain or headers are missing.

**Fix**

```bash
sudo apt-get update
sudo apt-get install -y build-essential python3-dev \
                        libxml2-dev libxslt1-dev libffi-dev libssl-dev zlib1g-dev

# then retry
.venv/bin/python -m pip install --upgrade pip setuptools wheel
.venv/bin/python -m pip install -r requirements.txt
```

Prefer wheels (avoids compiling entirely):

```bash
.venv/bin/python -m pip install --only-binary=:all: lxml reportlab || \
  .venv/bin/python -m pip install lxml reportlab
```

On Alpine/musl images wheels are rarely available — either install `build-base libxml2-dev
libxslt-dev` or use a `python:3.12-slim` (glibc) base image.

If the error mentions a missing Rust compiler, `pip install -U pip` first (pip may be fetching a
`.tar.gz` for a package that publishes wheels).

---

## Optional tool not found / phase `partially_completed`

**Symptom** — a phase says `partially_completed` with a limitation like
`subfinder not installed; subdomain coverage limited to crt.sh`, or the Settings page shows a tool as
`available: false`.

**Cause** — this is expected behaviour. External tools are optional; a missing binary degrades a
phase instead of failing the scan.

**Fix (only if you want the extra coverage)**

```bash
command -v subfinder httpx katana nmap amass || true

# Go tools
sudo apt-get install -y golang-go    # or install Go from https://go.dev/dl/
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
export PATH="$PATH:$(go env GOPATH)/bin"

# distro packages
sudo apt-get install -y nmap amass
```

Then either restart the server so `PATH` is re-read, or use an explicit path:

```bash
curl -s -X PUT http://127.0.0.1:8000/api/settings \
  -H 'Content-Type: application/json' \
  -d '{"subfinder_path":"/root/go/bin/subfinder","katana_path":"/root/go/bin/katana"}'
curl -s -X POST http://127.0.0.1:8000/api/tools/refresh
curl -s http://127.0.0.1:8000/api/tools
```

**Under systemd**, the service has its own `PATH`. Set it in the unit
(`Environment=PATH=/opt/nexus/app/.venv/bin:/opt/nexus/bin:/usr/local/bin:/usr/bin:/bin`) or use
absolute paths in `NEXUS_*_PATH`.

---

## Scans are very slow

**Symptom** — a scan of a small site takes many minutes; `requests_made` climbs steadily but progress
barely moves.

**Cause** — the rate limiter is doing exactly what you asked (`NEXUS_RATE_LIMIT=8` means 8 req/s
*globally*), plus timeouts on dead hosts, plus a large crawl budget.

**Fix** — decide whether you want speed or politeness:

```bash
# increase throughput (still polite)
.venv/bin/python - <<'PY'
from scanner.engine.config import settings
settings.apply({"rate_limit": 25, "concurrency": 16, "request_timeout": 8, "connect_timeout": 4})
print(settings.rate_limit, settings.concurrency)
PY
```

```bash
# or persistently
curl -s -X PUT http://127.0.0.1:8000/api/settings -H 'Content-Type: application/json' \
  -d '{"rate_limit":20,"concurrency":12,"crawl_depth":2,"max_total_endpoints":300}'
```

Diagnose where the time goes:

```bash
curl -s http://127.0.0.1:8000/api/scans/<id>/progress \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); [print(p["number"], p["key"], p["status"], p["duration_seconds"], p["requests_made"]) for p in d["phases"]]'
```

A phase with many requests and a long duration is doing the work; a phase with a long duration and
**few** requests is stuck on timeouts (dead subdomains are the classic case). Reduce `NEXUS_MAX_HOSTS`
and `NEXUS_CONNECT_TIMEOUT`, or disable `NEXUS_ENABLE_SUBDOMAIN_ENUM` for a quick pass.

Also check disk: a full filesystem slows evidence writes dramatically (`df -h`).

---

## DNS resolution failures

**Symptom**

```
dns.resolver.LifetimeTimeout
dnspython: The DNS operation timed out
```

or every subdomain reported as `resolved: false`.

**Cause** — no resolver reachable (container without DNS), an over-aggressive resolver rate limit, or
a network that blocks outbound UDP/53.

**Fix**

```bash
# can we resolve at all?
getent hosts example.com
dig +short example.com
dig +short example.com @1.1.1.1

# container with a broken resolv.conf?
cat /etc/resolv.conf
# add a working resolver
echo 'nameserver 1.1.1.1' | sudo tee /etc/resolv.conf

# systemd-resolved environments
resolvectl status | head -20
```

If outbound UDP/53 is blocked, use DNS over TCP/HTTPS or simply accept the limitation — the phase
records it. Reducing concurrency helps with resolvers that drop under parallel load:

```bash
curl -s -X PUT http://127.0.0.1:8000/api/settings \
  -H 'Content-Type: application/json' -d '{"concurrency":4}'
```

---

## HTTP 429 from crt.sh or GitHub

**Symptom** — Phase 1 limitation `crt.sh returned HTTP 429`; Phase 10 limitation
`GitHub API rate limit exceeded` or only a couple of OSINT results.

**Cause** — public, unauthenticated API quota. crt.sh is frequently rate limited; GitHub allows ~10
search requests/minute anonymously.

**Fix**

```bash
# 1. calm the scanner down
curl -s -X PUT http://127.0.0.1:8000/api/settings \
  -H 'Content-Type: application/json' -d '{"rate_limit":3}'

# 2. give GitHub a read-only token (public_repo scope is enough)
export NEXUS_GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxx
# or in .env / /etc/nexus/nexus.env, then restart

# 3. skip crt.sh when it is throttling
export NEXUS_CRTSH_ENABLED=false
```

Verify a token works:

```bash
curl -s -H "Authorization: Bearer $NEXUS_GITHUB_TOKEN" https://api.github.com/rate_limit \
  | python3 -c 'import json,sys; d=json.load(sys.stdin)["resources"]; print(d["core"], d["search"])'
```

`429` is transient: re-run the scan later, or accept the recorded limitation. Nexus never retries in
a tight loop.

---

## Permission denied on storage

**Symptom**

```
PermissionError: [Errno 13] Permission denied: '/var/lib/nexus/storage/evidence/...'
```

or `sqlite3.OperationalError: unable to open database file`.

**Cause** — the service user does not own the storage/log directories (common after running the
installer as `root` and then starting the service as `nexus`).

**Fix**

```bash
# find out who owns what
ls -ld /var/lib/nexus /var/lib/nexus/storage /var/lib/nexus/storage/* /var/log/nexus
id nexus

sudo chown -R nexus:nexus /var/lib/nexus /var/log/nexus
sudo chmod -R u+rwX,g+rwX /var/lib/nexus /var/log/nexus
sudo chmod 750 /var/lib/nexus /var/log/nexus

# restart and confirm
sudo systemctl restart nexus
sudo -u nexus test -w /var/lib/nexus/storage/evidence && echo "writable"
```

Also check the mount, not just the mode — a directory can be perfectly owned and still read-only:

```bash
findmnt -T /var/lib/nexus
sudo -u nexus touch /var/lib/nexus/storage/evidence/.write-test && echo ok
```

If SELinux/AppArmor is enforcing:

```bash
sudo ausearch -m avc -ts recent | tail -20       # SELinux denials
sudo setenforce 0                                # temporary test only
sudo aa-status | head                            # AppArmor
```

---

## Windows: scripts are blocked by the execution policy

**Symptom**

```
.\scripts\install_windows.ps1 cannot be loaded because running scripts is disabled
on this system. For more information, see about_Execution_Policies at ...
```

**Cause** — the default policy on Windows client SKUs is `Restricted`.

**Fix** — per invocation (no policy change, safest):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install_windows.ps1
powershell -ExecutionPolicy Bypass -File .\scripts\start_windows.ps1
```

Or for your user only, persisted:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
Get-ExecutionPolicy -List
```

`RemoteSigned` allows local scripts and requires a signature only for downloaded ones. After
`git clone`, local files are unaffected by the mark-of-the-web; if you downloaded a ZIP, unblock it:

```powershell
Unblock-File .\scripts\*.ps1
```

Related Windows issues:

| Symptom | Fix |
| --- | --- |
| `python : The term 'python' is not recognized` | Install Python with "Add python.exe to PATH", then open a **new** terminal |
| `py -3.11` not found but `python` works | Fine — the installer falls back to `python`; ensure it is 3.11+ |
| `Activate.ps1` blocked | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, or use `.venv\Scripts\python.exe` directly |
| `npm` not found | `winget install OpenJS.NodeJS.LTS`, or `-NoFrontend` |
| Long paths error during `npm install` | Enable long paths: `git config --system core.longpaths true` and the LongPathsEnabled policy |
| Firewall prompt on start | Allow on private networks, or bind `127.0.0.1` with `-Host 127.0.0.1` |

---

## Dashboard shows a blank page

**Symptom** — `http://127.0.0.1:8000` returns the API's JSON, a 404, or an empty page; the server log
says `dashboard/frontend/dist not found`.

**Cause** — the frontend bundle was not built (installer skipped it: no npm, or `--no-frontend`).

**Fix**

```bash
cd dashboard/frontend
npm ci || npm install
npm run build
ls dist/index.html           # must exist
cd ../..
bash scripts/start_linux.sh
```

Or install everything with `bash scripts/install_linux.sh --with-playwright` (omit
`--no-frontend`). If nginx serves the bundle, set `NEXUS_SERVE_FRONTEND=false` and point nginx's
`root` at `dashboard/frontend/dist` — but make sure the `try_files … /index.html` fallback exists, or
deep links 404.

Browser-side check: open DevTools → Network; a failed `/api/health` call means the API is down or the
proxy path is wrong, not that the bundle is missing.

---

## Scan finishes instantly with zero findings

**Symptom** — status `completed` or `partial` within seconds, `requests_made` near zero, no findings.

**Cause** — usually one of: the target was unreachable from the scanner, scope rejected the host, or
the host redirected off-domain.

**Fix** — read the per-phase messages and limitations; they say which of these happened:

```bash
curl -s http://127.0.0.1:8000/api/scans/<id> \
  | python3 -c '
import json,sys
d = json.load(sys.stdin)
for p in d["phases"]:
    print(p["number"], p["key"], p["status"], "|", p["message"], "|", p["limitations"])'
```

```bash
# can the scanner reach the target at all?
curl -sS -o /dev/null -w '%{http_code} %{url_effective}\n' https://your-target.example
```

Common cases:

| Phase message | Meaning | Fix |
| --- | --- | --- |
| `no live origin discovered` | DNS/HTTP probe failed from the scanner | check egress, proxy, and DNS |
| `scope rejected` / `third_party` | target redirected to another domain | approve the host via `POST …/scope/approve` |
| `skipped: disabled by settings` | an `NEXUS_ENABLE_*` flag is off | enable it |
| `partially_completed … tool not installed` | missing binary | see [optional tool not found](#optional-tool-not-found--phase-partially_completed) |
| target reachable, still nothing | hardened target with nothing to disclose | valid result — re-run with a larger crawl budget to be sure |

A real zero-finding result on a hardened target is normal; a zero-request result is not.

---

## Still stuck

Collect this and attach it to an issue:

```bash
{
  echo "## versions";  .venv/bin/python -V; .venv/bin/python -m pip list
  echo "## health";    curl -s http://127.0.0.1:8000/api/health
  echo "## settings";  curl -s http://127.0.0.1:8000/api/settings
  echo "## tools";     curl -s http://127.0.0.1:8000/api/tools
  echo "## scan";      curl -s http://127.0.0.1:8000/api/scans/<id>
  echo "## logs";      tail -100 logs/*.log
} > nexus-diagnostic.txt
```

Redact target URLs and any secret values before sharing.
