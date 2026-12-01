# Linux Deployment

A production-shaped deployment: nginx terminating TLS, the API bound to loopback under systemd,
PostgreSQL instead of SQLite, and the evidence/report directories owned by a dedicated user.

Tested target distributions: **Ubuntu 22.04/24.04 LTS**, **Debian 12**, **Kali Linux**.

- [1. Base OS and packages](#1-base-os-and-packages)
- [2. Dedicated user and directory layout](#2-dedicated-user-and-directory-layout)
- [3. Install Nexus](#3-install-nexus)
- [4. Optional recon tools](#4-optional-recon-tools)
- [5. PostgreSQL](#5-postgresql)
- [6. systemd unit](#6-systemd-unit)
- [7. nginx reverse proxy](#7-nginx-reverse-proxy)
- [8. Hardening checklist](#8-hardening-checklist)
- [9. Backups](#9-backups)
- [10. Upgrades and operations](#10-upgrades-and-operations)
- [11. Docker-free multi-scan tuning](#11-docker-free-multi-scan-tuning)

---

## 1. Base OS and packages

```bash
# Ubuntu / Debian / Kali
sudo apt-get update
sudo apt-get install -y \
  python3 python3-venv python3-dev python3-pip \
  build-essential libxml2-dev libxslt1-dev libffi-dev libssl-dev \
  curl git nginx postgresql postgresql-contrib
```

Verify the interpreter version — Nexus needs **3.11+**:

```bash
python3 --version
```

On Debian 11 or Ubuntu 20.04 the system Python is too old; use deadsnakes:

```bash
sudo apt-get install -y software-properties-common
sudo add-apt-repository -y ppa:deadsnakes/ppa
sudo apt-get update
sudo apt-get install -y python3.12 python3.12-venv python3.12-dev
```

Node.js is only needed to build the dashboard — build it anywhere and copy `dist/`, or install
Node 20 LTS:

```bash
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt-get install -y nodejs
```

> **Kali note.** Kali ships recent Python and most tooling; `apt-get install -y python3-venv
> python3-dev build-essential` is usually all you need. Kali's default `nmap` is already present and
> Nexus will detect it.

---

## 2. Dedicated user and directory layout

Never run the scanner as `root` — Phase 1 may invoke external binaries and every phase writes files.

```bash
sudo useradd --system --create-home --home-dir /opt/nexus --shell /usr/sbin/nologin nexus
sudo mkdir -p /opt/nexus/app      # code
sudo mkdir -p /var/lib/nexus/storage/{database,evidence,reports}
sudo mkdir -p /var/log/nexus
sudo chown -R nexus:nexus /opt/nexus /var/lib/nexus /var/log/nexus
sudo chmod 750 /opt/nexus /var/lib/nexus /var/log/nexus
```

Suggested layout:

| Path | Contents |
| --- | --- |
| `/opt/nexus/app` | the git checkout + `.venv` |
| `/var/lib/nexus/storage/database` | SQLite file (unused with PostgreSQL) |
| `/var/lib/nexus/storage/evidence` | per-scan evidence files |
| `/var/lib/nexus/storage/reports` | generated HTML/PDF/JSON/CSV |
| `/var/log/nexus` | rotating application logs |
| `/etc/nexus/nexus.env` | environment file (root-owned, `600`) |

---

## 3. Install Nexus

```bash
sudo -u nexus git clone <your-repo-url> /opt/nexus/app
cd /opt/nexus/app

# system packages were installed above, so skip that step of the installer
sudo -u nexus bash scripts/install_linux.sh --no-frontend
```

Build the dashboard once (as the app user, so the ownership is right):

```bash
cd /opt/nexus/app/dashboard/frontend
sudo -u nexus bash -lc 'npm ci && npm run build'
```

Or build it on a workstation and copy `dashboard/frontend/dist` over — the API only needs the built
files.

### Environment file

```bash
sudo mkdir -p /etc/nexus
sudo tee /etc/nexus/nexus.env >/dev/null <<'EOF'
NEXUS_HOST=127.0.0.1
NEXUS_PORT=8000
NEXUS_LOG_LEVEL=INFO
NEXUS_SERVE_FRONTEND=true
NEXUS_STORAGE_DIR=/var/lib/nexus/storage
NEXUS_LOG_DIR=/var/log/nexus
NEXUS_DATABASE_URL=postgresql+psycopg2://nexus:CHANGE_ME@127.0.0.1:5432/nexus
NEXUS_RATE_LIMIT=6
NEXUS_CONCURRENCY=6
NEXUS_RESPECT_ROBOTS=true
# NEXUS_GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
EOF
sudo chown root:nexus /etc/nexus/nexus.env
sudo chmod 640 /etc/nexus/nexus.env
```

Keep credentials in this file (mode `640`, readable by the service group) rather than in `.env`
inside the checkout, so `git status` stays clean and file permissions are auditable.

---

## 4. Optional recon tools

The scanner degrades gracefully without them, but coverage improves noticeably with at least
`subfinder` and `nmap`.

```bash
# Go toolchain (Ubuntu 24.04 packages Go 1.22; otherwise fetch from go.dev)
sudo apt-get install -y golang-go
export GOPATH=$HOME/go
export PATH=$PATH:$GOPATH/bin

go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/tomnomnom/waybackurls@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest

# nmap + amass from the distro
sudo apt-get install -y nmap amass
```

Make the binaries visible to the service (the systemd unit below sets `PATH` explicitly):

```bash
sudo install -d -o nexus -g nexus /opt/nexus/bin
sudo cp ~/go/bin/subfinder ~/go/bin/httpx ~/go/bin/katana /opt/nexus/bin/
sudo chown nexus:nexus /opt/nexus/bin/*
```

Then point the settings at them (either in `/etc/nexus/nexus.env` or via the UI):

```ini
NEXUS_SUBFINDER_PATH=/opt/nexus/bin/subfinder
NEXUS_HTTPX_PATH=/opt/nexus/bin/httpx
NEXUS_KATANA_PATH=/opt/nexus/bin/katana
NEXUS_NMAP_PATH=/usr/bin/nmap
```

Confirm detection:

```bash
sudo -u nexus env $(grep -v '^#' /etc/nexus/nexus.env | xargs) \
  /opt/nexus/app/.venv/bin/python - <<'PY'
from scanner.engine.config import settings
from scanner.integrations import detect_tools   # if available; otherwise use the API
print(settings.nmap_path)
PY
```

The reliable check is the running instance: `curl -s http://127.0.0.1:8000/api/tools`.

Playwright (only for `NEXUS_ENABLE_BROWSER_RENDERING=true`):

```bash
cd /opt/nexus/app
sudo -u nexus .venv/bin/python -m pip install playwright
sudo -u nexus .venv/bin/python -m playwright install --with-deps chromium
```

---

## 5. PostgreSQL

SQLite is fine for a single analyst; PostgreSQL is the right choice for teams, parallel scans, or
long retention.

```bash
sudo -u postgres psql <<'SQL'
CREATE ROLE nexus LOGIN PASSWORD 'CHANGE_ME';
CREATE DATABASE nexus OWNER nexus ENCODING 'UTF8' LC_COLLATE 'C.UTF-8' LC_CTYPE 'C.UTF-8';
GRANT ALL PRIVILEGES ON DATABASE nexus TO nexus;
SQL

cd /opt/nexus/app
sudo -u nexus .venv/bin/python -m pip install psycopg2-binary
sudo -u nexus env NEXUS_DATABASE_URL='postgresql+psycopg2://nexus:CHANGE_ME@127.0.0.1:5432/nexus' \
  .venv/bin/python scripts/setup_database.py
```

Tuning for a small installation (`/etc/postgresql/16/main/postgresql.conf`):

```ini
shared_buffers = 256MB
effective_cache_size = 1GB
work_mem = 8MB
maintenance_work_mem = 64MB
max_connections = 50
```

`scanner/backend` creates its pool with `pool_size=10, max_overflow=20` for non-SQLite URLs, so keep
`max_connections` above ~40 if you run several workers.

### Migrating an existing SQLite database to PostgreSQL

`init_db()` creates the schema in the new database; copy the rows with a small script:

```bash
cd /opt/nexus/app
sudo -u nexus .venv/bin/python - <<'PY'
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from backend.models.models import Base, Scan, ScanPhase, Asset, Subdomain, Host, DnsRecordModel
from backend.models.models import Technology, Endpoint, Parameter, JsFile, ApiRoute, Finding
from backend.models.models import Evidence, Report, ScanSetting, ToolIntegration, ScanLog

src = create_engine("sqlite:////var/lib/nexus/storage/database/nexus.db")
dst = create_engine("postgresql+psycopg2://nexus:CHANGE_ME@127.0.0.1:5432/nexus")
Base.metadata.create_all(dst)

models = [Scan, ScanPhase, Asset, Subdomain, Host, DnsRecordModel, Technology, Endpoint,
          Parameter, JsFile, ApiRoute, Finding, Evidence, Report, ScanSetting,
          ToolIntegration, ScanLog]
with Session(src) as s, Session(dst) as d:
    for model in models:
        rows = s.scalars(select(model)).all()
        for row in rows:
            d.merge(row)
        d.commit()
        print(f"{model.__tablename__}: {len(rows)}")
PY
```

---

## 6. systemd unit

`/etc/systemd/system/nexus.service`:

```ini
[Unit]
Description=Nexus Security Scanner API
Documentation=file:///opt/nexus/app/docs/INSTALLATION.md
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=simple
User=nexus
Group=nexus
WorkingDirectory=/opt/nexus/app
EnvironmentFile=/etc/nexus/nexus.env
Environment=PATH=/opt/nexus/app/.venv/bin:/opt/nexus/bin:/usr/local/bin:/usr/bin:/bin
Environment=PYTHONUNBUFFERED=1
ExecStart=/opt/nexus/app/.venv/bin/python /opt/nexus/app/main.py --host 127.0.0.1 --port 8000
Restart=on-failure
RestartSec=5
TimeoutStopSec=30
KillSignal=SIGINT

# hardening
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
ReadWritePaths=/var/lib/nexus /var/log/nexus
# needed if external tools live under /opt/nexus/bin (read-only access)
ReadOnlyPaths=/opt/nexus

StandardOutput=journal
StandardError=journal
SyslogIdentifier=nexus

[Install]
WantedBy=multi-user.target
```

Enable and start:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now nexus
sudo systemctl status nexus --no-pager
sudo journalctl -u nexus -f
```

`KillSignal=SIGINT` (not SIGTERM) lets uvicorn shut down gracefully, which finishes the current phase
checkpoint and flushes the discovery graph before exiting. `TimeoutStopSec=30` bounds a slow flush.

> Building the frontend needs write access outside `ReadWritePaths`, so build it **before** enabling
> the hardened unit (or temporarily relax `ProtectSystem`).

### Optional timer for log rotation

Nexus rotates its own log files, so no logrotate entry is required for `logs/`. If you prefer
logrotate (e.g. for journal ingestion), see `/etc/logrotate.d/nexus`:

```
/var/log/nexus/*.log {
    daily
    rotate 14
    compress
    missingok
    notifempty
    copytruncate
}
```

---

## 7. nginx reverse proxy

The dashboard is a single-page app; the API needs `/api` and a WebSocket upgrade on `/ws`. Serve the
static bundle from nginx (faster, cacheable) and keep the API on loopback.

```nginx
# /etc/nginx/sites-available/nexus
upstream nexus_api {
    server 127.0.0.1:8000;
    keepalive 32;
}

server {
    listen 80;
    server_name nexus.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    http2 on;
    server_name nexus.example.com;

    ssl_certificate     /etc/letsencrypt/live/nexus.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/nexus.example.com/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         HIGH:!aNULL:!MD5;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options DENY always;
    add_header Referrer-Policy no-referrer always;

    client_max_body_size 8m;

    # --- dashboard (built bundle) ------------------------------------------ #
    root /opt/nexus/app/dashboard/frontend/dist;
    index index.html;

    location /assets/ {
        try_files $uri =404;
        expires 7d;
        add_header Cache-Control "public, immutable";
    }

    location / {
        try_files $uri $uri/ /index.html;
    }

    # --- REST API ----------------------------------------------------------- #
    location /api/ {
        proxy_pass http://nexus_api;
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
        # report generation can take a while for large scans
        proxy_buffering off;
    }

    # --- WebSocket ---------------------------------------------------------- #
    location /ws/ {
        proxy_pass http://nexus_api;
        proxy_http_version 1.1;
        proxy_set_header Upgrade    $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host       $host;
        proxy_set_header X-Real-IP  $remote_addr;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        proxy_buffering off;
    }
}
```

```bash
sudo ln -s /etc/nginx/sites-available/nexus /etc/nginx/sites-enabled/nexus
sudo nginx -t && sudo systemctl reload nginx

# TLS certificate
sudo apt-get install -y certbot python3-certbot-nginx
sudo certbot --nginx -d nexus.example.com
```

**WebSocket essentials:** `proxy_http_version 1.1`, `Upgrade $http_upgrade`,
`Connection "upgrade"`, and a long `proxy_read_timeout`. Without the first three the connection
upgrades and then dies immediately — the classic "WebSocket not connecting behind a proxy" symptom.

If nginx serves the bundle itself, set `NEXUS_SERVE_FRONTEND=false` so the API does not also try.

### Restrict who can reach the tool

Nexus has no built-in authentication — protect it at the proxy. Pick one:

```nginx
# a) HTTP basic auth
location / {
    auth_basic "Nexus";
    auth_basic_user_file /etc/nginx/.htpasswd;
    try_files $uri $uri/ /index.html;
}
# also add the same auth_basic lines to /api/ and /ws/

# b) IP allowlist
allow 203.0.113.0/24;
allow 198.51.100.7;
deny  all;

# c) VPN / WireGuard only: bind nginx to the tunnel address
listen 10.8.0.1:443 ssl;
```

Create the htpasswd file with `sudo htpasswd -c /etc/nginx/.htpasswd analyst`.

---

## 8. Hardening checklist

| # | Action | Why |
| --- | --- | --- |
| 1 | Run as a dedicated non-root user (`nexus`) | limits blast radius of a scanner bug |
| 2 | Bind the API to `127.0.0.1` | only nginx is exposed |
| 3 | Authenticate at the proxy (basic auth / IP / VPN) | the API itself is unauthenticated |
| 4 | `chmod 640` the env file, `750` the data dirs | evidence can contain secrets |
| 5 | `ProtectSystem=strict`, `ReadWritePaths=…` in systemd | prevents writes outside data dirs |
| 6 | Keep `NEXUS_RESPECT_ROBOTS=true`, modest `NEXUS_RATE_LIMIT` | polite scanning, fewer complaints |
| 7 | Set `NEXUS_GITHUB_TOKEN` to a **read-only** token | least privilege for Phase 10 |
| 8 | Restrict egress if you can (allow 80/443 out only) | a scanner is an attractive pivot |
| 9 | Review `storage/evidence/` permissions regularly | it holds raw response bodies |
| 10 | Patch: `apt upgrade`, `pip install -U -r requirements.txt` monthly | dependencies age fast |
| 11 | Disable `NEXUS_ENABLE_OVERSIZED_PAYLOADS` in production | least intrusive default |
| 12 | Keep a scan allowlist in your process, not only in the tool | authorisation is a legal matter |

A conservative production `.env`:

```ini
NEXUS_HOST=127.0.0.1
NEXUS_RATE_LIMIT=4
NEXUS_CONCURRENCY=4
NEXUS_CRAWL_DEPTH=2
NEXUS_MAX_HOSTS=15
NEXUS_RESPECT_ROBOTS=true
NEXUS_ENABLE_OVERSIZED_PAYLOADS=false
NEXUS_ENABLE_BROWSER_RENDERING=false
```

---

## 9. Backups

Three things matter: the database, the evidence directory, and the reports directory. Everything
else is reproducible from git.

### SQLite

```bash
sudo -u nexus sqlite3 /var/lib/nexus/storage/database/nexus.db ".backup '/var/backups/nexus-$(date +%F).db'"
```

`.backup` is safe while the app is running (it uses the WAL correctly); `cp` is **not** unless the
service is stopped.

### PostgreSQL

```bash
sudo -u postgres pg_dump -Fc nexus > /var/backups/nexus-$(date +%F).dump
# restore
sudo -u postgres pg_restore -d nexus --clean --if-exists /var/backups/nexus-2026-11-30.dump
```

### Files

```bash
sudo tar -czf /var/backups/nexus-files-$(date +%F).tar.gz \
  -C /var/lib/nexus storage/evidence storage/reports
```

### Nightly cron (root)

```cron
15 2 * * * /usr/local/bin/nexus-backup.sh >> /var/log/nexus/backup.log 2>&1
```

```bash
#!/usr/bin/env bash
# /usr/local/bin/nexus-backup.sh
set -euo pipefail
STAMP=$(date +%F)
BACKUP=/var/backups/nexus
mkdir -p "$BACKUP"

if [ -f /var/lib/nexus/storage/database/nexus.db ]; then
  sqlite3 /var/lib/nexus/storage/database/nexus.db ".backup '$BACKUP/nexus-$STAMP.db'"
else
  sudo -u postgres pg_dump -Fc nexus > "$BACKUP/nexus-$STAMP.dump"
fi

tar -czf "$BACKUP/nexus-files-$STAMP.tar.gz" \
  -C /var/lib/nexus storage/evidence storage/reports

# keep 30 days
find "$BACKUP" -type f -mtime +30 -delete
```

Test a restore at least once — an untested backup is a hope, not a plan.

---

## 10. Upgrades and operations

```bash
cd /opt/nexus/app
sudo systemctl stop nexus

sudo -u nexus git pull
sudo -u nexus bash scripts/install_linux.sh --no-frontend
# rebuild the dashboard only if the frontend changed
sudo -u nexus bash -lc 'cd dashboard/frontend && npm ci && npm run build'

sudo systemctl start nexus
curl -s http://127.0.0.1:8000/api/health
```

The schema bootstrap only adds missing tables/columns, so existing scans survive. Take a backup
first anyway — it costs ten seconds.

### Health and observability

```bash
systemctl status nexus --no-pager
journalctl -u nexus --since "1 hour ago" --no-pager | tail -50
curl -s http://127.0.0.1:8000/api/health
curl -s http://127.0.0.1:8000/api/dashboard/stats | head -c 400
sudo -u nexus du -sh /var/lib/nexus/storage/evidence
```

Log lines are structured enough to grep by scan id:

```bash
journalctl -u nexus --no-pager | grep '<scan-id-prefix>'
```

### Common operational tasks

| Task | Command |
| --- | --- |
| Stop all scanning | `sudo systemctl stop nexus` |
| Cancel one scan | `curl -X POST .../api/scans/<id>/stop` |
| Delete old scans | UI, or `DELETE /api/scans/<id>` in a loop |
| Reclaim disk | delete rows, then prune `storage/evidence/<scan-id>` and `storage/reports/` |
| Change settings | UI Settings page, or edit `/etc/nexus/nexus.env` and restart |
| Re-detect tools | `POST /api/tools/refresh` (no restart needed) |

---

## 11. Docker-free multi-scan tuning

One process runs one scan at a time by default (the `ScanManager` queues the rest). To increase
throughput:

1. Move to PostgreSQL — SQLite's single writer becomes the bottleneck first.
2. Raise `NEXUS_CONCURRENCY` (per-scan parallelism) and keep `NEXUS_RATE_LIMIT` as your politeness
   budget; the rate limiter is global per process.
3. Run additional instances on other ports with a shared PostgreSQL database and separate evidence
   directories, and load-balance them behind nginx (`upstream` with several servers). Note that
   `EventBus` is per-process, so WebSocket clients see only their instance's scans — poll
   `…/progress` if you load-balance.
4. Keep the evidence directory on local disk; a network filesystem adds latency to every phase.
