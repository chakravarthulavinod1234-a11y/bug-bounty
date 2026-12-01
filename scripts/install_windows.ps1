<#
.SYNOPSIS
    Nexus Security Scanner - Windows installer.

.DESCRIPTION
    Creates a local virtual environment, installs the Python dependencies,
    prepares the storage/log directories, initialises the SQLite database and
    optionally builds the React dashboard.

    Requires Windows PowerShell 5.1 or PowerShell 7+, and Python 3.11+.

.PARAMETER Dev
    Install development extras (pytest) and the package in editable mode.

.PARAMETER NoFrontend
    Skip the dashboard build even if Node.js is available.

.PARAMETER WithPlaywright
    Install Playwright and the Chromium browser (headless rendering).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\install_windows.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\install_windows.ps1 -Dev -NoFrontend
#>
[CmdletBinding()]
param(
    [switch]$Dev,
    [switch]$NoFrontend,
    [switch]$WithPlaywright
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# --------------------------------------------------------------------------- #
# Paths (derived from the script location - no hardcoded directories)
# --------------------------------------------------------------------------- #
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$RepoRoot  = Split-Path -Parent $ScriptDir
$VenvDir   = Join-Path $RepoRoot '.venv'
$VenvPy    = Join-Path $VenvDir 'Scripts\python.exe'
$Frontend  = Join-Path $RepoRoot 'dashboard\frontend'
$ReqFile   = Join-Path $RepoRoot 'requirements.txt'

$script:Warnings = New-Object System.Collections.Generic.List[string]
$script:Skipped  = New-Object System.Collections.Generic.List[string]

function Write-Step {
    param([int]$Number, [string]$Text)
    Write-Host ''
    Write-Host ("[{0}/8] {1}" -f $Number, $Text) -ForegroundColor Cyan
}
function Write-Info    { param([string]$Text) Write-Host ("  -> " + $Text) -ForegroundColor Gray }
function Write-Ok      { param([string]$Text) Write-Host ("  ok " + $Text) -ForegroundColor Green }
function Write-Warn    { param([string]$Text) Write-Host ("  warning: " + $Text) -ForegroundColor Yellow; $script:Warnings.Add($Text) }
function Write-Fail    { param([string]$Text) Write-Host ("  error: " + $Text) -ForegroundColor Red }

Write-Host ''
Write-Host '=====================================================================' -ForegroundColor Cyan
Write-Host ' Nexus Security Scanner - Windows installer' -ForegroundColor Cyan
Write-Host '=====================================================================' -ForegroundColor Cyan
Write-Host (" Repository: {0}" -f $RepoRoot)

try {
    Set-Location -LiteralPath $RepoRoot
}
catch {
    Write-Fail ("Cannot enter repository directory: {0}" -f $RepoRoot)
    exit 1
}

# --------------------------------------------------------------------------- #
# 1. Locate Python 3.11+
# --------------------------------------------------------------------------- #
Write-Step 1 'Locating Python 3.11+'

function Test-PythonVersion {
    param([string]$Exe, [string[]]$PrefixArgs = @())
    try {
        $raw = & $Exe @PrefixArgs -c "import sys;print('%d.%d.%d' % sys.version_info[:3])" 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $raw) { return $null }
        $value = ([string]$raw).Trim()
        $parts = $value.Split('.')
        if ([int]$parts[0] -lt 3) { return $null }
        if ([int]$parts[0] -eq 3 -and [int]$parts[1] -lt 11) { return $null }
        return $value
    }
    catch {
        return $null
    }
}

$PythonExe  = $null
$PythonArgs = @()
$PythonVer  = $null

# Preferred: the py launcher targeting 3.11 and newer, newest first.
$pyLauncher = Get-Command py -ErrorAction SilentlyContinue
if ($pyLauncher) {
    foreach ($ver in @('-3.13', '-3.12', '-3.11')) {
        $found = Test-PythonVersion -Exe $pyLauncher.Source -PrefixArgs @($ver)
        if ($found) {
            $PythonExe  = $pyLauncher.Source
            $PythonArgs = @($ver)
            $PythonVer  = $found
            break
        }
    }
}

# Fallback: whatever `python` resolves to, if it is new enough.
if (-not $PythonExe) {
    $pythonCmd = Get-Command python -ErrorAction SilentlyContinue
    if ($pythonCmd) {
        $found = Test-PythonVersion -Exe $pythonCmd.Source
        if ($found) {
            $PythonExe = $pythonCmd.Source
            $PythonVer = $found
        }
    }
}

# Last resort: python3 (some MSYS/Git-Bash installs expose it).
if (-not $PythonExe) {
    $python3Cmd = Get-Command python3 -ErrorAction SilentlyContinue
    if ($python3Cmd) {
        $found = Test-PythonVersion -Exe $python3Cmd.Source
        if ($found) {
            $PythonExe = $python3Cmd.Source
            $PythonVer = $found
        }
    }
}

if (-not $PythonExe) {
    Write-Fail 'Python 3.11 or newer was not found.'
    Write-Host ''
    Write-Host '  Install it, then re-run this script:'
    Write-Host '    winget install --id Python.Python.3.12 -e'
    Write-Host '    # or download from https://www.python.org/downloads/windows/'
    Write-Host ''
    Write-Host '  IMPORTANT: tick "Add python.exe to PATH" in the installer.'
    Write-Host '  Then open a NEW terminal (PATH changes are not retroactive).'
    Write-Host ''
    exit 1
}

Write-Ok ("Python {0} at {1}" -f $PythonVer, $PythonExe)
if ($PythonArgs.Count -gt 0) {
    Write-Info ("using launcher arguments: {0}" -f ($PythonArgs -join ' '))
}

# --------------------------------------------------------------------------- #
# 2. Virtual environment
# --------------------------------------------------------------------------- #
Write-Step 2 'Creating the virtual environment'

if (Test-Path -LiteralPath $VenvPy) {
    Write-Ok ("Reusing existing virtual environment at {0}" -f $VenvDir)
}
else {
    if (Test-Path -LiteralPath $VenvDir) {
        Write-Warn 'The .venv directory exists but has no interpreter; recreating it.'
        Remove-Item -LiteralPath $VenvDir -Recurse -Force
    }
    Write-Info ("python -m venv {0}" -f $VenvDir)
    & $PythonExe @PythonArgs -m venv $VenvDir
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $VenvPy)) {
        Write-Fail 'Virtual environment creation failed.'
        exit 1
    }
    Write-Ok 'Virtual environment created'
}

# --------------------------------------------------------------------------- #
# 3. pip / setuptools
# --------------------------------------------------------------------------- #
Write-Step 3 'Upgrading pip, setuptools and wheel'

& $VenvPy -m pip install --quiet --upgrade pip setuptools wheel
if ($LASTEXITCODE -ne 0) {
    Write-Warn 'Could not upgrade pip (offline or proxy?). Continuing with the bundled version.'
}
else {
    $pipVersion = (& $VenvPy -m pip --version) -join ' '
    Write-Ok $pipVersion
}

# --------------------------------------------------------------------------- #
# 4. Requirements
# --------------------------------------------------------------------------- #
Write-Step 4 'Installing Python dependencies'

if (-not (Test-Path -LiteralPath $ReqFile)) {
    Write-Fail ("requirements.txt not found at {0}" -f $ReqFile)
    exit 1
}

Write-Info 'pip install -r requirements.txt (this can take a few minutes)'
& $VenvPy -m pip install --quiet -r $ReqFile
if ($LASTEXITCODE -ne 0) {
    # The postgres extra marker in requirements.txt is not understood by every
    # pip version; retry with psycopg2 removed and note it.
    Write-Warn 'First dependency install attempt failed; retrying without the optional postgres extra.'
    $tempReq = Join-Path $env:TEMP ('nexus-requirements-{0}.txt' -f $PID)
    (Get-Content -LiteralPath $ReqFile) | Where-Object { $_ -notmatch 'psycopg2-binary' } |
        Set-Content -LiteralPath $tempReq -Encoding UTF8
    & $VenvPy -m pip install --quiet -r $tempReq
    if ($LASTEXITCODE -ne 0) {
        Remove-Item -LiteralPath $tempReq -Force -ErrorAction SilentlyContinue
        Write-Fail 'Dependency installation failed. See the pip output above.'
        exit 1
    }
    Remove-Item -LiteralPath $tempReq -Force -ErrorAction SilentlyContinue
    Write-Warn 'Installed without the postgres extra (SQLite is fully supported).'
}
Write-Ok 'Runtime dependencies installed'

if ($Dev) {
    Write-Info 'Installing development extras (pytest, pytest-asyncio, pytest-cov)'
    & $VenvPy -m pip install --quiet pytest pytest-asyncio pytest-cov
    if ($LASTEXITCODE -ne 0) {
        Write-Warn 'Could not install dev extras; pytest may be unavailable.'
    }
    if (Test-Path -LiteralPath (Join-Path $RepoRoot 'pyproject.toml')) {
        Write-Info 'Editable install of the nexus-security package'
        & $VenvPy -m pip install --quiet -e $RepoRoot
        if ($LASTEXITCODE -ne 0) {
            Write-Warn 'Editable install failed (packaging metadata). The app still runs from the repo root.'
        }
    }
    Write-Ok 'Development environment ready'
}

if ($WithPlaywright) {
    Write-Info 'Installing Playwright + Chromium'
    & $VenvPy -m pip install --quiet playwright
    if ($LASTEXITCODE -eq 0) {
        & $VenvPy -m playwright install chromium
        if ($LASTEXITCODE -eq 0) {
            Write-Ok 'Playwright Chromium installed'
            Write-Info 'Enable it with NEXUS_ENABLE_BROWSER_RENDERING=true'
        }
        else {
            Write-Warn 'Chromium download failed. Retry with: .venv\Scripts\python.exe -m playwright install chromium'
        }
    }
    else {
        Write-Warn 'Playwright install failed; browser rendering reports "unsupported".'
    }
}

# --------------------------------------------------------------------------- #
# 5. Directories, .env
# --------------------------------------------------------------------------- #
Write-Step 5 'Preparing storage, logs and .env'

$dirs = @(
    (Join-Path $RepoRoot 'storage'),
    (Join-Path $RepoRoot 'storage\database'),
    (Join-Path $RepoRoot 'storage\evidence'),
    (Join-Path $RepoRoot 'storage\reports'),
    (Join-Path $RepoRoot 'logs')
)
foreach ($dir in $dirs) {
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $keep = Join-Path $dir '.gitkeep'
    if (-not (Test-Path -LiteralPath $keep)) {
        New-Item -ItemType File -Path $keep -Force | Out-Null
    }
}
Write-Ok 'storage\{database,evidence,reports} and logs\ are present'

$envExample = Join-Path $RepoRoot '.env.example'
$envFile    = Join-Path $RepoRoot '.env'
if ((Test-Path -LiteralPath $envExample) -and -not (Test-Path -LiteralPath $envFile)) {
    Copy-Item -LiteralPath $envExample -Destination $envFile
    Write-Ok 'Created .env from .env.example (edit it to change defaults)'
}
else {
    Write-Info '.env already present (left untouched) or .env.example missing'
}

# --------------------------------------------------------------------------- #
# 6. Database
# --------------------------------------------------------------------------- #
Write-Step 6 'Initialising the database'

$setupDb = Join-Path $RepoRoot 'scripts\setup_database.py'
if (Test-Path -LiteralPath $setupDb) {
    & $VenvPy $setupDb --yes
    if ($LASTEXITCODE -ne 0) {
        Write-Warn 'Database initialisation failed. Run: .venv\Scripts\python.exe scripts\setup_database.py'
    }
    else {
        Write-Ok 'Database schema ready'
    }
}
else {
    Write-Warn 'scripts\setup_database.py is missing - skipping database creation.'
}

# --------------------------------------------------------------------------- #
# 7. Dashboard
# --------------------------------------------------------------------------- #
Write-Step 7 'Building the dashboard'

$packageJson = Join-Path $Frontend 'package.json'
if ($NoFrontend) {
    $script:Skipped.Add('Frontend build (-NoFrontend)')
    Write-Info 'Skipped (-NoFrontend). The API works without it.'
}
elseif (-not (Test-Path -LiteralPath $packageJson)) {
    $script:Skipped.Add('Frontend build (dashboard\frontend\package.json missing)')
    Write-Warn 'dashboard\frontend\package.json not found - dashboard source may not exist yet.'
}
elseif (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
    $script:Skipped.Add('Frontend build (npm not installed)')
    Write-Warn 'npm not found. Install Node.js 18+ (winget install OpenJS.NodeJS.LTS) to build the dashboard.'
}
else {
    $nodeVersion = (& node --version) -join ''
    Write-Info ("node {0}" -f $nodeVersion)
    Push-Location -LiteralPath $Frontend
    try {
        if (Test-Path -LiteralPath (Join-Path $Frontend 'package-lock.json')) {
            & npm ci --no-audit --no-fund
            if ($LASTEXITCODE -ne 0) { & npm install --no-audit --no-fund }
        }
        else {
            & npm install --no-audit --no-fund
        }
        if ($LASTEXITCODE -eq 0) {
            & npm run build
        }
        if ($LASTEXITCODE -eq 0) {
            Write-Ok 'Dashboard built into dashboard\frontend\dist'
        }
        else {
            Write-Warn 'Frontend build failed - the API still runs. Fix it with: cd dashboard\frontend; npm run build'
        }
    }
    finally {
        Pop-Location
    }
}

# --------------------------------------------------------------------------- #
# 8. Smoke test + summary
# --------------------------------------------------------------------------- #
Write-Step 8 'Verifying the installation'

& $VenvPy -c "import fastapi, sqlalchemy, httpx, jinja2, reportlab, bs4; from scanner.engine.config import settings"
if ($LASTEXITCODE -eq 0) {
    Write-Ok 'Core imports fine (fastapi, sqlalchemy, httpx, jinja2, reportlab, bs4, scanner.config)'
}
else {
    Write-Warn 'Import smoke test failed. Diagnose with: .venv\Scripts\python.exe -c "from scanner.engine.config import settings"'
}

Write-Host ''
Write-Host '=====================================================================' -ForegroundColor Green
Write-Host ' Nexus Security Scanner installed successfully' -ForegroundColor Green
Write-Host '=====================================================================' -ForegroundColor Green
Write-Host ("  Repository : {0}" -f $RepoRoot)
Write-Host ("  Virtualenv : {0} (Python {1})" -f $VenvDir, $PythonVer)
Write-Host ("  Database   : {0}" -f 'sqlite:///storage/database/nexus.db')
Write-Host ("  Mode       : {0}" -f $(if ($Dev) { 'development (-Dev)' } else { 'standard' }))

if ($script:Skipped.Count -gt 0) {
    Write-Host ''
    Write-Host '  Skipped:'
    foreach ($item in $script:Skipped) { Write-Host ("    - " + $item) }
}
if ($script:Warnings.Count -gt 0) {
    Write-Host ''
    Write-Host '  Warnings:'
    foreach ($item in $script:Warnings) { Write-Host ("    - " + $item) }
}

Write-Host ''
Write-Host '  Next steps'
Write-Host '  ----------'
Write-Host '    1. Start the server:'
Write-Host '         powershell -ExecutionPolicy Bypass -File .\scripts\start_windows.ps1'
Write-Host '    2. Open the dashboard:  http://127.0.0.1:8000'
Write-Host '    3. Run a scan (target owner must have authorised it):'
Write-Host '         .venv\Scripts\python.exe cli.py scan --url https://your-target.example --wait'
Write-Host '    4. Run the tests:  .venv\Scripts\python.exe -m pytest -q'
Write-Host ''
Write-Host '  Activate manually with:  .\.venv\Scripts\Activate.ps1'
Write-Host '  If activation is blocked by policy:'
Write-Host '         Set-ExecutionPolicy -Scope CurrentUser RemoteSigned'
Write-Host ''

exit 0
