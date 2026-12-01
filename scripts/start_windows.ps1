<#
.SYNOPSIS
    Nexus Security Scanner - start the API server (and dashboard) on Windows.

.DESCRIPTION
    Activates the project virtual environment, exports sane defaults and runs
    main.py. Optionally forwards a one-off CLI scan to cli.py.

.PARAMETER BindAddress
    Bind address (use -Host). Default: $env:NEXUS_HOST or 0.0.0.0

.PARAMETER Port
    Listen port. Default: $env:NEXUS_PORT or 8000

.PARAMETER Reload
    Start uvicorn with auto-reload (development only).

.PARAMETER Scan
    Run a one-off CLI scan against this URL instead of starting the server.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\start_windows.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\start_windows.ps1 -Port 8080 -Reload

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\start_windows.ps1 -Scan https://example.com
#>
[CmdletBinding()]
param(
    # NOTE: the bind address is captured as $BindAddress because "Host" is a
    # PowerShell automatic variable; it is still exposed on the command line as
    # -Host through the alias below.
    [Alias('Host')]
    [string]$BindAddress = '',
    [int]$Port = 0,
    [switch]$Reload,
    [string]$Scan = '',
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Passthrough
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$RepoRoot  = Split-Path -Parent $ScriptDir
$VenvDir   = if ($env:VENV_DIR) { $env:VENV_DIR } else { Join-Path $RepoRoot '.venv' }
$VenvPy    = Join-Path $VenvDir 'Scripts\python.exe'

function Write-Info { param([string]$Text) Write-Host ("  -> " + $Text) -ForegroundColor Gray }
function Write-Warn { param([string]$Text) Write-Host ("  warning: " + $Text) -ForegroundColor Yellow }
function Write-Fail { param([string]$Text) Write-Host ("  error: " + $Text) -ForegroundColor Red }

# --------------------------------------------------------------------------- #
# Load .env (KEY=VALUE lines) without overwriting already-set variables.
# --------------------------------------------------------------------------- #
$envFile = Join-Path $RepoRoot '.env'
if (Test-Path -LiteralPath $envFile) {
    foreach ($line in (Get-Content -LiteralPath $envFile)) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith('#')) { continue }
        $idx = $trimmed.IndexOf('=')
        if ($idx -lt 1) { continue }
        $key   = $trimmed.Substring(0, $idx).Trim()
        $value = $trimmed.Substring($idx + 1).Trim().Trim('"').Trim("'")
        if (-not (Test-Path ("Env:" + $key))) {
            Set-Item -Path ("Env:" + $key) -Value $value
        }
    }
    Write-Info 'Loaded .env'
}

# --------------------------------------------------------------------------- #
# Defaults
# --------------------------------------------------------------------------- #
if ($BindAddress -ne '') { $env:NEXUS_HOST = $BindAddress }
if ($Port -ne 0)  { $env:NEXUS_PORT = [string]$Port }

if (-not (Test-Path 'Env:NEXUS_HOST'))           { $env:NEXUS_HOST = '0.0.0.0' }
if (-not (Test-Path 'Env:NEXUS_PORT'))           { $env:NEXUS_PORT = '8000' }
if (-not (Test-Path 'Env:NEXUS_LOG_LEVEL'))      { $env:NEXUS_LOG_LEVEL = 'INFO' }
if (-not (Test-Path 'Env:NEXUS_SERVE_FRONTEND')) { $env:NEXUS_SERVE_FRONTEND = 'true' }
$env:PYTHONUNBUFFERED = '1'

# --------------------------------------------------------------------------- #
# Virtualenv check
# --------------------------------------------------------------------------- #
if (-not (Test-Path -LiteralPath $VenvPy)) {
    Write-Fail ("No virtual environment found at {0}" -f $VenvDir)
    Write-Host ''
    Write-Host '  Create it first:'
    Write-Host '      powershell -ExecutionPolicy Bypass -File .\scripts\install_windows.ps1'
    Write-Host ''
    exit 1
}

& $VenvPy -c "import fastapi, uvicorn" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Fail ("Python dependencies are missing from {0}" -f $VenvDir)
    Write-Host '  Fix: powershell -ExecutionPolicy Bypass -File .\scripts\install_windows.ps1'
    exit 1
}

Set-Location -LiteralPath $RepoRoot

# --------------------------------------------------------------------------- #
# One-off CLI scan
# --------------------------------------------------------------------------- #
if ($Scan -ne '') {
    $cli = Join-Path $RepoRoot 'cli.py'
    if (-not (Test-Path -LiteralPath $cli)) {
        Write-Fail ("cli.py not found at {0}" -f $cli)
        exit 1
    }
    Write-Info ("Running CLI scan against {0}" -f $Scan)
    $cliArgs = @($cli, 'scan', '--url', $Scan)
    if ($Passthrough) { $cliArgs += $Passthrough }
    & $VenvPy @cliArgs
    exit $LASTEXITCODE
}

# --------------------------------------------------------------------------- #
# Start the server
# --------------------------------------------------------------------------- #
$mainPy = Join-Path $RepoRoot 'main.py'
if (-not (Test-Path -LiteralPath $mainPy)) {
    Write-Fail ("main.py not found at {0}" -f $mainPy)
    exit 1
}

$dist = Join-Path $RepoRoot 'dashboard\frontend\dist'
if ($env:NEXUS_SERVE_FRONTEND -ne 'false' -and -not (Test-Path -LiteralPath $dist)) {
    Write-Warn 'dashboard\frontend\dist not found - the API serves JSON only.'
    Write-Warn 'Build it with: cd dashboard\frontend; npm install; npm run build'
}

$mainArgs = @($mainPy, '--host', $env:NEXUS_HOST, '--port', $env:NEXUS_PORT)
if ($Reload) { $mainArgs += '--reload' }
if ($Passthrough) { $mainArgs += $Passthrough }

Write-Host ''
Write-Host '  Nexus Security Scanner'
Write-Host '  ---------------------------------------------------------------'
Write-Host ("  host        : {0}" -f $env:NEXUS_HOST)
Write-Host ("  port        : {0}" -f $env:NEXUS_PORT)
Write-Host ("  dashboard   : http://127.0.0.1:{0}" -f $env:NEXUS_PORT)
Write-Host ("  API docs    : http://127.0.0.1:{0}/docs" -f $env:NEXUS_PORT)
Write-Host ("  log level   : {0}" -f $env:NEXUS_LOG_LEVEL)
Write-Host ("  database    : {0}" -f $(if (Test-Path 'Env:NEXUS_DATABASE_URL') { $env:NEXUS_DATABASE_URL } else { 'sqlite:///storage/database/nexus.db' }))
Write-Host ("  virtualenv  : {0}" -f $VenvDir)
if ($Reload) { Write-Host '  auto-reload : enabled' }
Write-Host '  ---------------------------------------------------------------'
Write-Host ''
Write-Host '  Press Ctrl+C to stop the server.'
Write-Host ''

try {
    & $VenvPy @mainArgs
    $code = $LASTEXITCODE
}
catch {
    Write-Fail ("Server terminated: {0}" -f $_.Exception.Message)
    $code = 1
}

# 130 == Ctrl+C is a normal shutdown, not a failure.
if ($code -eq 130) { exit 0 }
exit $code
