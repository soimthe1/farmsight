<#
.SYNOPSIS
    Applies database schema changes with Alembic, for the changes the app
    cannot make for itself.

.DESCRIPTION
    Two mechanisms share the job, and knowing which owns what saves a lot of
    confusion:

      init_db() at startup   creates missing TABLES (create_all) and adds
                             missing NULLABLE COLUMNS. That covers the common
                             case - a model gains an optional field - so an
                             air-gapped estate can take a new image without a
                             migration step, and so a database created before
                             that field stops 500ing on every query that
                             selects it.

      this script            everything create_all cannot do safely: NOT NULL
                             columns, type changes, renames, drops, new
                             indexes and constraints, and any change needing a
                             data backfill. Those can lose data or fail
                             half-way, so they are never applied automatically.

    ADOPTING AN EXISTING DATABASE. Every database this project has created so
    far was built by create_all, which leaves no alembic_version table. Running
    `alembic upgrade head` on one of those would try to run the baseline
    migration and fail on "table already exists" - the tables are already
    there. The right move is `alembic stamp head`: record that the database
    already matches the baseline, without running it. This script detects that
    situation and does it for you, once, saying so clearly. After that,
    ordinary upgrades work normally.

.USAGE
        .\scripts\migrate.ps1                  # bring the database up to head
        .\scripts\migrate.ps1 -Status          # what is applied, what is pending
        .\scripts\migrate.ps1 -New "add x"     # autogenerate a revision from the models
        .\scripts\migrate.ps1 -Revision abc123 # go to a specific revision
        .\scripts\migrate.ps1 -Prod            # APP_ENV=prod (config.prod.yaml) + .env.prod

    A generated revision is a DRAFT. Open it before running it - autogenerate
    is good at additions and unreliable about renames, which it will happily
    emit as a drop plus an add, throwing the column's data away.
#>

param(
    [switch]$Status,
    [string]$New,
    [string]$Revision,
    [switch]$Prod,
    [switch]$Force
)

Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force -ErrorAction SilentlyContinue
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$BackendDir = Join-Path $RepoRoot "backend"

Write-Host "=== FarmSight - database migrations ===" -ForegroundColor Cyan

# --------------------------------------------------------------------------- #
# alembic\env.py imports the application's own settings for the connection
# URL, so it needs exactly what the app needs: config\config.yaml (plus
# config.prod.yaml when APP_ENV=prod) and the secrets.
# --------------------------------------------------------------------------- #
if ($Prod) {
    $ConfigPath = Join-Path $RepoRoot "config\config.prod.yaml"
    $EnvFile    = Join-Path $RepoRoot ".env.prod"
    $env:APP_ENV = "prod"
    Write-Host "Target: PRODUCTION config" -ForegroundColor Yellow
} else {
    $ConfigPath = Join-Path $RepoRoot "config\config.yaml"
    $EnvFile    = Join-Path $RepoRoot ".env"
    $env:APP_ENV = "dev"
}

if (-not (Test-Path $ConfigPath)) {
    Write-Host "ERROR: $ConfigPath not found." -ForegroundColor Red
    exit 1
}

$PythonExe = "python"
foreach ($candidate in @((Join-Path $RepoRoot ".venv\Scripts\python.exe"),
                         (Join-Path $BackendDir ".venv\Scripts\python.exe"))) {
    if (Test-Path $candidate) { $PythonExe = $candidate; break }
}

if (Test-Path $EnvFile) {
    foreach ($line in Get-Content $EnvFile) {
        $t = $line.Trim()
        if (-not $t -or $t.StartsWith("#")) { continue }
        $i = $t.IndexOf("=")
        if ($i -lt 1) { continue }
        Set-Item -Path "Env:$($t.Substring(0, $i).Trim())" -Value $t.Substring($i + 1).Trim().Trim('"')
    }
    Write-Host "Secrets: $EnvFile"
} else {
    Write-Host "NOTE: $EnvFile not found - the database password will fall back to a default." -ForegroundColor Yellow
}

$env:PYTHONPATH = $BackendDir
Write-Host "Config:  $ConfigPath"

# --------------------------------------------------------------------------- #
# Ask the database what state it is in, using the app's own connection settings
# rather than re-parsing a DSN here.
# --------------------------------------------------------------------------- #
$probe = @'
import asyncio, sys
from sqlalchemy import inspect
from app.db.session import engine

async def main():
    try:
        async with engine.connect() as c:
            names = await c.run_sync(lambda s: inspect(s).get_table_names())
    except Exception as exc:
        print("ERROR=" + type(exc).__name__ + ": " + str(exc).splitlines()[0])
        return
    print("TABLES=%d" % len([n for n in names if n != "alembic_version"]))
    print("STAMPED=%d" % (1 if "alembic_version" in names else 0))
    await engine.dispose()

asyncio.run(main())
'@

Push-Location $BackendDir
try {
    $probeOut = & $PythonExe -c $probe 2>&1 | Out-String
    if ($probeOut -match "ERROR=(.+)") {
        Write-Host "ERROR: cannot reach the database - $($Matches[1])" -ForegroundColor Red
        Write-Host "       Check postgres.host/port in $ConfigPath and the password in $EnvFile." -ForegroundColor Yellow
        exit 1
    }
    $tableCount = if ($probeOut -match "TABLES=(\d+)") { [int]$Matches[1] } else { -1 }
    $isStamped  = if ($probeOut -match "STAMPED=(\d+)") { [int]$Matches[1] -eq 1 } else { $false }

    Write-Host "Database: $tableCount table(s), alembic version table: $(if ($isStamped) {'present'} else {'absent'})"
    Write-Host ""

    # ---------------------------------------------------------------- status
    if ($Status) {
        Write-Host "Current revision:" -ForegroundColor Green
        & $PythonExe -m alembic current -v
        Write-Host "`nAvailable heads:" -ForegroundColor Green
        & $PythonExe -m alembic heads -v
        if (-not $isStamped -and $tableCount -gt 0) {
            Write-Host "`nThis database was built by create_all and has never been stamped." -ForegroundColor Yellow
            Write-Host "Run .\scripts\migrate.ps1 once to adopt it (stamp, not upgrade)." -ForegroundColor Yellow
        }
        exit 0
    }

    # ------------------------------------------------------------ new revision
    if ($New) {
        if (-not $isStamped -and $tableCount -gt 0) {
            Write-Host "ERROR: adopt this database first (run .\scripts\migrate.ps1 with no arguments)." -ForegroundColor Red
            Write-Host "       Autogenerating against an unstamped database produces a revision that" -ForegroundColor Yellow
            Write-Host "       tries to create everything from scratch." -ForegroundColor Yellow
            exit 1
        }
        Write-Host "Generating a revision from the current models..." -ForegroundColor Green
        & $PythonExe -m alembic revision --autogenerate -m $New
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        Write-Host ""
        Write-Host "DRAFT WRITTEN - read it before applying." -ForegroundColor Yellow
        Write-Host "  backend\alembic\versions\  (newest file)" -ForegroundColor DarkGray
        Write-Host "  Autogenerate is reliable for additions and NOT for renames: it emits a" -ForegroundColor DarkGray
        Write-Host "  drop plus an add, which discards that column's data. Rewrite those by hand." -ForegroundColor DarkGray
        Write-Host "  Apply with: .\scripts\migrate.ps1" -ForegroundColor DarkGray
        exit 0
    }

    # ------------------------------------------------- adopt an existing DB
    if (-not $isStamped -and $tableCount -gt 0) {
        Write-Host "This database already has $tableCount tables but no Alembic history." -ForegroundColor Yellow
        Write-Host "That is expected: it was created by the app's own create_all() at startup." -ForegroundColor DarkGray
        Write-Host "Stamping it as the baseline - this records the version, it does NOT alter" -ForegroundColor DarkGray
        Write-Host "any table. Running an upgrade instead would fail on 'table already exists'." -ForegroundColor DarkGray
        Write-Host ""
        & $PythonExe -m alembic stamp head
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        Write-Host "`nAdopted. Future schema changes apply with this script normally." -ForegroundColor Green
        exit 0
    }

    # ------------------------------------------------------------- upgrade
    $target = if ($Revision) { $Revision } else { "head" }
    Write-Host "Upgrading to $target..." -ForegroundColor Green
    & $PythonExe -m alembic upgrade $target
    if ($LASTEXITCODE -ne 0) {
        Write-Host "`nERROR: migration failed (exit $LASTEXITCODE)." -ForegroundColor Red
        Write-Host "       Nothing partial was left behind - Alembic runs each revision in a" -ForegroundColor Yellow
        Write-Host "       transaction, so a failed one rolls back whole on PostgreSQL." -ForegroundColor Yellow
        exit $LASTEXITCODE
    }
    Write-Host "`nDatabase is up to date." -ForegroundColor Green
}
finally {
    Pop-Location
}
