# FarmSight developer commands. Run from anywhere: .\scripts\dev.ps1 <command>
#
#   setup    create backend\.venv (Python 3.11), install backend + frontend packages, create .env from .env.example
#   start    free the dev ports, start API (uvicorn :8000) + collector + UI (Vite :5173) in this window,
#            wait until healthy, open the browser. Ctrl+C stops everything.
#            options: -NoCollector  -ApiPort 8001  -WebPort 5174  -NoKill  -SeparateWindows  -SkipBrowser
#   stop     stop the dev servers started by start
#   status   show what is listening on the dev ports
#   logs     follow logs\api.log and logs\collector.log
#   test     backend compile + import check, frontend type check and production build
#   build    build both production images and save them to dist\farmsight-<timestamp>.tar
#   firewall (run as administrator) allow other machines to reach the UI on -WebPort; run again after
#            changing the port - it replaces the rule, it never adds a second one. -Remove deletes it.
#
# Settings: config\config.yaml (all non-secret settings), secrets in .env (read by the app itself).
# Database schema changes beyond what the app applies at startup: .\scripts\migrate.ps1

param(
    [Parameter(Position = 0)]
    [ValidateSet("setup", "start", "stop", "status", "logs", "test", "build", "firewall", "help")]
    [string]$Command = "help",
    [int]$ApiPort = 8000,
    [int]$WebPort = 5173,
    [switch]$NoCollector,
    [switch]$SeparateWindows,
    [switch]$SkipBrowser,
    # Leave an occupied port alone and stop instead of freeing it.
    [switch]$NoKill,
    # firewall: delete the rule instead of creating it.
    [switch]$Remove
)

# Process scope only - nothing on the machine is changed, no elevation needed.
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force -ErrorAction SilentlyContinue

# Continue, not Stop: Windows PowerShell 5.1 turns any stderr line from a native
# tool (npm/pip/docker warnings) into a terminating error under Stop. Every
# native call below checks $LASTEXITCODE instead.
$ErrorActionPreference = "Continue"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$Backend = Join-Path $RepoRoot "backend"
$Frontend = Join-Path $RepoRoot "frontend"
$PidFile = Join-Path $RepoRoot ".dev-pids"
$Images = @("farmsight/api:1.0.0", "farmsight/web:1.0.0")

function Say($text, $color = "Cyan") { Write-Host $text -ForegroundColor $color }

# The venv may sit under backend\ (created by setup) or at the repo root.
$PythonExe = $null
foreach ($candidate in @((Join-Path $Backend ".venv\Scripts\python.exe"),
                         (Join-Path $RepoRoot ".venv\Scripts\python.exe"))) {
    if (Test-Path $candidate) { $PythonExe = $candidate; break }
}

function Assert-Setup {
    if (-not $PythonExe) { throw "backend\.venv missing - run: .\scripts\dev.ps1 setup" }
    if (-not (Test-Path (Join-Path $Frontend "node_modules"))) { throw "frontend\node_modules missing - run: .\scripts\dev.ps1 setup" }
    if (-not (Test-Path (Join-Path $RepoRoot "config\config.yaml"))) { throw "config\config.yaml missing." }
    if (-not (Test-Path (Join-Path $RepoRoot ".env"))) {
        Say "NOTE: no .env - the app falls back to placeholder secrets. Run: .\scripts\dev.ps1 setup" Yellow
    }
}

# --------------------------------------------------------------------------- #
# Ports
#
# The most common dev-run failure is something still holding these ports -
# almost always the previous run, closed by shutting the terminal instead of
# Ctrl+C. Docker is handled rather than killed: a published container port is
# held by the Docker proxy, so killing it achieves nothing (the container
# re-binds); the container publishing that one port is stopped instead.
# Only the API and web ports are ever touched.
# --------------------------------------------------------------------------- #
$DockerProcessNames = @(
    "com.docker.backend", "com.docker.proxy", "com.docker.service",
    "Docker Desktop", "dockerd", "vpnkit", "wslrelay", "wslhost"
)

function Get-PortOwner {
    param([int]$Port)
    $owners = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
              Select-Object -ExpandProperty OwningProcess -Unique
    $out = @()
    foreach ($ownerPid in $owners) {
        if (-not $ownerPid -or $ownerPid -eq 0) { continue }
        $proc = Get-CimInstance Win32_Process -Filter "ProcessId = $ownerPid" -ErrorAction SilentlyContinue
        $name = if ($proc) { [IO.Path]::GetFileNameWithoutExtension($proc.Name) } else { "pid $ownerPid" }
        $out += [pscustomobject]@{ Pid = [int]$ownerPid; Name = $name; IsDocker = ($DockerProcessNames -contains $name) }
    }
    return $out
}

function Stop-ProcessTree([int]$ProcessId) {
    # taskkill /T cannot reach the children of a parent that has already exited:
    # the uvicorn --reload server process outlives its reloader and keeps the
    # port, so its orphaned children are found by parent PID as well.
    & taskkill.exe /PID $ProcessId /T /F 2>&1 | Out-Null
    $ok = ($LASTEXITCODE -eq 0)
    foreach ($child in @(Get-CimInstance Win32_Process -Filter "ParentProcessId = $ProcessId" -ErrorAction SilentlyContinue)) {
        & taskkill.exe /PID $child.ProcessId /T /F 2>&1 | Out-Null
        $ok = $true
    }
    return $ok
}

function Wait-PortFree {
    param([int]$Port, [int]$TimeoutSeconds = 10)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if (-not (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)) { return $true }
        Start-Sleep -Milliseconds 400
    }
    return $false
}

function Clear-Port {
    param([int]$Port, [string]$What, [string]$ComposeService)
    $owners = Get-PortOwner -Port $Port
    if (-not $owners) { return $true }

    if ($NoKill) {
        Say "ERROR: port $Port ($What) is already in use by $($owners[0].Name) (PID $($owners[0].Pid)). Started with -NoKill, so nothing was stopped." Red
        return $false
    }

    if ($owners | Where-Object { $_.IsDocker }) {
        Say "  port $Port ($What) is held by Docker - stopping the '$ComposeService' container" Yellow
        & docker compose -f (Join-Path $RepoRoot "docker-compose.yaml") stop $ComposeService 2>&1 | Out-Null
        if (Wait-PortFree -Port $Port) { return $true }
        Say "ERROR: port $Port ($What) is still held by Docker. Try: docker compose stop $ComposeService" Red
        return $false
    }

    foreach ($owner in $owners) {
        Say "  freeing port $Port ($What): stopping $($owner.Name) (PID $($owner.Pid))" Yellow
        # /T because these spawn children (uvicorn --reload, npm -> node).
        if (-not (Stop-ProcessTree $owner.Pid)) { Say "       could not stop PID $($owner.Pid) - it may be running as another user." Red }
    }
    if (Wait-PortFree -Port $Port) { return $true }
    Say "ERROR: port $Port ($What) is still in use. Pick another: .\scripts\dev.ps1 start -ApiPort 8001" Red
    return $false
}

function Stop-DevServers {
    if (Test-Path $PidFile) {
        foreach ($id in Get-Content $PidFile) { Stop-ProcessTree $id | Out-Null }
        Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
    }
}

function Test-Http($url) {
    try { Invoke-WebRequest $url -UseBasicParsing -TimeoutSec 2 | Out-Null; return $true } catch { return $false }
}

# --------------------------------------------------------------------------- #
# start
# --------------------------------------------------------------------------- #
function Start-Dev {
    Assert-Setup
    Say "=== FarmSight - dev servers ==="
    Stop-DevServers
    $portsOk = $true
    foreach ($p in @(@{Port = $ApiPort; What = "API"; Service = "api" }, @{Port = $WebPort; What = "web"; Service = "web" })) {
        if (-not (Clear-Port -Port $p.Port -What $p.What -ComposeService $p.Service)) { $portsOk = $false }
    }
    if (-not $portsOk) { exit 1 }

    # vite.config.ts reads FARMSIGHT_API_PORT for its /api proxy, so -ApiPort moves both together.
    $env:FARMSIGHT_API_PORT = "$ApiPort"
    $env:PYTHONPATH = $Backend
    $env:PYTHONUNBUFFERED = "1"   # otherwise redirected stdout is block-buffered

    $services = @(@{ Name = "api"; Colour = "Cyan"; Dir = $RepoRoot; File = $PythonExe
                     Args = @("-m", "uvicorn", "app.main:app", "--reload", "--port", "$ApiPort") })
    if (-not $NoCollector) {
        $services += @{ Name = "collector"; Colour = "Magenta"; Dir = $RepoRoot; File = $PythonExe; Args = @("-m", "app.worker") }
    }
    # npm is npm.cmd, a batch file: CreateProcess cannot start it directly, so it runs through cmd.
    $services += @{ Name = "web"; Colour = "Green"; Dir = $Frontend; File = $env:ComSpec
                    Args = @("/c", "npm", "run", "dev", "--", "--port", "$WebPort", "--strictPort", "--host", "0.0.0.0") }

    $apiUrl = "http://localhost:$ApiPort/healthz"
    $webUrl = "http://localhost:$WebPort"

    if ($SeparateWindows) {
        $ids = @()
        foreach ($svc in $services) {
            $cmd = "`$env:PYTHONPATH='$Backend'; `$env:PYTHONUNBUFFERED='1'; `$env:FARMSIGHT_API_PORT='$ApiPort'; " +
                   "`$host.UI.RawUI.WindowTitle='FarmSight - $($svc.Name)'; Set-Location '$($svc.Dir)'; " +
                   "& '$($svc.File)' $($svc.Args -join ' ')"
            $ids += (Start-Process powershell -ArgumentList @("-NoExit", "-Command", $cmd) -PassThru).Id
            Say "Launched $($svc.Name) in its own window." $svc.Colour
        }
        Set-Content $PidFile $ids
        $deadline = (Get-Date).AddSeconds(90)
        while ((Get-Date) -lt $deadline -and -not ((Test-Http $apiUrl) -and (Test-Http $webUrl))) { Start-Sleep -Seconds 1 }
        Say "Ready: $webUrl  (API http://localhost:$ApiPort/api/docs). Stop with: .\scripts\dev.ps1 stop" Green
        if (-not $SkipBrowser) { Start-Process $webUrl }
        return
    }

    # Default: all services multiplexed into this terminal, each line tagged
    # [name]. stderr is printed in the service colour, not as an error: uvicorn
    # and vite write ordinary startup logs to stderr.
    $queue = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
    $procs = @(); $subs = @()
    $pump = {
        if ($null -ne $EventArgs.Data) {
            $Event.MessageData.Queue.Enqueue([pscustomobject]@{
                Name = $Event.MessageData.Name; Colour = $Event.MessageData.Colour; Line = $EventArgs.Data })
        }
    }
    function Write-Queue {
        $item = $null
        while ($queue.TryDequeue([ref]$item)) {
            Write-Host ("[{0}] " -f $item.Name) -ForegroundColor $item.Colour -NoNewline
            Write-Host $item.Line
        }
    }

    try {
        foreach ($svc in $services) {
            $psi = [System.Diagnostics.ProcessStartInfo]::new()
            $psi.FileName = $svc.File
            # Windows PowerShell 5.1 (.NET Framework) has no ArgumentList, only Arguments.
            $psi.Arguments = ($svc.Args | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '
            $psi.WorkingDirectory = $svc.Dir
            $psi.UseShellExecute = $false
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $psi.CreateNoWindow = $true
            $proc = [System.Diagnostics.Process]::new()
            $proc.StartInfo = $psi
            try { $null = $proc.Start() }
            catch { Say "ERROR: could not start '$($svc.Name)': $($_.Exception.Message)" Red; throw }
            $meta = [pscustomobject]@{ Queue = $queue; Name = $svc.Name; Colour = $svc.Colour }
            $subs += Register-ObjectEvent -InputObject $proc -EventName OutputDataReceived -Action $pump -MessageData $meta
            $subs += Register-ObjectEvent -InputObject $proc -EventName ErrorDataReceived -Action $pump -MessageData $meta
            $proc.BeginOutputReadLine(); $proc.BeginErrorReadLine()
            $procs += $proc
            Say ("  started {0,-9} pid {1}" -f $svc.Name, $proc.Id) $svc.Colour
        }
        Set-Content $PidFile ($procs | ForEach-Object { $_.Id })

        $ready = $false
        $deadline = (Get-Date).AddSeconds(90)
        $nextProbe = Get-Date
        while ($true) {
            Write-Queue
            if (-not $ready -and (Get-Date) -ge $nextProbe) {
                $nextProbe = (Get-Date).AddSeconds(2)
                if ((Test-Http $apiUrl) -and (Test-Http $webUrl)) {
                    $ready = $true
                    Say "`nReady: $webUrl  (API http://localhost:$ApiPort/api/docs). Ctrl+C stops everything.`n" Green
                    if (-not $SkipBrowser) { Start-Process $webUrl }
                } elseif ((Get-Date) -gt $deadline) {
                    $ready = $true
                    Say "`nAPI or UI did not answer within 90s - see the output above.`n" Yellow
                }
            }
            # A service dying on its own (usually a config or import error) stops the rest.
            $dead = $procs | Where-Object { $_.HasExited } | Select-Object -First 1
            if ($dead) { Write-Queue; Say ("`n[!] pid {0} exited with code {1} - stopping the rest." -f $dead.Id, $dead.ExitCode) Red; break }
            Start-Sleep -Milliseconds 120
        }
    }
    finally {
        Say "`nStopping..." Yellow
        foreach ($p in $procs) { if (-not $p.HasExited) { & taskkill.exe /PID $p.Id /T /F 2>&1 | Out-Null } }
        foreach ($s in $subs) { Unregister-Event -SubscriptionId $s.Id -ErrorAction SilentlyContinue }
        Write-Queue
        Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
        Say "All stopped." Yellow
    }
}

# --------------------------------------------------------------------------- #
# commands
# --------------------------------------------------------------------------- #
switch ($Command) {
    "setup" {
        $venvPy = Join-Path $Backend ".venv\Scripts\python.exe"
        if (-not (Test-Path $venvPy)) {
            Say "Creating backend\.venv (Python 3.11)..."
            & py -3.11 -m venv (Join-Path $Backend ".venv")
            if ($LASTEXITCODE) { throw "Could not create the venv - is Python 3.11 installed (py -3.11)?" }
        }
        Say "Installing backend packages..."
        & $venvPy -m pip install --disable-pip-version-check -q -r (Join-Path $Backend "requirements.txt")
        if ($LASTEXITCODE) { throw "pip install failed." }
        Say "Installing frontend packages..."
        Push-Location $Frontend; try { & npm ci } finally { Pop-Location }
        if ($LASTEXITCODE) { throw "npm ci failed." }
        $envFile = Join-Path $RepoRoot ".env"
        if (-not (Test-Path $envFile)) {
            Copy-Item (Join-Path $RepoRoot ".env.example") $envFile
            Say "Created .env from .env.example - fill in the secrets. Settings are in config\config.yaml." Yellow
        }
        # The pre-push hook re-runs scripts/release_check.py before anything leaves this machine.
        if (Test-Path (Join-Path $RepoRoot ".git")) { & git -C $RepoRoot config core.hooksPath .githooks }
        Say "Setup complete. Next: .\scripts\dev.ps1 start" Green
    }

    "start" { Start-Dev }

    "stop" {
        Stop-DevServers
        foreach ($port in @($ApiPort, $WebPort)) {
            Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue |
                Where-Object { $DockerProcessNames -notcontains (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName } |
                ForEach-Object { Stop-ProcessTree $_.OwningProcess | Out-Null }
        }
        Say "Dev servers stopped." Green
    }

    "status" {
        foreach ($entry in @(@{ Name = "api"; Port = $ApiPort }, @{ Name = "web"; Port = $WebPort })) {
            $owner = Get-PortOwner -Port $entry.Port | Select-Object -First 1
            if ($owner) { Say ("{0,-4} port {1}: running ({2}, PID {3})" -f $entry.Name, $entry.Port, $owner.Name, $owner.Pid) Green }
            else { Say ("{0,-4} port {1}: not running" -f $entry.Name, $entry.Port) Yellow }
        }
        $collector = Get-CimInstance Win32_Process -Filter "Name = 'python.exe'" -ErrorAction SilentlyContinue |
                     Where-Object { $_.CommandLine -match "app\.worker" } | Select-Object -First 1
        if ($collector) { Say ("collector: running (PID {0})" -f $collector.ProcessId) Green } else { Say "collector: not running" Yellow }
    }

    "logs" {
        # Follows both service log files (written by the app under logs\).
        $files = @("api.log", "collector.log") | ForEach-Object { Join-Path $RepoRoot "logs\$_" }
        $pos = @{}
        foreach ($f in $files) {
            if (Test-Path $f) { Get-Content $f -Tail 20 | ForEach-Object { Write-Host "[$(Split-Path $f -Leaf)] $_" } ; $pos[$f] = (Get-Item $f).Length }
            else { $pos[$f] = 0 }
        }
        Say "Following $($files -join ', ') - Ctrl+C to stop." DarkGray
        while ($true) {
            foreach ($f in $files) {
                if (-not (Test-Path $f)) { continue }
                $len = (Get-Item $f).Length
                if ($len -lt $pos[$f]) { $pos[$f] = 0 }   # rotated
                if ($len -gt $pos[$f]) {
                    $fs = [IO.File]::Open($f, 'Open', 'Read', 'ReadWrite')
                    try { $null = $fs.Seek($pos[$f], 'Begin'); $text = (New-Object IO.StreamReader($fs)).ReadToEnd() } finally { $fs.Close() }
                    $text.TrimEnd("`r", "`n") -split "`r?`n" | ForEach-Object { Write-Host "[$(Split-Path $f -Leaf)] $_" }
                    $pos[$f] = $len
                }
            }
            Start-Sleep -Milliseconds 500
        }
    }

    "test" {
        # No automated suite: the integration lab is docker\iis-lab (Windows containers).
        Assert-Setup
        Say "Backend: compile check..."
        & $PythonExe -m compileall -q (Join-Path $Backend "app")
        if ($LASTEXITCODE) { throw "Backend compile check failed." }
        Say "Backend: import check (api + collector)..."
        Push-Location $Backend
        try { & $PythonExe -c "import app.main, app.worker; print('backend import OK')" } finally { Pop-Location }
        if ($LASTEXITCODE) { throw "Backend import failed." }
        Say "Frontend: type check and production build..."
        Push-Location $Frontend; try { & npm run build } finally { Pop-Location }
        if ($LASTEXITCODE) { throw "Frontend build failed." }
        Say "All checks passed." Green
    }

    "build" {
        # Each build context has its own .dockerignore keeping .venv,
        # node_modules, *.tar and every .env* out of the image.
        Say "Building $($Images[0]) ..."
        & docker build -t $Images[0] $Backend
        if ($LASTEXITCODE) { throw "docker build (api) failed." }
        Say "Building $($Images[1]) ..."
        & docker build -t $Images[1] $Frontend
        if ($LASTEXITCODE) { throw "docker build (web) failed." }
        $dist = Join-Path $RepoRoot "dist"
        New-Item -ItemType Directory -Force $dist | Out-Null
        $tar = Join-Path $dist ("farmsight-{0}.tar" -f (Get-Date -Format "yyyyMMdd-HHmm"))
        Say "Saving images to $tar ..."
        & docker save -o $tar $Images[0] $Images[1]
        if ($LASTEXITCODE) { throw "docker save failed." }
        Say ("Done: {0} ({1:N0} MB)" -f $tar, ((Get-Item $tar).Length / 1MB)) Green
        Say "Copy to the target: the .tar, docker-compose.prod.yaml, .env.prod.example, config\, FIRST_DEPLOYMENT.md" Green
    }

    "firewall" {
        # One named rule, re-pointed at whatever port is in use, so changing the
        # port never leaves a stale hole behind. Domain and private networks only,
        # never public; RemoteAddress stays open because the clients that need the
        # console are rarely on the server's own subnet.
        $rule = "FarmSight web console"
        $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $admin) { Say "Run this from a PowerShell window opened with 'Run as administrator'." Red; exit 1 }
        Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        if ($Remove) { Say "Removed firewall rule '$rule'." Green; break }
        New-NetFirewallRule -DisplayName $rule -Direction Inbound -Protocol TCP -LocalPort $WebPort `
            -Action Allow -Profile Domain, Private | Out-Null
        Say "Firewall: inbound TCP $WebPort allowed (domain and private networks) as '$rule'." Green
    }

    default { Get-Content $PSCommandPath -TotalCount 17 | ForEach-Object { $_ -replace "^# ?", "" } }
}
