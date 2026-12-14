# ---------------------------------------------------------------------------
# Container entrypoint. Windows Server Core containers run their own minimal
# service-control-manager pass at "boot" (container start), and services set
# to Automatic startup - which Enable-PSRemoting set WinRM to, at build time -
# are generally started by that pass on their own. This script exists anyway
# as a defensive, idempotent second attempt, because "generally" is doing a
# lot of work in that sentence and this is the one thing that must be up
# before FarmSight's collector can reach the container at all.
#
# It then blocks in the foreground on W3SVC (IIS) via the same approach the
# base image itself uses (ServiceMonitor.exe), so the container's lifecycle
# tracks the web server the way you'd expect.
# ---------------------------------------------------------------------------
$ErrorActionPreference = 'Stop'

function Write-Log($msg) {
    Write-Host "[start.ps1] $(Get-Date -Format 'HH:mm:ss') $msg"
}

Write-Log 'Ensuring WinRM is running...'
try {
    Set-Service -Name WinRM -StartupType Automatic
    Start-Service -Name WinRM -ErrorAction Stop
    Write-Log 'WinRM service is running.'
} catch {
    Write-Log "WARNING: could not start WinRM service: $($_.Exception.Message)"
}

Write-Log 'Ensuring the WinRM firewall rule exists...'
if (-not (Get-NetFirewallRule -Name 'WinRM-HTTP-In' -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -Name 'WinRM-HTTP-In' -DisplayName 'WinRM HTTP (5985)' `
        -Enabled True -Direction Inbound -Protocol TCP -LocalPort 5985 -Action Allow | Out-Null
    Write-Log 'Firewall rule created.'
} else {
    Write-Log 'Firewall rule already present.'
}

Write-Log 'Ensuring IIS (W3SVC) is running...'
try {
    Start-Service -Name W3SVC -ErrorAction Stop
} catch {
    Write-Log "WARNING: could not start W3SVC: $($_.Exception.Message)"
}

Write-Log "WinRM user: $env:WINRM_USER (local account, in Administrators / Performance Monitor Users / Performance Log Users)"
Write-Log 'Startup checks complete. Handing off to ServiceMonitor to track W3SVC...'

# Same mechanism the official IIS image uses to keep the container alive and
# tied to the web server's actual health, rather than a bare Wait-Event loop.
& C:\ServiceMonitor.exe w3svc
