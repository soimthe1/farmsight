<#
.SYNOPSIS
  Run this ON THE WINDOWS DOCKER HOST (not inside a container) to generate
  synthetic traffic against a farmsight-lab-node container and deliberately
  trigger each FarmSight detection rule, one at a time, on demand.

.DESCRIPTION
  Everything here targets a single container via `docker exec`, so the
  effect (and the incident it should produce) is easy to attribute to one
  node. Run `docker compose -f docker-compose.iis-lab.yml up -d` first.

.EXAMPLE
  .\load-and-faults.ps1 -Node farmsight-lab-node-1 -Action load -DurationSeconds 120
  .\load-and-faults.ps1 -Node farmsight-lab-node-1 -Action stop-pool
  .\load-and-faults.ps1 -Node farmsight-lab-node-1 -Action restore-pool
  .\load-and-faults.ps1 -Node farmsight-lab-node-1 -Action disk-pressure
  .\load-and-faults.ps1 -Node farmsight-lab-node-1 -Action clear-disk-pressure
  .\load-and-faults.ps1 -Node farmsight-lab-node-1 -Action cpu-burn -DurationSeconds 180
  .\load-and-faults.ps1 -Node farmsight-lab-node-1 -Action expiring-cert
  .\load-and-faults.ps1 -Node farmsight-lab-node-1 -Action aggressive-recycle
  .\load-and-faults.ps1 -Node farmsight-lab-node-1 -Action web-garden
  .\load-and-faults.ps1 -Node farmsight-lab-node-1 -Action rapid-fail-disable
  .\load-and-faults.ps1 -Node farmsight-lab-node-1 -Action crash-pool
  .\load-and-faults.ps1 -Node farmsight-lab-node-1 -Action reset-pool-config
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('farmsight-lab-node-1', 'farmsight-lab-node-2', 'farmsight-lab-node-3')]
    [string]$Node,

    [Parameter(Mandatory = $true)]
    [ValidateSet(
        'load', 'stop-pool', 'restore-pool', 'disk-pressure', 'clear-disk-pressure',
        'cpu-burn', 'expiring-cert', 'aggressive-recycle', 'web-garden',
        'rapid-fail-disable', 'crash-pool', 'reset-pool-config'
    )]
    [string]$Action,

    [int]$DurationSeconds = 120,
    [int]$Rps = 5
)

$ErrorActionPreference = 'Stop'

# Maps a node's container name to its published host HTTP port (see
# docker-compose.iis-lab.yml). Only used by -Action load.
$httpPort = @{
    'farmsight-lab-node-1' = 18080
    'farmsight-lab-node-2' = 28080
    'farmsight-lab-node-3' = 38080
}[$Node]

function Exec($cmd) {
    docker exec $Node powershell -NoProfile -Command $cmd
}

switch ($Action) {

    'load' {
        Write-Host "Generating ~$Rps req/s against http://localhost:$httpPort/ for $DurationSeconds s..."
        $url = "http://localhost:$httpPort/"
        $end = (Get-Date).AddSeconds($DurationSeconds)
        $sleepMs = [math]::Max(1, [int](1000 / $Rps))
        $ok = 0; $fail = 0
        while ((Get-Date) -lt $end) {
            try { Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 5 | Out-Null; $ok++ }
            catch { $fail++ }
            Start-Sleep -Milliseconds $sleepMs
        }
        Write-Host "Done. ok=$ok fail=$fail"
    }

    'stop-pool' {
        Write-Host "Stopping DefaultAppPool on $Node (expect r_stopped_pools -> incident, notification, Grafana annotation)..."
        Exec "Import-Module WebAdministration; Stop-WebAppPool -Name 'DefaultAppPool'"
    }

    'restore-pool' {
        Write-Host "Starting DefaultAppPool on $Node..."
        Exec "Import-Module WebAdministration; Start-WebAppPool -Name 'DefaultAppPool'"
    }

    'disk-pressure' {
        Write-Host "Computing free space on $Node's C: drive and filling it below the 15% threshold (r_disk_space)..."
        $info = Exec "Import-Module Storage -ErrorAction SilentlyContinue; `$d = Get-PSDrive C; [pscustomobject]@{Free=`$d.Free; Used=`$d.Used} | ConvertTo-Json"
        $parsed = $info | ConvertFrom-Json
        $total = [int64]$parsed.Free + [int64]$parsed.Used
        $targetFree = [int64]($total * 0.10)          # aim for ~10% free, safely under the 15% warn threshold
        $fillBytes = [int64]$parsed.Free - $targetFree
        if ($fillBytes -le 0) {
            Write-Host "Drive is already below 10% free - nothing to do."
        } else {
            $fillMB = [int]($fillBytes / 1MB)
            Write-Host "Creating a ${fillMB}MB filler file (drive has $([int]($parsed.Free/1MB))MB free of $([int]($total/1MB))MB total)..."
            Exec "New-Item -Path 'C:\labjunk' -ItemType Directory -Force | Out-Null; fsutil file createnew C:\labjunk\filler.bin $fillBytes"
        }
    }

    'clear-disk-pressure' {
        Write-Host "Removing the filler file on $Node..."
        Exec "Remove-Item -Path 'C:\labjunk\filler.bin' -Force -ErrorAction SilentlyContinue"
    }

    'cpu-burn' {
        Write-Host "Burning CPU inside $Node for $DurationSeconds s (expect r_cpu, and possibly the OLS forecaster if sustained)..."
        $script = "1..([Environment]::ProcessorCount) | ForEach-Object { Start-Job { `$e=(Get-Date).AddSeconds($DurationSeconds); while((Get-Date) -lt `$e){ 1 } } } | Out-Null; Start-Sleep -Seconds $DurationSeconds; Get-Job | Stop-Job; Get-Job | Remove-Job"
        Exec $script
    }

    'expiring-cert' {
        Write-Host "Installing a certificate on $Node that expires in 5 days (expect r_cert_expiry; default warn threshold is 30 days)..."
        Exec "New-SelfSignedCertificate -DnsName '$Node.lab' -CertStoreLocation Cert:\LocalMachine\My -NotAfter (Get-Date).AddDays(5) | Out-Null"
    }

    'aggressive-recycle' {
        Write-Host "Setting DefaultAppPool to recycle every 30 minutes on $Node (expect config.aggressive_recycle)..."
        Exec "Import-Module WebAdministration; Set-ItemProperty 'IIS:\AppPools\DefaultAppPool' -Name recycling.periodicRestart.time -Value '00:30:00'"
    }

    'web-garden' {
        Write-Host "Setting DefaultAppPool to run as a 2-process web garden on $Node (expect config.web_garden)..."
        Exec "Import-Module WebAdministration; Set-ItemProperty 'IIS:\AppPools\DefaultAppPool' -Name processModel.maxProcesses -Value 2"
    }

    'rapid-fail-disable' {
        Write-Host "Disabling rapid-fail protection on DefaultAppPool on $Node (expect config.rapid_fail_disabled)..."
        Exec "Import-Module WebAdministration; Set-ItemProperty 'IIS:\AppPools\DefaultAppPool' -Name failure.rapidFailProtection -Value `$false"
    }

    'crash-pool' {
        Write-Host "Forcibly killing the DefaultAppPool worker process on $Node (expect WAS event 5009 -> r_pool_crashes)..."
        Exec "Get-Process w3wp -ErrorAction SilentlyContinue | Stop-Process -Force"
        Write-Host "Run this a few times within a couple of minutes to also trip rapid-fail protection (event 5002)."
    }

    'reset-pool-config' {
        Write-Host "Reverting DefaultAppPool to defaults on $Node..."
        # IIS's default periodic-restart interval is 29 hours, expressed as "1.05:00:00"
        # (1 day + 5 hours) in .NET TimeSpan's [d.]hh:mm:ss format.
        Exec "Import-Module WebAdministration; Set-ItemProperty 'IIS:\AppPools\DefaultAppPool' -Name recycling.periodicRestart.time -Value '1.05:00:00'; Set-ItemProperty 'IIS:\AppPools\DefaultAppPool' -Name processModel.maxProcesses -Value 1; Set-ItemProperty 'IIS:\AppPools\DefaultAppPool' -Name failure.rapidFailProtection -Value `$true"
    }
}
