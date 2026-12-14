<#
    FarmSight - agentless node collection.

    Design note: this whole file is shipped as ONE WinRM round-trip per node per
    cycle and returns a single JSON document. Polling counter-by-counter over
    WinRM is what makes remote monitoring slow and fragile; batching is what
    makes "just point it at the host" viable.

    Requires: PowerShell 5.1+, WebAdministration module (IIS role), and a
    service account in the Performance Monitor Users + local Administrators
    (or an equivalent delegated) group.

    Parameters are injected by the Python collector.
#>
param(
    [int]    $LiveRequestThresholdMs = 1000,
    [switch] $IncludeInventory,
    [switch] $IncludeConfig,
    [switch] $IncludeEventLog,
    [int]    $EventLogLookbackMinutes = 10,
    # W3C access-log analytics. Off by default because it is the one block
    # that reads files rather than counters; the orchestrator turns it on for
    # the same slow tick that collects inventory.
    [switch] $IncludeLogs,
    [int]    $LogLookbackMinutes = 15,
    [int]    $LogSampleLines = 20000,
    [int]    $TopUrlCount = 15,

    # ---- self-limiting behaviour ------------------------------------------ #
    # A collection that runs until it finishes is only safe on a node small
    # enough to finish. On a production box with 111 application pools the
    # wildcard counter paths expand to well over a thousand instances and one
    # cycle took ten minutes - against a twenty-second tick. The caller cannot
    # fix that from outside: killing the request wastes the whole cycle and
    # returns nothing at all.
    #
    # So the script bounds itself. It returns whatever it has collected when
    # the deadline arrives, names the stages it skipped, and is always a
    # useful answer rather than an all-or-nothing one. Partial data every
    # cycle beats complete data never.
    [int]    $MaxSeconds = 0,            # 0 = no limit (the old behaviour)
    # RSCA asks IIS for the in-flight requests of one worker process at a
    # time. With a hundred worker processes that is a hundred CIM queries in
    # series, and the answer for the hundredth is stale by the time it
    # arrives. Sampling the busiest is worth more than enumerating all.
    [int]    $MaxWorkerProcesses = 40,
    # Counter paths are fetched in batches so that one slow or broken
    # performance-counter provider costs its batch instead of the cycle.
    [int]    $CounterBatchSize = 12,

    # ---- adding a node is a different question from monitoring one -------- #
    # "Can this monitor reach the node, authenticate, and see its IIS?" is
    # answered by the system facts and the site/pool list. It is NOT answered
    # by twelve hundred performance counters, and on a large node those
    # counters cost minutes - so a connection test that collects them spends
    # its whole budget before it ever reaches the inventory and reports a
    # healthy node as "connected, 0 sites, 0 pools". Skipping the expensive
    # sampling makes the test fast, and fast is what makes it reliable.
    [switch] $SkipCounters,
    [switch] $SkipLiveRequests,
    # Read sites and pools with appcmd instead of the IIS: drive.
    #
    # They return the same facts by very different means. The WebAdministration
    # provider is a path per object and a round trip to the configuration store
    # per PROPERTY: on a node with 111 pools, reading fifteen properties each is
    # over sixteen hundred reads, and it is minutes. appcmd dumps the whole lot
    # as XML in one process launch. The provider is richer, so the scheduled
    # cycle keeps using it - but "can I see this node's IIS?" does not need
    # rich, it needs an answer before the operator gives up.
    [switch] $PreferAppcmd,
    # Per application: enumerate its bin folder, read assembly versions, parse
    # its web.config. Worth doing on a cycle, far too expensive for a test.
    [switch] $SkipApplications
)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'

$result = [ordered]@{
    schema_version = 1
    collected_at   = (Get-Date).ToUniversalTime().ToString('o')
    hostname       = $env:COMPUTERNAME
    errors         = @()
    counters       = @{}
    worker         = @()
    sites          = @()
    pools          = @()
    requests       = @()
    events         = @()
    config         = $null
    system         = @{}
    certificates   = @()
    applications   = @()
    dependencies   = @()
    logs           = @()
    # Stages that ran out of time, and what was cut short. Present in every
    # payload so that partial data can never be mistaken for complete data -
    # a monitor that quietly reports less than it should is worse than one
    # that fails loudly.
    skipped        = @()
    truncated      = [ordered]@{}
    # Milliseconds spent in each stage, travelling back with the data.
    #
    # A full inventory that takes ten minutes on one node and two seconds on
    # another is not diagnosable from the outside, and bisecting a 65 KB
    # script by hand across an air gap is not a plan. Measuring costs nothing
    # and turns "collection is slow in production" into a named stage.
    timings        = [ordered]@{}
}

$stageWatch = [System.Diagnostics.Stopwatch]::StartNew()
$stageLast  = 0
$deadline   = if ($MaxSeconds -gt 0) { (Get-Date).AddSeconds($MaxSeconds) } else { $null }

function Test-OutOfTime {
    <#  True once the collection has spent its budget.

        Called at every stage boundary and inside the two loops that scale
        with the size of the node. Returning $true does not abort anything -
        each caller decides how to stop cleanly and record what it managed,
        which is what keeps a truncated collection useful.
    #>
    param([string]$Stage)
    if ($null -eq $script:deadline) { return $false }
    if ((Get-Date) -lt $script:deadline) { return $false }
    if ($Stage -and $script:result.skipped -notcontains $Stage) {
        $script:result.skipped += $Stage
    }
    return $true
}

function Get-SecondsLeft {
    if ($null -eq $script:deadline) { return [int]::MaxValue }
    return [int][math]::Max(0, ($script:deadline - (Get-Date)).TotalSeconds)
}

function Mark-Stage {
    <#  Record the cost of the stage that just finished.

        Never throws. A timing is a nicety; the collection is not. An
        instrumentation bug must not be able to cost a node its inventory,
        which is what an unguarded helper called from eleven places would
        eventually do.
    #>
    param([string]$Name)
    try {
        $now = $script:stageWatch.ElapsedMilliseconds
        $script:result.timings[$Name] = [int]($now - $script:stageLast)
        $script:stageLast = $now
    } catch { }
}

function ConvertTo-CertHash {
    <#
        A binding's certificateHash is normally a byte array, and the obvious
        conversion is $_.ToString('x2') per byte. That is what this used to do,
        and on a real server it failed with:

            Cannot find an overload for "ToString" and the argument count: "1".

        because certificateHash does not always come back as bytes - depending
        on IIS version and how the binding was created it can arrive as a
        string (an already-formatted thumbprint), and [string].ToString() has
        no single-argument overload. The failure was not confined to the
        binding either: it aborted the whole inventory block, which is why the
        node also reported zero application pools.

        So: handle both shapes, use the format operator instead of .ToString()
        so no overload resolution is involved, and never throw - a certificate
        thumbprint that cannot be read is worth losing, a node's entire
        inventory is not.
    #>
    param($Value)

    if (-not $Value) { return $null }
    try {
        if ($Value -is [string]) {
            $clean = ($Value -replace '[^0-9a-fA-F]', '')
            if ($clean) { return $clean.ToLower() }
            return $null
        }
        $bytes = @($Value)
        if ($bytes.Count -eq 0) { return $null }
        return (($bytes | ForEach-Object { '{0:x2}' -f [int]$_ }) -join '')
    } catch {
        return $null
    }
}

function Add-CollectionError {
    param([string]$Stage, [string]$Message)
    $result.errors += [ordered]@{ stage = $Stage; message = $Message }
}

# --------------------------------------------------------------------------- #
# 1. System facts
# --------------------------------------------------------------------------- #
try {
    $os  = Get-CimInstance Win32_OperatingSystem
    $cs  = Get-CimInstance Win32_ComputerSystem
    $vol = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3"

    $result.system = [ordered]@{
        # .NET performance counters name their instances 'w3wp', 'w3wp#1'
        # by default, which cannot be mapped back to an application pool on a
        # server running more than one. Setting ProcessNameFormat to 1 makes
        # them 'w3wp_<pid>', which can. Reporting the value lets the monitor
        # say WHY per-application exception counts are missing instead of
        # quietly showing nothing.
        clr_process_name_format = $(
            try {
                (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\.NETFramework\Performance' `
                                  -Name 'ProcessNameFormat' -ErrorAction Stop).ProcessNameFormat
            } catch { 0 }
        )
        os_caption          = $os.Caption
        os_version          = $os.Version
        uptime_seconds      = [int]((Get-Date) - $os.LastBootUpTime).TotalSeconds
        total_memory_mb     = [int]($cs.TotalPhysicalMemory / 1MB)
        free_memory_mb      = [int]($os.FreePhysicalMemory / 1KB)
        logical_processors  = $cs.NumberOfLogicalProcessors
        disks               = @($vol | ForEach-Object {
            [ordered]@{
                drive          = $_.DeviceID
                size_gb        = [math]::Round($_.Size / 1GB, 2)
                free_gb        = [math]::Round($_.FreeSpace / 1GB, 2)
                percent_free   = if ($_.Size -gt 0) { [math]::Round(($_.FreeSpace / $_.Size) * 100, 2) } else { 0 }
            }
        })
    }

    # IIS version straight from the registry - cheaper than loading the module.
    $inetstp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction SilentlyContinue
    if ($inetstp) {
        $result.system.iis_version = "$($inetstp.MajorVersion).$($inetstp.MinorVersion)"
    }
} catch {
    Add-CollectionError -Stage 'system' -Message $_.Exception.Message
}

Mark-Stage 'system'

# --------------------------------------------------------------------------- #
# 2. Performance counters - the sys.dm_os_performance_counters equivalent.
#    All paths in ONE Get-Counter call.
# --------------------------------------------------------------------------- #
$counterPaths = @(
    # http.sys layer - catches rejections that never reach a worker process
    '\HTTP Service Request Queues(*)\CurrentQueueSize'
    '\HTTP Service Request Queues(*)\RejectedRequests'
    '\HTTP Service Request Queues(*)\ArrivalRate'
    '\HTTP Service Request Queues(*)\MaxQueueItemAge'
    # Worker process level
    '\W3SVC_W3WP(*)\Active Requests'
    '\W3SVC_W3WP(*)\Requests / Sec'
    '\W3SVC_W3WP(*)\Current File Cache Memory Usage'
    '\W3SVC_W3WP(*)\Total HTTP Service Unavailable Errors'
    # Site level
    '\Web Service(*)\Current Connections'
    '\Web Service(*)\Bytes Total/sec'
    '\Web Service(*)\Total Method Requests/sec'
    '\Web Service(*)\Service Uptime'
    # ASP.NET
    '\ASP.NET Applications(*)\Requests/Sec'
    '\ASP.NET Applications(*)\Requests In Application Queue'
    '\ASP.NET Applications(*)\Errors Total/Sec'
    '\ASP.NET Applications(*)\Request Execution Time'
    '\ASP.NET Applications(*)\Cache Total Hit Ratio'
    # Requests Executing vs Requests In Application Queue is the distinction
    # that separates "the application is slow" from "the application never
    # got a thread": executing-but-slow points at the code or a downstream
    # dependency, queued points at thread starvation or a pool that is
    # already saturated. Pipeline Instance Count caps concurrency in classic
    # mode, so a flat ceiling there IS the slowness on older applications.
    '\ASP.NET Applications(*)\Requests Executing'
    '\ASP.NET Applications(*)\Requests Timed Out'
    '\ASP.NET Applications(*)\Requests Failed'
    '\ASP.NET Applications(*)\Requests Not Found'
    '\ASP.NET Applications(*)\Requests Not Authorized'
    '\ASP.NET Applications(*)\Pipeline Instance Count'
    '\ASP.NET\Requests Queued'
    '\ASP.NET\Request Wait Time'
    '\ASP.NET\Requests Rejected'
    '\ASP.NET\Request Execution Time'
    '\ASP.NET\Requests Current'
    '\ASP.NET\Worker Process Restarts'
    # CLR - the leading indicators for leaks and thread starvation
    '\.NET CLR Memory(*)\# Gen 2 Collections'
    '\.NET CLR Memory(*)\% Time in GC'
    '\.NET CLR Memory(*)\Large Object Heap size'
    '\.NET CLR Memory(*)\# Bytes in all Heaps'
    '\.NET CLR Memory(*)\# Gen 0 Collections'
    '\.NET CLR Memory(*)\# Gen 1 Collections'
    '\.NET CLR Memory(*)\Allocated Bytes/sec'
    '\.NET CLR LocksAndThreads(*)\Contention Rate / sec'
    '\.NET CLR LocksAndThreads(*)\Current Queue Length'
    '\.NET CLR LocksAndThreads(*)\# of current logical Threads'
    '\.NET CLR Exceptions(*)\# of Exceps Thrown / sec'
    # SQL Server client - which application is opening connections, and
    # whether it is reusing them. HardConnectsPerSecond is the one that
    # matters: a pooled application opens a handful of connections and keeps
    # them, so a steady stream of hard connects means the pool is being
    # bypassed or reset, which shows up at the database as connection churn
    # long before it shows up here as anything.
    '\.NET Data Provider for SqlServer(*)\NumberOfActiveConnections'
    '\.NET Data Provider for SqlServer(*)\NumberOfPooledConnections'
    '\.NET Data Provider for SqlServer(*)\NumberOfNonPooledConnections'
    '\.NET Data Provider for SqlServer(*)\HardConnectsPerSecond'
    '\.NET Data Provider for SqlServer(*)\NumberOfReclaimedConnections'
    # Process + host
    '\Process(w3wp*)\% Processor Time'
    '\Process(w3wp*)\Private Bytes'
    '\Process(w3wp*)\Virtual Bytes'
    '\Process(w3wp*)\Handle Count'
    '\Process(w3wp*)\Thread Count'
    '\Process(w3wp*)\Working Set - Private'
    '\Process(w3wp*)\IO Data Bytes/sec'
    '\Process(w3wp*)\Page Faults/sec'
    '\Processor(_Total)\% Processor Time'
    '\Processor(_Total)\% Privileged Time'
    '\System\Processor Queue Length'
    '\Memory\Available MBytes'
    '\Memory\Pages/sec'
    '\Memory\% Committed Bytes In Use'
    # Storage and network latency are the two slowness causes that look
    # exactly like "the application got slower" from inside the application.
    # Without these the monitor can only say the requests are taking longer;
    # with them it can say the disk under the content share started taking
    # 40 ms a read at the same moment.
    '\LogicalDisk(*)\Avg. Disk sec/Read'
    '\LogicalDisk(*)\Avg. Disk sec/Write'
    '\LogicalDisk(*)\Current Disk Queue Length'
    '\Network Interface(*)\Bytes Total/sec'
    '\Network Interface(*)\Output Queue Length'
    '\System\Context Switches/sec'
    '\TCPv4\Connections Established'
    '\TCPv4\Segments Retransmitted/sec'
    '\TCPv4\Connection Failures'
)

# One Get-Counter call for everything was the right design on a node with a
# handful of pools, and the wrong one here. Every path with a (*) expands to
# an instance per application pool, so on this estate the single call fetches
# well over a thousand samples - and if any one provider is slow to enumerate,
# the whole set waits behind it with no way to tell which. Batching costs a
# little more overhead and buys the ability to lose one batch instead of all
# of them, and to name the batch that was lost.
$flat = @{}
$batches = @()
for ($i = 0; $i -lt $counterPaths.Count; $i += $CounterBatchSize) {
    $batches += ,@($counterPaths[$i..([math]::Min($i + $CounterBatchSize - 1, $counterPaths.Count - 1))])
}

$counterBatchesDone = 0
foreach ($batch in $batches) {
    if ($SkipCounters) { $result.skipped += 'counters'; break }
    if (Test-OutOfTime 'counters') { break }
    try {
        # SampleInterval is the smallest PDH accepts; with MaxSamples 1 it is
        # a single read, not a one-second wait per batch.
        $samples = (Get-Counter -Counter $batch -SampleInterval 1 -MaxSamples 1 -ErrorAction SilentlyContinue).CounterSamples
        foreach ($s in $samples) {
            if ($null -eq $s) { continue }
            # \\host\category(instance)\counter  ->  category(instance)\counter
            $p = $s.Path -replace '^\\\\[^\\]+\\', ''
            $flat[$p] = [ordered]@{
                instance = $s.InstanceName
                value    = [double]$s.CookedValue
            }
        }
        $counterBatchesDone++
    } catch {
        # One unavailable category - a machine with no ASP.NET installed, a
        # corrupt provider - must cost its own batch and nothing else.
        Add-CollectionError -Stage 'counters' -Message "batch $($counterBatchesDone + 1): $($_.Exception.Message)"
    }
}
$result.counters = $flat
if ($counterBatchesDone -lt $batches.Count) {
    $result.truncated['counters'] = "$counterBatchesDone/$($batches.Count) batches"
}

Mark-Stage 'counters'

# --------------------------------------------------------------------------- #
# 3. Worker processes + live requests (RSCA) - sys.dm_exec_requests equivalent
# --------------------------------------------------------------------------- #
try {
    Import-Module WebAdministration -ErrorAction Stop

    $wps = @(Get-CimInstance -Namespace 'root\WebAdministration' -ClassName 'WorkerProcess' -ErrorAction SilentlyContinue)

    # Every worker process still gets its memory and thread figures - that is
    # one cheap Get-Process each and it is what the capacity view is built
    # from. What is capped below is the RSCA query, which is a separate CIM
    # call per process and the part that does not scale.
    $rscaBudget = if ($MaxWorkerProcesses -gt 0) { $MaxWorkerProcesses } else { $wps.Count }
    $rscaDone   = 0

    foreach ($wp in $wps) {
        $proc = Get-Process -Id $wp.ProcessId -ErrorAction SilentlyContinue
        $result.worker += [ordered]@{
            pid            = $wp.ProcessId
            app_pool       = $wp.AppPoolName
            state          = "$($wp.State)"
            private_bytes  = if ($proc) { [int64]$proc.PrivateMemorySize64 } else { $null }
            working_set    = if ($proc) { [int64]$proc.WorkingSet64 } else { $null }
            handles        = if ($proc) { $proc.HandleCount } else { $null }
            threads        = if ($proc) { $proc.Threads.Count } else { $null }
            start_time     = if ($proc -and $proc.StartTime) { $proc.StartTime.ToUniversalTime().ToString('o') } else { $null }
        }

        # Live in-flight requests above the threshold. This is the signal that
        # tells you what is slow *right now*, not what was slow an hour ago -
        # and it is one CIM round trip per worker process, so on a node with a
        # hundred pools it is the single most expensive thing here. Bounded
        # twice: by count, and by the clock.
        if ($SkipLiveRequests -or $rscaDone -ge $rscaBudget -or (Test-OutOfTime 'requests')) {
            if ($SkipLiveRequests -and $result.skipped -notcontains 'requests') {
                $result.skipped += 'requests'
            }
            $result.truncated['requests'] = "$rscaDone/$($wps.Count) worker processes"
            continue
        }
        $rscaDone++
        try {
            $reqs = Get-CimInstance -Namespace 'root\WebAdministration' -ClassName 'WorkerProcessRequest' `
                    -Filter "ProcessId=$($wp.ProcessId)" -ErrorAction SilentlyContinue
            foreach ($r in $reqs) {
                if ($r.TimeElapsed -ge $LiveRequestThresholdMs) {
                    $result.requests += [ordered]@{
                        pid            = $wp.ProcessId
                        app_pool       = $wp.AppPoolName
                        site           = $r.SiteName
                        url            = $r.Url
                        verb           = $r.Verb
                        client_ip      = $r.ClientIPAddr
                        elapsed_ms     = [int]$r.TimeElapsed
                        pipeline_state = "$($r.PipelineState)"
                        module         = $r.CurrentModule
                        hostname       = $r.HostName
                    }
                }
            }
        } catch {
            Add-CollectionError -Stage 'requests' -Message $_.Exception.Message
        }
    }
} catch {
    Add-CollectionError -Stage 'webadmin' -Message $_.Exception.Message
}

Mark-Stage 'workers'

# --------------------------------------------------------------------------- #
# 4. Inventory - sites and pools (slow tick only)
#
# Two things here are deliberate and worth not "simplifying" later:
#
#   1. WebAdministration is imported in THIS block, not relied upon from the
#      worker-process block above. Those are separate try/catch scopes, and if
#      the import failed up there the only trace was a 'webadmin' entry in
#      $result.errors while every 'IIS:\...' read below returned nothing at
#      all (thanks to SilentlyContinue) - producing a node that looks healthy
#      and simply has no sites or pools, forever, with no visible reason.
#
#   2. If the module genuinely isn't there, we fall back to appcmd.exe. The
#      WebAdministration PowerShell module ships with the "IIS Management
#      Scripts and Tools" feature (Web-Scripting-Tools), which is NOT
#      installed by default with the IIS role - but appcmd.exe is always
#      present on any host that has IIS at all. Without this fallback,
#      inventory is simply unavailable on a hardened server build until
#      somebody installs an extra Windows feature.
# --------------------------------------------------------------------------- #
if (-not (Test-OutOfTime 'inventory') -and $IncludeInventory) {
    $iisProvider = $false
    try {
        Import-Module WebAdministration -ErrorAction Stop
        $iisProvider = $null -ne (Get-PSDrive -Name IIS -ErrorAction SilentlyContinue)
        if (-not $iisProvider) {
            Add-CollectionError -Stage 'inventory' -Message 'WebAdministration imported but the IIS:\ drive is not available.'
        }
    } catch {
        Add-CollectionError -Stage 'inventory' -Message "WebAdministration module unavailable ($($_.Exception.Message)). Falling back to appcmd.exe. Install with: Install-WindowsFeature Web-Scripting-Tools"
    }
}

if (-not (Test-OutOfTime 'inventory') -and $IncludeInventory -and (-not $iisProvider -or $PreferAppcmd)) {
    # ---- appcmd.exe fallback ------------------------------------------------ #
    $appcmd = Join-Path $env:windir 'system32\inetsrv\appcmd.exe'
    if (-not (Test-Path $appcmd)) {
        Add-CollectionError -Stage 'inventory' -Message "Neither the IIS:\ drive nor appcmd.exe ($appcmd) is available - cannot read sites or pools. Is the IIS role actually installed on this host?"
    } else {
        # `appcmd list sites` does NOT carry the application pool - that lives
        # on the application, so map site -> pool via `list apps` first. The
        # root application's APP.NAME is "<site name>/".
        $poolBySite = @{}
        try {
            [xml]$appsXml = (& $appcmd list apps /xml 2>$null) -join "`n"
            foreach ($a in $appsXml.appcmd.APP) {
                # Bounded from the inside. The guard at the top of this section is
                # read once, before any of the work; on a node with a hundred
                # applications that is the difference between stopping on time and
                # running until the caller gives up and discards everything.
                if (Test-OutOfTime 'inventory') { $result.truncated['inventory'] = 'stopped at the time limit'; break }
                $appName = [string]$a.'APP.NAME'
                $siteName = ($appName -split '/', 2)[0]
                if ($siteName -and -not $poolBySite.ContainsKey($siteName)) {
                    $poolBySite[$siteName] = [string]$a.'APPPOOL.NAME'
                }
            }
        } catch {
            Add-CollectionError -Stage 'inventory.apps.appcmd' -Message $_.Exception.Message
        }

        try {
            [xml]$sitesXml = (& $appcmd list sites /xml 2>$null) -join "`n"
            foreach ($s in $sitesXml.appcmd.SITE) {
                # bindings come back as one inline attribute, e.g.
                #   bindings="http/*:80:,https/*:443:"
                $bindings = @()
                foreach ($b in ([string]$s.bindings -split ',')) {
                    if (-not $b) { continue }
                    $proto, $info = $b -split '/', 2
                    $bindings += [ordered]@{
                        protocol            = $proto
                        binding_information = $info
                        cert_hash           = $null   # appcmd does not expose the cert hash
                        cert_store          = $null
                        sni                 = $null
                    }
                }
                $siteName = [string]$s.'SITE.NAME'
                $result.sites += [ordered]@{
                    name          = $siteName
                    id            = [int]$s.'SITE.ID'
                    state         = "$($s.state)"
                    physical_path = $null             # would need one more appcmd call per site
                    app_pool      = $poolBySite[$siteName]
                    bindings      = $bindings
                    source        = 'appcmd'
                }
            }
        } catch {
            Add-CollectionError -Stage 'inventory.sites.appcmd' -Message $_.Exception.Message
        }

        try {
            [xml]$poolsXml = (& $appcmd list apppools /xml 2>$null) -join "`n"
            foreach ($p in $poolsXml.appcmd.APPPOOL) {
                # Only name/state/runtime/pipeline are available this way. The
                # recycling, rapid-fail and processModel settings the config
                # lint rules want are not, which is why those rules skip
                # pools carrying source='appcmd' rather than reading absent
                # values as disabled defaults.
                $result.pools += [ordered]@{
                    name            = $p.'APPPOOL.NAME'
                    state           = "$($p.state)"
                    runtime_version = [string]$p.RuntimeVersion
                    pipeline_mode   = [string]$p.PipelineMode
                    source          = 'appcmd'
                }
            }
        } catch {
            Add-CollectionError -Stage 'inventory.pools.appcmd' -Message $_.Exception.Message
        }
    }
}

# Sites, pools and certificates each get their OWN try/catch rather than
# sharing one. They did share one, and the consequence was disproportionate: a
# single bad binding threw while building the site list, which skipped
# straight to the catch and meant the application pools were never read at
# all. The node reported "1 site, 0 app pools" with one obscure message, and
# the missing pools looked like a separate problem entirely. Independent
# blocks mean a failure costs only its own section.
if (-not (Test-OutOfTime 'inventory') -and $IncludeInventory -and $iisProvider -and -not $PreferAppcmd) {
    try {
        foreach ($site in (Get-ChildItem 'IIS:\Sites' -ErrorAction SilentlyContinue)) {
            # Bounded from the inside. The guard at the top of this section is
            # read once, before any of the work; on a node with a hundred
            # sites that is the difference between stopping on time and
            # running until the caller gives up and discards everything.
            if (Test-OutOfTime 'inventory') { $result.truncated['inventory'] = 'stopped at the time limit'; break }
            $bindings = @($site.Bindings.Collection | ForEach-Object {
                [ordered]@{
                    protocol            = $_.protocol
                    binding_information = $_.bindingInformation
                    cert_hash           = ConvertTo-CertHash $_.certificateHash
                    cert_store          = $_.certificateStoreName
                    sni                 = $_.sslFlags
                }
            })
            $result.sites += [ordered]@{
                name          = $site.Name
                id            = $site.Id
                state         = "$($site.State)"
                physical_path = $site.PhysicalPath
                app_pool      = $site.ApplicationPool
                bindings      = $bindings
            }
        }
    } catch {
        Add-CollectionError -Stage 'inventory.sites' -Message $_.Exception.Message
    }

    try {
        foreach ($pool in (Get-ChildItem 'IIS:\AppPools' -ErrorAction SilentlyContinue)) {
            # Bounded from the inside. The guard at the top of this section is
            # read once, before any of the work; on a node with a hundred
            # application pools that is the difference between stopping on time and
            # running until the caller gives up and discards everything.
            if (Test-OutOfTime 'inventory') { $result.truncated['inventory'] = 'stopped at the time limit'; break }
            $result.pools += [ordered]@{
                name             = $pool.Name
                state            = "$($pool.State)"
                runtime_version  = $pool.managedRuntimeVersion
                pipeline_mode    = "$($pool.managedPipelineMode)"
                identity_type    = "$($pool.processModel.identityType)"
                enable32bit      = [bool]$pool.enable32BitAppOnWin64
                idle_timeout_min = [int]$pool.processModel.idleTimeout.TotalMinutes
                max_processes    = [int]$pool.processModel.maxProcesses
                queue_length     = [int]$pool.queueLength
                recycle_minutes  = [int]$pool.recycling.periodicRestart.time.TotalMinutes
                recycle_requests = [int64]$pool.recycling.periodicRestart.requests
                recycle_memory_kb= [int64]$pool.recycling.periodicRestart.privateMemory
                recycle_schedule = @($pool.recycling.periodicRestart.schedule.Collection | ForEach-Object { "$($_.value)" })
                rapid_fail       = [bool]$pool.failure.rapidFailProtection
                rapid_fail_count = [int]$pool.failure.rapidFailProtectionMaxCrashes
                ping_enabled     = [bool]$pool.processModel.pingingEnabled
                start_mode       = "$($pool.startMode)"
            }
        }
    } catch {
        Add-CollectionError -Stage 'inventory.pools' -Message $_.Exception.Message
    }

}

Mark-Stage 'inventory_sites_pools'

# --------------------------------------------------------------------------- #
# 4b. Certificates
#
# Deliberately OUTSIDE the `$iisProvider` guard that the sites and pools blocks
# live in. Certificates used to be collected only when the WebAdministration
# module was available, which meant a hardened server on the appcmd fallback
# reported none - and appcmd does not expose a binding's certificate hash at
# all, so there was nothing to look one up by either. netsh closes that gap:
# it reads the same http.sys SSL binding table IIS writes into, it is present
# on every Windows server, and it needs no extra feature installed.
# --------------------------------------------------------------------------- #
if (-not (Test-OutOfTime 'certificates') -and $IncludeInventory) {
    try {
        # Every certificate thumbprint bound to HTTPS on this machine.
        #
        # NOT `Select-Object -ExpandProperty cert_hash`. That is what this line
        # used to be, and it silently collected nothing on every node in the
        # estate for the life of the feature. A binding is an [ordered]
        # hashtable, and a hashtable's keys are NOT properties: `$_.cert_hash`
        # works because PowerShell's hashtable adapter special-cases dot
        # notation, but Select-Object looks for a real property and writes
        # "Property cert_hash cannot be found" - a NON-terminating error, so
        # $ErrorActionPreference = 'SilentlyContinue' at the top of this script
        # swallowed it, the try/catch never fired, $hashes came back empty and
        # the foreach body never ran. No certificates, no error, nothing to
        # find. ForEach-Object evaluates the same dot notation that already
        # works everywhere else in this file.
        $hashes = @(
            $result.sites |
                ForEach-Object { $_.bindings } |
                Where-Object { $_ -and $_.cert_hash } |
                ForEach-Object { "$($_.cert_hash)" }
        )

        # Second source: http.sys' own SSL binding table. Catches certificates
        # bound to an IP:port or hostname:port that the site enumeration missed
        # - and is the ONLY source on a node running the appcmd fallback.
        # Silent on failure by design. netsh exits non-zero and writes to
        # stderr on a server with no SSL bindings at all, which is a normal
        # state and not worth a collection error on every such node - and this
        # is a supplementary source, so the site bindings above still stand on
        # their own.
        try {
            foreach ($line in (& netsh.exe http show sslcert 2>$null)) {
                if ($line -match '(?i)certificate\s+hash\s*:\s*([0-9a-fA-F]{20,})') {
                    $hashes += $matches[1]
                }
            }
        } catch { }

        $hashes = @($hashes |
            ForEach-Object { ($_ -replace '[^0-9a-fA-F]', '').ToLower() } |
            Where-Object { $_ } |
            Sort-Object -Unique)

        $missing = @()
        foreach ($h in $hashes) {
            # Bounded from the inside. The guard at the top of this section is
            # read once, before any of the work; on a node with a hundred
            # certificates that is the difference between stopping on time and
            # running until the caller gives up and discards everything.
            if (Test-OutOfTime 'certificates') { $result.truncated['certificates'] = 'stopped at the time limit'; break }
            $cert = Get-ChildItem 'Cert:\LocalMachine\My' -ErrorAction SilentlyContinue |
                    Where-Object { $_.Thumbprint -ieq $h } | Select-Object -First 1
            if ($cert) {
                # The chain is built here, on the node, because that is the
                # only place it means anything: trust depends on the machine's
                # own root and intermediate stores, and a chain that validates
                # on the monitoring host says nothing about whether a client
                # reaching THIS server would trust it.
                $chainOk = $null
                $chainStatus = @()
                try {
                    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
                    $chain.ChainPolicy.RevocationMode = 'NoCheck'   # offline estate
                    $chainOk = $chain.Build($cert)
                    $chainStatus = @($chain.ChainStatus | ForEach-Object { "$($_.Status)" })
                } catch {
                    $chainStatus = @("ChainBuildFailed: $($_.Exception.Message)")
                }

                # Subject Alternative Name, which is what browsers actually
                # match against - the common name has been advisory for years.
                #
                # Format() renders the extension differently depending on the
                # runtime ("DNS Name=host" on Windows PowerShell, "DNS:host" on
                # .NET Core) and the text is locale-dependent besides, so the
                # parse accepts either separator and either spelling rather
                # than assuming the English Windows form. Entries that are not
                # DNS names - IP Address=, Other Name= - are dropped, because
                # the hostname match downstream would never hit them anyway.
                $dnsNames = @()
                try {
                    $san = $cert.Extensions | Where-Object { $_.Oid.Value -eq (@(2, 5, 29, 17) -join '.')  # subjectAltName OID }
                    if ($san) {
                        $dnsNames = @(($san.Format($true) -split "[`r`n,]") |
                            ForEach-Object {
                                if ($_ -match '(?i)^\s*(?:dns\s*name|dns|dnsname)\s*[:=]\s*(\S+)\s*$') {
                                    $matches[1].Trim()
                                }
                            } |
                            Where-Object { $_ })
                    }
                } catch { $dnsNames = @() }

                # Key size, by whichever route this runtime supports.
                # PublicKey.Key works on Windows PowerShell 5.1 and returns
                # nothing on .NET Core, where the typed accessors are the only
                # supported path - and a monitor that reports a blank key size
                # cannot flag a 1024-bit certificate, which is the entire point
                # of collecting it.
                $keySize = $null
                # Note the accessors: PublicKey.Key is the only one that
                # exists on Windows PowerShell 5.1, and the GetXPublicKey()
                # methods only exist on PublicKey from .NET Core 3.0 onward.
                # The C# extension methods on X509Certificate2 itself are not
                # callable from PowerShell at all, so they are not attempted.
                foreach ($getter in @(
                    { [int]$cert.PublicKey.Key.KeySize },
                    { [int]$cert.PublicKey.GetRSAPublicKey().KeySize },
                    { [int]$cert.PublicKey.GetECDsaPublicKey().KeySize }
                )) {
                    if ($keySize) { break }
                    try { $keySize = & $getter } catch { $keySize = $null }
                }

                $result.certificates += [ordered]@{
                    thumbprint   = $cert.Thumbprint
                    subject      = $cert.Subject
                    issuer       = $cert.Issuer
                    not_before   = $cert.NotBefore.ToUniversalTime().ToString('o')
                    not_after    = $cert.NotAfter.ToUniversalTime().ToString('o')
                    days_left    = [int]($cert.NotAfter - (Get-Date)).TotalDays
                    self_signed  = ($cert.Subject -eq $cert.Issuer)
                    signature    = "$($cert.SignatureAlgorithm.FriendlyName)"
                    key_size     = $keySize
                    dns_names    = $dnsNames
                    chain_ok     = $chainOk
                    chain_status = $chainStatus
                    has_private_key = [bool]$cert.HasPrivateKey
                }
            } else {
                # A binding points at a thumbprint that is not in this
                # machine's personal store. That is a real fault - the site
                # will fail its TLS handshake - and it is invisible from
                # anywhere except the server itself.
                $missing += $h
            }
        }
        if ($missing.Count -gt 0) {
            Add-CollectionError -Stage 'inventory.certificates' -Message (
                "$($missing.Count) bound certificate(s) are not present in Cert:\LocalMachine\My: " +
                ($missing -join ', '))
        }
    } catch {
        Add-CollectionError -Stage 'inventory.certificates' -Message $_.Exception.Message
    }
}

Mark-Stage 'certificates'

# --------------------------------------------------------------------------- #
# 4c. Security facts - the registry half of the security posture.
#
# TLS protocol and cipher switches live in SCHANNEL, not in IIS, and they are
# what a scanner flags first. A key that is absent means "operating system
# default", which differs by Windows version, so absence is reported as null
# rather than guessed here; the server decides with the OS build in hand.
# Inventory tick only: none of this changes between deployments.
# --------------------------------------------------------------------------- #
if (-not (Test-OutOfTime 'security') -and $IncludeInventory) {
    try {
        $schannel = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
        function Get-RegValue([string]$Path, [string]$Name) {
            try { (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { $null }
        }
        $protocols = [ordered]@{}
        foreach ($p in @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3')) {
            $key = "$schannel\Protocols\$p\Server"
            $protocols[$p] = [ordered]@{
                enabled            = Get-RegValue $key 'Enabled'
                disabled_by_default = Get-RegValue $key 'DisabledByDefault'
            }
        }
        $ciphers = [ordered]@{}
        foreach ($c in @('NULL', 'DES 56/56', 'RC2 40/128', 'RC2 56/128', 'RC2 128/128',
                         'RC4 40/128', 'RC4 56/128', 'RC4 64/128', 'RC4 128/128', 'Triple DES 168')) {
            $ciphers[$c] = Get-RegValue "$schannel\Ciphers\$c" 'Enabled'
        }
        # The suites the server will actually negotiate, in order. Needs the
        # TLS module (Server 2016+); absent on older builds, which is fine.
        $suites = @()
        try { $suites = @(Get-TlsCipherSuite -ErrorAction Stop | ForEach-Object { $_.Name }) } catch { }

        $net = 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319'
        $net32 = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319'
        $result.security = [ordered]@{
            os_build      = [Environment]::OSVersion.Version.Build
            protocols     = $protocols
            ciphers       = $ciphers
            cipher_suites = $suites
            # .NET Framework apps call out with TLS 1.2 only when these are set
            # (or they target 4.7+). Without them an app talking to a hardened
            # API or database fails its handshake for no visible reason.
            dotnet_strong_crypto     = Get-RegValue $net 'SchUseStrongCrypto'
            dotnet_system_tls        = Get-RegValue $net 'SystemDefaultTlsVersions'
            dotnet_strong_crypto_32  = Get-RegValue $net32 'SchUseStrongCrypto'
            # IIS 10 can drop the Server header itself; older builds need
            # URL Rewrite. Reported here only as the registry-wide switch.
            http_disable_server_header = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' 'DisableServerHeader'
            # Lifecycle report inputs: the installed .NET Framework release
            # number and every side-by-side .NET runtime under Program Files.
            netfx_release   = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' 'Release'
            dotnet_runtimes = @(foreach ($fw in @('Microsoft.NETCore.App', 'Microsoft.AspNetCore.App')) {
                $dir = Join-Path $env:ProgramFiles "dotnet\shared\$fw"
                if (Test-Path $dir) { Get-ChildItem $dir -Directory -ErrorAction SilentlyContinue | ForEach-Object { "$fw $($_.Name)" } }
            })
            # Event 1301 from the EventLogProvider: ASP.NET could not write its
            # error events (1309), so exception tracking is blind on this box.
            # Written once per application lifetime, hence the long lookback.
            aspnet_eventlog_failures = @(Get-WinEvent -FilterHashtable @{
                LogName = 'Application'; Id = 1301; StartTime = (Get-Date).AddDays(-7)
            } -MaxEvents 20 -ErrorAction SilentlyContinue |
                Where-Object { $_.Message -match 'EventLogWebEventProvider|EventLogProvider' } |
                Select-Object -First 5 | ForEach-Object {
                    [ordered]@{ time = $_.TimeCreated.ToUniversalTime().ToString('o')
                                app  = "$($_.Properties[1].Value)"
                                error = if ($_.Message -match 'error code (0x[0-9A-Fa-f]+)') { $Matches[1] } else { $null } }
                })
        }
    } catch {
        Add-CollectionError -Stage 'security' -Message $_.Exception.Message
    }
}

Mark-Stage 'security'

# --------------------------------------------------------------------------- #
# 5. applicationHost.config - drift detection + config linting
# --------------------------------------------------------------------------- #
if (-not (Test-OutOfTime 'config') -and $IncludeConfig) {
    try {
        $cfgPath = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
        if (Test-Path $cfgPath) {
            # [System.IO.File]::ReadAllText, NOT Get-Content -Raw.
            #
            # Get-Content returns a string wrapped in a PSObject carrying note
            # properties (PSPath, PSParentPath, PSDrive, ReadCount...), and
            # ConvertTo-Json serialises that wrapper rather than the string -
            # so `body` left this script as an OBJECT:
            #
            #   {"value": "<?xml version=...", "ReadCount": 1,
            #    "PSDrive": {"Root": "D:\\", ...}}
            #
            # which Postgres then rejected with 'invalid input for query
            # argument $4 ... (expected str, got dict)', failing the INSERT
            # into config_snapshots. And because that INSERT shares the
            # cycle's transaction, it took the sites and pools down with it -
            # the node collected its inventory perfectly and none of it was
            # ever committed. ReadAllText returns a plain .NET string with no
            # decoration, and is faster on a file this size besides (this one
            # is ~2 MB).
            $body = [System.IO.File]::ReadAllText($cfgPath)
            $sha  = [System.BitConverter]::ToString(
                        [System.Security.Cryptography.SHA256]::Create().ComputeHash(
                            [System.Text.Encoding]::UTF8.GetBytes($body))
                    ).Replace('-', '').ToLower()
            $result.config = [ordered]@{
                path          = $cfgPath
                sha256        = $sha
                length        = $body.Length
                last_write    = (Get-Item $cfgPath).LastWriteTimeUtc.ToString('o')
                body          = $body
            }
        }
    } catch {
        Add-CollectionError -Stage 'config' -Message $_.Exception.Message
    }
}

Mark-Stage 'config'

# --------------------------------------------------------------------------- #
# 6. Event log - WAS pool crashes / recycles with cause codes
# --------------------------------------------------------------------------- #
if (-not (Test-OutOfTime 'eventlog') -and $IncludeEventLog) {
    try {
        $since = (Get-Date).AddMinutes(-$EventLogLookbackMinutes)
        $filter = @{
            LogName      = 'System'
            ProviderName = @('Microsoft-Windows-WAS', 'Microsoft-Windows-IIS-W3SVC-WP', 'Microsoft-Windows-HttpEvent')
            StartTime    = $since
        }
        $events = Get-WinEvent -FilterHashtable $filter -MaxEvents 200 -ErrorAction SilentlyContinue
        foreach ($e in $events) {
            $result.events += [ordered]@{
                time     = $e.TimeCreated.ToUniversalTime().ToString('o')
                id       = $e.Id
                level    = $e.LevelDisplayName
                provider = $e.ProviderName
                message  = if ($e.Message) { $e.Message.Substring(0, [Math]::Min(1000, $e.Message.Length)) } else { '' }
            }
        }

        # Application log: unhandled .NET exceptions surfacing as 1000/1026.
        $appEvents = Get-WinEvent -FilterHashtable @{
            LogName   = 'Application'
            Id        = @(1000, 1026)
            StartTime = $since
        } -MaxEvents 50 -ErrorAction SilentlyContinue
        foreach ($e in $appEvents) {
            # 1026 carries the exception type and stack of a crashed worker
            # process, so it gets the same long message as 1309 below.
            $limit = if ($e.Id -eq 1026) { 6000 } else { 1000 }
            $result.events += [ordered]@{
                time     = $e.TimeCreated.ToUniversalTime().ToString('o')
                id       = $e.Id
                level    = $e.LevelDisplayName
                provider = $e.ProviderName
                message  = if ($e.Message) { $e.Message.Substring(0, [Math]::Min($limit, $e.Message.Length)) } else { '' }
            }
        }

        # Unhandled ASP.NET exceptions. Event 1309 is written by the ASP.NET
        # health monitoring provider for every unhandled exception, with the
        # exception type, message, request URL and stack trace - everything an
        # APM agent would capture for an error, already on disk. The message
        # is long; 6000 characters keeps the stack's top frames, which are the
        # part the grouping signature is built from.
        $aspnet = Get-WinEvent -FilterHashtable @{
            LogName   = 'Application'
            Id        = 1309
            StartTime = $since
        } -MaxEvents 100 -ErrorAction SilentlyContinue
        foreach ($e in $aspnet) {
            $result.events += [ordered]@{
                time     = $e.TimeCreated.ToUniversalTime().ToString('o')
                id       = $e.Id
                level    = $e.LevelDisplayName
                provider = $e.ProviderName
                message  = if ($e.Message) { $e.Message.Substring(0, [Math]::Min(6000, $e.Message.Length)) } else { '' }
            }
        }

        # ASP.NET Core Module errors: startup failures and process crashes of
        # in-process and out-of-process .NET Core apps. One provider per call,
        # because a provider that is not registered on this node fails the
        # whole query when listed alongside one that is.
        foreach ($prov in @('IIS AspNetCore Module V2', 'IIS AspNetCore Module')) {
            $core = Get-WinEvent -FilterHashtable @{
                LogName      = 'Application'
                ProviderName = $prov
                Level        = 2
                StartTime    = $since
            } -MaxEvents 30 -ErrorAction SilentlyContinue
            foreach ($e in $core) {
                $result.events += [ordered]@{
                    time     = $e.TimeCreated.ToUniversalTime().ToString('o')
                    id       = $e.Id
                    level    = $e.LevelDisplayName
                    provider = $e.ProviderName
                    message  = if ($e.Message) { $e.Message.Substring(0, [Math]::Min(3000, $e.Message.Length)) } else { '' }
                }
            }
        }
    } catch {
        Add-CollectionError -Stage 'eventlog' -Message $_.Exception.Message
    }
}

Mark-Stage 'eventlog'

# --------------------------------------------------------------------------- #
# 7. HTTPERR - connection failures that never reached a worker process.
#    Chronically ignored and extremely diagnostic.
# --------------------------------------------------------------------------- #
if (-not (Test-OutOfTime 'httperr') -and $IncludeEventLog) {
    try {
        $errDir = Join-Path $env:windir 'System32\LogFiles\HTTPERR'
        if (Test-Path $errDir) {
            $latest = Get-ChildItem $errDir -Filter '*.log' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if ($latest -and $latest.LastWriteTimeUtc -gt (Get-Date).ToUniversalTime().AddMinutes(-$EventLogLookbackMinutes)) {
                $tail = Get-Content $latest.FullName -Tail 300 -ErrorAction SilentlyContinue |
                        Where-Object { $_ -notmatch '^#' }
                $reasons = @{}
                foreach ($line in $tail) {
                    $parts = $line -split '\s+'
                    if ($parts.Count -ge 9) {
                        $reason = $parts[$parts.Count - 1]
                        if (-not $reasons.ContainsKey($reason)) { $reasons[$reason] = 0 }
                        $reasons[$reason]++
                    }
                }
                $result.httperr = [ordered]@{
                    file    = $latest.Name
                    reasons = $reasons
                    sampled = $tail.Count
                }
            }
        }
    } catch {
        Add-CollectionError -Stage 'httperr' -Message $_.Exception.Message
    }
}

Mark-Stage 'httperr'

# --------------------------------------------------------------------------- #
# 8. Applications - the unit people actually deploy and complain about.
#
# A site is not an application. "The portal is slow" almost always means one
# application under a site, running in one pool, on one physical path - and
# until the monitor knows that mapping it can only ever answer at the site
# level, which is too coarse to act on. Everything expensive here is read
# once per slow tick and cached against an unchanged deployment timestamp.
# --------------------------------------------------------------------------- #
function Get-AppDeployInfo {
    <#
        "When was this last deployed?" without an agent and without a build
        server: the newest write under the application's bin folder, plus
        web.config itself. It is not a deployment record, it is evidence of
        one, and it is the only thing available remotely - but it is enough
        to line a config change or an error spike up against "somebody
        published at 14:02".
    #>
    param([string]$Path)

    $info = [ordered]@{
        physical_path   = $Path
        exists          = $false
        last_deploy_utc = $null
        web_config_utc  = $null
        assembly_count  = 0
        assemblies      = @()
    }
    if (-not $Path) { return $info }
    try {
        if (-not (Test-Path -LiteralPath $Path)) { return $info }
        $info.exists = $true
        $newest = $null

        $webConfig = Join-Path $Path 'web.config'
        if (Test-Path -LiteralPath $webConfig) {
            $wc = (Get-Item -LiteralPath $webConfig).LastWriteTimeUtc
            $info.web_config_utc = $wc.ToString('o')
            $newest = $wc
        }

        $bin = Join-Path $Path 'bin'
        if (Test-Path -LiteralPath $bin) {
            # First 2000 files only. A bin folder that large is pathological,
            # and walking all of it over WinRM would cost more than the answer
            # is worth.
            $dlls = @(Get-ChildItem -LiteralPath $bin -Filter '*.dll' -File -ErrorAction SilentlyContinue |
                      Select-Object -First 2000)
            $info.assembly_count = $dlls.Count
            foreach ($d in $dlls) {
                if ($null -eq $newest -or $d.LastWriteTimeUtc -gt $newest) { $newest = $d.LastWriteTimeUtc }
            }
            # The three most recently written assemblies, with their file
            # versions - which is what somebody comparing two farm members
            # after a bad publish actually wants to see.
            $info.assemblies = @($dlls | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 3 | ForEach-Object {
                [ordered]@{
                    name     = $_.Name
                    version  = $(try { $_.VersionInfo.FileVersion } catch { $null })
                    written  = $_.LastWriteTimeUtc.ToString('o')
                    size     = [int64]$_.Length
                }
            })
        }

        # ASP.NET Core applications have no bin folder under the app root in
        # a framework-dependent publish layout; the app dll sits beside
        # web.config. Fall back to the newest file in the root.
        if ($null -eq $newest) {
            $any = Get-ChildItem -LiteralPath $Path -File -ErrorAction SilentlyContinue |
                   Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
            if ($any) { $newest = $any.LastWriteTimeUtc }
        }
        if ($newest) { $info.last_deploy_utc = $newest.ToString('o') }
    } catch {
        Add-CollectionError -Stage 'applications.deploy' -Message "$Path : $($_.Exception.Message)"
    }
    return $info
}

function Get-AppConfigFacts {
    <#
        web.config settings that are deployment practice rather than
        configuration taste: debug compilation left on, custom errors off,
        tracing enabled, in-process session state, stdout logging left on
        for ASP.NET Core. Each of these is a known, measurable production
        problem and each is visible in a file we can already read.

        Connection strings come back with every credential removed. The
        server and database are what the dependency map needs; the password
        is not, and a monitoring database is not a place to keep one.
    #>
    param([string]$Path)

    $facts = [ordered]@{
        has_web_config     = $false
        debug_compilation  = $null
        custom_errors      = $null
        trace_enabled      = $null
        session_state      = $null
        execution_timeout  = $null
        max_request_kb     = $null
        target_framework   = $null
        aspnetcore_stdout  = $null
        aspnetcore_hosting = $null
        connection_strings = @()
    }
    if (-not $Path) { return $facts }
    $file = Join-Path $Path 'web.config'
    try {
        if (-not (Test-Path -LiteralPath $file)) { return $facts }
        $facts.has_web_config = $true
        [xml]$xml = [System.IO.File]::ReadAllText($file)
        $cfg = $xml.configuration
        if ($null -eq $cfg) { return $facts }

        $web = $cfg.'system.web'
        if ($web) {
            if ($web.compilation) {
                $facts.debug_compilation = ("$($web.compilation.debug)" -eq 'true')
                $facts.target_framework  = "$($web.compilation.targetFramework)"
            }
            if ($web.customErrors) { $facts.custom_errors = "$($web.customErrors.mode)" }
            if ($web.trace)        { $facts.trace_enabled = ("$($web.trace.enabled)" -eq 'true') }
            if ($web.sessionState) { $facts.session_state = "$($web.sessionState.mode)" }
            if ($web.httpRuntime) {
                if ($web.httpRuntime.executionTimeout) { $facts.execution_timeout = [int]$web.httpRuntime.executionTimeout }
                if ($web.httpRuntime.maxRequestLength) { $facts.max_request_kb    = [int]$web.httpRuntime.maxRequestLength }
                if ($web.httpRuntime.targetFramework -and -not $facts.target_framework) {
                    $facts.target_framework = "$($web.httpRuntime.targetFramework)"
                }
            }
        }

        $ws = $cfg.'system.webServer'
        if ($ws -and $ws.aspNetCore) {
            $facts.aspnetcore_stdout  = ("$($ws.aspNetCore.stdoutLogEnabled)" -eq 'true')
            $facts.aspnetcore_hosting = "$($ws.aspNetCore.hostingModel)"
        }

        if ($cfg.connectionStrings -and $cfg.connectionStrings.add) {
            foreach ($cs in @($cfg.connectionStrings.add)) {
                $raw = "$($cs.connectionString)"
                if (-not $raw) { continue }
                $server = $null; $database = $null; $integrated = $false; $encrypt = $null
                foreach ($pair in ($raw -split ';')) {
                    $kv = $pair -split '=', 2
                    if ($kv.Count -ne 2) { continue }
                    $k = $kv[0].Trim().ToLower()
                    $v = $kv[1].Trim()
                    switch ($k) {
                        'server'             { $server = $v }
                        'data source'        { $server = $v }
                        'addr'               { $server = $v }
                        'address'            { $server = $v }
                        'network address'    { $server = $v }
                        'database'           { $database = $v }
                        'initial catalog'    { $database = $v }
                        'integrated security'{ $integrated = ($v -match '^(true|sspi|yes)$') }
                        'trusted_connection' { $integrated = ($v -match '^(true|sspi|yes)$') }
                        'encrypt'            { $encrypt = $v }
                    }
                }
                $facts.connection_strings += [ordered]@{
                    name        = "$($cs.name)"
                    provider    = "$($cs.providerName)"
                    server      = $server
                    database    = $database
                    integrated  = $integrated
                    encrypt     = $encrypt
                    # Deliberately NOT the connection string.
                    credential  = $(if ($integrated) { 'integrated' } elseif ($raw -match '(?i)(password|pwd)\s*=') { 'stored_password' } else { 'none' })
                }
            }
        }
    } catch {
        Add-CollectionError -Stage 'applications.config' -Message "$file : $($_.Exception.Message)"
    }
    return $facts
}

if (-not (Test-OutOfTime 'applications') -and $IncludeInventory -and -not $SkipApplications) {
    try {
        if ($iisProvider) {
            foreach ($site in (Get-ChildItem 'IIS:\Sites' -ErrorAction SilentlyContinue)) {
                # Bounded from the inside. The guard at the top of this section is
                # read once, before any of the work; on a node with a hundred
                # sites that is the difference between stopping on time and
                # running until the caller gives up and discards everything.
                if (Test-OutOfTime 'applications') { $result.truncated['applications'] = 'stopped at the time limit'; break }
                $apps = @()
                # The root application is not returned by Get-WebApplication -
                # it lives on the site itself - and it is the one that serves
                # most traffic on most sites, so it has to be synthesised.
                $apps += [ordered]@{
                    path          = '/'
                    pool          = "$($site.ApplicationPool)"
                    physical_path = "$($site.PhysicalPath)"
                }
                foreach ($a in (Get-WebApplication -Site $site.Name -ErrorAction SilentlyContinue)) {
                    $apps += [ordered]@{
                        path          = "$($a.path)"
                        pool          = "$($a.applicationPool)"
                        physical_path = "$($a.PhysicalPath)"
                    }
                }
                foreach ($a in $apps) {
                    # Bounded from the inside. The guard at the top of this section is
                    # read once, before any of the work; on a node with a hundred
                    # applications that is the difference between stopping on time and
                    # running until the caller gives up and discards everything.
                    if (Test-OutOfTime 'applications') { $result.truncated['applications'] = 'stopped at the time limit'; break }
                    $phys = $a.physical_path
                    if ($phys) { $phys = [Environment]::ExpandEnvironmentVariables($phys) }
                    $deploy = Get-AppDeployInfo -Path $phys
                    $facts  = Get-AppConfigFacts -Path $phys
                    $result.applications += [ordered]@{
                        site            = "$($site.Name)"
                        site_id         = [int]$site.Id
                        path            = $a.path
                        app_pool        = $a.pool
                        physical_path   = $phys
                        exists          = $deploy.exists
                        last_deploy_utc = $deploy.last_deploy_utc
                        web_config_utc  = $deploy.web_config_utc
                        assembly_count  = $deploy.assembly_count
                        assemblies      = $deploy.assemblies
                        config          = $facts
                    }
                }
            }
        } else {
            # appcmd fallback. `list apps` carries the pool; `list vdirs`
            # carries the physical path, and the two join on APP.NAME.
            $appcmd = Join-Path $env:windir 'system32\inetsrv\appcmd.exe'
            if (Test-Path $appcmd) {
                $physByApp = @{}
                try {
                    [xml]$vdirXml = (& $appcmd list vdirs /xml 2>$null) -join "`n"
                    foreach ($v in $vdirXml.appcmd.VDIR) {
                        $an = [string]$v.'APP.NAME'
                        if ($an -and [string]$v.path -eq '/') { $physByApp[$an] = [string]$v.physicalPath }
                    }
                } catch { }
                try {
                    [xml]$appsXml = (& $appcmd list apps /xml 2>$null) -join "`n"
                    foreach ($a in $appsXml.appcmd.APP) {
                        # Bounded from the inside. The guard at the top of this section is
                        # read once, before any of the work; on a node with a hundred
                        # applications that is the difference between stopping on time and
                        # running until the caller gives up and discards everything.
                        if (Test-OutOfTime 'applications') { $result.truncated['applications'] = 'stopped at the time limit'; break }
                        $an   = [string]$a.'APP.NAME'
                        $site = ($an -split '/', 2)[0]
                        $path = [string]$a.path
                        $phys = $physByApp[$an]
                        if ($phys) { $phys = [Environment]::ExpandEnvironmentVariables($phys) }
                        $deploy = Get-AppDeployInfo -Path $phys
                        $facts  = Get-AppConfigFacts -Path $phys
                        $result.applications += [ordered]@{
                            site            = $site
                            site_id         = 0
                            path            = $path
                            app_pool        = [string]$a.'APPPOOL.NAME'
                            physical_path   = $phys
                            exists          = $deploy.exists
                            last_deploy_utc = $deploy.last_deploy_utc
                            web_config_utc  = $deploy.web_config_utc
                            assembly_count  = $deploy.assembly_count
                            assemblies      = $deploy.assemblies
                            config          = $facts
                            source          = 'appcmd'
                        }
                    }
                } catch {
                    Add-CollectionError -Stage 'applications.appcmd' -Message $_.Exception.Message
                }
            }
        }
    } catch {
        Add-CollectionError -Stage 'applications' -Message $_.Exception.Message
    }
}

Mark-Stage 'applications'

# --------------------------------------------------------------------------- #
# 9. Outbound dependencies - what each worker process is actually talking to.
#
# This is the block that turns a list of servers into a map. Every established
# TCP connection owned by a w3wp is an edge from an application pool to
# something else in the estate: a database, a directory, a message broker,
# another web tier. No agent, no instrumentation, no code change - the
# operating system already knows, and it will answer over WinRM.
#
# It is also the answer to "what is making this application slow" when the
# application itself is idle: a pool with 200 established connections to one
# SQL listener and 2% CPU is waiting on that listener, and the map says so.
# --------------------------------------------------------------------------- #
$portKinds = @{
    1433 = 'sql_server'; 1434 = 'sql_server'; 3306 = 'mysql'; 5432 = 'postgres'
    1521 = 'oracle';     389  = 'ldap';       636  = 'ldaps'; 3268 = 'ldap_gc'
    3269 = 'ldap_gc';    88   = 'kerberos';   464  = 'kerberos'; 53 = 'dns'
    25   = 'smtp';       587  = 'smtp';       465  = 'smtp';  6379 = 'redis'
    11211= 'memcached';  5672 = 'amqp';       5671 = 'amqp';  9200 = 'elasticsearch'
    27017= 'mongodb';    445  = 'smb';        21   = 'ftp';   80   = 'http'
    8080 = 'http';       8008 = 'http';       443  = 'https'; 8443 = 'https'
}

try {
    $poolByPid = @{}
    foreach ($wp in $result.worker) { $poolByPid["$($wp.pid)"] = $wp.app_pool }

    $conns = @()
    try {
        $conns = @(Get-NetTCPConnection -State Established -ErrorAction Stop |
                   Where-Object { $poolByPid.ContainsKey("$($_.OwningProcess)") })
    } catch {
        # Server 2008 R2 has no Get-NetTCPConnection. netstat -ano is ugly and
        # universal, and this estate is old enough that "universal" wins.
        foreach ($line in (& netstat.exe -ano 2>$null)) {
            $f = ($line.Trim() -split '\s+')
            if ($f.Count -lt 5 -or $f[0] -ne 'TCP' -or $f[3] -ne 'ESTABLISHED') { continue }
            $owner = $f[4]
            if (-not $poolByPid.ContainsKey($owner)) { continue }
            $remote = $f[2]
            $idx = $remote.LastIndexOf(':')
            if ($idx -lt 0) { continue }
            $conns += [pscustomobject]@{
                RemoteAddress = $remote.Substring(0, $idx).Trim('[', ']')
                RemotePort    = [int]$remote.Substring($idx + 1)
                OwningProcess = [int]$owner
            }
        }
    }

    # Reverse DNS is cached per address for the life of this run. In an
    # air-gapped estate a miss can cost a second, and the same SQL listener
    # will appear on a hundred connections.
    $nameCache = @{}
    $edges = @{}
    foreach ($c in $conns) {
        # Bounded from the inside. The guard at the top of this section is
        # read once, before any of the work; on a node with a hundred
        # connections that is the difference between stopping on time and
        # running until the caller gives up and discards everything.
        if (Test-OutOfTime 'dependencies') { $result.truncated['dependencies'] = 'stopped at the time limit'; break }
        $addr = "$($c.RemoteAddress)"
        $port = [int]$c.RemotePort
        if (-not $addr -or $addr -eq '0.0.0.0' -or $addr -eq '::') { continue }
        $pool = $poolByPid["$($c.OwningProcess)"]
        $key  = "$pool|$addr|$port"
        if ($edges.ContainsKey($key)) {
            $edges[$key].connections++
            continue
        }
        if (-not $nameCache.ContainsKey($addr)) {
            $nameCache[$addr] = $(
                if ($addr -eq '127.0.0.1' -or $addr -eq '::1') { $env:COMPUTERNAME }
                else { try { [System.Net.Dns]::GetHostEntry($addr).HostName } catch { $null } }
            )
        }
        $edges[$key] = [ordered]@{
            app_pool     = $pool
            pid          = [int]$c.OwningProcess
            address      = $addr
            port         = $port
            target       = $nameCache[$addr]
            kind         = $(if ($portKinds.ContainsKey($port)) { $portKinds[$port] } else { 'other' })
            loopback     = ($addr -eq '127.0.0.1' -or $addr -eq '::1')
            connections  = 1
        }
    }
    $result.dependencies = @($edges.Values | Sort-Object -Property @{Expression = { $_.connections }; Descending = $true })
} catch {
    Add-CollectionError -Stage 'dependencies' -Message $_.Exception.Message
}

Mark-Stage 'dependencies'

# --------------------------------------------------------------------------- #
# 10. W3C access logs - per-URL latency, which is the only place the truth
#     about "what is slow" is written down.
#
# Performance counters give an average request execution time for a whole
# application. That number is useless the moment one endpoint is slow and
# forty are fast, which is the normal case. The access log has time-taken per
# request, so it can answer the actual question - WHICH url, how often, how
# slow at the 95th percentile, and what status it returned - and IIS is
# already writing it on every server in the estate.
#
# Only the tail of the current file is read, and only lines inside the
# lookback window are counted, so the cost is bounded regardless of how busy
# the site is.
# --------------------------------------------------------------------------- #
function Get-UrlShape {
    <#
        /orders/48213/lines and /orders/48214/lines are the same endpoint and
        must be counted together, or the top-slow list degenerates into a
        thousand rows of one hit each. Numeric, GUID and long-hex segments
        collapse to {id}.
    #>
    param([string]$Url)
    if (-not $Url) { return '/' }
    $parts = $Url.Split('/')
    $out = @()
    $n = 0
    foreach ($p in $parts) {
        if ($n -ge 8) { $out += '...'; break }
        if ($p -match '^\d+$' -or
            $p -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' -or
            $p -match '^[0-9a-fA-F]{16,}$') {
            $out += '{id}'
        } else {
            $out += $p.ToLower()
        }
        $n++
    }
    $joined = ($out -join '/')
    if (-not $joined) { return '/' }
    return $joined
}

function Get-Percentile {
    param([double[]]$Sorted, [double]$Q)
    if ($null -eq $Sorted -or $Sorted.Count -eq 0) { return 0 }
    $idx = [int][math]::Ceiling($Q * $Sorted.Count) - 1
    if ($idx -lt 0) { $idx = 0 }
    if ($idx -ge $Sorted.Count) { $idx = $Sorted.Count - 1 }
    return $Sorted[$idx]
}

if (-not (Test-OutOfTime 'logs') -and $IncludeLogs) {
    $logSince = (Get-Date).ToUniversalTime().AddMinutes(-$LogLookbackMinutes)
    $siteList = @($result.sites)
    foreach ($site in $siteList) {
        # Bounded from the inside. The guard at the top of this section is
        # read once, before any of the work; on a node with a hundred
        # sites that is the difference between stopping on time and
        # running until the caller gives up and discards everything.
        if (Test-OutOfTime 'logs') { $result.truncated['logs'] = 'stopped at the time limit'; break }
        $entry = [ordered]@{
            site          = $site.name
            site_id       = $site.id
            log_file      = $null
            note          = $null
            window_start  = $logSince.ToString('o')
            sampled_lines = 0
            requests      = 0
            bytes_sent    = 0
            time_taken    = @{}
            status        = @{}
            status_class  = @{}
            substatus     = @()
            slow_urls     = @()
            top_urls      = @()
            error_urls    = @()
        }
        try {
            $dir = $null
            try {
                $lf = Get-ItemProperty "IIS:\Sites\$($site.name)" -Name logFile -ErrorAction SilentlyContinue
                if ($lf -and $lf.logFile) {
                    if ("$($lf.logFile.enabled)" -eq 'False') { $entry.note = 'logging_disabled' }
                    $fmt = "$($lf.logFile.logFormat)"
                    if ($fmt -and $fmt -ne 'W3C') { $entry.note = "unsupported_format:$fmt" }
                    $dir = "$($lf.logFile.directory)"
                }
            } catch { }
            if (-not $dir) { $dir = '%SystemDrive%\inetpub\logs\LogFiles' }
            $dir = [Environment]::ExpandEnvironmentVariables($dir)
            $siteDir = Join-Path $dir ("W3SVC" + $site.id)
            if (-not (Test-Path -LiteralPath $siteDir)) {
                if (-not $entry.note) { $entry.note = 'no_log_directory' }
                $result.logs += $entry
                continue
            }
            $latest = Get-ChildItem -LiteralPath $siteDir -Filter '*.log' -File -ErrorAction SilentlyContinue |
                      Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
            if (-not $latest) {
                if (-not $entry.note) { $entry.note = 'no_log_file' }
                $result.logs += $entry
                continue
            }
            $entry.log_file = $latest.Name
            if ($latest.LastWriteTimeUtc -lt $logSince) {
                # Nothing written in the window. That is a finding in itself on
                # a site that is supposed to be serving traffic.
                $entry.note = 'no_traffic_in_window'
                $result.logs += $entry
                continue
            }

            # The #Fields header is written at the top of each file and again
            # whenever the field selection changes. Never assume the default
            # column order - a site with cs(User-Agent) turned off shifts
            # every index after it, and time-taken would be read as a status
            # code.
            $fields = $null
            foreach ($h in (Get-Content -LiteralPath $latest.FullName -TotalCount 12 -ErrorAction SilentlyContinue)) {
                if ($h -like '#Fields:*') { $fields = ($h.Substring(8).Trim() -split '\s+') }
            }
            if (-not $fields) {
                $entry.note = 'no_fields_header'
                $result.logs += $entry
                continue
            }
            $ix = @{}
            for ($i = 0; $i -lt $fields.Count; $i++) { $ix[$fields[$i]] = $i }
            foreach ($required in @('date', 'time', 'cs-uri-stem', 'sc-status', 'time-taken')) {
                if (-not $ix.ContainsKey($required)) {
                    $entry.note = "missing_field:$required"
                    break
                }
            }
            if ($entry.note -like 'missing_field*') { $result.logs += $entry; continue }

            $lines = @(Get-Content -LiteralPath $latest.FullName -Tail $LogSampleLines -ErrorAction SilentlyContinue)
            $entry.sampled_lines = $lines.Count

            $iDate = $ix['date']; $iTime = $ix['time']; $iUri = $ix['cs-uri-stem']
            $iStatus = $ix['sc-status']; $iTaken = $ix['time-taken']
            $iMethod = $(if ($ix.ContainsKey('cs-method')) { $ix['cs-method'] } else { -1 })
            $iSub    = $(if ($ix.ContainsKey('sc-substatus')) { $ix['sc-substatus'] } else { -1 })
            $iWin32  = $(if ($ix.ContainsKey('sc-win32-status')) { $ix['sc-win32-status'] } else { -1 })
            $iBytes  = $(if ($ix.ContainsKey('sc-bytes')) { $ix['sc-bytes'] } else { -1 })

            $urlStats  = @{}
            $statusMap = @{}
            $subMap    = @{}
            $allTaken  = New-Object System.Collections.Generic.List[double]
            $bytesSent = [int64]0
            $matched   = 0

            foreach ($line in $lines) {
                if (-not $line -or $line[0] -eq '#') { continue }
                $f = $line.Split(' ')
                if ($f.Count -le $iTaken) { continue }
                $stamp = $null
                try { $stamp = [datetime]::ParseExact("$($f[$iDate]) $($f[$iTime])", 'yyyy-MM-dd HH:mm:ss', $null) } catch { continue }
                if ($stamp -lt $logSince) { continue }
                $matched++

                $taken = 0.0
                [double]::TryParse($f[$iTaken], [ref]$taken) | Out-Null
                $allTaken.Add($taken)

                $status = $f[$iStatus]
                if (-not $statusMap.ContainsKey($status)) { $statusMap[$status] = 0 }
                $statusMap[$status]++

                if ($iSub -ge 0 -and $f.Count -gt $iSub -and ([int]$status -ge 400)) {
                    $w32 = $(if ($iWin32 -ge 0 -and $f.Count -gt $iWin32) { $f[$iWin32] } else { '0' })
                    $sk = "$status.$($f[$iSub])|$w32"
                    if (-not $subMap.ContainsKey($sk)) { $subMap[$sk] = 0 }
                    $subMap[$sk]++
                }

                if ($iBytes -ge 0 -and $f.Count -gt $iBytes) {
                    $b = 0L
                    [int64]::TryParse($f[$iBytes], [ref]$b) | Out-Null
                    $bytesSent += $b
                }

                $shape = Get-UrlShape $f[$iUri]
                if ($iMethod -ge 0 -and $f.Count -gt $iMethod) { $shape = "$($f[$iMethod]) $shape" }
                if (-not $urlStats.ContainsKey($shape)) {
                    $urlStats[$shape] = [ordered]@{
                        url = $shape; hits = 0; errors = 0; server_errors = 0
                        total = 0.0; max = 0.0
                        samples = (New-Object System.Collections.Generic.List[double])
                    }
                }
                $u = $urlStats[$shape]
                $u.hits++
                $u.total += $taken
                if ($taken -gt $u.max) { $u.max = $taken }
                # Cap the per-URL sample so one hot endpoint cannot grow an
                # unbounded list on a busy server.
                if ($u.samples.Count -lt 2000) { $u.samples.Add($taken) }
                $sc = 0
                [int]::TryParse($status, [ref]$sc) | Out-Null
                if ($sc -ge 400) { $u.errors++ }
                if ($sc -ge 500) { $u.server_errors++ }
            }

            $entry.requests   = $matched
            $entry.bytes_sent = $bytesSent

            if ($matched -gt 0) {
                $sorted = [double[]](($allTaken | Sort-Object))
                $entry.time_taken = [ordered]@{
                    avg = [math]::Round((($allTaken | Measure-Object -Sum).Sum / $matched), 1)
                    p50 = Get-Percentile -Sorted $sorted -Q 0.50
                    p90 = Get-Percentile -Sorted $sorted -Q 0.90
                    p95 = Get-Percentile -Sorted $sorted -Q 0.95
                    p99 = Get-Percentile -Sorted $sorted -Q 0.99
                    max = Get-Percentile -Sorted $sorted -Q 1.0
                }
                $classes = @{ '2xx' = 0; '3xx' = 0; '4xx' = 0; '5xx' = 0; 'other' = 0 }
                foreach ($k in $statusMap.Keys) {
                    $n = 0
                    [int]::TryParse($k, [ref]$n) | Out-Null
                    switch ([math]::Floor($n / 100)) {
                        2 { $classes['2xx'] += $statusMap[$k] }
                        3 { $classes['3xx'] += $statusMap[$k] }
                        4 { $classes['4xx'] += $statusMap[$k] }
                        5 { $classes['5xx'] += $statusMap[$k] }
                        default { $classes['other'] += $statusMap[$k] }
                    }
                }
                $entry.status       = $statusMap
                $entry.status_class = $classes
                $entry.substatus    = @($subMap.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 8 | ForEach-Object {
                    $bits = $_.Key -split '\|'
                    [ordered]@{ status = $bits[0]; win32 = $bits[1]; count = $_.Value }
                })

                $rows = @($urlStats.Values | ForEach-Object {
                    $s = [double[]](($_.samples | Sort-Object))
                    [ordered]@{
                        url           = $_.url
                        hits          = $_.hits
                        errors        = $_.errors
                        server_errors = $_.server_errors
                        avg_ms        = [math]::Round(($_.total / $_.hits), 1)
                        p95_ms        = Get-Percentile -Sorted $s -Q 0.95
                        max_ms        = $_.max
                        # Total time is what actually costs the server. A
                        # 300 ms endpoint hit 10,000 times hurts more than a
                        # 9-second one hit twice, and only this column says so.
                        total_ms      = [math]::Round($_.total, 0)
                    }
                })
                # Slowest by p95, but only endpoints with enough hits to mean
                # anything - otherwise a single cold-start request wins every
                # time and the list is noise.
                $entry.slow_urls  = @($rows | Where-Object { $_.hits -ge 3 } | Sort-Object -Property @{Expression = { $_.p95_ms }; Descending = $true } | Select-Object -First $TopUrlCount)
                $entry.top_urls   = @($rows | Sort-Object -Property @{Expression = { $_.total_ms }; Descending = $true } | Select-Object -First $TopUrlCount)
                $entry.error_urls = @($rows | Where-Object { $_.errors -gt 0 } | Sort-Object -Property @{Expression = { $_.errors }; Descending = $true } | Select-Object -First $TopUrlCount)
            }
        } catch {
            Add-CollectionError -Stage 'logs' -Message "$($site.name): $($_.Exception.Message)"
            if (-not $entry.note) { $entry.note = 'parse_failed' }
        }
        $result.logs += $entry
    }
}

# Depth 7 keeps nested binding/schedule arrays and the per-URL log
# rollups inside each site's log entry intact.
# The final section has no banner after it to trigger a mark.
Mark-Stage 'logs'
$result.timings['total'] = [int]$stageWatch.ElapsedMilliseconds

$result | ConvertTo-Json -Depth 7 -Compress
