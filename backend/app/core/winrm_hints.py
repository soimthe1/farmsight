"""Turn a raw WinRM transport error into something an operator can act on.

Why this exists: the error strings that surface from pypsrp/requests are
accurate but useless at 2am - "HTTP 400", "connection refused",
"unencrypted traffic is currently disabled" say nothing about which of the
several possible causes applies or what to type to fix it. Every entry here
maps a signature that actually appears in the wild to a ranked set of causes
and the exact command that addresses each one, with a note about where to run
it (the IIS node, or the host running this monitor).

Deliberately conservative: where a signature genuinely has more than one
plausible cause - HTTP 400 being the worst offender - all of them are listed
in likelihood order rather than guessing one and sending the operator down the
wrong path.

There is no way to enable WinRM *through* WinRM: it is the transport, so if it
is off, this application cannot turn it on. That's a property of agentless
monitoring, not a gap in this implementation, which is why the remediation for
the "not listening" case is a Group Policy / PsExec / SCCM instruction rather
than a button in the UI.
"""
from __future__ import annotations

from typing import Any

# The one-time, per-node bootstrap. Everything else assumes WinRM is at least
# answering.
_ENABLE_CMD = "Enable-PSRemoting -Force -SkipNetworkProfileCheck"
_FIREWALL_CMD = 'Enable-NetFirewallRule -DisplayGroup "Windows Remote Management"'


def _hint(
    cause: str,
    fix: str,
    commands: list[str],
    run_on: str = "node",
    causes: list[dict[str, Any]] | None = None,
    at_scale: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "cause": cause,
        "fix": fix,
        "commands": commands,
        "run_on": run_on,          # "node" | "monitor"
        "causes": causes or [],    # populated only for genuinely ambiguous errors
        # Which fleet-wide playbook applies depends on what's broken: enabling
        # WinRM can't be done over WinRM, but installing a Windows feature on a
        # node whose WinRM already works certainly can. Handing an operator the
        # wrong one of those is how they end up running Enable-PSRemoting
        # against a node whose remoting was never the problem.
        "at_scale": AT_SCALE_WINRM if at_scale is None else at_scale,
    }


# Shown alongside every hint: the answer to "I have hundreds of servers and I
# am not logging into each one."
AT_SCALE_WINRM = {
    "summary": "To enable WinRM across many nodes without signing in to each one",
    "options": [
        {
            "method": "Group Policy (preferred for a domain)",
            "detail": "Computer Configuration -> Policies -> Administrative Templates -> Windows "
                      "Components -> Windows Remote Management (WinRM) -> WinRM Service -> "
                      "'Allow remote server management through WinRM' = Enabled (listener "
                      "IPv4/IPv6 filter '*'). Then set the 'Windows Remote Management "
                      "(WS-Management)' service to Automatic under Preferences -> Control Panel "
                      "Settings -> Services, and enable the 'Windows Remote Management (HTTP-In)' "
                      "predefined firewall rule. Applies on the next policy refresh - no sign-in "
                      "to any node.",
            "commands": [],
        },
        {
            "method": "PsExec (works even where WinRM is off)",
            "detail": "PsExec reaches the node over SMB rather than WinRM, so it can perform the "
                      "one-time bootstrap that WinRM itself cannot. Invoke-Command is NOT an "
                      "option here - it needs the very thing being enabled.",
            "commands": [
                f'psexec \\\\NODE -u DOMAIN\\admin -p "PASSWORD" powershell -Command "{_ENABLE_CMD}"',
            ],
        },
        {
            "method": "Scheduled task / SCCM / Ansible",
            "detail": "Any existing configuration-management channel can run the same one-line "
                      "bootstrap; nothing about it is specific to this product.",
            "commands": [_ENABLE_CMD],
        },
    ],
}


_FEATURE_CMD = "Install-WindowsFeature Web-Scripting-Tools"

# For problems on a node whose WinRM is already working - so unlike the WinRM
# bootstrap, Invoke-Command is a legitimate (and the easiest) way to fix the
# whole fleet from one place.
AT_SCALE_FEATURE = {
    "summary": "To install the IIS scripting tools across many nodes at once",
    "options": [
        {
            "method": "Invoke-Command (WinRM already works on these nodes)",
            "detail": "This is the one case where remoting is available for the fix, because the "
                      "thing that is missing is not remoting. Run it from any management host "
                      "against as many nodes as you like.",
            "commands": [
                "$nodes = 'web-01','web-02','web-03'",
                f"Invoke-Command -ComputerName $nodes -ScriptBlock {{ {_FEATURE_CMD} }}",
            ],
        },
        {
            "method": "Group Policy / SCCM software installation",
            "detail": "Deploy the Web-Scripting-Tools feature as part of the standard IIS server "
                      "build so newly-provisioned nodes are monitorable without a follow-up step.",
            "commands": [_FEATURE_CMD],
        },
        {
            "method": "Do nothing (the collector falls back automatically)",
            "detail": "collect_node.ps1 falls back to appcmd.exe, which exists on every host with "
                      "the IIS role, so sites and pools are still collected without this feature. "
                      "Installing it additionally recovers the per-pool recycling, rapid-fail and "
                      "processModel settings that the configuration-review rules need, and the "
                      "physical path of each site.",
            "commands": [],
        },
    ],
}


def hint_for(error: str | None) -> dict[str, Any]:
    """Best available remediation for a node's error text.

    Handles both raw WinRM transport errors and the collection-degraded
    summaries this application generates itself (see
    Orchestrator._collection_warning) - those describe a node whose WinRM is
    perfectly healthy, so they must never be answered with WinRM advice.
    """
    text = (error or "").lower()

    # --- our own collection-degraded summaries --------------------------- #
    # Checked first: these are app-generated strings about a node that IS
    # reachable, and every WinRM signature below would be the wrong answer.
    if "no sites and no application pools" in text or "iis powershell provider" in text:
        return _hint(
            cause="WinRM on this node is working - the node answered. What failed is the inventory "
                  "stage: the IIS PowerShell provider (the IIS:\\ drive) is not available, so "
                  "sites and application pools could not be read.",
            fix="Install the IIS management scripting tools on the node. Note the collector also "
                "falls back to appcmd.exe on its own, so inventory should appear on the next "
                "inventory cycle even before you do this.",
            commands=[
                _FEATURE_CMD,
                "Get-Module -ListAvailable WebAdministration   # confirm it is now present",
            ],
            at_scale=AT_SCALE_FEATURE,
        )

    if "collection stage errors" in text:
        stage_note = ""
        if "webadmin" in text or "inventory" in text:
            stage_note = (" The webadmin/inventory stages are the ones that read sites, pools and "
                          "worker processes, which is why those panels are empty.")
        return _hint(
            cause="WinRM on this node is working - the node answered and returned data. Individual "
                  "collection stages inside the script failed, so the data is incomplete rather "
                  "than absent." + stage_note,
            fix="The failing stage names and their exact messages are in the error text above. The "
                "most common cause by far is the IIS scripting tools not being installed; after "
                "that, the service account lacking rights to read performance counters or WMI.",
            commands=[
                _FEATURE_CMD,
                "# Service account rights - add it to these local groups on the node:",
                "Add-LocalGroupMember -Group 'Performance Monitor Users' -Member 'DOMAIN\\svc-farmsight'",
                "Add-LocalGroupMember -Group 'Remote Management Users'   -Member 'DOMAIN\\svc-farmsight'",
            ],
            at_scale=AT_SCALE_FEATURE,
        )

    if "partial collection" in text:
        return _hint(
            cause="WinRM on this node is working. The collection script reached its time limit "
                  "and stopped, so the stages named above are missing or cut short.",
            fix="Give the node more time, or reduce what it has to read. The node page shows "
                "the slowest stage.",
            commands=[
                "# config/config.yaml (and config.prod.yaml), section collection:",
                "#   node_cycle_budget_seconds       - metrics cycle (every 20s)",
                "#   inventory_cycle_budget_seconds  - inventory cycle (every 5 min)",
            ],
            run_on="monitor",
            at_scale={},
        )

    if "exceeded" in text and "budget" in text or "still running" in text:
        return _hint(
            cause="The node answered, but not within the time allowed for one collection. "
                  "Usually a large node (many pools/sites) or a node under heavy CPU load.",
            fix="Raise the budget in config, then check the node's slowest stage once a "
                "collection completes.",
            commands=[
                "# config/config.yaml, section collection: node_cycle_budget_seconds / "
                "inventory_cycle_budget_seconds",
            ],
            run_on="monitor",
            at_scale={},
        )

    if "maxshellsperuser" in text or "maximum number of concurrent shells" in text or "quota" in text:
        return _hint(
            cause="The node refused a new WinRM session: the monitoring account already has as "
                  "many open as the node allows (often left over from timed-out collections).",
            fix="Raise the quota on the node, or restart WinRM there to clear stale sessions.",
            commands=[
                'winrm set winrm/config/winrs @{MaxShellsPerUser="50"}',
                "Restart-Service WinRM   # clears stale shells immediately",
            ],
        )

    # --- not listening / nothing there ---------------------------------- #
    if any(s in text for s in (
        "connection refused", "actively refused", "failed to establish a new connection",
        "no connection could be made", "connectionrefusederror", "newconnectionerror",
    )):
        return _hint(
            cause="Nothing is listening on the WinRM port, so WinRM is almost certainly not "
                  "enabled on this node (or is bound to a different port).",
            fix="Run the WinRM bootstrap on the node itself, then confirm the listener.",
            commands=[
                _ENABLE_CMD,
                _FIREWALL_CMD,
                "winrm enumerate winrm/config/listener   # confirm: expect Transport=HTTP Port=5985",
            ],
        )

    # --- reachable but rejecting the request ---------------------------- #
    # --- faults in THIS monitor, not on the node ------------------------- #
    # Checked before any node-side signature. All three were found in a real
    # production log, and all three previously produced a raw library message
    # on a screen whose only visible setting was the node - so the operator
    # went and investigated a server that was behaving perfectly.
    if "gssapi" in text and ("no module named" in text or "requires the python" in text):
        return _hint(
            cause="This monitor cannot speak Kerberos. The container image does not carry the "
                  "gssapi library, so the Kerberos option cannot work here regardless of how the "
                  "node is configured.",
            fix="Use Negotiate instead - on a domain-joined node it obtains a Kerberos ticket "
                "where one is available and falls back to NTLM where it is not, which is what "
                "Kerberos was selected for. Nothing needs changing on the node.",
            commands=[],
            run_on="monitor",
            at_scale=None,
        )

    if "requests_credssp" in text or "requests-credssp" in text:
        return _hint(
            cause="This monitor cannot speak CredSSP. The container image does not carry the "
                  "requests-credssp library.",
            fix="Use Negotiate or NTLM. CredSSP is only required when the collection itself has "
                "to authenticate onward to a second machine, which this one does not.",
            commands=[],
            run_on="monitor",
            at_scale=None,
        )

    if ("nameresolutionerror" in text or "name or service not known" in text
            or "failed to resolve" in text or "getaddrinfo" in text
            or "temporary failure in name resolution" in text):
        return _hint(
            cause="The hostname could not be resolved from inside this monitor's container. The "
                  "node is not refusing the connection - the connection was never attempted, "
                  "because the name does not map to an address here.",
            fix="Use the fully-qualified name (host.example.local, not host). A container does not "
                "inherit the Windows DNS suffix search list, so a short name that resolves fine "
                "on your desktop resolves to nothing here. If the FQDN also fails, the container "
                "is using a resolver that cannot see internal records - check the DNS settings on "
                "the Docker host, or add the node to the compose file's extra_hosts. Also worth "
                "ruling out a typo: .exmple.local instead of .example.local resolves to nothing and "
                "produces this exact error.",
            commands=[
                "docker compose -f docker-compose.prod.yaml exec api getent hosts <hostname>",
                "docker compose -f docker-compose.prod.yaml exec api cat /etc/resolv.conf",
            ],
            run_on="monitor",
            at_scale=None,
        )

    if any(f"code: {c}" in text for c in (500, 502, 503, 504)):
        return _hint(
            cause="The node's HTTP layer answered with a server error and no WinRM message - "
                  "WinRM was busy or restarting (503 from HTTP.sys), hit an internal error (500), "
                  "or a proxy/firewall answered instead of the node (502/504). Usually brief.",
            fix="Collection retries once automatically. If it keeps happening on one node, check "
                "the WinRM event log there at the times shown, and whether a GPO restarts WinRM.",
            commands=[
                "Get-WinEvent -LogName Microsoft-Windows-WinRM/Operational -MaxEvents 50 | "
                "Where-Object LevelDisplayName -ne 'Information'",
                "Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Service Control Manager'} "
                "-MaxEvents 50 | Where-Object Message -match 'Windows Remote Management'",
                "winrm get winrm/config/service   # MaxConcurrentOperationsPerUser",
                "winrm get winrm/config/winrs     # MaxShellsPerUser, MaxMemoryPerShellMB",
            ],
        )

    if "400" in text or "bad request" in text:
        return _hint(
            cause="The node answered but rejected the request (HTTP 400). This one is genuinely "
                  "ambiguous - it means something is listening on that port and it did not like "
                  "what it received.",
            fix="Work through the causes below in order; the first two account for most cases.",
            commands=[
                "winrm enumerate winrm/config/listener   # is this really a WinRM listener?",
                "winrm get winrm/config/service          # check AllowUnencrypted and Auth",
            ],
            causes=[
                {
                    "cause": "The port is not actually a WinRM listener - something else (often an "
                             "IIS site or a proxy) is answering on it.",
                    "commands": [
                        "winrm enumerate winrm/config/listener",
                        "Get-NetTCPConnection -LocalPort 5985 -State Listen | "
                        "Select-Object OwningProcess",
                    ],
                },
                {
                    "cause": "Port/TLS mismatch - the node is configured for HTTPS (5986) but is "
                             "being contacted over HTTP on 5985, or the reverse.",
                    "commands": [
                        "# In this app: edit the node and set port 5986 with 'Use HTTPS' on",
                        "winrm enumerate winrm/config/listener",
                    ],
                },
                {
                    "cause": "Unencrypted traffic is refused and the negotiated auth could not "
                             "encrypt the payload (typical with Basic auth over plain HTTP).",
                    "commands": [
                        "# Prefer fixing this by using NTLM/Kerberos rather than allowing plaintext:",
                        "# in this app, set the node's Authentication to NTLM.",
                        "winrm get winrm/config/service   # inspect AllowUnencrypted / Auth",
                    ],
                },
                {
                    "cause": "A hardened WinRM configuration is rejecting the request shape - e.g. "
                             "MaxEnvelopeSizekb reduced below what a collection payload needs.",
                    "commands": [
                        "winrm get winrm/config",
                        "winrm set winrm/config @{MaxEnvelopeSizekb=\"8192\"}",
                    ],
                },
            ],
        )

    if ("401" in text or "unauthorized" in text or "credentials were rejected" in text
            or "failed to authenticate" in text):
        # One error, two different faults. The client sees the same 401 whether
        # the password was wrong or the logon succeeded and WinRM then refused
        # the account; only the node's own logs tell them apart. Found the hard
        # way: a correct password re-typed for twenty minutes whose account
        # simply was not a local administrator.
        return _hint(
            cause="WinRM refused this account (HTTP 401). That is either a rejected logon "
                  "(wrong password, missing domain prefix) or a logon that succeeded and that "
                  "WinRM then did not authorise - the two look identical from here.",
            fix="Check on the node which one it is, then fix that one.",
            commands=[
                "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-WinRM/Operational'; Id=192} -MaxEvents 3 | fl TimeCreated,Message",
                "# 'authorization of the user failed with error 5' = logon OK, account not allowed",
                "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 3 | fl TimeCreated,Message",
                "# 4625 with sub-status 0xC000006A / 0xC0000064 = wrong password / unknown user",
            ],
            causes=[
                {"cause": "Wrong password, or the credential has no domain. Domain accounts need "
                          "the Domain field set (CORP, not corp.local); a bare name is checked "
                          "against the wrong account database.",
                 "commands": ["# In this app: edit the credential, set Domain, re-enter the password"]},
                {"cause": "The logon succeeded but the account may not use WinRM: it is not a "
                          "local Administrator, or in Remote Management Users, on the node.",
                 "commands": [r"Add-LocalGroupMember -Group 'Remote Management Users' -Member 'CORP\svc-farmsight'",
                              r"Add-LocalGroupMember -Group 'Performance Monitor Users' -Member 'CORP\svc-farmsight'"]},
                {"cause": "A local (non-domain) account on a domain-joined node. Domain policy "
                          "usually filters or blocks local accounts over the network; use a "
                          "domain account.",
                 "commands": []},
                {"cause": "The monitor is connecting to the machine it runs on. Windows gives a "
                          "loopback logon a restricted token, so WinRM refuses even an "
                          "administrator. A monitor host cannot be its own node.",
                 "commands": []},
            ],
        )

    if "timed out" in text or "timeout" in text:
        return _hint(
            cause="The connection attempt went unanswered rather than being refused, which points "
                  "at a firewall silently dropping the packets between this monitor and the node.",
            fix="Confirm reachability from the host running this monitor, then open the port.",
            commands=[
                "Test-NetConnection NODE -Port 5985     # run from the monitor host",
                _FIREWALL_CMD + "   # run on the node",
            ],
            run_on="monitor",
        )

    if "certificate" in text or "ssl" in text or "certificate verify failed" in text:
        return _hint(
            cause="The HTTPS listener's certificate was not trusted by this monitor.",
            fix="Either trust the issuing CA on the monitor host, or use the HTTP listener with "
                "NTLM (which still encrypts the payload at the WinRM layer).",
            commands=[
                "winrm enumerate winrm/config/listener   # check the CertificateThumbprint",
                "# Or switch this node to port 5985 with 'Use HTTPS' off and NTLM auth.",
            ],
        )

    if "kerberos" in text or "spn" in text or "server not found in kerberos database" in text:
        return _hint(
            cause="Kerberos could not identify the target - usually a missing/duplicate SPN, or the "
                  "node being addressed by IP or short name instead of its FQDN.",
            fix="Address the node by FQDN, or switch it to NTLM.",
            commands=[
                "setspn -L NODE$                        # inspect the node's SPNs",
                "# In this app: use the node's full FQDN as the hostname, or set auth to NTLM.",
            ],
        )

    if "unencrypted" in text:
        return _hint(
            cause="The node refuses unencrypted WinRM traffic and the current auth method is not "
                  "encrypting the payload.",
            fix="Use NTLM or Kerberos rather than enabling plaintext traffic.",
            commands=[
                "# In this app: set the node's Authentication to NTLM (payload is then encrypted",
                "# even over the HTTP listener). Only if that is impossible:",
                'winrm set winrm/config/service @{AllowUnencrypted="true"}',
            ],
        )

    # --- fallback -------------------------------------------------------- #
    return _hint(
        cause="WinRM did not complete the request. The raw error is shown above.",
        fix="Confirm the listener, the firewall and the service account's rights on the node.",
        commands=[
            _ENABLE_CMD,
            "winrm enumerate winrm/config/listener",
            "Test-NetConnection NODE -Port 5985     # from the monitor host",
        ],
    )
