# ---------------------------------------------------------------------------
# farmsight dev/lab node image.
#
# A real Windows Server Core + IIS container, with WinRM enabled for a local
# (non-domain) account so farmsight's collector (pypsrp, NTLM auth,
# port 5985, see backend/app/collectors/winrm_collector.py) can reach it
# exactly the way it would reach a real IIS box.
#
# This validates the actual collection mechanics - WinRM auth, the
# WebAdministration PowerShell module, perf counters, WAS events - which
# nothing in the automated test suite touches. It does NOT validate:
#   - anything domain/LDAP related (containers are standalone, workgroup-style)
#   - perf counter behavior under Hyper-V isolation vs bare metal (can differ
#     slightly - if a threshold rule looks "off" here, sanity check against
#     Task Manager/perfmon inside the container before assuming a bug)
#
# IMPORTANT - build tag: pick a windowsservercore tag that matches your
# Windows Docker host's build for process isolation (the default and
# cheapest option). If the host build doesn't match, either change this tag
# to match, or run containers with `--isolation=hyperv` (requires Hyper-V
# enabled on the host, and nested virtualization if the host itself is a VM).
#   docker version   # check "OS/Arch" and server "Version" on the host
# Common tags: windowsservercore-ltsc2022, windowsservercore-ltsc2019
# ---------------------------------------------------------------------------
FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022

# Lab-only credentials for the WinRM/collection service account. Override at
# build time; these are throwaway local accounts on a throwaway container,
# never use anything resembling a real credential here.
ARG WINRM_USER=farmsight
ARG WINRM_PASSWORD=FarmSightLab!2026

SHELL ["powershell", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue';"]

# --- IIS management scripting tools -----------------------------------------
# The base image gives you IIS itself; farmsight's collect_node.ps1 needs
# the WebAdministration PowerShell module, which ships with this feature.
RUN Install-WindowsFeature -Name Web-Scripting-Tools

# --- a second app pool + site, so there's more than one thing to inventory --
# (kept trivial on purpose - the goal is exercising the collection/detection
# pipeline, not hosting a real application; see docker/iis-lab/README.md for
# how to generate load and trigger each detection rule against this.)
RUN Import-Module WebAdministration; \
    New-WebAppPool -Name 'LabPool' -Force; \
    New-Item -Path 'C:\inetpub\labsite' -ItemType Directory -Force | Out-Null; \
    Set-Content -Path 'C:\inetpub\labsite\index.html' -Value '<html><body><h1>farmsight lab site</h1></body></html>'; \
    New-Website -Name 'LabSite' -PhysicalPath 'C:\inetpub\labsite' -ApplicationPool 'LabPool' -Port 8081 -Force

# --- local (non-domain) service account for WinRM -----------------------
RUN $pw = ConvertTo-SecureString $env:WINRM_PASSWORD -AsPlainText -Force; \
    New-LocalUser -Name $env:WINRM_USER -Password $pw -PasswordNeverExpires -AccountNeverExpires -UserMayNotChangePassword:$false | Out-Null; \
    Add-LocalGroupMember -Group 'Administrators' -Member $env:WINRM_USER; \
    Add-LocalGroupMember -Group 'Performance Monitor Users' -Member $env:WINRM_USER; \
    Add-LocalGroupMember -Group 'Performance Log Users' -Member $env:WINRM_USER
ENV WINRM_USER=${WINRM_USER}
ENV WINRM_PASSWORD=${WINRM_PASSWORD}

# --- WinRM ------------------------------------------------------------------
# Enable-PSRemoting sets up the HTTP listener on 5985 and flips the WinRM
# service to Automatic start. NTLM auth against a local account works fine
# without a domain - the one gotcha is LocalAccountTokenFilterPolicy, which
# Windows sets by default in a way that silently downgrades *remote* local-
# account logons to a restricted (non-admin) token even when the account is
# in Administrators. Without this registry key, WinRM connects but perf
# counter / WMI calls fail with access-denied in a way that's confusing to
# debug. This is the #1 reason a "it connects but the script fails" workgroup
# WinRM setup goes wrong - see FIRST_DEPLOYMENT.md (step 3.4) if farmsight moves to
# domain-joined nodes later, where this restriction doesn't apply.
RUN Enable-PSRemoting -Force -SkipNetworkProfileCheck; \
    Set-Item -Path WSMan:\localhost\Service\AllowUnencrypted -Value $false; \
    Set-Item -Path WSMan:\localhost\Service\Auth\Basic -Value $false; \
    New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' \
        -Name LocalAccountTokenFilterPolicy -Value 1 -PropertyType DWord -Force | Out-Null; \
    New-NetFirewallRule -Name 'WinRM-HTTP-In' -DisplayName 'WinRM HTTP (5985)' \
        -Enabled True -Direction Inbound -Protocol TCP -LocalPort 5985 -Action Allow -ErrorAction SilentlyContinue | Out-Null

COPY start.ps1 C:\\start.ps1

EXPOSE 80 8081 5985

HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=5 \
    CMD powershell -NoProfile -Command "if ((Test-NetConnection -ComputerName localhost -Port 5985).TcpTestSucceeded) { exit 0 } else { exit 1 }"

ENTRYPOINT ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "C:\\start.ps1"]
