# FarmSight - production deployment

This guide installs FarmSight on a new server, step by step. You do not need to know the
project. Follow the sections in order and check the "Expected" result after each step.

Some words used below:
- **Image**: a packaged copy of the application. Both images (`farmsight/api` and
  `farmsight/web`) arrive together in one `.tar` file.
- **Container**: a running copy of an image. The application runs as three containers: `api`
  (the web API), `collector` (connects to the IIS servers every 20 seconds) and `web` (the user
  interface on port 8080).
- **Build PC**: the development computer that has the source code and internet access.
- **Target server**: the server where the application will run (Linux or Windows with Docker).
- **IIS server**: a Windows server running IIS that the application monitors. Nothing is installed
  on it; the application reads it remotely over WinRM (Windows Remote Management).

## 0. Before you start

Collect these values first. You will enter them in steps 3 and 4.

| Placeholder | What it is | Where to get it |
|---|---|---|
| `<SERVER>` | Hostname or IP of the target server | Your server administrator |
| `<POSTGRES_HOST>` | Hostname or IP of the PostgreSQL server (version 14 or later) | Your database administrator |
| `<POSTGRES_PASSWORD>` | Password you choose for the `farmsight` database login (step 3.1) | You choose it |
| `<INFLUX_HOST>` | Hostname or IP of the InfluxDB 3 server (port 8181) | Whoever runs InfluxDB |
| `<INFLUX_ORG>` | InfluxDB organisation name (any short name if your InfluxDB 3 has none, e.g. `ops`) | Whoever runs InfluxDB |
| `<INFLUX_TOKEN>` | InfluxDB token allowed to write and read the `farmsight` database (step 3.2) | Whoever runs InfluxDB |
| `<LLM_HOST>` | Hostname or IP of the Ollama server (port 11434). Optional: the app works without it | The team that runs the LLM server |
| `<GRAFANA_URL>` | Existing Grafana as `http://host:port`, reachable from the target server (step 3.3) | Whoever runs Grafana |
| `DOMAIN\svc-farmsight` | The read-only domain service account used to read the IIS servers (step 3.4). Replace `DOMAIN\svc-farmsight` with its real name | Your Active Directory administrator creates it |
| `<JWT_SECRET>` | A random secret, 64 characters (step 4) | You generate it |

Access you need:
- Administrator rights on the target server (or a user allowed to run Docker).
- A PostgreSQL login that may create databases and roles (step 3.1).
- Local administrator on every IIS server, once, to enable WinRM and grant the service account (step 3.4).

Time: about 1 hour, plus 10 minutes per IIS server, plus the image build (about 10 minutes).

## 1. Build (on the build PC)

Open PowerShell in the project folder and run:

```powershell
.\scripts\dev.ps1 build
```

Expected: the last lines say `Done: ...\dist\farmsight-<timestamp>.tar (about 225 MB)`.
If it fails with "docker" errors, start Docker Desktop and run the command again.

Copy these to a USB drive (or any transfer medium), keeping the `config` folder as a folder:

```
dist\farmsight-<timestamp>.tar
docker-compose.prod.yaml
.env.prod.example
config\config.yaml
config\config.prod.yaml
FIRST_DEPLOYMENT.md
```

## 2. Prerequisites (on the target server)

The target server needs Docker with the `docker compose` command (Linux containers), at least
2 CPU cores, 4 GB RAM and 10 GB free disk. Up to 100 IIS servers: 4 CPU / 4 GB is enough.

Create a folder named `farmsight` (for example `/opt/farmsight` on Linux or
`D:\Apps\farmsight` on Windows) and copy everything from step 1 into it:

```
farmsight/
  docker-compose.prod.yaml
  .env.prod.example
  FIRST_DEPLOYMENT.md
  farmsight-<timestamp>.tar
  config/
    config.yaml
    config.prod.yaml
```

Open a terminal in that folder (on Linux, use `sudo` in front of every `docker` command if your
user is not in the `docker` group) and check Docker:

```bash
docker --version
docker compose version
```

Expected: both print a version number. If `docker compose` is unknown, install the Docker Compose plugin.

Ports used on the target server: **8080** (user interface) and **8000** (API, used by the health
check). Check they are free:

```bash
docker ps --format "{{.Ports}}" | grep -E "8080|8000"
```

Expected: no output. If 8080 is taken, set `FARMSIGHT_WEB_PORT=<free port>` in `.env.prod` (no file
edit needed) and use that port everywhere below; for 8000, change the left number of `"8000:8000"`
in `docker-compose.prod.yaml`.

Open the user-interface port in the target server's firewall for the users' network, and again
whenever you change `FARMSIGHT_WEB_PORT`:

```bash
sudo firewall-cmd --permanent --add-port=8080/tcp && sudo firewall-cmd --reload   # RHEL / Rocky
sudo ufw allow 8080/tcp                                                            # Ubuntu / Debian
```

On a Windows host, from an administrator PowerShell (re-run after a port change; it replaces the rule):

```powershell
Get-NetFirewallRule -DisplayName 'FarmSight web console' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName 'FarmSight web console' -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow -Profile Domain,Private
```

The application serves
plain HTTP; if users must reach it over HTTPS, put your load balancer or reverse proxy (with the
certificate) in front of port 8080.

The target server must reach these (outbound). Check each one from the target server:

| To | Port | Check (Linux; on Windows use `Test-NetConnection <host> -Port <port>`) |
|---|---|---|
| PostgreSQL | 5432 | `nc -zv <POSTGRES_HOST> 5432` |
| InfluxDB | 8181 | `curl http://<INFLUX_HOST>:8181/health` |
| Ollama (optional) | 11434 | `curl http://<LLM_HOST>:11434/api/tags` |
| Grafana | its port | `curl <GRAFANA_URL>/api/health` |
| Domain controller | 389 | `nc -zv dc01.example.com 389` |
| Every IIS server | 5985 | `nc -zv <IIS_SERVER> 5985` (after step 3.4) |

Expected: each connects (`succeeded`/`open`, or a JSON answer). If one times out, ask the network
team to allow the target server to reach it.

## 3. External setup

### 3.1 PostgreSQL: database and login (on the database server, as a PostgreSQL superuser)

Run in `psql` (replace `<POSTGRES_PASSWORD>`):

```sql
CREATE ROLE farmsight LOGIN PASSWORD '<POSTGRES_PASSWORD>';
CREATE DATABASE farmsight OWNER farmsight ENCODING 'UTF8';
```

Expected: `CREATE ROLE` and `CREATE DATABASE`. The application creates its own tables on first
start. If the server only accepts listed clients, add a line for the target server to
`pg_hba.conf`, then reload PostgreSQL:

```
host  farmsight  farmsight  <SERVER>/32  scram-sha-256
```

Check from the target server: `psql "host=<POSTGRES_HOST> dbname=farmsight user=farmsight" -c "select 1"`
(if `psql` is installed there). Expected: one row with `1`.

### 3.2 InfluxDB 3: database and token (on the InfluxDB server)

```bash
influxdb3 create database farmsight
influxdb3 create token --admin
```

Expected: the second command prints a token; that is `<INFLUX_TOKEN>`. If your InfluxDB
administrator issues tokens differently, ask for one with read and write access to `farmsight`.
If `create database` says it already exists, that is fine.

### 3.3 Grafana (on the existing Grafana server)

Production uses your existing Grafana; the application shows its dashboards inside the
**Dashboards** page under `/grafana/`. In Grafana's configuration (`grafana.ini` or environment
variables), set and restart Grafana:

```ini
[server]
root_url = http://<SERVER>:8080/grafana/
serve_from_sub_path = true

[security]
allow_embedding = true

[auth.anonymous]
enabled = true
org_role = Viewer
```

Then add the data source and dashboard (Grafana UI, as a Grafana admin):
1. **Connections -> Data sources -> Add -> InfluxDB**. Name `FarmSight-Influx`, query language **SQL**,
   URL `http://<INFLUX_HOST>:8181`, database `farmsight`, token `<INFLUX_TOKEN>`, then **Save & test**.
   Expected: a green "OK".
2. **Dashboards -> New -> Import**, upload `grafana/dashboards/farmsight-overview.json` from the
   project folder on the build PC (copy it along in step 1 if Grafana is administered from the
   target side), select `FarmSight-Influx`, **Import**. Expected: the "FarmSight" dashboard
   opens (empty until the first collection).

### 3.4 Every IIS server: WinRM and the read-only service account

Run on **each IIS server**, in PowerShell **as Administrator**. Replace `DOMAIN\svc-farmsight` with
the real service account (a normal domain user, no admin rights, password set not to expire).

Enable WinRM (HTTP 5985) and open the firewall:

```powershell
Enable-PSRemoting -Force -SkipNetworkProfileCheck
Set-Item WSMan:\localhost\Service\Auth\Kerberos $true
Set-Item WSMan:\localhost\Service\Auth\Negotiate $true
Enable-NetFirewallRule -Name WINRM-HTTP-In-TCP
Install-WindowsFeature Web-Scripting-Tools     # IIS PowerShell module (WebAdministration)
```

Expected: no red errors. `Install-WindowsFeature` reports `Success True` (or `NoChangeNeeded`).

Grant the service account read-only access (remote PowerShell, performance counters, event
logs, IIS configuration and log files):

```powershell
$account = 'DOMAIN\svc-farmsight'
Add-LocalGroupMember -Group 'Remote Management Users' -Member $account
Add-LocalGroupMember -Group 'Performance Monitor Users' -Member $account
Add-LocalGroupMember -Group 'Performance Log Users' -Member $account
Add-LocalGroupMember -Group 'Event Log Readers' -Member $account

# Read (not write) on the IIS configuration, the HTTP.sys error logs and the site logs.
icacls "$env:windir\System32\inetsrv\config" /grant "${account}:(OI)(CI)RX"
icacls "$env:windir\System32\LogFiles\HTTPERR" /grant "${account}:(OI)(CI)RX"
icacls "$env:SystemDrive\inetpub\logs\LogFiles" /grant "${account}:(OI)(CI)RX"

# WMI: Enable + Remote Enable (read-only queries) on the IIS and CIM namespaces, inherited.
$sid = (New-Object Security.Principal.NTAccount $account).Translate([Security.Principal.SecurityIdentifier]).Value
foreach ($ns in 'root\WebAdministration', 'root\cimv2') {
    $sec = Get-WmiObject -Namespace $ns -Class __SystemSecurity
    $sd = $sec.PSBase.InvokeMethod('GetSecurityDescriptor', $null).Descriptor
    $trustee = ([wmiclass]'Win32_Trustee').CreateInstance(); $trustee.SidString = $sid
    $ace = ([wmiclass]'Win32_Ace').CreateInstance()
    $ace.AccessMask = 0x21; $ace.AceFlags = 0x2; $ace.AceType = 0; $ace.Trustee = $trustee
    $sd.DACL += $ace.PSObject.ImmediateBaseObject
    $sec.PSBase.InvokeMethod('SetSecurityDescriptor', @($sd.PSObject.ImmediateBaseObject)).ReturnValue
}
Restart-Service WinRM
```

Expected: each `icacls` line says `Successfully processed 1 files`, the WMI loop prints `0`
twice, and there are no red errors. If site logs
live elsewhere than `C:\inetpub\logs\LogFiles`, run the same `icacls` line on that folder.

Check from the IIS server itself:

```powershell
Test-WSMan -ComputerName localhost
Get-LocalGroupMember -Group 'Remote Management Users'
```

Expected: `Test-WSMan` prints `wsmid ... ProtocolVersion`, and the account is listed.

Notes:
- If an IIS server cannot grant these rights (strict hardening), putting the account in the local
  `Administrators` group also works; the application only reads.
- Address IIS servers by their full DNS name (`web-01.example.local`), not a short name.
- Use authentication `negotiate` (Kerberos) for domain-joined servers. `ntlm` also works.

## 4. Configuration (on the target server, in the `farmsight` folder)

`config/config.prod.yaml` lists every setting of `config/config.yaml` with its production value.
Its defaults expect PostgreSQL, InfluxDB and Grafana on the target server itself (`host.docker.internal`
from inside the containers) and an Ollama server reachable as `ollama`. Put your own values in
`config/local/config.prod.yaml` (git-ignored, merged last, same keys), so the committed files stay neutral:

```yaml
app:
  environment: airgap
  public_url: http://localhost:8080      # http://<SERVER>:8080 if users open it from other machines
postgres:
  host: host.docker.internal             # or <POSTGRES_HOST>
influx:
  url: http://host.docker.internal:8181  # or http://<INFLUX_HOST>:8181
grafana:
  url: http://host.docker.internal:3000  # or <GRAFANA_URL>
ldap:
  server: ldap://dc01.example.com:389    # your domain controller
  base_dn: DC=example,DC=com
  user_dn_template: '{username}@example.com'
```

- Without an LLM server, set `enabled: false` under `llm:`.
- Never use `localhost` or `127.0.0.1` for a server address: inside a container that is the
  container itself. For something running on the target server itself use `host.docker.internal`.
- Indentation matters in YAML: use spaces, exactly as shown.

If Grafana does not listen on port 3000 of the target server, also set `GRAFANA_UPSTREAM_URL` in `.env.prod`
(the address nginx proxies `/grafana/` to) to the same address.

Create the secrets file:

```bash
cp .env.prod.example .env.prod          # Linux
copy .env.prod.example .env.prod        # Windows
```

Open `.env.prod` and fill in:

| Variable | Value |
|---|---|
| `FARMSIGHT_SECURITY_JWT_SECRET` | `<JWT_SECRET>`: generate with `openssl rand -hex 32` (Linux) or `-join ((1..64) \| % { '{0:x}' -f (Get-Random -Max 16) })` (PowerShell). Set it once: changing it later makes every stored IIS credential unreadable |
| `FARMSIGHT_SECURITY_ADMIN_USER` | The one AD account that is administrator, e.g. `farmsight-admin` (no password here; AD checks it). Every other AD user signs in read-only |
| `FARMSIGHT_POSTGRES_PASSWORD` | `<POSTGRES_PASSWORD>` |
| `FARMSIGHT_INFLUX_TOKEN` | `<INFLUX_TOKEN>` |

Leave the other lines empty. On Windows, make sure the file is saved as `.env.prod`, not
`.env.prod.txt` (check with `dir /a`).

## 5. First start

Load the images (use the real file name):

```bash
docker load -i farmsight-<timestamp>.tar
```

Expected: `Loaded image: farmsight/api:1.0.0` and `Loaded image: farmsight/web:1.0.0`.

Start the application:

```bash
docker compose -f docker-compose.prod.yaml --env-file .env.prod up -d
```

Expected: `Container farmsight-api-1  Started`, then `collector-1` and `web-1`. The `api`
container creates the database tables on its first start; there is no separate migration step.
If it says `couldn't find env file`, `.env.prod` is missing or misnamed (step 4).

## 6. Verify

Wait one minute, then:

```bash
docker compose -f docker-compose.prod.yaml ps
```

Expected: `api` shows `Up ... (healthy)`; `collector` and `web` show `Up`.

```bash
docker compose -f docker-compose.prod.yaml logs api | grep -E "api_started|Refusing|config_env_ignored"
curl http://localhost:8000/healthz
curl http://localhost:8080/api/v1/health
```

Expected: a log line with `"event": "api_started"` and `"environment": "airgap"`, no `Refusing`
or `config_env_ignored` lines; `/healthz` answers `{"status":"ok"}`; `/api/v1/health` answers
`"status": "ok"` with `"influxdb"` and `"llm"` showing `"reachable": true`.

Open `http://<SERVER>:8080` in a browser from a user's PC. Expected: the sign-in page (there is
no guest access; every user signs in with their AD account). Sign in as `farmsight-admin` with its AD
password - the administrator. Then in **Setup**:
1. Add a credential: username `svc-farmsight`, domain `DOMAIN`, its password.
2. Add a server: the IIS server's full DNS name, port 5985, authentication **Negotiate**, that
   credential. Press **Test connection**. Expected: green, with the sites and application pools listed.
3. Save. Within 20 seconds the server appears on **Overview** and **Nodes**; **System health**
   shows all services green. The **Dashboards** page shows the Grafana dashboard.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `docker compose up` tries to download the images and fails | The images were not loaded | Run the `docker load` command from step 5 first |
| `couldn't find env file` | `.env.prod` missing or named `.env.prod.txt` | Redo the last part of step 4 |
| `api` keeps restarting; logs show `config.yaml not found` | The `config` folder is not next to `docker-compose.prod.yaml` | Put it there (step 2 layout), then start again |
| Logs show `Invalid configuration` or `ConfigError` naming a key | A typo, wrong indentation or a secret in `config/config.prod.yaml` | Fix the named key (secrets go in `.env.prod`), then start again |
| Logs show `Refusing to start ... FARMSIGHT_SECURITY_JWT_SECRET` | The JWT secret is empty or still a placeholder | Set it in `.env.prod` (step 4), then start again |
| Logs show `config_env_ignored` | An old `.env.prod` still sets hosts or ports as `FARMSIGHT_...` variables | Move each value into `config/config.prod.yaml` and delete the line from `.env.prod` |
| `api` stays `(health: starting)`; logs repeat a database wait | PostgreSQL unreachable or wrong password | Check `postgres.host` in `config/config.prod.yaml`, `FARMSIGHT_POSTGRES_PASSWORD`, `pg_hba.conf` (step 3.1) |
| Only `admin` can sign in; AD accounts are refused | `ldap.enabled` is false or the LDAP values are wrong | Fix the `ldap:` block (`config/config.yaml`; production uses the same domain) and restart |
| **Test connection**: connection refused / timed out | WinRM not enabled or firewall closed on the IIS server | Redo the first block of step 3.4; check port 5985 from the target server |
| **Test connection**: access denied | The account is not in `Remote Management Users`, or wrong password/domain | Redo the group commands of step 3.4; check the credential |
| Test succeeds but counters, pools or sites are missing | Missing `Performance Monitor Users`, WMI rights or `Web-Scripting-Tools` | Redo step 3.4; the test result names the failing stage |
| **Dashboards** page says connection refused | `GRAFANA_UPSTREAM_URL` in `.env.prod` is wrong or unreachable | Set it to `<GRAFANA_URL>` reachable from the target server, then start again |
| Grafana panels are empty | No collection has finished yet | Press **Collect now** on **Overview** and wait one minute |
| Incident texts look mechanical | The LLM server is unreachable or the model name is wrong | Check **System health**; fix `ai.default` in `config/config.prod.yaml` and restart |

To see what the application is doing: `docker compose -f docker-compose.prod.yaml logs -f`
(Ctrl+C to leave). Log files are also written to the `logs` folder.

Configuration changes: edit `config/config.prod.yaml` and run
`docker compose -f docker-compose.prod.yaml --env-file .env.prod up -d --force-recreate`.
Upgrades later: copy the new `.tar`, run `docker load -i <new tar>`, then the start command from
step 5 again.
