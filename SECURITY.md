# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Report it privately through GitHub:
**Security** tab → **Report a vulnerability** on this repository. Include what you found, how to reproduce it, the
version or commit, and the impact you expect.

You will get an acknowledgement within a few working days, and updates while a fix is prepared. Please allow a
reasonable time for the fix to be released before disclosing details publicly; you will be credited unless you
prefer not to be.

## Supported versions

Security fixes go into the latest release and the `main` branch. Run the latest release.

## How FarmSight is built to stay safe

- **Agentless and least-privilege**: it reads IIS servers over WinRM with an account that needs only the
  *Remote Management Users* and *Performance Monitor Users* groups. Nothing is installed on the servers.
- **Changes are explicit**: the only actions it can take (start, stop or recycle an app pool, start or stop a
  site) are admin-only, validated against the collected inventory, audited, and can be switched off with
  `remediation.enabled: false`. The AI assistant can never run or propose an action.
- **Sign-in is required**: every user signs in with Active Directory (LDAP); there is no guest access. Sessions are
  signed, HttpOnly cookies; an expired session returns to the sign-in page.
- **Secrets** live only in environment variables, never in configuration files (the loader refuses them). WinRM
  credentials typed in the console are encrypted at rest and never returned to the browser.
- **No data leaves your network**: no telemetry, no update checks, no CDN; the AI is your own model server or none.
- **Every push** is checked for private paths, addresses and secrets by `scripts/release_check.py` and the
  pre-push hook.
