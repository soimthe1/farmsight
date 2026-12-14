"""One-shot WinRM diagnosis, run inside the already-deployed api container.

Run it with (PowerShell, from the repository folder):

    Get-Content .\scripts\diagnose_node.py | docker compose -f docker-compose.prod.yaml exec -T api python - HOSTNAME

Give no hostname and it lists the nodes it knows about.

Nothing is typed twice and no password is entered: the node, its credential and
the encryption key all come from the running application's own configuration,
so this authenticates exactly the way collection does. Nothing is written
anywhere - on the node the only commands run are `$env:COMPUTERNAME` and a
scriptblock definition that is never invoked.

It answers, in one run, every question left open about an empty HTTP 400:

  1. tiny command      does the transport work at all
  2. script, not run   does a 64 KB request arrive, with nothing executed
  3. collect, metrics  does a real run work when the reply is small
  4. collect, full     does it break only when the reply is large

Which of those four is the first to fail identifies the fault exactly: 1 is
transport, 2 is the request, 3 is execution, 4 is the size of the response.
"""
import asyncio
import sys
import time

from sqlalchemy import select

from app.collectors.winrm_collector import collector
from app.core.crypto import decrypt
from app.db.models import Credential, Node
from app.db.session import SessionLocal


def show(step: str, ok: bool, seconds: float, detail: str = "") -> None:
    print(f"  [{'PASS' if ok else 'FAIL'}] {step:<34} {seconds:6.1f}s  {detail}"[:200], flush=True)


async def main() -> None:
    wanted = sys.argv[1] if len(sys.argv) > 1 else None

    async with SessionLocal() as session:
        nodes = (await session.execute(select(Node))).scalars().all()
        if not wanted:
            print("Nodes known to this monitor:")
            for n in nodes:
                print(f"  {n.hostname}  ({'https' if n.winrm_use_ssl else 'http'}:{n.winrm_port},"
                      f" {n.winrm_auth}) last_error={(n.last_error or '-')[:60]}")
            print("\nRe-run with one of those hostnames as the argument.")
            return

        node = next((n for n in nodes if n.hostname.lower() == wanted.lower()), None)
        if node is None:
            print(f"No node called {wanted}. Run with no argument to list them.")
            return
        cred = await session.get(Credential, node.credential_id) if node.credential_id else None
        if cred is None:
            print(f"{node.hostname} has no credential attached.")
            return
        user = f"{cred.domain}\\{cred.username}" if cred.domain else cred.username
        password = decrypt(cred.password_encrypted)

    spec = {
        "hostname": node.hostname, "username": user, "password": password,
        "winrm_port": node.winrm_port, "winrm_use_ssl": node.winrm_use_ssl,
        "winrm_auth": node.winrm_auth, "cluster_slug": "diagnose",
    }
    script = collector._script

    print(f"\n{node.hostname} as {user} over "
          f"{'https' if node.winrm_use_ssl else 'http'}:{node.winrm_port} with {node.winrm_auth}")
    print(f"collection script: {len(script.encode('utf-8'))} bytes")
    if not password:
        print("\n  The stored password decrypted to an empty string. That happens when "
              "FARMSIGHT_SECURITY_JWT_SECRET changed after the credential was saved. "
              "Re-enter the password on the credential; nothing below will be meaningful.")
        return
    print()

    from pypsrp.client import Client
    client = Client(node.hostname, username=user, password=password,
                    ssl=node.winrm_use_ssl, port=node.winrm_port, auth=node.winrm_auth,
                    cert_validation=False, connection_timeout=30, operation_timeout=25,
                    encryption="auto")

    results = {}

    # 1 - transport ------------------------------------------------------- #
    t = time.perf_counter()
    try:
        out, _, _ = client.execute_ps("$env:COMPUTERNAME")
        results["transport"] = True
        show("1. tiny command", True, time.perf_counter() - t, out.strip()[:40])
    except Exception as exc:
        results["transport"] = False
        show("1. tiny command", False, time.perf_counter() - t, f"{type(exc).__name__}: {exc}")
        print("\n  The transport itself is broken; nothing below would add anything.")
        return

    # 2 - the request, with nothing executed ------------------------------ #
    # Defining a scriptblock sends every byte of the script and runs none of
    # it, which is the only way to tell "the node refused our request" apart
    # from "the node refused what our request did".
    t = time.perf_counter()
    try:
        out, _, had_err = client.execute_ps("$sb = {" + script + "}; $sb.ToString().Length")
        ok = not had_err and out.strip().isdigit()
        results["request"] = ok
        show("2. 64 KB script sent, not run", ok, time.perf_counter() - t,
             f"node parsed {out.strip()} chars" if ok else out.strip()[:80])
    except Exception as exc:
        results["request"] = False
        show("2. 64 KB script sent, not run", False, time.perf_counter() - t,
             f"{type(exc).__name__}: {exc}")

    # 3 and 4 - execution, and the size of the reply ----------------------- #
    for label, inventory in (("3. real collection, metrics only", False),
                             ("4. real collection, full inventory", True)):
        t = time.perf_counter()
        try:
            r = await collector.collect(dict(spec), include_inventory=inventory)
            collector.invalidate(node.hostname)
            detail = (f"{len(r.points)} metrics, {len(r.raw.get('sites') or [])} sites"
                      if r.ok else str(r.error)[:90])
            results[label] = r.ok
            show(label, r.ok, time.perf_counter() - t, detail)
        except Exception as exc:
            results[label] = False
            show(label, False, time.perf_counter() - t, f"{type(exc).__name__}: {exc}")

    # ---------------------------------------------------------------------- #
    print("\nReading:")
    if not results.get("request"):
        print("  The request is refused. A 64 KB envelope does not reach this node, and the fix "
              "is to stop sending the script in one piece.")
    elif not results.get("3. real collection, metrics only"):
        print("  The script arrives but running it fails, even with a small reply. The fault is in "
              "execution - rights, policy, or the script itself on this node.")
    elif not results.get("4. real collection, full inventory"):
        print("  Everything works until the reply gets large. The fault is the size of what the "
              "node sends back, not anything we send.")
    else:
        print("  Every stage passed. Collection should be working; if the UI still shows a "
              "failure, it is the saved node's settings that differ from these.")


asyncio.run(main())
