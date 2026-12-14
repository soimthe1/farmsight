"""Regenerate the README images in docs/images from a running quick start.

    docker compose -f docker-compose.quickstart.yaml up -d --build
    python scripts/screenshots.py                  # base URL http://localhost:8080

Needs Python 3.10+ with `websockets`, and Chrome or Edge (found on the usual
paths, or set BROWSER=/path/to/chrome). Drives the browser over the DevTools
protocol: signs in as demo/demo, dark theme, 1440x900, and a 1280x640
social-preview image. Only the public demo data is ever photographed.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import websockets

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080").rstrip("/")
OUT = Path(__file__).resolve().parent.parent / "docs" / "images"
PORT = 9333

SHOTS = [  # (path, file, locale[, texts to click in order])
    ("/", "overview", "en"),
    ("/incidents", "incidents", "en"),
    ("/clusters", "clusters", "en", ["Node comparison"]),
    ("/availability", "availability", "en"),
    ("/exceptions", "exceptions", "en"),
    ("/security", "security", "en"),
    ("/certificates", "certificates", "en"),
    ("/", "overview-arabic", "ar"),
]


def browser() -> str:
    candidates = [os.environ.get("BROWSER", ""),
                  r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                  r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                  shutil.which("google-chrome") or "", shutil.which("chromium") or "",
                  shutil.which("microsoft-edge") or ""]
    for c in candidates:
        if c and Path(c).exists():
            return c
    raise SystemExit("No Chrome or Edge found; set BROWSER=/path/to/browser")


async def run() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    profile = tempfile.mkdtemp(prefix="shots-")
    proc = subprocess.Popen([browser(), "--headless=new", "--disable-gpu", "--no-first-run", "--hide-scrollbars",
                             f"--remote-debugging-port={PORT}", f"--user-data-dir={profile}", "about:blank"])
    try:
        for _ in range(80):
            try:
                tabs = json.load(urllib.request.urlopen(f"http://127.0.0.1:{PORT}/json", timeout=2))
                break
            except OSError:
                time.sleep(0.25)
        else:
            raise SystemExit("browser did not start")
        url = next(t for t in tabs if t["type"] == "page")["webSocketDebuggerUrl"]
        async with websockets.connect(url, max_size=None) as ws:
            seq = 0

            async def call(method: str, params: dict | None = None) -> dict:
                nonlocal seq
                seq += 1
                me = seq
                await ws.send(json.dumps({"id": me, "method": method, "params": params or {}}))
                while True:
                    msg = json.loads(await asyncio.wait_for(ws.recv(), 30))
                    if msg.get("id") == me:
                        return msg

            async def js(expr: str):
                r = await call("Runtime.evaluate", {"expression": expr, "awaitPromise": True, "returnByValue": True})
                return r["result"].get("result", {}).get("value")

            async def click(text: str) -> None:
                await js("(() => { const el = [...document.querySelectorAll('body *')].find(e => "
                         f"e.children.length === 0 && e.textContent.trim() === {json.dumps(text)}); "
                         "(el?.closest('button,a,[role=button],[role=tab],[tabindex]') || el)?.click() })()")
                await asyncio.sleep(1.5)

            async def shot(path: str, name: str, locale: str, clicks: list | None = None,
                           w: int = 1440, h: int = 900) -> None:
                await call("Emulation.setDeviceMetricsOverride",
                           {"width": w, "height": h, "deviceScaleFactor": 1, "mobile": False})
                await js(f"localStorage.setItem('farmsight_theme','dark');localStorage.setItem('farmsight_locale','{locale}')")
                await call("Page.navigate", {"url": BASE + path})
                await asyncio.sleep(5)
                for text in clicks or []:
                    await click(text)
                png = (await call("Page.captureScreenshot", {"format": "png"}))["result"]["data"]
                (OUT / f"{name}.png").write_bytes(base64.b64decode(png))
                print("wrote", OUT / f"{name}.png")

            await call("Page.navigate", {"url": BASE + "/login"})
            await asyncio.sleep(2)
            await js("fetch('/api/v1/auth/logout',{method:'POST',credentials:'include'})")
            await shot("/login", "sign-in", "en")
            await shot("/login", "social-preview", "en", w=1280, h=640)
            status = await js("fetch('/api/v1/auth/login',{method:'POST',credentials:'include',"
                              "headers:{'Content-Type':'application/json'},"
                              "body:JSON.stringify({username:'demo',password:'demo'})}).then(r=>r.status)")
            if status != 200:
                raise SystemExit(f"demo sign-in failed ({status}); is this the quick start?")
            for path, name, locale, *clicks in SHOTS:
                await shot(path, name, locale, clicks[0] if clicks else None)
    finally:
        proc.kill()
        shutil.rmtree(profile, ignore_errors=True)


if __name__ == "__main__":
    asyncio.run(run())
