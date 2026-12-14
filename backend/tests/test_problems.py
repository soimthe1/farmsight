"""Problems list: the System Health page's "what to fix, where".

Run: backend\.venv\Scripts\python backend\tests\test_problems.py
"""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace as NS

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.api.diagnostics import build_problems  # noqa: E402
from app.core.config import settings  # noqa: E402


def node(host, state, lc, last_seen=True):
    return NS(id=host, hostname=host, enabled=True, state=NS(value=state), last_error=None,
              last_seen=datetime.now(timezone.utc) if last_seen else None, last_collection=lc)


def test_problems():
    now = datetime.now(timezone.utc)
    nodes = [
        node("down01", "unreachable", {"ok": False, "failure_streak": 3,
                                       "error": "Failed to authenticate the user x with ntlm"}),
        node("blip01", "healthy", {"ok": False, "failure_streak": 1, "error": "Connection reset"}),
        node("part01", "healthy", {"ok": True, "heavy": False, "budget_s": 40, "duration_ms": 39000,
                                   "skipped": ["applications"], "truncated": {"counters": "3/8 batches"},
                                   "slowest_stage": "counters", "slowest_ms": 30000, "script_errors": []}),
        node("ok01", "healthy", {"ok": True, "budget_s": 40, "duration_ms": 3000, "skipped": [],
                                 "truncated": {}, "script_errors": []}),
    ]
    runs = [NS(cycle=1, started_at=now - timedelta(minutes=30), error=None, heavy=False, duration_seconds=3)]
    out = build_problems(cfg=settings, services=[], node_health=[], nodes=nodes, runs=runs,
                         collector_alive=False, log_dir=Path("does-not-exist"), log_writable=False)
    titles = [p["title"] for p in out]
    assert out[0]["severity"] == "critical"
    assert any("No collector process" in t for t in titles)
    assert any("30 min ago" in t for t in titles), titles
    down = next(p for p in out if p["where"] == "down01")
    assert down["severity"] == "critical" and "401" in down["hint"]["cause"], down
    blip = next(p for p in out if p["where"] == "blip01")
    assert blip["severity"] == "warning"
    part = next(p for p in out if p["where"] == "part01")
    assert "applications" in part["detail"] and "counters (3/8 batches)" in part["detail"]
    assert "time limit" in part["hint"]["cause"]
    assert not any(p["where"] == "ok01" for p in out)
    assert any(p["area"] == "logging" for p in out)


def test_flapping():
    now = datetime.now(timezone.utc)
    fails = [{"at": (now - timedelta(minutes=m)).isoformat(), "heavy": True,
              "error": "collection exceeded 240s budget"} for m in (5, 10, 15)]
    ok = {"ok": True, "budget_s": 40, "duration_ms": 3000, "skipped": [], "truncated": {},
          "script_errors": [], "failures": fails}
    runs = [NS(cycle=1, started_at=now, error=None, heavy=False, duration_seconds=3)]
    out = build_problems(cfg=settings, services=[], node_health=[], nodes=[node("big01", "healthy", ok)],
                         runs=runs, collector_alive=True, log_dir=Path("x"), log_writable=True)
    p = next(p for p in out if p["where"] == "big01")
    assert "Intermittent: 3" in p["title"] and "inventory cycle only" in p["title"], p
    assert "inventory_cycle_budget_seconds" in p["fix"]
    old = {**ok, "failures": [{**f, "at": (now - timedelta(hours=3)).isoformat()} for f in fails]}
    out = build_problems(cfg=settings, services=[], node_health=[], nodes=[node("big01", "healthy", old)],
                         runs=runs, collector_alive=True, log_dir=Path("x"), log_writable=True)
    assert not any(p["where"] == "big01" for p in out), "only the last hour counts"


if __name__ == "__main__":
    test_problems()
    test_flapping()
    print("ok test_problems")
