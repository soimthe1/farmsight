"""WinRM collector resilience: fresh-session retry and no overlapping calls.

Run: backend\\.venv\\Scripts\\python backend\\tests\\test_winrm_resilience.py
"""
import asyncio
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import requests  # noqa: E402
from pypsrp.exceptions import AuthenticationError, WinRMTransportError  # noqa: E402

from app.collectors import winrm_collector as wc  # noqa: E402

OK_DOC = ('{"collected_at": null, "counters": {}, "skipped": [], "truncated": {}}', None, False)
NODE = {"hostname": "web01", "username": "u", "password": "p"}


class FakeClient:
    def __init__(self, outcomes):
        self.outcomes = outcomes

    def execute_ps(self, _script):
        out = self.outcomes.pop(0)
        if isinstance(out, BaseException):
            raise out
        if callable(out):
            return out()
        return out

    def close(self):
        pass


def make_collector(*outcomes_per_client):
    c = wc.WinRMCollector()
    queue = list(outcomes_per_client)
    c.built = 0

    def build(_node):
        c.built += 1
        return FakeClient(queue.pop(0))

    c._build_client = build
    return c


def test_stale_socket_retried_once_on_fresh_session():
    c = make_collector([requests.exceptions.ConnectionError("reset")], [OK_DOC])
    r = asyncio.run(c.collect(dict(NODE)))
    assert r.ok and c.built == 2, (r, c.built)


def test_auth_failure_not_retried():
    c = make_collector([AuthenticationError("401")], [OK_DOC])
    r = asyncio.run(c.collect(dict(NODE)))
    assert not r.ok and c.built == 1


def test_transport_errors_retried_but_not_read_timeouts():
    assert wc._is_transient(WinRMTransportError("http", 500, ""))  # non-XML body: not a node verdict
    assert wc._is_transient(WinRMTransportError("http", 503, ""))
    assert not wc._is_transient(requests.exceptions.ReadTimeout())


def test_timed_out_call_blocks_next_until_it_returns():
    release = threading.Event()

    def slow():
        release.wait(5)
        return OK_DOC

    c = make_collector([slow], [OK_DOC])

    async def run():
        first = await c.collect({**NODE, "_budget_seconds": 0.2})
        second = await c.collect({**NODE, "_budget_seconds": 0.2})
        release.set()
        await c._inflight["web01"]
        await asyncio.sleep(0)  # let the done-callback run
        third = await c.collect({**NODE, "_budget_seconds": 2})
        return first, second, third

    first, second, third = asyncio.run(run())
    assert not first.ok and "budget" in first.error
    assert not second.ok and "still running" in second.error
    assert third.ok and c.built == 2


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
