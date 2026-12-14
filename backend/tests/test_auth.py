"""Auth rules: one AD admin by name, everyone else viewer, open mode = guest.

Run: backend\.venv\Scripts\python backend\tests\test_auth.py
"""
import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace as NS

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core import security as sec  # noqa: E402
from app.core.config import settings  # noqa: E402


def test_auth():
    settings.security.admin_user = "farmsight-admin"
    assert sec.bare_username(r"CORP\farmsight-admin") == "farmsight-admin"
    assert sec.bare_username(" farmsight-admin@example.com ") == "farmsight-admin"
    assert sec.role_for(r"CORP\farmsight-admin") == "admin" and sec.role_for("jsmith") == "viewer"
    # Empty password would be an anonymous LDAP bind - must never reach AD.
    assert sec.authenticate("farmsight-admin", "") is None

    # No guest access: no token, or a bad/expired one, is always a 401.
    admin = NS(credentials=sec.create_token("farmsight-admin", "admin"))
    assert asyncio.run(sec.current_user(admin, None))["role"] == "admin"
    try:
        asyncio.run(sec.current_user(NS(credentials="garbage"), None))
        raise AssertionError("expected 401 for a bad token")
    except Exception as exc:  # noqa: BLE001
        assert getattr(exc, "status_code", 0) == 401
    try:
        asyncio.run(sec.current_user(None, None))
        raise AssertionError("expected 401")
    except Exception as exc:  # noqa: BLE001
        assert getattr(exc, "status_code", 0) == 401


if __name__ == "__main__":
    test_auth()
    print("ok test_auth")
