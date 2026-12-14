"""Authentication: Active Directory for everyone, one named administrator.

Deliberately simple:

  * Any account Active Directory accepts can sign in, and is a viewer.
  * The single account named in FARMSIGHT_SECURITY_ADMIN_USER is the admin. Its
    password lives in AD like everyone else's; nothing is stored here.
  * There is no guest access: every request needs a valid session, and an
    expired one is a 401 that sends the browser back to the sign-in page.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import structlog
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt

from app.core.config import settings

log = structlog.get_logger(__name__)
bearer = HTTPBearer(auto_error=False)

def create_token(username: str, role: str, display_name: str | None = None) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": username,
        "role": role,
        "name": display_name or username,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.security.jwt_ttl_minutes)).timestamp()),
        "iss": "farmsight",
    }
    return jwt.encode(payload, settings.security.jwt_secret, algorithm=settings.security.jwt_algorithm)


def decode_token(token: str) -> dict[str, Any]:
    try:
        return jwt.decode(
            token, settings.security.jwt_secret,
            algorithms=[settings.security.jwt_algorithm], issuer="farmsight",
        )
    except JWTError as exc:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Your session has expired. Sign in again.") from exc


async def current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer),
    request: Request = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    token = creds.credentials if creds else None
    if token is None and request is not None:
        token = request.cookies.get("farmsight_token")
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sign in to continue.")
    return decode_token(token)


async def require_admin(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role") != "admin":
        admin = settings.security.admin_user or "the administrator"
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            f"Only {admin} can do this. You are signed in read-only.")
    return user


# --------------------------------------------------------------------------- #
class LdapUnavailable(Exception):
    """The directory could not be reached or queried - as distinct from the
    directory being reached and rejecting the credentials."""


def bare_username(name: str) -> str:
    """`DOMAIN\\jsmith`, `jsmith@example.com` and ` JSmith ` are all jsmith."""
    n = (name or "").strip()
    if "\\" in n:
        n = n.split("\\", 1)[1]
    if "@" in n:
        n = n.split("@", 1)[0]
    return n.lower()


def role_for(username: str) -> str:
    admin = bare_username(settings.security.admin_user)
    return "admin" if admin and bare_username(username) == admin else "viewer"


def authenticate(username: str, password: str) -> dict[str, Any] | None:
    """Bind to AD as the user. None = AD said no; raises LdapUnavailable when
    AD could not be asked."""
    # An empty password is an *anonymous* bind, which AD accepts for any
    # username. Without this check anybody could sign in as anybody.
    if not (username or "").strip() or not password:
        return None
    name = bare_username(username)
    display = _ldap_bind(name, password)
    if display is None:
        return None
    return {"username": name, "role": role_for(name), "display_name": display, "source": "ldap"}


def _ldap_bind(username: str, password: str) -> str | None:
    """Simple-bind as the user; returns their display name, None if rejected.

    Binding as the user IS the authentication - there is no service account to
    maintain, and a password that binds is by definition correct.
    """
    from ldap3 import SUBTREE, Connection, Server
    from ldap3.core.exceptions import LDAPBindError, LDAPException

    cfg = settings.ldap
    try:
        server = Server(cfg.server, use_ssl=cfg.use_ssl, connect_timeout=8)
        conn = Connection(server, user=cfg.user_dn_template.format(username=username),
                          password=password, auto_bind=True, receive_timeout=10)
    except LDAPBindError:
        log.info("ldap_credentials_rejected", username=username)
        return None
    except LDAPException as exc:
        raise LdapUnavailable(str(exc)) from exc

    # The display name is a nicety; a search problem never blocks a sign-in
    # AD has just vouched for.
    try:
        conn.search(cfg.base_dn, cfg.search_filter.format(username=username),
                    search_scope=SUBTREE, attributes=["displayName"])
        entry = conn.entries[0] if conn.entries else None
        return str(entry.displayName) if entry is not None and "displayName" in entry else username
    except LDAPException as exc:
        log.warning("ldap_search_failed", username=username, error=str(exc))
        return username
    finally:
        try:
            conn.unbind()
        except Exception:  # noqa: BLE001 - teardown is best effort
            pass
