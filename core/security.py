"""Local request protection for the dashboard API.

The application can change the host, so the HTTP surface is treated as a
security boundary even though it only listens on loopback:

* **Host validation** — only loopback hostnames are accepted, which blocks DNS
  rebinding (an attacker-controlled domain that resolves to 127.0.0.1 still
  arrives with ``Host: evil.example``).
* **Origin validation** — a state-changing request that carries an ``Origin``
  header must come from this exact origin.
* **CSRF token** — every state-changing request must send a per-session token
  issued by ``GET /api/session``.  The token lives in a signed, HttpOnly,
  SameSite=Strict cookie, so another site cannot read it.
* **Fetch metadata** — when the browser supplies ``Sec-Fetch-Site`` it must be
  ``same-origin`` or ``none``.
* **Content type** — JSON bodies only, which prevents simple cross-site form
  posts from being accepted even before the token check.

Nothing here replaces authentication for a multi-user deployment; the loopback
binding plus this guard is the intended single-user model.
"""

from __future__ import annotations

import hmac
import secrets
from typing import Any, Dict, Iterable, List, Optional

CSRF_HEADER = "X-CSRF-Token"
CSRF_SESSION_KEY = "esim_csrf"
SESSION_KEY = "esim_session"

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]", "0:0:0:0:0:0:0:1"})
ALLOWED_ORIGIN_SCHEMES = ("http://", "https://")


class SecurityError(Exception):
    """A rejected request, carrying the API error code and HTTP status."""

    def __init__(self, code: str, message: str, status: int = 403) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status

    def to_dict(self) -> Dict[str, str]:
        return {"code": self.code, "message": self.message}


def split_host(host_header: Optional[str]) -> str:
    """Return the hostname part of a Host header (IPv6 aware)."""

    if not host_header:
        return ""
    value = host_header.strip().lower()
    if value.startswith("["):
        end = value.find("]")
        return value[: end + 1] if end != -1 else value
    if value.count(":") == 1:
        return value.rsplit(":", 1)[0]
    return value


def host_is_allowed(host_header: Optional[str]) -> bool:
    return split_host(host_header) in LOOPBACK_HOSTS


def origin_is_allowed(origin: Optional[str], expected_origin: str) -> bool:
    """An absent Origin is not rejected here (curl/CLI); the token still applies."""

    if not origin:
        return True
    candidate = origin.strip().rstrip("/")
    if not candidate.lower().startswith(ALLOWED_ORIGIN_SCHEMES):
        return False
    return candidate == expected_origin.strip().rstrip("/")


def issue_csrf_token(session: Any) -> str:
    """Return the session's CSRF token, creating it on first use."""

    token = session.get(CSRF_SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[CSRF_SESSION_KEY] = token
    return token


def csrf_token_is_valid(session: Any, supplied: Optional[str]) -> bool:
    expected = session.get(CSRF_SESSION_KEY)
    if not expected or not supplied:
        return False
    return hmac.compare_digest(str(expected), str(supplied))


def _content_type_is_json(content_type: Optional[str]) -> bool:
    if not content_type:
        return False
    base = content_type.split(";", 1)[0].strip().lower()
    return base in ("application/json", "application/merge-patch+json")


def evaluate_request(
    method: str,
    host_header: Optional[str],
    origin: Optional[str],
    expected_origin: str,
    session: Any,
    csrf_header: Optional[str],
    sec_fetch_site: Optional[str] = None,
    content_type: Optional[str] = None,
    has_body: bool = False,
    enforce: bool = True,
) -> Optional[SecurityError]:
    """Decide whether a request may proceed.  Returns the error, or ``None``.

    Kept as a pure function so the security rules are directly unit-testable
    without starting a server.
    """

    if not host_is_allowed(host_header):
        return SecurityError(
            "HOST_REJECTED",
            "This server only accepts loopback requests (127.0.0.1 or localhost).",
        )

    if method.upper() in SAFE_METHODS:
        return None

    if method.upper() not in STATE_CHANGING_METHODS:
        return SecurityError("METHOD_REJECTED", "Unsupported HTTP method.", 405)

    if not origin_is_allowed(origin, expected_origin):
        return SecurityError(
            "ORIGIN_REJECTED",
            "The request Origin does not match this dashboard.",
        )

    if sec_fetch_site and sec_fetch_site.lower() not in ("same-origin", "none"):
        return SecurityError("ORIGIN_REJECTED", "Cross-site requests are not accepted.")

    if has_body and content_type is not None and not _content_type_is_json(content_type):
        return SecurityError(
            "CONTENT_TYPE_REJECTED",
            "State-changing requests must use Content-Type: application/json.",
            415,
        )

    if not enforce:
        return None

    if not csrf_token_is_valid(session, csrf_header):
        return SecurityError(
            "CSRF_TOKEN_INVALID",
            "Missing or invalid CSRF token. Reload the dashboard and try again.",
        )

    return None


def security_documentation() -> List[Dict[str, str]]:
    return [
        {"control": "Host", "rule": "Only loopback hostnames are accepted."},
        {"control": "Origin", "rule": "State-changing requests must match this origin."},
        {"control": "CSRF", "rule": "X-CSRF-Token must match the session token from GET /api/session."},
        {"control": "Fetch metadata", "rule": "Sec-Fetch-Site must be same-origin or none."},
        {"control": "Content type", "rule": "JSON bodies only for state-changing requests."},
    ]
