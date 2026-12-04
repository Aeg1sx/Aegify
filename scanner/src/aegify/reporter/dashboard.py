"""Authenticated, project-scoped SARIF delivery to a self-hosted dashboard."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

MAX_REPORT_BYTES = 100 * 1024 * 1024
MAX_RESPONSE_BYTES = 64 * 1024


class DashboardUploadError(ValueError):
    """A bounded diagnostic that never includes credentials or response bodies."""


class _RejectRedirects(HTTPRedirectHandler):
    def redirect_request(
        self, req: Request, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        raise DashboardUploadError("Dashboard redirects are rejected; use its exact origin.")


def upload_sarif(
    report: bytes,
    origin: str,
    token: str,
    *,
    project_id: str = "",
    repository: str = "",
    branch: str = "",
    commit: str = "",
    fix_for: str = "",
    pull_request: int = 0,
    automatic: bool = False,
) -> dict[str, Any]:
    """Upload once, using HTTPS (or explicit loopback HTTP) without redirects."""
    try:
        url = urlsplit(origin)
        valid_port = url.port is None or 0 < url.port < 65536
    except ValueError as error:
        raise DashboardUploadError("Invalid dashboard origin.") from error
    if (
        not url.hostname
        or not valid_port
        or url.username is not None
        or url.password is not None
        or url.query
        or url.fragment
        or url.path not in ("", "/")
        or any(ord(character) < 33 for character in origin)
        or not (
            url.scheme == "https"
            or (url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1", "::1"))
        )
    ):
        raise DashboardUploadError(
            "Use an HTTPS dashboard origin, or loopback HTTP for a local install."
        )
    if (
        not token
        or len(token) > 512
        or not token.isascii()
        or any(ord(c) <= 32 or ord(c) == 127 for c in token)
    ):
        raise DashboardUploadError("Set AEGIFY_UPLOAD_TOKEN to a project CI credential.")
    if not report or len(report) > MAX_REPORT_BYTES:
        raise DashboardUploadError("SARIF must be non-empty and at most 100 MiB.")
    if (
        bool(fix_for or automatic) != bool(pull_request)
        or pull_request < 0
        or (fix_for and automatic)
    ):
        raise DashboardUploadError("Supply --fix-for and --pull-request together.")
    query = urlencode(
        {
            key: value
            for key, value in {
                "projectId": project_id,
                "repository": repository,
                "branch": branch,
                "commit": commit,
                "fixFor": fix_for,
                "autoFix": "1" if automatic else "",
                "pullRequest": pull_request,
            }.items()
            if value
        }
    )
    request = Request(
        f"{origin.rstrip('/')}/api/upload" + (f"?{query}" if query else ""),
        data=report,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        method="POST",
    )
    try:
        with build_opener(_RejectRedirects()).open(request, timeout=60) as response:
            data = response.read(MAX_RESPONSE_BYTES + 1)
            if len(data) > MAX_RESPONSE_BYTES:
                raise DashboardUploadError("Dashboard response exceeds the size limit.")
            result: Any = json.loads(data)
    except HTTPError as error:
        raise DashboardUploadError(f"Dashboard rejected the upload (HTTP {error.code}).") from None
    except URLError, TimeoutError, OSError:
        raise DashboardUploadError(
            "Dashboard upload failed; check connectivity and TLS trust."
        ) from None
    except (ValueError, UnicodeError) as error:
        if isinstance(error, DashboardUploadError):
            raise
        raise DashboardUploadError("Dashboard returned an invalid upload receipt.") from None
    if (
        not isinstance(result, dict)
        or not isinstance(result.get("scanId"), str)
        or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", result["scanId"])
        or not isinstance(result.get("findingsCount"), int)
        or isinstance(result["findingsCount"], bool)
        or result["findingsCount"] < 0
    ):
        raise DashboardUploadError("Dashboard returned an invalid upload receipt.")
    if fix_for or "fixCheck" in result:
        check = result.get("fixCheck")
        if (
            not isinstance(check, dict)
            or check.get("verdict") not in ("detected", "not_detected", "inconclusive")
            or not isinstance(check.get("reason"), str)
            or not re.fullmatch(r"[A-Za-z ]{1,128}", check["reason"])
        ):
            raise DashboardUploadError("Dashboard returned an invalid fix verification receipt.")
    if automatic:
        checks = result.get("fixChecks")
        if (
            not isinstance(checks, dict)
            or checks.get("head") != commit
            or any(
                type(checks.get(key)) is not int or not 0 <= checks[key] <= 2000
                for key in ("detected", "not_detected", "inconclusive")
            )
        ):
            raise DashboardUploadError(
                "Dashboard returned an invalid automatic verification receipt."
            )
    return result
