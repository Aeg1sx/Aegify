"""Safe textual coordinates for offline review of gateway declarations."""

import re

MAX_PATHS = 8
MAX_PATH_LENGTH = 160
MAX_TOTAL_PATH_BYTES = 256 * 1024
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_SEGMENT = re.compile(
    r"(?:[A-Za-z0-9_.-]{1,48}|\*{1,2}|\{\*?[A-Za-z_][A-Za-z0-9_]{0,31}\})", re.ASCII
)
_SENSITIVE = re.compile(
    r"(?:^|[-_.])(?:password|passwd|secret|credential|bearer|api[-_]?key|access[-_]?key|"
    r"(?:refresh[-_]?|access[-_]?|session[-_]?)?token)(?:$|[-_.])|"
    r"^(?:gh[pousr]_|github_pat_|sk[-_]|a(?:kia|sia)[a-z0-9]{16}$|xox[baprs]-)",
    re.I | re.ASCII,
)
_OPAQUE = re.compile(r"(?:[0-9a-f]{12,}|[0-9a-f]{8}-[0-9a-f-]{20,})", re.I | re.ASCII)


def opaque_label(value: str) -> bool:
    return bool(
        _SENSITIVE.search(value)
        or _OPAQUE.fullmatch(value)
        or (len(value) >= 20 and value.isalnum() and any(c.isdigit() for c in value))
    )


def retained_host(value: str) -> bool:
    return len(value) <= 253 and all(
        _LABEL.fullmatch(label) and not opaque_label(label) for label in value.split(".")
    )


def retained_path(value: object, *, spring: bool) -> bool:
    if not isinstance(value, str) or not value.startswith("/") or len(value) > MAX_PATH_LENGTH:
        return False
    if value == "/":
        return True
    for segment in value.removesuffix("/")[1:].split("/"):
        if segment in {".", ".."} or not _SEGMENT.fullmatch(segment):
            return False
        if not spring and ("*" in segment or "{" in segment):
            return False
        if not segment.startswith("{") and opaque_label(segment):
            return False
    return True
