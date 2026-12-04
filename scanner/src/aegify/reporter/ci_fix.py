"""Bind a read-only repository scan to a checked-out PR or MR source revision."""

import json
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from aegify.reporter.dashboard import DashboardUploadError

_SHA = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})")


@dataclass(frozen=True)
class Change:
    number: int
    branch: str
    repository: str
    head: str
    base: str


def provider_change(env: dict[str, str]) -> Change:
    try:
        if env.get("GITHUB_EVENT_NAME") == "pull_request":
            with Path(env["GITHUB_EVENT_PATH"]).open("rb") as event:
                raw = event.read(2_000_001)
                if len(raw) > 2_000_000:
                    raise ValueError
                payload = json.loads(raw)
            pr = payload["pull_request"]
            change = Change(
                int(payload["number"]),
                pr["head"]["ref"],
                payload["repository"]["full_name"],
                pr["head"]["sha"],
                pr["base"]["sha"],
            )
        elif env.get("CI_PIPELINE_SOURCE") == "merge_request_event":
            change = Change(
                int(env["CI_MERGE_REQUEST_IID"]),
                env["CI_MERGE_REQUEST_SOURCE_BRANCH_NAME"],
                env["CI_MERGE_REQUEST_TARGET_PROJECT_PATH"],
                env.get("CI_MERGE_REQUEST_SOURCE_BRANCH_SHA") or env["CI_COMMIT_SHA"],
                env["CI_MERGE_REQUEST_DIFF_BASE_SHA"],
            )
        else:
            raise ValueError
        if not (
            0 < change.number <= 2147483647
            and change.branch
            and change.repository
            and _SHA.fullmatch(change.head)
            and _SHA.fullmatch(change.base)
        ):
            raise ValueError
        return change
    except (KeyError, ValueError, OSError, TypeError) as error:
        raise DashboardUploadError(
            "A GitHub pull request or GitLab merge request with exact source revisions is required."
        ) from error


def _git(root: Path, *args: str) -> bytes:
    try:
        return subprocess.run(
            ["git", "-C", str(root), *args],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=60,
        ).stdout
    except (OSError, subprocess.SubprocessError) as error:
        raise DashboardUploadError(
            "Cannot verify the checkout and its base. Fetch the source and base history."
        ) from error


def verify_head(root: Path, change: Change) -> None:
    if (
        Path(os.fsdecode(_git(root, "rev-parse", "--show-toplevel").strip())).resolve()
        != root.resolve()
        or _git(root, "rev-parse", "HEAD").decode().strip() != change.head
    ):
        raise DashboardUploadError(
            "Check out the exact PR or MR source head at the repository root."
        )
    if _git(root, "status", "--porcelain=v1", "--untracked-files=all"):
        raise DashboardUploadError("Fix verification needs a clean source checkout.")


def scan_change(root: Path, change: Change) -> bytes:
    from aegify.config import AegifyConfig
    from aegify.reporter.sarif import SARIFReporter
    from aegify.scanner.engine import ScanEngine

    verify_head(root, change)
    base = _git(root, "merge-base", change.base, change.head).decode().strip()
    paths = [
        os.fsdecode(path)
        for path in _git(
            root,
            "diff",
            "--no-ext-diff",
            "--no-renames",
            "--name-only",
            "-z",
            base,
            change.head,
            "--",
        ).split(b"\0")
        if path
    ]
    if len(paths) > 500 or any(len(p) > 1024 or any(ord(c) < 32 for c in p) for p in paths):
        raise DashboardUploadError("Change exceeds the automatic verification path limits.")
    result = ScanEngine(config=AegifyConfig.model_construct()).scan(root.resolve())
    verify_head(root, change)
    report = SARIFReporter().generate(result)
    report["runs"][0]["properties"]["fixChange"] = {
        "head": change.head,
        "base": base,
        "paths": paths,
    }
    return json.dumps(report).encode()
