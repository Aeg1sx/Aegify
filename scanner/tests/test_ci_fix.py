import json
import subprocess
from pathlib import Path

import pytest

from aegify.reporter.ci_fix import Change, provider_change, scan_change
from aegify.reporter.dashboard import DashboardUploadError


def test_pr_and_mr_bind_to_source_head(tmp_path: Path):
    def git(*args):
        return subprocess.run(
            ["git", "-C", str(tmp_path), *args], check=True, capture_output=True, text=True
        ).stdout.strip()

    git("init", "-q")
    path = tmp_path / "app.py"
    path.write_text('title = "base"\n')
    git("add", ".")
    git("-c", "user.name=Fixture", "-c", "user.email=test@example.test", "commit", "-qm", "base")
    base = git("rev-parse", "HEAD")
    path.write_text('title = "updated"\n')
    git("-c", "user.name=Fixture", "-c", "user.email=test@example.test", "commit", "-qam", "update")
    head = git("rev-parse", "HEAD")
    github = provider_change(
        {
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_REF": "refs/pull/3/merge",
            "GITHUB_HEAD_REF": "review",
            "GITHUB_REPOSITORY": "team/app",
            "AEGIFY_PR_HEAD_SHA": head,
            "AEGIFY_PR_BASE_SHA": base,
        }
    )
    gitlab = provider_change(
        {
            "CI_PIPELINE_SOURCE": "merge_request_event",
            "CI_MERGE_REQUEST_IID": "3",
            "CI_MERGE_REQUEST_TARGET_PROJECT_PATH": "team/app",
            "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME": "review",
            "CI_COMMIT_SHA": head,
            "CI_MERGE_REQUEST_DIFF_BASE_SHA": base,
        }
    )
    assert github == gitlab == Change(3, "review", "team/app", head, base)
    sarif = json.loads(scan_change(tmp_path, github))
    assert sarif["runs"][0]["properties"]["fixChange"] == {
        "paths": ["app.py"],
        "base": base,
        "head": head,
    }
    git("checkout", "--detach", base)
    with pytest.raises(DashboardUploadError, match="exact PR"):
        scan_change(tmp_path, github)
