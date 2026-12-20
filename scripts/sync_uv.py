"""Propagate the reviewed scanner Dockerfile uv image without fetching or running it."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = re.compile(r"ghcr\.io/astral-sh/uv:(\d+\.\d+\.\d+)@sha256:[0-9a-f]{64}(?=\s|$)")
VERSION = r"\d+\.\d+\.\d+"


def updates(root: Path) -> dict[Path, str]:
    source = (root / "scanner/Dockerfile").read_text()
    images = list(IMAGE.finditer(source))
    if len(images) != 1:
        raise ValueError("Expected one digest-pinned uv image in scanner/Dockerfile")
    image, version = images[0].group(0, 1)
    changes = {}

    def replace(name: str, pattern: str, value: str, count: int = 1) -> None:
        path = root / name
        text = path.read_text()
        updated, matches = re.subn(pattern, value, text, flags=re.MULTILINE)
        if matches != count:
            raise ValueError(f"Expected {count} uv pins in {name}, found {matches}")
        if updated != text:
            changes[path] = updated

    for name in ("dashboard/Dockerfile.worker", "scanner/Dockerfile.jvm-classpath"):
        replace(name, IMAGE.pattern, image)
    replace(
        "scanner/pyproject.toml",
        rf'(?<=^required-version = "==){VERSION}(?="$)',
        version,
    )
    for name in (
        "README.md",
        "scanner/README.md",
        "docs/quickstart.mdx",
        "docs/ko/quickstart.mdx",
    ):
        replace(name, rf"(?<=uv ){VERSION}", version)
    for name in (
        "action.yml",
        ".github/workflows/ci.yml",
        ".github/workflows/code-scanning.yml",
        ".github/workflows/repair-beta-sbom.yml",
        ".github/workflows/release.yml",
    ):
        replace(
            name,
            rf'(?P<prefix>^ +uses: astral-sh/setup-uv@[^\n]+\n +with:\n +version: "){VERSION}"$',
            # Preserve the reviewed setup action SHA and indentation.
            rf'\g<prefix>{version}"',
            2 if name.endswith("/ci.yml") else 1,
        )
    return changes


if __name__ == "__main__":
    for path, contents in updates(ROOT).items():
        print(path.relative_to(ROOT))
        path.write_text(contents)
