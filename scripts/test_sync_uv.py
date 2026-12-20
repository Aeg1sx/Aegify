import re
import tempfile
import unittest
from pathlib import Path

from sync_uv import IMAGE, ROOT, updates


class UvPinSync(unittest.TestCase):
    def test_reviewed_tree_is_synchronized(self):
        self.assertEqual(
            list(updates(ROOT)), [], "Run python scripts/sync_uv.py after a uv bump"
        )

    def test_propagate_version_and_digest_without_replacing_other_versions(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            for pattern in [
                "*README.md",
                "scanner/README.md",
                "docs/quickstart.mdx",
                "docs/ko/quickstart.mdx",
                "scanner/Dockerfile*",
                "dashboard/Dockerfile.worker",
                "scanner/pyproject.toml",
                ".github/workflows/*.yml",
                "action.yml",
            ]:
                for path in ROOT.glob(pattern):
                    dest = target / path.relative_to(ROOT)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(path.read_bytes())
            source = target / "scanner/Dockerfile"
            image = "ghcr.io/astral-sh/uv:9.99.9@sha256:" + "f" * 64
            source.write_text(IMAGE.sub(image, source.read_text()))
            changes = updates(target)
            self.assertIn(image, changes[target / "dashboard/Dockerfile.worker"])
            self.assertIn(image, changes[target / "scanner/Dockerfile.jvm-classpath"])
            self.assertIn(
                'required-version = "==9.99.9"',
                changes[target / "scanner/pyproject.toml"],
            )
            for path, text in changes.items():
                if path.suffix == ".yml":
                    self.assertEqual(
                        re.findall(r"uses: .*", path.read_text()),
                        re.findall(r"uses: .*", text),
                    )
                path.write_text(text)
            self.assertEqual(updates(target), {})
            source.write_text("FROM ghcr.io/astral-sh/uv:latest AS uv\n")
            with self.assertRaises(ValueError):
                updates(target)
