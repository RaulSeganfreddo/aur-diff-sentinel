from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aur_diff_sentinel.cache import (
    BASELINE_VERSION_FILE,
    AurCache,
    CacheMutationError,
    _replace_tree,
    find_commit_for_version,
    metadata_version,
)
from aur_diff_sentinel.provider import AurUpdate
from tests.helpers import TempRootTestCase, write_cached_pair


class CacheReplacementTests(unittest.TestCase):
    def test_failed_fetch_preserves_previous_latest_tree(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def failing_fetcher(_update: AurUpdate, target: Path) -> None:
                target.mkdir(parents=True)
                (target / "PKGBUILD").write_text("partial", encoding="utf-8")
                raise RuntimeError("fetch failed")

            cache = AurCache(root, fetcher=failing_fetcher)
            latest = cache.latest_dir("example-bin")
            latest.mkdir(parents=True)
            (latest / "PKGBUILD").write_text("previous", encoding="utf-8")

            with self.assertRaisesRegex(RuntimeError, "fetch failed"):
                cache.fetch_latest(AurUpdate("example-bin", "1.0-1", "1.1-1"))

            self.assertEqual((latest / "PKGBUILD").read_text(encoding="utf-8"), "previous")
            self.assertEqual(list(latest.parent.glob(".example-bin-*")), [])

    def test_failed_refresh_preserves_previous_baseline_tree(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cache = AurCache(root)
            baseline = cache.baseline_dir("example-bin")
            latest = cache.latest_dir("example-bin")
            baseline.mkdir(parents=True)
            latest.mkdir(parents=True)
            (baseline / "PKGBUILD").write_text("previous", encoding="utf-8")
            (baseline / BASELINE_VERSION_FILE).write_text("1.0-1", encoding="utf-8")
            (latest / "PKGBUILD").write_text("new", encoding="utf-8")

            with patch(
                "aur_diff_sentinel.cache.copy_metadata_tree",
                side_effect=OSError("copy failed"),
            ), self.assertRaisesRegex(RuntimeError, "copy failed"):
                cache.refresh_baseline(
                    AurUpdate("example-bin", "1.0-1", "1.1-1"),
                    latest,
                )

            self.assertEqual((baseline / "PKGBUILD").read_text(encoding="utf-8"), "previous")
            self.assertEqual(cache.baseline_version("example-bin"), "1.0-1")
            self.assertEqual(list(baseline.parent.glob(".example-bin-*")), [])


class CacheContentTests(TempRootTestCase):
    def test_history_distinguishes_absent_files_and_operational_errors(self):
        for failure in (None, "rev-list", "ls-tree", "show"):
            with self.subTest(failure=failure):
                def runner(command):
                    operation = command[3]
                    output = {"rev-list": "abc\n", "ls-tree": "PKGBUILD\n"}[operation]
                    return subprocess.CompletedProcess(command, int(operation == failure), output, "error")
                def bytes_runner(command):
                    self.assertNotIn("abc:.SRCINFO", command)
                    return subprocess.CompletedProcess(
                        command, int(failure == "show"), b"pkgver=2\npkgrel=1\n", b"error"
                    )
                if failure:
                    with self.assertRaises(RuntimeError):
                        find_commit_for_version(self.root, "1-1", runner=runner, bytes_runner=bytes_runner)
                else:
                    self.assertIsNone(
                        find_commit_for_version(self.root, "1-1", runner=runner, bytes_runner=bytes_runner)
                    )

    def test_candidate_version_fallback_remains_valid(self):
        cache = AurCache(self.root)
        write_cached_pair(cache, "example-bin", ("1.0", "1"), ("1.1", "1"))
        (cache.latest_dir("example-bin") / ".SRCINFO").write_bytes(b"\xff")
        self.assertEqual(cache.latest_version("example-bin"), "1.1-1")

    def test_version_reads_preserve_lone_carriage_returns_like_git_history(self):
        # A lone \r must not be translated into a line break: cache.latest_version
        # and cache.baseline_version read raw bytes, exactly like the git-history
        # path (find_commit_for_version / metadata_version over physical_lines),
        # rather than applying universal-newline translation via read_text().
        cache = AurCache(self.root)
        write_cached_pair(cache, "example-bin", ("1.0", "1"), ("1.0", "1"))
        payload = b"pkgver=1.0\rpkgver=2.0\npkgrel=1\n"
        (cache.latest_dir("example-bin") / "PKGBUILD").write_bytes(payload)
        self.assertEqual(cache.latest_version("example-bin"), metadata_version(payload.decode("utf-8")))

        version_marker = cache.baseline_dir("example-bin") / BASELINE_VERSION_FILE
        marker_payload = b"1.0\r-1"
        version_marker.write_bytes(marker_payload)
        self.assertEqual(cache.baseline_version("example-bin"), marker_payload.decode("utf-8").strip())

    def test_replacement_rename_failures_preserve_original(self):
        for scenario in ("backup", "publish", "rollback", "no-original"):
            with self.subTest(scenario=scenario):
                root = self.root / scenario
                target = root / "target"
                root.mkdir()
                if scenario != "no-original":
                    target.mkdir()
                    (target / "PKGBUILD").write_bytes(b"original\xff")
                def populate(staging):
                    staging.mkdir()
                    (staging / "PKGBUILD").write_bytes(b"candidate")
                rename = Path.rename
                def failing_rename(path, destination):
                    if (scenario == "backup" and path == target
                        or scenario != "backup" and path.name == "new"
                        or scenario == "rollback" and path.name == "old"):
                        raise OSError("injected rename failure")
                    return rename(path, destination)
                with patch.object(Path, "rename", failing_rename), self.assertRaises(CacheMutationError) as error:
                    _replace_tree(target, root, populate)
                work = list(root.glob(".target-*"))
                if scenario == "rollback":
                    self.assertEqual(len(work), 1)
                    backup = work[0] / "old"
                    self.assertEqual((backup / "PKGBUILD").read_bytes(), b"original\xff")
                    self.assertIn(str(backup), str(error.exception))
                    self.assertFalse(target.exists())
                else:
                    self.assertEqual(work, [])
                    if scenario == "no-original":
                        self.assertFalse(target.exists())
                    else:
                        self.assertEqual((target / "PKGBUILD").read_bytes(), b"original\xff")
