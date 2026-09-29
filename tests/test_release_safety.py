from __future__ import annotations

import io
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

from aur_diff_sentinel.cache import (
    BASELINE_VERSION_FILE, AurCache, CacheMutationError, _replace_tree, find_commit_for_version,
    metadata_version,
)
from aur_diff_sentinel.cli import run
from aur_diff_sentinel.provider import AurUpdate, default_runner
from tests.helpers import TempRootTestCase, write_cached_pair, write_metadata


class ReleaseSafetyTests(TempRootTestCase):
    def invoke(self, args, cache, updates):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch("aur_diff_sentinel.cli.AurCache", return_value=cache), patch(
            "aur_diff_sentinel.cli.discover_updates", return_value=updates
        ), patch("aur_diff_sentinel.update_review.installed_version", return_value="1.1-1"):
            code = run(args, stdout=stdout, stderr=stderr)
        self.assertEqual(stderr.getvalue(), "")
        return code, stdout.getvalue()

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

    def test_partial_snapshot_is_not_published_and_batch_continues(self):
        for packet in (False, True):
            with self.subTest(packet=packet):
                cache = AurCache(self.root / str(packet))
                write_cached_pair(cache, "valid-pkg", ("1.0", "1"), ("1.1", "1"))
                def fetch(update, target):
                    write_metadata(target, update.package, "1.1", "1")
                cache.fetcher = fetch
                def runner(command):
                    return subprocess.CompletedProcess(command, 0, "PKGBUILD\nbad.install\n", "")
                def bytes_runner(command):
                    failed = command[-1].endswith(":bad.install")
                    return subprocess.CompletedProcess(command, int(failed), b"pkgver=1.0\npkgrel=1\n", b"error")
                cache.runner = runner
                cache.bytes_runner = bytes_runner
                with patch("aur_diff_sentinel.cache.find_commit_for_version", return_value="abc"):
                    code, output = self.invoke(
                        ["updates"] + (["--review-packet"] if packet else []), cache,
                        [AurUpdate(p, "1.0-1", "1.1-1") for p in ("broken-pkg", "valid-pkg")],
                    )
                self.assertEqual(code, 2)
                self.assertIn("baseline reconstruction failed", output)
                self.assertIn("bad.install", output)
                self.assertIn("valid-pkg", output)
                self.assertFalse(cache.has_baseline("broken-pkg"))
                self.assertEqual(list((cache.root / "baselines").glob(".broken-pkg-*")), [])

    def test_runner_decode_failure_is_an_operational_error(self):
        with self.assertRaisesRegex(RuntimeError, "cannot decode output") as raised:
            default_runner([sys.executable, "-c", "import sys; sys.stdout.buffer.write(bytes([255]))"])
        self.assertIsInstance(raised.exception.__cause__, UnicodeDecodeError)

    def test_decode_error_routes_through_discovery_fetch_and_history(self):
        for stage in ("discovery", "fetch", "history"):
            with self.subTest(stage=stage):
                def fail(*args):
                    with patch("aur_diff_sentinel.provider.subprocess.run", side_effect=UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid")):
                        default_runner(["git", "show"])
                cache = AurCache(self.root / stage)
                cache.fetcher = lambda update, target: write_metadata(target, update.package, "1.1", "1")
                write_cached_pair(cache, "valid-pkg", ("1.0", "1"), ("1.1", "1"))
                if stage == "fetch":
                    def fetch(update, target):
                        if update.package == "broken-pkg":
                            fail()
                        write_metadata(target, update.package, "1.1", "1")
                    cache.fetcher = fetch
                if stage == "history":
                    cache.runner = fail
                if stage == "discovery":
                    stdout, stderr = io.StringIO(), io.StringIO()
                    with patch("aur_diff_sentinel.cli.discover_updates", side_effect=fail):
                        code = run(["updates"], stdout=stdout, stderr=stderr)
                    self.assertEqual(code, 2)
                    self.assertIn("cannot decode", stderr.getvalue())
                else:
                    code, output = self.invoke(["updates"], cache, [
                        AurUpdate(p, "1.0-1", "1.1-1") for p in ("broken-pkg", "valid-pkg")])
                    self.assertEqual(code, 2)
                    self.assertIn("cannot decode", output)
                    self.assertIn("valid-pkg", output)

    def test_cached_invalid_versions_are_visible_and_valid_refresh_continues(self):
        for force in (False, True):
            for kind in ("baseline-missing", "baseline-invalid", "candidate-missing", "candidate-invalid", "both"):
                with self.subTest(force=force, kind=kind):
                    cache = AurCache(self.root / f"{kind}-{force}")
                    for package in ("broken-pkg", "valid-pkg"):
                        write_cached_pair(cache, package, ("1.0", "1"), ("1.1", "1"))
                    marker = cache.baseline_dir("broken-pkg") / ".aur-sentinel-baseline-version"
                    if kind in ("baseline-missing", "both"):
                        marker.unlink()
                    elif kind == "baseline-invalid":
                        marker.write_bytes(b"\xff")
                    if kind.startswith("candidate") or kind == "both":
                        for filename in ("PKGBUILD", ".SRCINFO"):
                            path = cache.latest_dir("broken-pkg") / filename
                            if kind == "candidate-invalid":
                                path.write_bytes(b"\xff")
                            elif path.exists():
                                path.unlink()
                    before = (cache.baseline_dir("broken-pkg") / "PKGBUILD").read_bytes()
                    code, output = self.invoke(["baseline", "refresh"] + (["--force"] if force else []), cache, [])
                    self.assertEqual(code, 2)
                    self.assertIn("broken-pkg", output)
                    self.assertIn("version could not be determined", output)
                    self.assertEqual((cache.baseline_dir("broken-pkg") / "PKGBUILD").read_bytes(), before)
                    self.assertEqual(cache.baseline_version("valid-pkg"), "1.1-1")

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

    def test_reconstruction_mutation_error_remains_global(self):
        cache = AurCache(self.root)
        cache.fetcher = lambda update, target: write_metadata(target, update.package, "1.1", "1")
        with patch.object(cache, "initialize_baseline_from_installed_version", side_effect=CacheMutationError("write failed")):
            from aur_diff_sentinel.update_review import review_updates
            with self.assertRaises(CacheMutationError):
                review_updates([AurUpdate("example-bin", "1.0-1", "1.1-1")], cache)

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
