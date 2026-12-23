from __future__ import annotations

import io
import subprocess
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from aur_diff_sentinel.baseline_status import BaselineState, scan_baseline_status
from aur_diff_sentinel.cache import AurCache
from aur_diff_sentinel.cli import run
from aur_diff_sentinel.models import Severity
from aur_diff_sentinel.provider import AurUpdate, InstalledPackageStatus, default_runner
from aur_diff_sentinel.report import format_update_review
from aur_diff_sentinel.update_review import PackageReview, UpdateReviewResult
from tests.helpers import TempRootTestCase, finding, reviewed_cache, write_cached_pair, write_metadata


class UpdatesCliTests(TempRootTestCase):
    def test_status_unreadable_candidate_is_incomplete_and_read_only(self) -> None:
        for kind in ("missing", "unparseable", "invalid-utf8"):
            for installed in ("1.0-1", "1.2-1"):
                with self.subTest(kind=kind, installed=installed):
                    cache = AurCache(self.root / f"{kind}-{installed}")
                    write_cached_pair(cache, "example-bin", ("1.0", "1"), ("1.1", "1"))
                    for filename in ("PKGBUILD", ".SRCINFO"):
                        path = cache.latest_dir("example-bin") / filename
                        if kind == "missing":
                            if path.exists():
                                path.unlink()
                        else:
                            path.write_bytes(b"\xff" if kind == "invalid-utf8" else b"# no version\n")
                    def snapshot():
                        return {p.relative_to(cache.root): (p.read_bytes(), p.stat().st_mtime_ns)
                                for p in cache.root.rglob("*") if p.is_file()}
                    before = snapshot()
                    status = InstalledPackageStatus("example-bin", version=installed)
                    items = scan_baseline_status(cache, install_status_getter=lambda _: status)
                    self.assertEqual(items[0].state, BaselineState.INCOMPLETE)
                    self.assertIsNone(items[0].reviewed_version)
                    self.assertEqual(items[0].baseline_version, "1.0-1")
                    self.assertEqual(items[0].installed_version, installed)
                    with patch("aur_diff_sentinel.baseline_status.query_installed_package", return_value=status):
                        code, stdout, stderr = self.run_cli(["baseline", "status", "--cache-dir", str(cache.root)])
                    self.assertEqual((code, stderr), (0, ""))
                    self.assertIn("Incomplete cache:", stdout)
                    self.assertIn("reviewed metadata version could not be determined", stdout)
                    self.assertNotIn("Current:", stdout)
                    self.assertEqual(snapshot(), before)

    def test_status_candidate_fallback_and_install_status_precedence(self) -> None:
        cache = AurCache(self.root)
        write_cached_pair(cache, "example-bin", ("1.0", "1"), ("1.0", "1"))
        (cache.latest_dir("example-bin") / ".SRCINFO").write_bytes(b"\xff")
        installed = InstalledPackageStatus("example-bin", version="1.0-1")
        self.assertEqual(scan_baseline_status(cache, install_status_getter=lambda _: installed)[0].state,
                         BaselineState.CURRENT)
        (cache.latest_dir("example-bin") / "PKGBUILD").write_bytes(b"\xff")
        for status, expected in (
            (InstalledPackageStatus("example-bin", missing=True), BaselineState.NOT_INSTALLED),
            (InstalledPackageStatus("example-bin", error="query failed"), BaselineState.UNKNOWN),
        ):
            with self.subTest(expected=expected):
                self.assertEqual(scan_baseline_status(cache, install_status_getter=lambda _: status)[0].state, expected)

    def test_help_describes_cached_refresh_and_noninteractive_prune(self) -> None:
        for args, phrase in (
            (["--help"], "refresh matching installed baselines from reviewed metadata"),
            (["baseline", "--help"], "refresh matching installed baselines from reviewed metadata"),
            (["baseline", "refresh", "--help"], "Works with cached reviewed metadata even when no AUR updates are pending."),
            (["baseline", "prune", "--help"], "without prompting for confirmation"),
        ):
            with self.subTest(args=args):
                code, stdout, stderr = self.run_cli(args)
                self.assertEqual((code, stderr), (0, ""))
                self.assertIn(phrase, " ".join(stdout.split()))

    def run_cli(self, argv: list[str], stdin_text: str = "") -> tuple[int, str, str]:
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            exit_code = run(argv, stdin=io.StringIO(stdin_text))
        return exit_code, stdout.getvalue(), stderr.getvalue()

    def run_review(
        self,
        argv: list[str],
        cache: AurCache,
        updates: list[AurUpdate],
        *,
        installed: str | None = None,
    ) -> tuple[int, str, str]:
        patches = [
            patch("aur_diff_sentinel.cli.discover_updates", return_value=updates),
            patch("aur_diff_sentinel.cli.AurCache", return_value=cache),
        ]
        if installed is not None:
            patches.append(patch("aur_diff_sentinel.update_review.installed_version", return_value=installed))
        with self.enterContext(patches[0]), self.enterContext(patches[1]):
            if len(patches) == 3:
                with patches[2]:
                    return self.run_cli(argv)
            return self.run_cli(argv)

    def test_updates_no_updates_and_verbose_return_zero(self) -> None:
        for name, argv in (("default", ["updates"]), ("verbose", ["updates", "--verbose"])):
            with self.subTest(name=name), patch("aur_diff_sentinel.cli.discover_updates", return_value=[]):
                exit_code, stdout, stderr = self.run_cli(argv)
                self.assertEqual((exit_code, stderr), (0, ""))
                self.assertIn("No AUR updates found.", stdout)
                self.assertIn("No packages were updated.", stdout)

    def test_review_packet_zero_updates_returns_markdown_and_zero(self) -> None:
        with patch("aur_diff_sentinel.cli.discover_updates", return_value=[]):
            exit_code, stdout, stderr = self.run_cli(["updates", "--review-packet"])

        self.assertEqual((exit_code, stderr), (0, ""))
        self.assertTrue(stdout.startswith("# aur-diff-sentinel review packet\n"))
        self.assertIn("- **Updates:** 0", stdout)
        self.assertIn("No pending AUR updates were found.", stdout)
        self.assertTrue(stdout.endswith("No packages were updated.\n"))

    def test_review_packet_preserves_findings_and_incomplete_exit_codes(self) -> None:
        update = AurUpdate("example-bin", "1.0-1", "1.1-1")
        cases = (
            (
                "findings",
                UpdateReviewResult(
                    [PackageReview(update, findings=[finding("checksum-skip-added", Severity.HIGH)])]
                ),
                1,
                "checksum-skip-added",
            ),
            (
                "incomplete",
                UpdateReviewResult(
                    [PackageReview(update, analysis_errors=["candidate metadata fetch failed: unavailable"])]
                ),
                2,
                "candidate metadata fetch failed: unavailable",
            ),
        )
        for name, result, expected_exit, expected_text in cases:
            with self.subTest(name=name), patch(
                "aur_diff_sentinel.cli.discover_updates", return_value=[update]
            ), patch("aur_diff_sentinel.cli.review_updates", return_value=result) as review:
                exit_code, stdout, stderr = self.run_cli(["updates", "--review-packet"])

                self.assertEqual((exit_code, stderr), (expected_exit, ""))
                self.assertIn(expected_text, stdout)
                review.assert_called_once()

    def test_review_packet_conflicts_with_terminal_detail_modes(self) -> None:
        for option in ("--verbose", "--explain"):
            with self.subTest(option=option), patch(
                "aur_diff_sentinel.cli.discover_updates"
            ) as discover:
                exit_code, _stdout, stderr = self.run_cli(
                    ["updates", "--review-packet", option]
                )

                self.assertEqual(exit_code, 2)
                self.assertIn(
                    "--review-packet cannot be combined with --verbose or --explain",
                    stderr,
                )
                discover.assert_not_called()

    def test_review_packet_scope_does_not_add_deferred_options_or_other_commands(self) -> None:
        cases = (
            ["updates", "--output", "review.md"],
            ["updates", "--min-severity", "medium"],
            ["tests/samples/clean.PKGBUILD", "--review-packet"],
            ["baseline", "status", "--review-packet"],
        )
        for argv in cases:
            with self.subTest(argv=argv):
                exit_code, _stdout, stderr = self.run_cli(argv)
                self.assertEqual(exit_code, 2)
                self.assertIn("unrecognized arguments", stderr)

    def test_updates_normal_output_is_unchanged_when_packet_is_not_requested(self) -> None:
        update = AurUpdate("example-bin", "1.0-1", "1.1-1")
        result = UpdateReviewResult(
            [PackageReview(update, findings=[finding("checksum-skip-added", Severity.HIGH)])]
        )
        with patch("aur_diff_sentinel.cli.discover_updates", return_value=[update]), patch(
            "aur_diff_sentinel.cli.review_updates", return_value=result
        ):
            exit_code, stdout, stderr = self.run_cli(["updates"])

        self.assertEqual((exit_code, stderr), (1, ""))
        self.assertEqual(stdout, f"{format_update_review(result)}\n")
        self.assertNotIn("# aur-diff-sentinel review packet", stdout)

    def test_updates_rejects_abbreviated_verbose_flag(self) -> None:
        exit_code, _stdout, stderr = self.run_cli(["updates", "--verbos"])
        self.assertEqual(exit_code, 2)
        self.assertIn("unrecognized arguments: --verbos", stderr)

    def test_command_typos_are_suggested(self) -> None:
        cases = (
            ("update", "updates"),
            ("baselinee", "baseline"),
        )
        for value, suggestion in cases:
            with self.subTest(value=value):
                exit_code, _stdout, stderr = self.run_cli([value])
                self.assertEqual(exit_code, 2)
                self.assertIn(f"unknown command '{value}'; did you mean '{suggestion}'?", stderr)

    def test_help_mentions_update_commands_and_status(self) -> None:
        for name, argv, expected in (
            (
                "top-level",
                ["--help"],
                ("updates", "baseline refresh", "baseline status", "baseline prune", "--review-packet"),
            ),
            ("baseline", ["baseline", "--help"], ("status",)),
        ):
            with self.subTest(name=name):
                exit_code, stdout, stderr = self.run_cli(argv)
                self.assertEqual((exit_code, stderr), (0, ""))
                for text in expected:
                    self.assertIn(text, stdout)

    def test_updates_help_mentions_review_packet(self) -> None:
        exit_code, stdout, stderr = self.run_cli(["updates", "--help"])

        self.assertEqual((exit_code, stderr), (0, ""))
        self.assertIn("--review-packet", stdout)

    def test_updates_helper_error_returns_two(self) -> None:
        with patch("aur_diff_sentinel.cli.discover_updates", side_effect=RuntimeError("no helper")):
            exit_code, _stdout, stderr = self.run_cli(["updates"])
        self.assertEqual(exit_code, 2)
        self.assertIn("no helper", stderr)

    def test_updates_with_findings_returns_one_and_keeps_baseline(self) -> None:
        update, cache = reviewed_cache(self.root, checksum="SKIP")
        baseline = cache.baseline_dir(update.package)
        exit_code, stdout, stderr = self.run_review(
            ["updates", "--cache-dir", str(self.root)],
            cache,
            [update],
        )
        self.assertEqual((exit_code, stderr), (1, ""))
        for text in ("High attention:", "checksum-skip-added", "No packages were updated."):
            self.assertIn(text, stdout)
        self.assertIn("pkgver=1.0", (baseline / "PKGBUILD").read_text(encoding="utf-8"))

    def test_updates_with_incomplete_analysis_returns_two(self) -> None:
        update = AurUpdate("example-bin", "1.0-1", "1.1-1")

        def fetcher(_update: AurUpdate, target) -> None:
            write_metadata(target, update.package, "1.1", "1")
            (target / "example.install").write_bytes(b"\xff")

        cache = AurCache(self.root, fetcher=fetcher)
        write_metadata(cache.baseline_dir(update.package), update.package, "1.0", "1")
        exit_code, stdout, stderr = self.run_review(["updates"], cache, [update])
        self.assertEqual((exit_code, stderr), (2, ""))
        self.assertIn("Analysis incomplete.", stdout)
        self.assertNotIn("No findings", stdout)

    def test_updates_fetch_failure_returns_two_after_reporting_complete_batch(self) -> None:
        updates = [
            AurUpdate("broken-pkg", "1.0-1", "1.1-1"),
            AurUpdate("reviewed-pkg", "2.0-1", "2.1-1"),
        ]
        cache = AurCache(self.root)
        write_metadata(cache.baseline_dir("broken-pkg"), "broken-pkg", "1.0", "1")
        write_metadata(cache.baseline_dir("reviewed-pkg"), "reviewed-pkg", "2.0", "1")

        def fetcher(update: AurUpdate, target) -> None:
            if update.package == "broken-pkg":
                raise RuntimeError("temporary fetch failure")
            write_metadata(target, update.package, "2.1", "1", checksum="SKIP")

        cache.fetcher = fetcher
        exit_code, stdout, stderr = self.run_review(["updates"], cache, updates)

        self.assertEqual((exit_code, stderr), (2, ""))
        for text in (
            "AUR updates found: 2",
            "broken-pkg: 1.0-1 -> 1.1-1",
            "candidate metadata fetch failed: temporary fetch failure",
            "reviewed-pkg: 2.0-1 -> 2.1-1",
            "checksum-skip-added",
            "No packages were updated.",
        ):
            self.assertIn(text, stdout)

    def test_baseline_refresh_blocked_message_mentions_force(self) -> None:
        update, cache = reviewed_cache(self.root, checksum="SKIP")
        exit_code, stdout, stderr = self.run_review(
            ["baseline", "refresh", "--cache-dir", str(self.root)],
            cache,
            [update],
            installed="1.1-1",
        )
        self.assertEqual((exit_code, stderr), (2, ""))
        self.assertIn("matching installed baselines were not refreshed", stdout)
        self.assertIn("baseline refresh --force", stdout)
        self.assertIn("No packages were updated.", stdout)

    def test_baseline_refresh_fetch_failure_returns_two_after_partial_refresh(self) -> None:
        updates = [
            AurUpdate("broken-pkg", "1.0-1", "1.1-1"),
            AurUpdate("complete-pkg", "1.0-1", "1.1-1"),
        ]
        cache = AurCache(self.root)
        for update in updates:
            write_cached_pair(cache, update.package, ("1.0", "1"), ("1.0", "1"))

        def fetcher(update: AurUpdate, target) -> None:
            if update.package == "broken-pkg":
                raise RuntimeError("temporary fetch failure")
            write_metadata(target, update.package, "1.1", "1")

        cache.fetcher = fetcher
        exit_code, stdout, stderr = self.run_review(
            ["baseline", "refresh", "--force"],
            cache,
            updates,
            installed="1.1-1",
        )

        self.assertEqual((exit_code, stderr), (2, ""))
        self.assertIn("Review baselines refreshed: 1", stdout)
        self.assertIn("candidate metadata fetch failed: temporary fetch failure", stdout)
        self.assertIn("complete-pkg: 1.0-1 -> 1.1-1", stdout)
        self.assertEqual(cache.baseline_version("broken-pkg"), "1.0-1")
        self.assertEqual(cache.baseline_version("complete-pkg"), "1.1-1")

    def test_baseline_refresh_uses_cached_latest_without_pending_updates(self) -> None:
        cache = AurCache(self.root)
        write_cached_pair(cache, "example-bin", ("1.0", "1"), ("1.1", "1"))
        exit_code, stdout, stderr = self.run_review(
            ["baseline", "refresh", "--cache-dir", str(self.root)],
            cache,
            [],
            installed="1.1-1",
        )
        self.assertEqual((exit_code, stderr), (0, ""))
        self.assertIn("Review baselines refreshed: 1", stdout)
        self.assertEqual(cache.baseline_version("example-bin"), "1.1-1")

    def test_baseline_refresh_bootstraps_latest_only_cached_package(self) -> None:
        cache = AurCache(self.root)
        write_metadata(cache.latest_dir("example-bin"), "example-bin", "1.1", "1")
        exit_code, stdout, stderr = self.run_review(
            ["baseline", "refresh", "--cache-dir", str(self.root)],
            cache,
            [],
            installed="1.1-1",
        )
        self.assertEqual((exit_code, stderr), (0, ""))
        self.assertIn("Review baselines refreshed: 1", stdout)
        self.assertEqual(cache.baseline_version("example-bin"), "1.1-1")

    def test_baseline_refresh_bootstrap_blocked_by_analysis_error_returns_two(self) -> None:
        cache = AurCache(self.root)
        write_metadata(cache.latest_dir("example-bin"), "example-bin", "1.1", "1")
        (cache.latest_dir("example-bin") / "example.install").write_bytes(b"\xff")
        exit_code, stdout, stderr = self.run_review(
            ["baseline", "refresh", "--force", "--cache-dir", str(self.root)],
            cache,
            [],
            installed="1.1-1",
        )
        self.assertEqual((exit_code, stderr), (2, ""))
        self.assertIn("Analysis incomplete.", stdout)
        self.assertFalse(cache.has_baseline("example-bin"))

    def test_baseline_status_reports_no_cached_baselines(self) -> None:
        exit_code, stdout, stderr = self.run_cli(["baseline", "status", "--cache-dir", str(self.root)])
        self.assertEqual((exit_code, stderr), (0, ""))
        for text in ("Cached baselines: 0", "No cached baselines found.", "No packages were updated."):
            self.assertIn(text, stdout)
        self.assertNotIn("baseline refresh --force", stdout)
        self.assertNotIn("baseline prune", stdout)

    def test_baseline_status_groups_cached_packages(self) -> None:
        cache = AurCache(self.root)
        package_versions = {
            "current-pkg": (("1.0", "1"), ("1.0", "1")),
            "ready-pkg": (("1.0", "1"), ("1.1", "1")),
            "pending-pkg": (("1.0", "1"), ("1.1", "1")),
            "unreviewed-pkg": (("1.0", "1"), ("1.1", "1")),
            "missing-pkg": (("2.0", "1"), ("2.0", "1")),
            "unknown-pkg": (("3.0", "1"), ("3.0", "1")),
        }
        for package, versions in package_versions.items():
            write_cached_pair(cache, package, *versions)
        (cache.baseline_dir("incomplete-pkg")).mkdir(parents=True)
        write_metadata(cache.latest_dir("incomplete-pkg"), "incomplete-pkg", "4.0", "1")

        statuses = {
            "current-pkg": InstalledPackageStatus("current-pkg", version="1.0-1"),
            "ready-pkg": InstalledPackageStatus("ready-pkg", version="1.1-1"),
            "pending-pkg": InstalledPackageStatus("pending-pkg", version="1.0-1"),
            "unreviewed-pkg": InstalledPackageStatus("unreviewed-pkg", version="1.2-1"),
            "missing-pkg": InstalledPackageStatus("missing-pkg", missing=True, error="package was not found"),
            "unknown-pkg": InstalledPackageStatus("unknown-pkg", error="pacman database error"),
        }
        with patch("aur_diff_sentinel.baseline_status.query_installed_package", side_effect=statuses.__getitem__):
            exit_code, stdout, stderr = self.run_cli(["baseline", "status", "--cache-dir", str(self.root)])
        self.assertEqual((exit_code, stderr), (0, ""))
        for text in (
            "Cached baselines: 7",
            "Current:",
            "- current-pkg: installed 1.0-1, baseline 1.0-1",
            "Ready to refresh:",
            "- ready-pkg: installed 1.1-1, baseline 1.0-1, reviewed 1.1-1",
            "aur-diff-sentinel baseline refresh --force",
            "Pending reviewed metadata:",
            "- pending-pkg: installed 1.0-1, baseline 1.0-1, reviewed 1.1-1",
            "Installed not reviewed:",
            "- unreviewed-pkg: installed 1.2-1, baseline 1.0-1, reviewed 1.1-1",
            "Not installed:",
            "- missing-pkg: baseline 2.0-1, reviewed 2.0-1",
            "aur-diff-sentinel baseline prune",
            "Unknown:",
            "- unknown-pkg: pacman database error",
            "Incomplete cache:",
            "- incomplete-pkg: baseline version could not be determined",
            "No packages were updated.",
        ):
            self.assertIn(text, stdout)

    def test_baseline_status_reports_cached_candidates_without_a_baseline(self) -> None:
        cache = AurCache(self.root)
        write_metadata(cache.latest_dir("uninitialized-pkg"), "uninitialized-pkg", "1.1", "1")
        write_metadata(cache.latest_dir("not-installed-pkg"), "not-installed-pkg", "2.0", "1")

        def snapshot():
            return {
                p.relative_to(cache.root): (p.read_bytes(), p.stat().st_mtime_ns)
                for p in cache.root.rglob("*")
                if p.is_file()
            }

        before = snapshot()
        statuses = {
            "uninitialized-pkg": InstalledPackageStatus("uninitialized-pkg", version="1.1-1"),
            "not-installed-pkg": InstalledPackageStatus(
                "not-installed-pkg", missing=True, error="package was not found"
            ),
        }
        with patch("aur_diff_sentinel.baseline_status.query_installed_package", side_effect=statuses.__getitem__):
            exit_code, stdout, stderr = self.run_cli(["baseline", "status", "--cache-dir", str(cache.root)])
        self.assertEqual((exit_code, stderr), (0, ""))
        for text in (
            "Cached baselines: 2",
            "Cached without a baseline:",
            "- uninitialized-pkg: installed 1.1-1, reviewed 1.1-1",
            "- not-installed-pkg: reviewed 2.0-1; package was not found",
            "If the installed version matches the reviewed version, baseline refresh can",
            "aur-diff-sentinel baseline refresh",
            "No packages were updated.",
        ):
            self.assertIn(text, stdout)
        self.assertEqual(snapshot(), before)

    def test_baseline_status_omits_hints_without_actionable_groups(self) -> None:
        cache = AurCache(self.root)
        for package in ("current-pkg", "unknown-pkg"):
            write_cached_pair(cache, package, ("1.0", "1"), ("1.0", "1"))
        statuses = {
            "current-pkg": InstalledPackageStatus("current-pkg", version="1.0-1"),
            "unknown-pkg": InstalledPackageStatus("unknown-pkg", error="pacman database error"),
        }
        with patch("aur_diff_sentinel.baseline_status.query_installed_package", side_effect=statuses.__getitem__):
            exit_code, stdout, stderr = self.run_cli(["baseline", "status", "--cache-dir", str(self.root)])
        self.assertEqual((exit_code, stderr), (0, ""))
        self.assertIn("Current:", stdout)
        self.assertIn("Unknown:", stdout)
        self.assertNotIn("baseline refresh --force", stdout)
        self.assertNotIn("baseline prune", stdout)

    @staticmethod
    def package_status(package: str) -> InstalledPackageStatus:
        if package == "installed-pkg":
            return InstalledPackageStatus(package, version="1.0-1")
        return InstalledPackageStatus(package, missing=True, error="package was not found")

    def seed_prune_packages(self, *packages: str) -> AurCache:
        cache = AurCache(self.root)
        for package in packages:
            write_cached_pair(cache, package, ("1.0", "1"), ("1.0", "1"))
        return cache

    def test_baseline_prune_reports_no_missing_cached_packages(self) -> None:
        self.seed_prune_packages("installed-pkg")
        with patch("aur_diff_sentinel.baseline_prune.query_installed_package", side_effect=self.package_status):
            exit_code, stdout, stderr = self.run_cli(["baseline", "prune", "--cache-dir", str(self.root)])
        self.assertEqual((exit_code, stderr), (0, ""))
        self.assertIn("No cached reviewed packages are missing from the system.", stdout)
        self.assertIn("No packages were updated.", stdout)

    def test_baseline_prune_selection_confirmation_and_all(self) -> None:
        cases = (
            ("selected", [], "1\ny\n", {"missing-a"}, 1),
            ("declined", [], "all\nn\n", set(), 0),
            ("all", ["--all"], "", {"missing-a", "missing-b"}, 2),
        )
        for name, options, stdin, removed, count in cases:
            with self.subTest(name=name):
                root = self.root / name
                cache = AurCache(root)
                for package in ("missing-a", "missing-b", "installed-pkg"):
                    write_cached_pair(cache, package, ("1.0", "1"), ("1.0", "1"))
                with patch("aur_diff_sentinel.baseline_prune.query_installed_package", side_effect=self.package_status):
                    exit_code, stdout, stderr = self.run_cli(
                        ["baseline", "prune", *options, "--cache-dir", str(root)],
                        stdin_text=stdin,
                    )
                self.assertEqual((exit_code, stderr), (0, ""))
                if count:
                    self.assertIn(f"Pruned sentinel cache for packages no longer installed: {count}", stdout)
                else:
                    self.assertIn("No sentinel cache entries were pruned.", stdout)
                for package in ("missing-a", "missing-b"):
                    self.assertEqual(cache.baseline_dir(package).exists(), package not in removed)
                self.assertTrue(cache.baseline_dir("installed-pkg").exists())
                if name == "all":
                    self.assertNotIn("Select packages", stdout)
                    self.assertNotIn("[y/N]", stdout)
                else:
                    self.assertIn("Select packages", stdout)
                    self.assertIn("[y/N]", stdout)

    def test_review_packet_neutralizes_control_and_bidi_characters_in_evidence(self) -> None:
        update = AurUpdate("example-bin", "1.0-1", "1.1-1")
        dangerous_finding = finding(
            "checksum-skip-added",
            Severity.HIGH,
            old_value="abc",
            new_value="'SKIP' # \x1b[2K‮looks fine",
        )
        result = UpdateReviewResult(
            [PackageReview(update, findings=[dangerous_finding])]
        )
        with patch("aur_diff_sentinel.cli.discover_updates", return_value=[update]), patch(
            "aur_diff_sentinel.cli.review_updates", return_value=result
        ):
            exit_code, stdout, stderr = self.run_cli(["updates", "--review-packet"])

        self.assertEqual((exit_code, stderr), (1, ""))
        self.assertTrue(stdout.startswith("# aur-diff-sentinel review packet\n"))
        self.assertNotIn("\x1b", stdout)
        self.assertNotIn("‮", stdout)
        self.assertIn("\\x1b", stdout)
        self.assertIn("\\u202e", stdout)

    def test_baseline_status_neutralizes_dangerous_version_from_srcinfo(self) -> None:
        cache = AurCache(self.root)
        write_cached_pair(cache, "example-bin", ("1.0", "1"), ("1.0", "1"))
        (cache.latest_dir("example-bin") / ".SRCINFO").write_text(
            "pkgbase = example-bin\n"
            "\tpkgver = 1.1\x1b[2K‮\n"
            "\tpkgrel = 1\n",
            encoding="utf-8",
        )
        installed = InstalledPackageStatus("example-bin", version="1.2-1")
        with patch("aur_diff_sentinel.baseline_status.query_installed_package", return_value=installed):
            exit_code, stdout, stderr = self.run_cli(["baseline", "status", "--cache-dir", str(self.root)])

        self.assertEqual((exit_code, stderr), (0, ""))
        self.assertIn("Installed not reviewed:", stdout)
        self.assertNotIn("\x1b", stdout)
        self.assertNotIn("‮", stdout)
        self.assertIn("\\x1b", stdout)
        self.assertIn("\\u202e", stdout)

    def test_operational_error_stderr_is_neutralized(self) -> None:
        with patch(
            "aur_diff_sentinel.cli.discover_updates",
            side_effect=RuntimeError("helper failed \x1b[2K‮hidden"),
        ):
            exit_code, stdout, stderr = self.run_cli(["updates"])

        self.assertEqual(exit_code, 2)
        self.assertEqual(stdout, "")
        self.assertIn("aur-diff-sentinel:", stderr)
        self.assertNotIn("\x1b", stderr)
        self.assertNotIn("‮", stderr)
        self.assertIn("\\x1b", stderr)
        self.assertIn("\\u202e", stderr)

    def test_baseline_prune_reports_unknown_status_without_pruning(self) -> None:
        cache = self.seed_prune_packages("unknown-pkg")
        status = InstalledPackageStatus("unknown-pkg", error="pacman database error")
        with patch("aur_diff_sentinel.baseline_prune.query_installed_package", return_value=status):
            exit_code, stdout, stderr = self.run_cli(
                ["baseline", "prune", "--all", "--cache-dir", str(self.root)]
            )
        self.assertEqual((exit_code, stderr), (0, ""))
        self.assertIn("could not be checked", stdout)
        self.assertIn("unknown-pkg: pacman database error", stdout)
        self.assertTrue(cache.baseline_dir("unknown-pkg").exists())
        self.assertTrue(cache.latest_dir("unknown-pkg").exists())

    def test_updates_blocks_on_newline_in_metadata_filename_without_forging_report_lines(self) -> None:
        # A package-controlled file name containing "\n" must never be able to
        # forge extra report lines (e.g. a fake "Summary:" line): it must be
        # an analysis error (exit 2), not silently analyzed or copied.
        update, cache = reviewed_cache(self.root)

        def fetcher(_update: AurUpdate, target) -> None:
            write_metadata(target, "example-bin", "1.1", "1")
            (target / "x\nSummary: HIGH 0, MEDIUM 0, LOW 0").write_text("harmless\n", encoding="utf-8")

        cache.fetcher = fetcher
        exit_code, stdout, stderr = self.run_review(["updates"], cache, [update])
        self.assertEqual((exit_code, stderr), (2, ""))
        self.assertIn("Analysis incomplete.", stdout)
        # The forged text must stay embedded (escaped) inside the single
        # warning line naming the unsafe path, never break out onto its own
        # line the way a raw embedded "\n" would.
        self.assertNotIn("\nSummary: HIGH 0, MEDIUM 0, LOW 0\n", stdout)
        self.assertFalse(
            any(line.startswith("Summary:") for line in stdout.splitlines()),
            "no genuine findings summary should exist for this package",
        )

    def test_baseline_prune_removes_latest_only_package_confirmed_not_installed(self) -> None:
        cache = AurCache(self.root)
        write_metadata(cache.latest_dir("orphan-pkg"), "orphan-pkg", "1.0", "1")
        write_metadata(cache.latest_dir("unknown-status-pkg"), "unknown-status-pkg", "1.0", "1")

        def status(package: str) -> InstalledPackageStatus:
            if package == "orphan-pkg":
                return InstalledPackageStatus(package, missing=True, error="package was not found")
            return InstalledPackageStatus(package, error="pacman database error")

        with patch("aur_diff_sentinel.baseline_prune.query_installed_package", side_effect=status):
            exit_code, stdout, stderr = self.run_cli(
                ["baseline", "prune", "--all", "--cache-dir", str(self.root)]
            )
        self.assertEqual((exit_code, stderr), (0, ""))
        self.assertIn("Pruned sentinel cache for packages no longer installed: 1", stdout)
        self.assertIn("- orphan-pkg", stdout)
        self.assertIn("could not be checked", stdout)
        self.assertIn("unknown-status-pkg: pacman database error", stdout)
        self.assertFalse(cache.latest_dir("orphan-pkg").exists())
        self.assertTrue(cache.latest_dir("unknown-status-pkg").exists())


class IncompleteAnalysisCliTests(TempRootTestCase):
    def invoke(self, args, cache, updates):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch("aur_diff_sentinel.cli.AurCache", return_value=cache), patch(
            "aur_diff_sentinel.cli.discover_updates", return_value=updates
        ), patch("aur_diff_sentinel.update_review.installed_version", return_value="1.1-1"):
            code = run(args, stdout=stdout, stderr=stderr)
        self.assertEqual(stderr.getvalue(), "")
        return code, stdout.getvalue()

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
