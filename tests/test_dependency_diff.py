from __future__ import annotations

from aur_diff_sentinel.models import Severity
from aur_diff_sentinel.pkgbuild_syntax import dependency_group, dependency_name
from aur_diff_sentinel.scanner import scan_diff_text
from tests.helpers import ScanTestCase, diff, diff_section, findings_with, lines, replacement_diff


class DependencyDiffTests(ScanTestCase):
    def test_dependency_diff_values_keep_added_and_removed_metadata(self) -> None:
        changed = replacement_diff("depends=(foo bar)", "depends=(foo baz)")
        findings = scan_diff_text(changed)
        added = next(finding for finding in findings if finding.rule_id == "dependency-added")
        removed = next(finding for finding in findings if finding.rule_id == "dependency-removed")

        self.assertEqual((added.change_type, added.old_value, added.new_value), ("added", None, "baz"))
        self.assertEqual((removed.change_type, removed.old_value, removed.new_value), ("removed", "bar", None))

        moved = "\n".join(
            [
                diff_section(
                    "-makedepends=(bar)",
                    "+makedepends=()",
                    "-depends=(foo)",
                    "+depends=(foo bar)",
                    hunk="@@ -1,2 +1,2 @@",
                )
            ]
        )
        moved_finding = next(finding for finding in scan_diff_text(moved) if finding.rule_id == "dependency-moved")
        self.assertEqual(moved_finding.change_type, "added")

    def test_dependency_moved_reports_first_old_group_listing_the_name(self) -> None:
        moved = diff_section(
            "-makedepends=(foo)",
            "+makedepends=()",
            " checkdepends=('foo>=1')",
            "-depends=(bar)",
            "+depends=(bar foo)",
            hunk="@@ -1,3 +1,3 @@",
        )
        findings = [finding for finding in scan_diff_text(moved) if finding.rule_id == "dependency-moved"]

        self.assertEqual(
            [(finding.old_value, finding.new_value) for finding in findings],
            [("makedepends", "depends")],
        )
        self.assertNotIn("dependency-added", {finding.rule_id for finding in scan_diff_text(moved)})

    def test_srcinfo_dependency_changes_do_not_cancel_across_packages(self) -> None:
        removed = diff_section(
            "-depends = shared-dependency",
            filename="pkg1/.SRCINFO",
            hunk="@@ -1 +0,0 @@",
        )
        added = diff_section(
            "+depends = shared-dependency",
            filename="pkg2/.SRCINFO",
            hunk="@@ -0,0 +1 @@",
            new_file=True,
        )

        findings = scan_diff_text("\n".join([removed, added]))
        matching = [finding for finding in findings if finding.rule_id == "dependency-added"]

        self.assertEqual([(finding.filename, finding.new_value) for finding in matching], [("pkg2/.SRCINFO", "shared-dependency")])

    def test_javascript_dependency_syntax_variants(self) -> None:
        cases = (
            ("quoted", ("-depends=('foo')", "+depends=('foo' 'nodejs')"), "nodejs", None),
            ("unquoted", ("-depends=(foo)", "+depends=(foo bun)"), "bun", None),
            ("multiline", (" depends=(", "     foo", "+    bun", " )"), "bun", None),
            (
                "arch-specific",
                ("-makedepends_x86_64=(foo)", "+makedepends_x86_64=(foo nodejs)"),
                "nodejs",
                "makedepends",
            ),
            ("incremental", (" depends=(foo)", "+depends+=(bun)"), "bun", None),
            (
                "incremental-arch",
                (" depends=(foo)", "+makedepends_x86_64+=(nodejs)"),
                "nodejs",
                "makedepends",
            ),
            (
                "quoted-parentheses",
                ("-optdepends=(foo)", "+optdepends=('nodejs: optional integration (experimental)' foo)"),
                "nodejs",
                None,
            ),
        )
        for name, body, expected, message_part in cases:
            with self.subTest(name=name):
                finding = self.assert_diff_finding(diff(*body), "javascript-tooling-dependency-added", severity=Severity.MEDIUM)
                self.assertEqual(finding.new_value, expected)
                if message_part:
                    self.assertIn(message_part, finding.message)

    def test_dependency_addition_groups(self) -> None:
        cases = (
            ("depends", "depends", "foo", "bar"),
            ("makedepends", "makedepends", "git", "cmake"),
            ("checkdepends", "checkdepends", "foo", "bar"),
            ("optdepends", "optdepends", "foo", "bar"),
            ("arch", "depends_x86_64", "foo", "bar"),
        )
        for name, group, existing, added in cases:
            with self.subTest(name=name):
                text = diff(f"-{group}=({existing})", f"+{group}=({existing} {added})")
                finding = self.assert_diff_finding(text, "dependency-added", severity=Severity.LOW)
                self.assertEqual(finding.new_value, added)
                self.assertNotIn("javascript-tooling-dependency-added", {item.rule_id for item in scan_diff_text(text)})

    def test_dependency_classification(self) -> None:
        cases = (
            ("build-tool", "cargo", "build-tool-dependency-added", Severity.MEDIUM, None),
            ("aur-heuristic", "bar-git", "aur-dependency-added", Severity.MEDIUM, None),
            (
                "aur-callable",
                "unknown-aur-pkg",
                "aur-dependency-added",
                Severity.MEDIUM,
                lambda package: package == "unknown-aur-pkg",
            ),
            (
                "official-callable",
                "bash",
                "dependency-added",
                Severity.LOW,
                lambda package: False if package == "bash" else True,
            ),
        )
        for name, dependency, rule_id, severity, checker in cases:
            with self.subTest(name=name):
                text = diff("-depends=(foo)", f"+depends=(foo {dependency})")
                finding = self.assert_diff_finding(text, rule_id, severity=severity, is_aur_package=checker)
                self.assertEqual(finding.new_value, dependency)

        ids = {finding.rule_id for finding in scan_diff_text(diff("-depends=(foo)", "+depends=(foo cargo-git)"))}
        self.assertIn("aur-dependency-added", ids)
        self.assertNotIn("build-tool-dependency-added", ids)

    def test_dependency_moves_and_removals(self) -> None:
        javascript_move = diff(
            "-makedepends=('nodejs')",
            "+makedepends=()",
            "-depends=('foo')",
            "+depends=('foo' 'nodejs')",
            hunk="@@ -1,2 +1,2 @@",
        )
        ids = {finding.rule_id for finding in scan_diff_text(javascript_move)}
        self.assertIn("dependency-moved", ids)
        self.assertNotIn("javascript-tooling-dependency-added", ids)

        removed = self.assert_diff_finding(
            diff("-depends=(foo bar)", "+depends=(foo)"),
            "dependency-removed",
            severity=Severity.LOW,
        )
        self.assertEqual(removed.old_value, "bar")

        generic_move = diff(
            "-makedepends=(bar)",
            "+makedepends=()",
            "-depends=(foo)",
            "+depends=(foo bar)",
            hunk="@@ -1,2 +1,2 @@",
        )
        findings = scan_diff_text(generic_move)
        self.assert_diff_finding(generic_move, "dependency-moved", severity=Severity.LOW)
        self.assertNotIn("dependency-added", {finding.rule_id for finding in findings})

    def test_dependency_moved_out_of_optdepends_is_also_reported_as_added(self) -> None:
        cases = (
            ("generic", "optdepends", "bar: extra", "depends", "dependency-added", Severity.LOW),
            ("build-tool", "optdepends", "cargo: plugins", "makedepends", "build-tool-dependency-added", Severity.MEDIUM),
            ("arch-suffix", "optdepends_x86_64", "bar-bin: x", "checkdepends", "aur-dependency-added", Severity.MEDIUM),
            ("into-arch-suffix", "optdepends", "npm: x", "depends_aarch64", "javascript-tooling-dependency-added", Severity.MEDIUM),
        )
        for name, old_array, old_value, new_array, rule_id, severity in cases:
            with self.subTest(name=name):
                text = diff(
                    f"-{old_array}=('{old_value}')",
                    f"+{old_array}=()",
                    f"-{new_array}=(foo)",
                    f"+{new_array}=(foo '{dependency_name(old_value)}')",
                    hunk="@@ -1,2 +1,2 @@",
                )
                added = self.assert_diff_finding(text, rule_id, severity=severity)
                self.assertEqual((added.old_value, added.new_value), ("optdepends", dependency_name(old_value)))
                moved = self.assert_diff_finding(text, "dependency-moved", severity=Severity.LOW)
                self.assertEqual((moved.old_value, moved.new_value), ("optdepends", dependency_group(new_array)))

    def test_dependency_that_stays_required_or_optional_is_not_reported_as_added(self) -> None:
        cases = {
            "optional-to-optional": ("-optdepends=('cargo: a')", "+optdepends_x86_64=('cargo: b')"),
            "optional-description": ("-optdepends=('cargo: a')", "+optdepends=('cargo: b')", " depends=(cargo)"),
            "required-version": ("-depends=(cargo)", "+depends=('cargo>=2')", " optdepends=('cargo: a')"),
            "required-to-required": ("-makedepends=(cargo)", "+depends=(cargo)"),
        }
        for name, body in cases.items():
            with self.subTest(name=name):
                ids = {finding.rule_id for finding in scan_diff_text(diff(*body))}
                self.assertNotIn("build-tool-dependency-added", ids)

    def test_dependency_leaving_optdepends_is_reported_as_added_even_when_required_elsewhere(self) -> None:
        cases = {
            "also-required-before": (
                "-optdepends=('cargo: a')", "+optdepends=()", " makedepends=(cargo)", "-depends=(foo)", "+depends=(foo cargo)",
            ),
            "also-required-with-arch-suffix": (
                "-optdepends=('cargo: a')", "+optdepends=()", " makedepends_x86_64=(cargo)", "-depends=(foo)", "+depends=(foo cargo)",
            ),
            "required-listed-after-optional": (
                "-optdepends=('cargo: a')", "-makedepends=(cargo)", "+depends=(cargo)",
            ),
            "split-package": (
                " package_a() {", "-    optdepends=('cargo: a')", "+    makedepends=(cargo)", " }",
                " package_b() {", "     depends=(cargo)", " }",
            ),
        }
        for name, body in cases.items():
            with self.subTest(name=name):
                finding = self.assert_diff_finding(diff(*body), "build-tool-dependency-added", severity=Severity.MEDIUM)
                self.assertEqual((finding.old_value, finding.new_value), ("optdepends", "cargo"))

    def test_dependency_listed_in_another_group_is_moved_only_into_a_group_that_did_not_list_it(self) -> None:
        stays = {
            "other-array-changes": (" depends=(foo)", "-makedepends=(foo)", "+makedepends=(foo bar)"),
            "arch-suffix-folds-to-the-same-group": ("-depends=(bar)", "+depends=(bar foo)", " depends_x86_64=(foo)"),
            "listed-in-new-arch-suffix": ("-depends=(bar)", "+depends_x86_64=(bar foo)", " depends=(foo)"),
            "listed-in-optdepends": (" depends=(foo)", " optdepends=('foo: a')", "-makedepends=(bar)", "+makedepends=(bar)"),
        }
        for name, body in stays.items():
            with self.subTest(name=name):
                ids = {finding.rule_id for finding in scan_diff_text(diff(*body))}
                self.assertNotIn("dependency-moved", ids)

        moves = {
            "group-did-not-list-it": (" depends=(foo)", " makedepends=(foo)", "-checkdepends=(bar)", "+checkdepends=(bar foo)"),
            "single-group-listing-it": (" depends=(foo)", "-makedepends=(bar)", "+makedepends=(bar foo)"),
            "arch-suffix-of-another-group": (" depends=(foo)", "-makedepends=(bar)", "+makedepends_x86_64=(bar foo)"),
        }
        for name, body in moves.items():
            with self.subTest(name=name):
                moved = self.assert_diff_finding(diff(*body), "dependency-moved", severity=Severity.LOW)
                self.assertEqual((moved.old_value, moved.new_value), ("depends", dependency_group(moved.message.split()[-1])))

    def test_srcinfo_dependency_moved_out_of_optdepends_is_reported_as_added(self) -> None:
        text = diff(" pkgbase = demo", "-\toptdepends = cargo: plugins", "+\tmakedepends = cargo", filename=".SRCINFO")
        finding = self.assert_diff_finding(text, "build-tool-dependency-added", severity=Severity.MEDIUM)
        self.assertEqual((finding.filename, finding.old_value, finding.new_value), (".SRCINFO", "optdepends", "cargo"))

        pkgbuild = diff("-optdepends=('cargo: plugins')", "+makedepends=(cargo)")
        findings = findings_with(scan_diff_text(lines(pkgbuild, text)), "build-tool-dependency-added")
        self.assertEqual([finding.filename for finding in findings], ["PKGBUILD"])

    def test_formerly_optional_dependency_does_not_hide_another_srcinfo_addition(self) -> None:
        pkgbuild = diff("-optdepends=('zlib: compression')", "+depends=(zlib)")
        srcinfo = diff(" pkgbase = demo", "+\toptdepends = zlib: compression", "+\tdepends = zlib", filename=".SRCINFO")

        findings = findings_with(scan_diff_text(lines(pkgbuild, srcinfo)), "dependency-added")

        self.assertCountEqual(
            [(finding.filename, finding.message) for finding in findings],
            [("PKGBUILD", "Dependency added to depends: zlib"), (".SRCINFO", "Dependency added to optdepends: zlib")],
        )

    def test_srcinfo_dependency_that_stays_required_or_optional_is_not_reported_as_added(self) -> None:
        cases = {
            "optional-description": ("-\toptdepends = cargo: a", "+\toptdepends = cargo: b"),
            "required-version": ("-\tdepends = cargo>=1", "+\tdepends = cargo>=2"),
            "required-to-optional": ("-\tmakedepends = cargo", "+\toptdepends = cargo: a"),
            "required-to-required": ("-\tmakedepends = cargo", "+\tdepends = cargo"),
            "required-in-context-optional-stays": (
                " \tmakedepends = cargo", "-\toptdepends = cargo: a", "+\toptdepends = cargo: b",
            ),
        }
        for name, body in cases.items():
            with self.subTest(name=name):
                text = diff(" pkgbase = demo", *body, filename=".SRCINFO")
                self.assertEqual(findings_with(scan_diff_text(text), "build-tool-dependency-added"), [])

    def test_srcinfo_dependency_leaving_optdepends_is_reported_as_added_even_when_required_elsewhere(self) -> None:
        cases = {
            "required-and-optional-removed": ("-\toptdepends = cargo: a", "-\tmakedepends = cargo", "+\tdepends = cargo"),
            "required-in-context": (" \tmakedepends = cargo", "-\toptdepends = cargo: a", "+\tdepends = cargo"),
            "several-pkgname-sections": (
                " pkgname = demo-a", "-\toptdepends = cargo: a", "+\tmakedepends = cargo",
                " pkgname = demo-b", " \tdepends = cargo",
            ),
        }
        for name, body in cases.items():
            with self.subTest(name=name):
                text = diff(" pkgbase = demo", *body, filename=".SRCINFO")
                finding = self.assert_diff_finding(text, "build-tool-dependency-added", severity=Severity.MEDIUM)
                self.assertEqual((finding.old_value, finding.new_value), ("optdepends", "cargo"))

    def test_srcinfo_promotion_is_not_consumed_by_a_pkgbuild_promotion_of_another_name_or_group(self) -> None:
        srcinfo = diff(" pkgbase = demo", "-\toptdepends = cargo: a", "+\tdepends = cargo", filename=".SRCINFO")
        cases = {
            "another-name": diff("-optdepends=('zlib: a')", "+depends=(zlib)"),
            "another-group": diff("-optdepends=('cargo: a')", "+makedepends=(cargo)"),
        }
        for name, pkgbuild in cases.items():
            with self.subTest(name=name):
                findings = findings_with(scan_diff_text(lines(pkgbuild, srcinfo)), "build-tool-dependency-added")
                self.assertEqual(
                    [(finding.filename, finding.message) for finding in findings],
                    [(".SRCINFO", "Build-tool dependency added to depends: cargo")]
                    + ([("PKGBUILD", "Build-tool dependency added to makedepends: cargo")] if name == "another-group" else []),
                )

        same = diff("-optdepends=('cargo: a')", "+depends=(cargo)", " makedepends=(cargo)")
        findings = findings_with(scan_diff_text(lines(same, srcinfo)), "build-tool-dependency-added")
        self.assertEqual([finding.filename for finding in findings], ["PKGBUILD"])

    def test_srcinfo_dependency_changes_and_deduplication(self) -> None:
        cases = (
            ("generic", "+depends = bar", "dependency-added", "bar", Severity.LOW),
            ("build-tool", "+makedepends = cargo", "build-tool-dependency-added", "cargo", Severity.MEDIUM),
            ("aur", "+depends = bar-bin", "aur-dependency-added", "bar-bin", Severity.MEDIUM),
        )
        for name, added_line, rule_id, value, severity in cases:
            with self.subTest(name=name):
                text = diff(" depends = foo", added_line, filename=".SRCINFO", hunk="@@ -1 +1,2 @@")
                finding = self.assert_diff_finding(text, rule_id, severity=severity)
                self.assertEqual(finding.new_value, value)

        for dependency, rule_id in (("bar", "dependency-added"), ("bun", "javascript-tooling-dependency-added")):
            with self.subTest(deduplicated=dependency):
                pkgbuild = diff("-depends=('foo')", f"+depends=('foo' '{dependency}')")
                srcinfo = diff(" depends = foo", f"+depends = {dependency}", filename=".SRCINFO", hunk="@@ -1 +1,2 @@")
                findings = findings_with(scan_diff_text(lines(pkgbuild, srcinfo)), rule_id)
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0].filename, "PKGBUILD")
