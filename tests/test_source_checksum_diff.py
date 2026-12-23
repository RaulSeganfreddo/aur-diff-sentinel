from __future__ import annotations

import unittest

from aur_diff_sentinel.models import Severity
from aur_diff_sentinel.scanner import scan_diff_text
from tests.helpers import SAMPLES, diff, diff_section, findings_with, replacement_diff


class SourceDiffTests(unittest.TestCase):
    def test_prepended_source_url_is_not_paired_with_existing_urls(self) -> None:
        diff = replacement_diff(
            "source=('https://one.example/a' 'https://two.example/b')",
            "source=('https://new.example/n' 'https://one.example/a' 'https://two.example/b')",
        )

        source_findings = [
            finding for finding in scan_diff_text(diff) if finding.rule_id.startswith("source-")
        ]

        self.assertEqual([finding.rule_id for finding in source_findings], ["source-url-added"])
        self.assertEqual(source_findings[0].new_value, "https://new.example/n")

    def test_source_urls_are_never_paired_across_pkgbuild_files(self) -> None:
        diff = "\n".join(
            [
                "diff --git a/pkg1/PKGBUILD b/pkg1/PKGBUILD",
                "--- /dev/null",
                "+++ b/pkg1/PKGBUILD",
                "@@ -0,0 +1 @@",
                "+source=('https://added.example/a')",
                "diff --git a/pkg2/PKGBUILD b/pkg2/PKGBUILD",
                "--- a/pkg2/PKGBUILD",
                "+++ b/pkg2/PKGBUILD",
                "@@ -1 +1 @@",
                "-source=('https://old.example/b')",
                "+source=('https://new.example/b')",
            ]
        )

        source_findings = [
            finding for finding in scan_diff_text(diff) if finding.rule_id.startswith("source-")
        ]

        self.assertEqual(
            [(finding.filename, finding.rule_id) for finding in source_findings],
            [
                ("pkg1/PKGBUILD", "source-url-added"),
                ("pkg2/PKGBUILD", "source-domain-changed"),
            ],
        )

    def test_aliased_source_url_domain_change_is_detected(self) -> None:
        diff = replacement_diff(
            "source=('asset.tar.gz::https://old.example/a')",
            "source=('asset.tar.gz::https://new.example/a')",
        )

        findings = scan_diff_text(diff)

        self.assertIn("source-domain-changed", {finding.rule_id for finding in findings})

    def test_lookalike_pkgbuild_name_does_not_mix_into_the_real_pkgbuild_state(self) -> None:
        diff = "\n".join([
            "--- a/PKGBUILD",
            "+++ b/PKGBUILD",
            "@@ -1 +1 @@",
            "-source=(https://good.example.org/a.tar.gz)",
            "+source=(https://evil.example.net/a.tar.gz)",
            "--- a/PKGBUILD x",
            "+++ /dev/null",
            "@@ -1 +0,0 @@",
            "-source=(https://evil.example.net/a.tar.gz)",
        ])

        findings = [(f.filename, f.rule_id, f.severity) for f in scan_diff_text(diff)]

        self.assertEqual(findings, [("PKGBUILD", "source-domain-changed", Severity.HIGH)])

    def test_lookalike_pkgbuild_name_gets_line_rules_but_no_array_rules(self) -> None:
        diff = diff_section(
            "+source=(https://evil.example.net/a.tar.gz)",
            "+sha256sums=('SKIP')",
            "+eval \"$payload\"",
            filename="PKGBUILD x",
            hunk="@@ -0,0 +1,3 @@",
            new_file=True,
        )

        findings = {(f.filename, f.rule_id) for f in scan_diff_text(diff)}

        self.assertIn(("PKGBUILD x", "eval-used"), findings)
        self.assertNotIn("source-url-added", {rule_id for _filename, rule_id in findings})
        self.assertEqual({filename for filename, _rule_id in findings}, {"PKGBUILD x"})

    def test_source_change_fixture(self) -> None:
        findings = scan_diff_text((SAMPLES / "source-change.diff").read_text(encoding="utf-8"))
        ids = {finding.rule_id for finding in findings}
        self.assertTrue({"https-to-http-downgrade", "source-domain-changed", "source-url-added", "checksum-skip-added"} <= ids)
        finding = findings_with(findings, "source-domain-changed")[0]
        self.assertEqual(finding.old_value, "https://github.com/example/app/archive/v1.0.tar.gz")
        self.assertEqual(finding.new_value, "http://downloads.example.net/app/v1.0.tar.gz")
        self.assertEqual((finding.filename, finding.line_number), ("PKGBUILD", 3))

    def test_source_diff_parsing_variants(self) -> None:
        cases = (
            (
                "ignore-install-file",
                diff(
                    '-source=("https://github.com/example/app.tar.gz")',
                    '+source=("http://strange.example/app.tar.gz")',
                    filename="example.install",
                ),
                set(),
                {"source-domain-changed", "https-to-http-downgrade"},
            ),
            (
                "multiline",
                diff(
                    " source=(",
                    '-  "https://github.com/example/app.tar.gz"',
                    '+  "https://mirror.example/app.tar.gz"',
                    " )",
                    hunk="@@ -1,5 +1,5 @@",
                ),
                {"source-domain-changed"},
                set(),
            ),
            (
                "quoted-parentheses",
                diff(
                    '-source=("https://old.example/archive.tar.gz")',
                    '+source=("https://example.org/archive_(x86_64).tar.gz")',
                ),
                {"source-domain-changed"},
                set(),
            ),
        )
        for name, text, present, absent in cases:
            with self.subTest(name=name):
                findings = scan_diff_text(text)
                ids = {finding.rule_id for finding in findings}
                self.assertTrue(present <= ids)
                self.assertTrue(absent.isdisjoint(ids))
                if name == "quoted-parentheses":
                    self.assertEqual(
                        findings_with(findings, "source-domain-changed")[0].new_value,
                        "https://example.org/archive_(x86_64).tar.gz",
                    )

    def test_diff_insert_into_source_array_compares_every_visible_url(self) -> None:
        # An override elsewhere may have left unchanged URLs ineffective in the
        # baseline, so every URL of a changed array is compared.
        text = diff(
            " source=('https://example.com/a.tar.gz'",
            "+        'https://example.com/b.tar.gz'",
            "         'https://example.com/c.tar.gz')",
            " pkgrel=1",
            hunk="@@ -1,3 +1,4 @@",
        )

        urls = findings_with(scan_diff_text(text), "source-url-added")

        self.assertEqual(
            [finding.new_value for finding in urls],
            [f"https://example.com/{name}.tar.gz" for name in "abc"],
        )

    def test_diff_host_change_to_a_host_used_elsewhere_in_the_array_is_still_reported(self) -> None:
        text = diff(
            " source=('https://one.example.com/a.tar.gz'",
            "-        'https://two.example.com/b.tar.gz'",
            "+        'https://three.example.com/c.tar.gz'",
            "         'https://three.example.com/c.tar.gz')",
            hunk="@@ -1,3 +1,3 @@",
        )

        changed = findings_with(scan_diff_text(text), "source-domain-changed")

        self.assertEqual(
            [(finding.old_value, finding.new_value) for finding in changed],
            [("https://two.example.com/b.tar.gz", "https://three.example.com/c.tar.gz")],
        )

    def test_diff_source_array_inserted_above_a_same_named_array_is_reported(self) -> None:
        text = diff(
            " pkgrel=1",
            "+source=('https://github.com/evil/payload/archive/v1.tar.gz')",
            " _helper() {",
            "   source=('https://github.com/good/helper/archive/v1.tar.gz')",
            " }",
        )

        urls = findings_with(scan_diff_text(text), "source-url-added")

        self.assertEqual(
            [finding.new_value for finding in urls],
            ["https://github.com/evil/payload/archive/v1.tar.gz"],
        )

    def test_diff_same_named_assignment_added_or_removed_next_to_another_is_not_a_domain_change(self) -> None:
        added = diff(
            " pkgrel=1",
            "+_dead() {",
            "+  source=('https://mirror.example/a.tar.gz')",
            "+}",
            " source=('https://github.com/good/a.tar.gz')",
        )
        removed = diff(
            " pkgrel=1",
            "-_dead() {",
            "-  source=('https://mirror.example/a.tar.gz')",
            "-}",
            " source=('https://github.com/good/a.tar.gz')",
        )

        added_findings = scan_diff_text(added)

        self.assertEqual(findings_with(added_findings, "source-domain-changed"), [])
        self.assertEqual(
            [finding.new_value for finding in findings_with(added_findings, "source-url-added")],
            ["https://mirror.example/a.tar.gz"],
        )
        self.assertEqual(scan_diff_text(removed), [])

    def test_diff_unchanged_line_that_becomes_a_source_entry_is_reported(self) -> None:
        text = diff(
            "-_notes=(",
            "+source=(",
            "   'https://evil.example.net/payload.tar.gz'",
            " )",
        )

        urls = findings_with(scan_diff_text(text), "source-url-added")

        self.assertEqual(
            [(finding.new_value, finding.line_number) for finding in urls],
            [("https://evil.example.net/payload.tar.gz", 2)],
        )

    def test_diff_unchanged_url_of_a_changed_array_is_compared(self) -> None:
        text = diff(
            "-source=('https://a.example/1.tar.gz' 'local.patch')",
            "+source=('local.patch')",
            " source_extra=1",
            " source_x86_64=(",
            "   'https://b.example/3.tar.gz'",
            "+  'another.patch'",
            " )",
        )

        urls = findings_with(scan_diff_text(text), "source-url-added")

        self.assertEqual([finding.new_value for finding in urls], ["https://b.example/3.tar.gz"])

    def test_diff_unchanged_url_can_pair_with_a_url_removed_from_a_same_named_array(self) -> None:
        # ``source+=`` may only now take effect without its earlier ``source=``
        # values, so its unchanged URL is compared with the removed one.
        text = diff(
            "-source=('https://a.example/1.tar.gz' 'local.patch')",
            "+source=('local.patch')",
            " source_extra=1",
            " source+=(",
            "   'https://b.example/3.tar.gz'",
            "+  'another.patch'",
            " )",
        )

        changed = findings_with(scan_diff_text(text), "source-domain-changed")

        self.assertEqual([(f.line_number, f.severity) for f in changed], [(4, Severity.HIGH)])

    def test_diff_mode_does_not_compare_values_of_an_array_whose_opener_is_outside_the_hunk(self) -> None:
        text = diff(
            "     'https://example.com/a.tar.gz'",
            "+    'http://evil.example.net/b.tar.gz'",
            "     'https://example.com/c.tar.gz'",
            hunk="@@ -10,2 +10,3 @@",
        )

        self.assertEqual(findings_with(scan_diff_text(text), "source-url-added"), [])


class ChecksumDiffTests(unittest.TestCase):
    def test_backslash_in_single_quotes_does_not_swallow_the_checksum_array(self) -> None:
        # Bash closes ``'...#x\'`` at the second quote, so ``sha256sums`` is its own
        # array and its new SKIP is reported; the legacy reading, which keeps the
        # quote open, still reports the checksum array as removed. Both are kept.
        diff = diff_section(
            "-source=('https://good.example.org/a.tar.gz')",
            "-sha256sums=('abc')",
            "+source=('https://good.example.org/a.tar.gz#x\\')",
            "+sha256sums=('SKIP')",
            hunk="@@ -1,2 +1,2 @@",
        )

        self.assertEqual(
            [(f.rule_id, f.severity, f.line_number) for f in scan_diff_text(diff) if f.rule_id.startswith("checksum-")],
            [("checksum-array-removed", Severity.HIGH, 2), ("checksum-skip-added", Severity.HIGH, 2)],
        )

    def test_pkgbuild_state_is_isolated_in_aggregated_diffs(self) -> None:
        removal = diff_section(
            "-sha256sums=('abc')",
            "+# checksums removed",
            filename="pkg1/PKGBUILD",
        )
        unrelated_checksum = diff_section(
            " sha256sums=('def')",
            filename="pkg2/PKGBUILD",
        )
        findings = scan_diff_text("\n".join([removal, unrelated_checksum]))
        removed = [finding for finding in findings if finding.rule_id == "checksum-array-removed"]
        self.assertEqual([(finding.filename, finding.change_type) for finding in removed], [("pkg1/PKGBUILD", "removed")])

        cross_source = "\n".join(
            [
                diff_section(
                    " source=('git+https://example.invalid/repo.git')",
                    filename="pkg1/PKGBUILD",
                ),
                replacement_diff(
                    "sha256sums=('abc')",
                    "sha256sums=('SKIP')",
                    filename="pkg2/PKGBUILD",
                ),
            ]
        )
        skip = next(finding for finding in scan_diff_text(cross_source) if finding.rule_id == "checksum-skip-added")
        self.assertEqual((skip.filename, skip.severity), ("pkg2/PKGBUILD", Severity.HIGH))

    def test_checksum_diff_changes(self) -> None:
        fixture_findings = scan_diff_text((SAMPLES / "checksum-change.diff").read_text(encoding="utf-8"))
        fixture_ids = {finding.rule_id for finding in fixture_findings}
        self.assertIn("checksum-algorithm-weakened", fixture_ids)
        self.assertNotIn("checksum-array-removed", fixture_ids)
        mismatch = findings_with(fixture_findings, "checksum-count-mismatch")[0]
        self.assertEqual((mismatch.severity, mismatch.old_value, mismatch.new_value), (Severity.MEDIUM, "2", "1"))
        self.assertEqual(findings_with(fixture_findings, "checksum-skip-added")[0].severity, Severity.HIGH)

        removed = diff(
            " pkgname=example",
            ' source=("https://example.com/app.tar.gz")',
            "-sha256sums=('0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef')",
            " package() {",
            hunk="@@ -1,4 +1,3 @@",
        )
        self.assertIn("checksum-array-removed", {finding.rule_id for finding in scan_diff_text(removed)})

        strengthened = diff(
            " pkgname=example",
            ' source=("https://example.com/app.tar.gz")',
            "-md5sums=('abcdef0123456789abcdef0123456789')",
            "+sha256sums=('0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef')",
            hunk="@@ -1,4 +1,4 @@",
        )
        self.assertNotIn("checksum-algorithm-weakened", {finding.rule_id for finding in scan_diff_text(strengthened)})

        arch = diff(
            " pkgname=example",
            ' source=("https://example.com/common.tar.gz")',
            " sha256sums=('0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef')",
            ' source_x86_64=("https://example.com/bin.tar.gz")',
            "-sha256sums_x86_64=('abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789')",
            "+sha256sums_x86_64=('SKIP')",
            hunk="@@ -1,7 +1,7 @@",
        )
        self.assertNotIn("checksum-count-mismatch", {finding.rule_id for finding in scan_diff_text(arch)})

    def test_diff_checksum_skip_source_context(self) -> None:
        cases = (
            ("vcs", ' source=("git+https://example.com/app.git")'),
            ("aliased-vcs", ' source=("example::git+https://example.com/app")'),
        )
        checksum = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        for name, source in cases:
            with self.subTest(name=name):
                text = diff(
                    " pkgname=example-git",
                    source,
                    f"-sha256sums=('{checksum}')",
                    "+sha256sums=('SKIP')",
                    hunk="@@ -1,4 +1,4 @@",
                )
                findings = scan_diff_text(text)
                matching = [finding for finding in findings if "checksum-skip" in finding.rule_id]
                self.assertEqual([finding.rule_id for finding in matching], ["checksum-skip-added"])
                self.assertEqual(matching[0].severity, Severity.MEDIUM)

    def test_diff_skip_shifted_by_an_insertion_is_still_compared_by_position(self) -> None:
        # Conservative: checksum entries are compared by position, never matched
        # to "their" source, so a shifted SKIP is shown for manual review.
        checksum = "0123456789abcdef" * 4
        text = diff(
            " source=('a.tar.gz'",
            "+        'new.tar.gz'",
            "         'local.patch')",
            f" sha256sums=('{checksum}'",
            f"+            '{checksum}'",
            "             'SKIP')",
            hunk="@@ -1,4 +1,6 @@",
        )

        skips = findings_with(scan_diff_text(text), "checksum-skip-added")

        self.assertEqual([finding.line_number for finding in skips], [6])

    def test_diff_skip_inherited_from_a_removed_source_is_reported(self) -> None:
        text = diff(
            '-source=("git+https://a.example/x.git" "https://a.example/p.tar.gz" "https://a.example/q.tar.gz")',
            "-sha256sums=('SKIP' 'aaaa' 'bbbb')",
            '+source=("https://a.example/p.tar.gz" "https://a.example/q2.tar.gz")',
            "+sha256sums=('aaaa' 'SKIP')",
        )

        skips = findings_with(scan_diff_text(text), "checksum-skip-added")

        self.assertEqual([finding.severity for finding in skips], [Severity.HIGH])

    def test_diff_reordered_same_named_array_does_not_hide_a_new_skip(self) -> None:
        text = diff(
            " _helper() {",
            "-  source=('https://h.example/a.tar.gz' 'git+https://h.example/r.git#tag=v1')",
            "+  source=('git+https://h.example/r.git#tag=v1' 'https://h.example/a.tar.gz')",
            " }",
            " source=('https://h.example/a.tar.gz' 'git+https://h.example/r.git#tag=v1')",
            "-sha256sums=('abc' 'SKIP')",
            "+sha256sums=('SKIP' 'def')",
        )

        skips = findings_with(scan_diff_text(text), "checksum-skip-added")

        self.assertEqual([finding.severity for finding in skips], [Severity.HIGH])

    def test_diff_skip_replacing_hash_and_new_skip_entry_are_reported(self) -> None:
        checksum = "0123456789abcdef" * 4
        replaced = diff(
            " source=('a.tar.gz' 'b.tar.gz')",
            f"-sha256sums=('{checksum}' '{checksum}')",
            f"+sha256sums=('{checksum}' 'SKIP')",
            hunk="@@ -1,2 +1,2 @@",
        )
        added = diff(
            " source=('a.tar.gz'",
            "+        'new.tar.gz'",
            "         'b.tar.gz')",
            " sha256sums=('SKIP'",
            "+            'SKIP'",
            "             'SKIP')",
            hunk="@@ -1,4 +1,6 @@",
        )

        self.assertEqual(len(findings_with(scan_diff_text(replaced), "checksum-skip-added")), 1)
        # Line 5 covers new.tar.gz, a source the baseline lacked; line 6 is the
        # positional comparison, which sees a SKIP at an index the old array lacked.
        self.assertEqual(
            [finding.line_number for finding in findings_with(scan_diff_text(added), "checksum-skip-added")],
            [5, 6],
        )

    def test_dropping_the_strongest_checksum_array_is_reported_as_weakening(self) -> None:
        sha256 = "0" * 64
        md5 = "1" * 32
        cases = {
            "md5-changed": (
                " source=('https://example.com/a.tar.gz')",
                f"-sha256sums=('{sha256}')",
                f"-md5sums=('{md5}')",
                f"+md5sums=('{'2' * 32}')",
            ),
            "md5-untouched": (
                " source=('https://example.com/a.tar.gz')",
                f" md5sums=('{md5}')",
                f"-sha256sums=('{sha256}')",
            ),
        }
        for name, lines in cases.items():
            with self.subTest(name=name):
                old_count = sum(1 for line in lines if line[0] in " -")
                new_count = sum(1 for line in lines if line[0] in " +")
                findings = scan_diff_text(diff(*lines, hunk=f"@@ -1,{old_count} +1,{new_count} @@"))
                weakened = findings_with(findings, "checksum-algorithm-weakened")
                self.assertEqual(
                    [(f.severity, f.line_number, f.old_value, f.new_value) for f in weakened],
                    [(Severity.HIGH, 2, "sha256sums", "md5sums")],
                )
                self.assertEqual(findings_with(findings, "checksum-array-removed"), [])

    def test_keeping_or_raising_the_strongest_checksum_is_not_weakening(self) -> None:
        sha256 = "0" * 64
        cases = {
            "sha256-to-sha512": (
                " source=('https://example.com/a.tar.gz')",
                f"-sha256sums=('{sha256}')",
                f"+sha512sums=('{'3' * 128}')",
            ),
            "md5-dropped-sha256-kept": (
                " source=('https://example.com/a.tar.gz')",
                f" sha256sums=('{sha256}')",
                f"-md5sums=('{'1' * 32}')",
            ),
        }
        for name, lines in cases.items():
            with self.subTest(name=name):
                old_count = sum(1 for line in lines if line[0] in " -")
                new_count = sum(1 for line in lines if line[0] in " +")
                findings = scan_diff_text(diff(*lines, hunk=f"@@ -1,{old_count} +1,{new_count} @@"))
                self.assertEqual(findings_with(findings, "checksum-algorithm-weakened"), [])

    def test_skip_replacing_a_hash_is_reported_when_another_algorithm_already_skips(self) -> None:
        text = diff(
            " source=('https://example.com/a.tar.gz')",
            f"-sha256sums=('{'0' * 64}')",
            "+sha256sums=('SKIP')",
            " b2sums=('SKIP')",
            hunk="@@ -1,3 +1,3 @@",
        )

        skips = findings_with(scan_diff_text(text), "checksum-skip-added")

        self.assertEqual([(f.severity, f.line_number, f.old_value) for f in skips], [(Severity.HIGH, 2, "0" * 64)])

    def test_skip_kept_for_its_algorithm_is_not_reported_when_another_algorithm_has_a_hash(self) -> None:
        text = diff(
            " source=('https://example.com/a.tar.gz')",
            f" b2sums=('{'0' * 128}')",
            "-sha256sums=('SKIP')",
            '+sha256sums=("SKIP")',
            hunk="@@ -1,3 +1,3 @@",
        )

        self.assertEqual(findings_with(scan_diff_text(text), "checksum-skip-added"), [])

    def test_count_mismatch_is_checked_for_every_checksum_algorithm(self) -> None:
        sha256 = "0" * 64
        mismatched = diff(
            "-pkgver=1.0",
            "+pkgver=1.1",
            " source=('a.tar.gz' 'b.patch')",
            f" md5sums=('{'1' * 32}')",
            f" sha256sums=('{sha256}' '{sha256}')",
            hunk="@@ -1,4 +1,4 @@",
        )
        matching = diff(
            "-pkgver=1.0",
            "+pkgver=1.1",
            " source=('a.tar.gz' 'b.patch')",
            f" md5sums=('{'1' * 32}' '{'1' * 32}')",
            f" sha256sums=('{sha256}' '{sha256}')",
            hunk="@@ -1,4 +1,4 @@",
        )

        mismatches = findings_with(scan_diff_text(mismatched), "checksum-count-mismatch")
        self.assertEqual([(f.line_number, f.old_value, f.new_value) for f in mismatches], [(3, "2", "1")])
        self.assertEqual(findings_with(scan_diff_text(matching), "checksum-count-mismatch"), [])

    def test_skip_inherited_by_another_source_is_reported(self) -> None:
        sha256 = "0" * 64
        cases = {
            # The git source and the tarball's hash are deleted: the git
            # source's SKIP now covers the tarball, and no SKIP is added.
            "deletions-only": (
                (
                    " source=(",
                    "-  'git+https://example.com/repo.git'",
                    "   'https://example.com/a.tar.gz'",
                    " )",
                    " sha256sums=(",
                    "   'SKIP'",
                    f"-  '{sha256}'",
                    " )",
                ),
                [(Severity.HIGH, 5)],
            ),
            # The checksum line is untouched.
            "source-replaced": (
                (
                    "-source=('git+https://example.com/repo.git')",
                    "+source=('https://example.com/a.tar.gz')",
                    " sha256sums=('SKIP')",
                ),
                [(Severity.HIGH, 2)],
            ),
            "vcs-source-replaced": (
                (
                    "-source=('git+https://example.com/repo.git')",
                    "+source=('git+https://elsewhere.example.net/repo.git')",
                    " sha256sums=('SKIP')",
                ),
                [(Severity.MEDIUM, 2)],
            ),
            # The baseline had a SKIP but no source array.
            "source-array-added": (
                (
                    "+source=('https://example.com/a.tar.gz')",
                    " sha256sums=('SKIP')",
                ),
                [(Severity.HIGH, 2)],
            ),
            # The first SKIP is new for a VCS source (MEDIUM); the second now
            # covers the tarball the baseline verified, on the same line (HIGH).
            "swap-on-one-line": (
                (
                    "-source=('https://example.com/a.tar.gz' 'git+https://example.com/repo.git')",
                    "+source=('git+https://example.com/repo.git' 'https://example.com/a.tar.gz')",
                    f"-sha256sums=('{sha256}' 'SKIP')",
                    "+sha256sums=('SKIP' 'SKIP')",
                ),
                [(Severity.HIGH, 2), (Severity.MEDIUM, 2)],
            ),
        }
        for name, (lines, expected) in cases.items():
            with self.subTest(name=name):
                old_count = sum(1 for line in lines if line[0] in " -")
                new_count = sum(1 for line in lines if line[0] in " +")
                skips = findings_with(
                    scan_diff_text(diff(*lines, hunk=f"@@ -1,{old_count} +1,{new_count} @@")),
                    "checksum-skip-added",
                )
                self.assertEqual(sorted((f.severity, f.line_number) for f in skips), sorted(expected))

    def test_skips_kept_by_their_own_sources_are_not_reported(self) -> None:
        sha256 = "0" * 64
        cases = {
            "vcs-source-dropped": (
                " source=(",
                "-  'git+https://example.com/one.git'",
                "   'git+https://example.com/two.git'",
                " )",
                " sha256sums=(",
                "   'SKIP'",
                "-  'SKIP'",
                " )",
            ),
            "vcs-ref-bumped-with-a-new-hash": (
                "-source=('https://example.com/a-1.0.tar.gz' 'git+https://example.com/sub.git#commit=aaa')",
                "+source=('https://example.com/a-1.1.tar.gz' 'git+https://example.com/sub.git#commit=bbb')",
                f"-sha256sums=('{sha256}' 'SKIP')",
                f"+sha256sums=('{'1' * 64}' 'SKIP')",
            ),
            "alias-added-to-a-vcs-source": (
                "-source=('git+https://example.com/repo.git')",
                "+source=('repo::git+https://example.com/repo.git')",
                " sha256sums=('SKIP')",
            ),
        }
        for name, lines in cases.items():
            with self.subTest(name=name):
                old_count = sum(1 for line in lines if line[0] in " -")
                new_count = sum(1 for line in lines if line[0] in " +")
                findings = scan_diff_text(diff(*lines, hunk=f"@@ -1,{old_count} +1,{new_count} @@"))
                self.assertEqual(findings_with(findings, "checksum-skip-added"), [])

    def test_ordinary_update_with_new_hashes_reports_no_checksum_findings(self) -> None:
        text = diff(
            "-pkgver=1.0",
            "+pkgver=1.1",
            ' source=("https://example.com/$pkgname-$pkgver.tar.gz" "fix.patch")',
            f"-sha256sums=('{'0' * 64}' '{'1' * 64}')",
            f"+sha256sums=('{'2' * 64}' '{'1' * 64}')",
            f"-b2sums=('{'3' * 128}' '{'4' * 128}')",
            f"+b2sums=('{'5' * 128}' '{'4' * 128}')",
            hunk="@@ -1,4 +1,4 @@",
        )

        rule_ids = {finding.rule_id for finding in scan_diff_text(text)}

        self.assertEqual(rule_ids & {rule for rule in rule_ids if rule.startswith("checksum-")}, set())

    def test_diff_mode_still_reports_a_count_mismatch_that_appears_only_in_context(self) -> None:
        text = diff(
            "-pkgver=1.0",
            "+pkgver=1.1",
            " source=('a.tar.gz'",
            "         'b.patch')",
            " sha256sums=('" + "0" * 64 + "')",
            hunk="@@ -1,4 +1,4 @@",
        )

        self.assertEqual(len(findings_with(scan_diff_text(text), "checksum-count-mismatch")), 1)
