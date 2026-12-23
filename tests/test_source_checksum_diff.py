from __future__ import annotations

import unittest

from aur_diff_sentinel.models import Severity
from aur_diff_sentinel.scanner import scan_diff_text
from tests.helpers import diff_section, replacement_diff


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
