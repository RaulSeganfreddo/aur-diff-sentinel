from __future__ import annotations

import unittest

from aur_diff_sentinel.models import Severity
from aur_diff_sentinel.scanner import scan_text


class ChecksumSkipTests(unittest.TestCase):
    def test_quoted_parentheses_do_not_break_full_pkgbuild_array_parsing(self) -> None:
        text = "\n".join(
            [
                "source=('git+https://example.com/repo.git#tag=(v1)')",
                "sha256sums=('SKIP')",
            ]
        )

        finding = next(finding for finding in scan_text(text) if finding.rule_id == "checksum-skip")

        self.assertEqual(finding.severity, Severity.MEDIUM)

    def test_incremental_checksum_arrays_use_effective_source_indexes(self) -> None:
        cases = (
            (
                "archive-appended-after-vcs",
                "source",
                "sha256sums",
                "git+https://example.invalid/repo.git",
                "https://example.invalid/archive.tar.gz",
                Severity.HIGH,
            ),
            (
                "vcs-appended-after-archive",
                "source",
                "sha256sums",
                "https://example.invalid/archive.tar.gz",
                "git+https://example.invalid/repo.git",
                Severity.MEDIUM,
            ),
            (
                "architecture-specific",
                "source_x86_64",
                "sha256sums_x86_64",
                "https://example.invalid/archive.tar.gz",
                "git+https://example.invalid/repo.git",
                Severity.MEDIUM,
            ),
        )
        for name, source_name, checksum_name, first_source, second_source, severity in cases:
            with self.subTest(name=name):
                text = "\n".join(
                    [
                        f"{source_name}=('{first_source}')",
                        f"{source_name}+=('{second_source}')",
                        f"{checksum_name}=('abc')",
                        f"{checksum_name}+=('SKIP')",
                    ]
                )

                findings = [finding for finding in scan_text(text) if finding.rule_id == "checksum-skip"]

                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0].severity, severity)
                self.assertEqual(findings[0].line_number, 4)

    def test_reassigned_arrays_only_analyze_the_final_effective_state(self) -> None:
        text = "\n".join(
            [
                "source=('https://example.invalid/archive.tar.gz')",
                "sha256sums=('SKIP')",
                "source=('git+https://example.invalid/repo.git')",
                "sha256sums=('abc')",
            ]
        )

        self.assertNotIn("checksum-skip", {finding.rule_id for finding in scan_text(text)})
