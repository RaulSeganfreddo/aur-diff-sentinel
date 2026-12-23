from __future__ import annotations

import unittest
from dataclasses import replace

from aur_diff_sentinel.models import Finding, Severity, dedupe_findings

FINDING = Finding(
    rule_id="checksum-skip",
    severity=Severity.MEDIUM,
    message="message",
    line_number=1,
    line_content="content",
    hint="hint",
    filename="PKGBUILD",
)


class DedupeFindingsTests(unittest.TestCase):
    def test_a_finding_about_something_else_is_kept(self) -> None:
        for field, value in {
            "rule_id": "checksum-skip-added",
            "filename": "other/PKGBUILD",
            "line_number": 2,
            "diff_line_number": 2,
            "target_line_number": 2,
            "change_type": "added",
            "old_value": "a",
            "new_value": "a",
        }.items():
            with self.subTest(field=field):
                other = replace(FINDING, **{field: value})
                self.assertEqual(dedupe_findings([FINDING, other, FINDING, other]), [FINDING, other])

    def test_the_same_line_read_in_another_way_is_reported_once(self) -> None:
        for field in ("message", "line_content", "hint", "execution_context"):
            with self.subTest(field=field):
                self.assertEqual(dedupe_findings([FINDING, replace(FINDING, **{field: "other"})]), [FINDING])

    def test_the_one_that_names_the_function_is_kept_where_the_first_was(self) -> None:
        named = replace(FINDING, function_name="build")
        other = replace(FINDING, line_number=2)
        high = replace(FINDING, severity=Severity.HIGH)

        self.assertIsNone(FINDING.function_name)
        self.assertEqual(dedupe_findings([FINDING, other, named]), [named, other])
        self.assertEqual(dedupe_findings([named, other, FINDING]), [named, other])
        self.assertEqual(dedupe_findings([named, replace(FINDING, function_name="check")]), [named])
        self.assertEqual(dedupe_findings([high, replace(named, severity=Severity.LOW)]), [high])

    def test_the_most_severe_is_kept_where_the_first_was(self) -> None:
        # sha256sums=(SKIP SKIP): one line, one skip of a VCS source and one of an archive.
        high = replace(FINDING, severity=Severity.HIGH)
        low = replace(FINDING, severity=Severity.LOW)
        other = replace(FINDING, line_number=2)

        self.assertEqual(dedupe_findings([FINDING, other, high, low]), [high, other])
        self.assertEqual(dedupe_findings([high, other, FINDING]), [high, other])
