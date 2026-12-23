from __future__ import annotations

import unittest

from aur_diff_sentinel.scanner import scan_diff_text
from tests.helpers import diff_section, replacement_diff


class DependencyDiffTests(unittest.TestCase):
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
