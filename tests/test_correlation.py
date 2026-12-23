from __future__ import annotations

import unittest

from aur_diff_sentinel.scanner import scan_diff_text
from tests.helpers import diff_section, replacement_diff


class CompositeFindingTests(unittest.TestCase):
    def test_dependency_state_and_composites_are_scoped_to_one_package(self) -> None:
        first = replacement_diff("depends=(foo)", "depends=(foo bar)", filename="pkg1/PKGBUILD")
        second = replacement_diff("depends=(bar baz)", "depends=(baz)", filename="pkg2/PKGBUILD")
        findings = scan_diff_text("\n".join([first, second]))
        self.assertEqual(
            [(finding.filename, finding.rule_id) for finding in findings if finding.rule_id.startswith("dependency-")],
            [("pkg1/PKGBUILD", "dependency-added"), ("pkg2/PKGBUILD", "dependency-removed")],
        )

        risk_in_other_package = replacement_diff(
            "source=('https://old.example/archive.tar.gz')",
            "source=('https://new.example/archive.tar.gz')",
            filename="pkg2/PKGBUILD",
        )
        ids = {
            finding.rule_id
            for finding in scan_diff_text("\n".join([first, risk_in_other_package]))
        }
        self.assertNotIn("dependency-with-risk-signals", ids)

        same_package_script = diff_section(
            "+#!/bin/sh",
            filename="pkg1/scripts/example.install",
            hunk="@@ -0,0 +1 @@",
            new_file=True,
        )
        ids = {
            finding.rule_id
            for finding in scan_diff_text("\n".join([first, same_package_script]))
        }
        self.assertIn("dependency-with-risk-signals", ids)

        root_dependency = replacement_diff("depends=(foo)", "depends=(foo bar)")
        nested_pkgbuild = diff_section(
            " pkgname=second-package",
            filename="pkg2/PKGBUILD",
        )
        nested_script = diff_section(
            "+#!/bin/sh",
            filename="pkg2/scripts/example.install",
            hunk="@@ -0,0 +1 @@",
            new_file=True,
        )
        ids = {
            finding.rule_id
            for finding in scan_diff_text(
                "\n".join([root_dependency, nested_pkgbuild, nested_script])
            )
        }
        self.assertNotIn("dependency-with-risk-signals", ids)
