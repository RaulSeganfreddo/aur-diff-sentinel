from __future__ import annotations

import unittest

from aur_diff_sentinel.models import Severity
from aur_diff_sentinel.scanner import scan_diff_text
from tests.helpers import diff, diff_section, findings_with, lines, replacement_diff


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

    def test_dependency_risk_correlations(self) -> None:
        install_change = lines(
            diff("-depends=(foo)", "+depends=(foo bar)", "-install=", "+install=example.install", hunk="@@ -1,2 +1,2 @@"),
            diff("+#!/bin/bash", filename="example.install", hunk="@@ -0,0 +1 @@", new_file=True),
        )
        findings = scan_diff_text(install_change)
        ids = {finding.rule_id for finding in findings}
        self.assertTrue(
            {"dependency-added", "install-script-added", "aur-metadata-executable-added", "dependency-with-risk-signals"} <= ids
        )
        self.assertEqual(findings_with(findings, "dependency-with-risk-signals")[0].severity, Severity.HIGH)

        source_change = diff(
            "-depends=(foo)",
            "+depends=(foo bar)",
            "-source=('https://old.example/file.tar.gz')",
            "+source=('https://new.example/file.tar.gz')",
            "-sha256sums=('abc')",
            "+sha256sums=('def')",
            hunk="@@ -1,3 +1,3 @@",
        )
        findings = scan_diff_text(source_change)
        ids = {finding.rule_id for finding in findings}
        self.assertTrue({"dependency-added", "source-domain-changed", "dependency-with-risk-signals"} <= ids)
        self.assertEqual(findings_with(findings, "dependency-with-risk-signals")[0].severity, Severity.HIGH)

        plain = diff("-depends=(foo)", "+depends=(foo bar)")
        self.assertNotIn("dependency-with-risk-signals", {finding.rule_id for finding in scan_diff_text(plain)})

    def test_composite_live_install_and_hook_diffs(self) -> None:
        campaign = lines(
            diff(
                "-depends=('pencil')",
                "+depends=('bun' 'pencil')",
                "-install=",
                "+install=pencil-android-lollipop-stencils-git-deps.install",
                hunk="@@ -1,2 +1,2 @@",
            ),
            diff(
                "+post_install() {{",
                "+    cd /tmp",
                "+    bun add lodash js-digest",
                "+}}",
                filename="pencil-android-lollipop-stencils-git-deps.install",
                hunk="@@ -0,0 +1,4 @@",
                new_file=True,
            ),
        )
        ids = {finding.rule_id for finding in scan_diff_text(campaign)}
        self.assertTrue(
            {
                "install-script-added",
                "scriptlet-package-manager",
                "temporary-directory-package-install",
                "javascript-tooling-dependency-added",
                "suspicious-live-install-sequence",
            }
            <= ids
        )

        hook = diff(
            "+[Action]",
            "+Exec = /bin/sh -c 'cd /tmp && npm install atomic-lockfile semver dotenv'",
            filename="example.hook",
            hunk="@@ -0,0 +1,2 @@",
            new_file=True,
        )
        ids = {finding.rule_id for finding in scan_diff_text(hook)}
        self.assertTrue({"pacman-hook-added", "pacman-hook-exec", "scriptlet-package-manager"} <= ids)
