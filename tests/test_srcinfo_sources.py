from __future__ import annotations

import unittest
from collections.abc import Iterable

from aur_diff_sentinel.models import Finding, Severity
from aur_diff_sentinel.scanner import scan_diff_text


def lines(*values: str) -> str:
    return "\n".join(values)


def diff(
    *body: str, filename: str = "PKGBUILD", hunk: str | None = None, new_file: bool = False
) -> str:
    if hunk is None:
        old_count = sum(not line.startswith(("+", "\\")) for line in body)
        new_count = sum(not line.startswith(("-", "\\")) for line in body)
        old_start = 0 if old_count == 0 else 1
        new_start = 0 if new_count == 0 else 1
        hunk = f"@@ -{old_start},{old_count} +{new_start},{new_count} @@"
    return lines(
        f"diff --git a/{filename} b/{filename}", "--- /dev/null" if new_file else f"--- a/{filename}",
        f"+++ b/{filename}", hunk, *body,
    )


def findings_with(findings: Iterable[Finding], rule_id: str) -> list[Finding]:
    return [finding for finding in findings if finding.rule_id == rule_id]


class SrcinfoSourceChangeTests(unittest.TestCase):
    def test_domain_change_visible_only_through_srcinfo_variable_indirection(self) -> None:
        # The PKGBUILD source line itself never changes (it references a variable),
        # so only the expanded .SRCINFO source line reveals the domain change.
        pkgbuild = diff(
            "-_host=https://good.example",
            "+_host=https://evil.example",
        )
        srcinfo = diff(
            "-source = https://good.example/demo-1.tar.gz",
            "+source = https://evil.example/demo-1.tar.gz",
            filename=".SRCINFO",
        )
        findings = scan_diff_text(lines(pkgbuild, srcinfo))
        matches = findings_with(findings, "source-domain-changed")
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].severity, Severity.HIGH)
        self.assertEqual(matches[0].old_value, "https://good.example/demo-1.tar.gz")
        self.assertEqual(matches[0].new_value, "https://evil.example/demo-1.tar.gz")
        self.assertEqual(matches[0].filename, ".SRCINFO")

    def test_srcinfo_only_domain_change_is_detected(self) -> None:
        srcinfo = diff(
            "-source = https://good.example/demo-1.tar.gz",
            "+source = https://evil.example/demo-1.tar.gz",
            filename=".SRCINFO",
        )
        finding = findings_with(scan_diff_text(srcinfo), "source-domain-changed")[0]
        self.assertEqual(finding.severity, Severity.HIGH)

    def test_srcinfo_https_to_http_downgrade(self) -> None:
        srcinfo = diff(
            "-source = https://example.com/demo-1.tar.gz",
            "+source = http://example.com/demo-1.tar.gz",
            filename=".SRCINFO",
        )
        findings = scan_diff_text(srcinfo)
        ids = {finding.rule_id for finding in findings}
        self.assertIn("https-to-http-downgrade", ids)
        self.assertNotIn("source-domain-changed", ids)

    def test_srcinfo_url_path_only_change_is_not_flagged(self) -> None:
        srcinfo = diff(
            "-source = https://example.com/demo-1.0.tar.gz",
            "+source = https://example.com/demo-1.1.tar.gz",
            filename=".SRCINFO",
        )
        ids = {finding.rule_id for finding in scan_diff_text(srcinfo)}
        self.assertNotIn("source-domain-changed", ids)
        self.assertNotIn("https-to-http-downgrade", ids)
        self.assertNotIn("source-url-added", ids)

    def test_srcinfo_source_url_added_is_not_reported_separately(self) -> None:
        # source-url-added is already covered by the PKGBUILD-side analysis;
        # the .SRCINFO pass must not duplicate it.
        srcinfo = diff(
            " source = https://example.com/demo-1.0.tar.gz",
            "+source = https://example.com/extra-1.0.tar.gz",
            filename=".SRCINFO",
            hunk="@@ -1 +1,2 @@",
        )
        ids = {finding.rule_id for finding in scan_diff_text(srcinfo)}
        self.assertNotIn("source-url-added", ids)

    def test_same_domain_change_in_pkgbuild_and_srcinfo_is_not_duplicated(self) -> None:
        pkgbuild = diff(
            '-source=("https://old.example/demo-1.0.tar.gz")',
            '+source=("https://new.example/demo-1.0.tar.gz")',
        )
        srcinfo = diff(
            "-source = https://old.example/demo-1.0.tar.gz",
            "+source = https://new.example/demo-1.0.tar.gz",
            filename=".SRCINFO",
        )
        findings = scan_diff_text(lines(pkgbuild, srcinfo))
        matches = findings_with(findings, "source-domain-changed")
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].filename, "PKGBUILD")

    def test_srcinfo_arch_suffixed_source_pairs_correctly(self) -> None:
        srcinfo = diff(
            "-source_x86_64 = https://old.example/demo-1.0-x86_64.tar.gz",
            "+source_x86_64 = https://new.example/demo-1.0-x86_64.tar.gz",
            filename=".SRCINFO",
        )
        finding = findings_with(scan_diff_text(srcinfo), "source-domain-changed")[0]
        self.assertEqual(finding.old_value, "https://old.example/demo-1.0-x86_64.tar.gz")
        self.assertEqual(finding.new_value, "https://new.example/demo-1.0-x86_64.tar.gz")

    def test_srcinfo_source_alias_domain_change_is_detected(self) -> None:
        srcinfo = diff(
            "-source = demo-1.0.tar.gz::https://old.example/download",
            "+source = demo-1.0.tar.gz::https://new.example/download",
            filename=".SRCINFO",
        )
        finding = findings_with(scan_diff_text(srcinfo), "source-domain-changed")[0]
        self.assertEqual(finding.old_value, "demo-1.0.tar.gz::https://old.example/download")
        self.assertEqual(finding.new_value, "demo-1.0.tar.gz::https://new.example/download")

    def test_srcinfo_domain_change_still_feeds_dependency_risk_composite(self) -> None:
        pkgbuild = diff("-depends=(foo)", "+depends=(foo bar)")
        srcinfo = diff(
            "-source = https://good.example/demo-1.0.tar.gz",
            "+source = https://evil.example/demo-1.0.tar.gz",
            filename=".SRCINFO",
        )
        findings = scan_diff_text(lines(pkgbuild, srcinfo))
        ids = {finding.rule_id for finding in findings}
        self.assertTrue({"dependency-added", "source-domain-changed", "dependency-with-risk-signals"} <= ids)
        self.assertEqual(findings_with(findings, "dependency-with-risk-signals")[0].severity, Severity.HIGH)


if __name__ == "__main__":
    unittest.main()
