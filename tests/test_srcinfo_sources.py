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

    def test_source_added_only_in_srcinfo_is_reported(self) -> None:
        # The PKGBUILD adds the source through a variable, so only .SRCINFO shows the URL.
        pkgbuild = diff(
            ' source=("https://example.com/demo-1.0.tar.gz"',
            '+        "$_extra"',
            " )",
        )
        srcinfo = diff(
            " source = https://example.com/demo-1.0.tar.gz",
            "+source = https://evil.example/extra-1.0.tar.gz",
            filename=".SRCINFO",
            hunk="@@ -1 +1,2 @@",
        )
        added = findings_with(scan_diff_text(lines(pkgbuild, srcinfo)), "source-url-added")
        self.assertEqual(
            [(f.filename, f.severity, f.new_value) for f in added if f.filename == ".SRCINFO"],
            [(".SRCINFO", Severity.MEDIUM, "https://evil.example/extra-1.0.tar.gz")],
        )


class SrcinfoSourceUrlAddedDedupeTests(unittest.TestCase):
    SRCINFO_HUNK = "@@ -1 +1,3 @@"

    def added(self, pkgbuild_lines: tuple[str, ...], srcinfo_lines: tuple[str, ...], *, prefix: str = "") -> list[tuple[str | None, str | None]]:
        text = lines(
            diff(' source=("https://example.com/demo-1.0.tar.gz"', *pkgbuild_lines, " )", filename=f"{prefix}PKGBUILD"),
            diff(" source = https://example.com/demo-1.0.tar.gz", *srcinfo_lines, filename=f"{prefix}.SRCINFO"),
        )
        # The unchanged baseline URL of the changed PKGBUILD array is reported too.
        return [
            (f.filename, f.new_value)
            for f in findings_with(scan_diff_text(text), "source-url-added")
            if f.new_value != "https://example.com/demo-1.0.tar.gz"
        ]

    def test_url_added_in_both_files_is_reported_once(self) -> None:
        cases = {
            "literal": ('+        "https://example.com/extra-1.0.tar.gz"', "+source = https://example.com/extra-1.0.tar.gz"),
            "aliased": ('+        "x.tar.gz::https://example.com/extra-1.0.tar.gz"', "+source = x.tar.gz::https://example.com/extra-1.0.tar.gz"),
            "pkgver": ('+        "https://example.com/extra-$pkgver.tar.gz"', "+source = https://example.com/extra-1.0.tar.gz"),
            "braced": ('+        "https://example.com/v${pkgver//./_}/${pkgname}-x.zip"', "+source = https://example.com/v1_0/demo-x.zip"),
        }
        for name, (pkgbuild_line, srcinfo_line) in cases.items():
            with self.subTest(name):
                found = self.added((pkgbuild_line,), (srcinfo_line,))
                self.assertEqual([filename for filename, _ in found], ["PKGBUILD"])

    def test_url_moved_by_a_pkgbuild_domain_change_is_not_reported_again(self) -> None:
        text = lines(
            diff('-source=("https://old.example/a-1.tar.gz")', '+source=("https://new.example/a-1.tar.gz")'),
            diff("+source = https://new.example/a-1.tar.gz", filename=".SRCINFO"),
        )
        ids = sorted((f.filename, f.rule_id) for f in scan_diff_text(text))
        self.assertEqual(ids, [("PKGBUILD", "source-domain-changed")])

    def test_srcinfo_url_that_does_not_fit_the_pkgbuild_value_is_reported(self) -> None:
        cases = {
            "https://github.com/alice/tool/archive/.$_v": (
                "https://github.com/evil/tool/archive/.v1.tar.gz",
                "https://github.com/alice/tool/archive/.../../../evil/x",
                "https://github.com/alice/tool/archive/..",
                "https://github.com/alice/tool/archive/.%2e",
                "https://github.com/alice/tool/archive/.a%2fb",
                "https://github.com/alice/tool/archive/.a%5cb",
                "https://evil.example/alice/tool/archive/.v1.tar.gz",
            ),
            # A segment made only of variables, or a variable in the owner, hides what the URL names.
            "https://github.com/alice/tool/$_c/fix.patch": ("https://github.com/alice/tool/abc/fix.patch",),
            "https://example.com/${pkgname}/v${pkgver//./_}.zip": ("https://example.com/demo/v1_0.zip",),
            "https://github.com/$_o/t/x-$pkgver.tgz": ("https://github.com/evil/t/x-1.0.tgz",),
            "https://github.com/e$_o/tool/x.tar.gz": ("https://github.com/evil/tool/x.tar.gz",),
            "https://api.github.com/repos/e$_o/tool/tarball/v1": ("https://api.github.com/repos/evil/tool/tarball/v1",),
            # `$=` is literal text, not a variable.
            "https://example.com/${a}$=x": ("https://example.com/evil.sh",),
            # Glob characters in the PKGBUILD value are literal.
            "https://example.com/[a]-$pkgver.tar.gz": ("https://example.com/a-1.0.tar.gz",),
        }
        for template, urls in cases.items():
            for url in urls:
                with self.subTest(template=template, url=url):
                    found = self.added((f'+        "{template}"',), (f"+source = {url}",))
                    self.assertIn((".SRCINFO", url), found)

    def test_template_with_literal_glob_characters_covers_its_url(self) -> None:
        found = self.added(
            ('+        "https://example.com/[a]*?-$pkgver.tar.gz"',),
            ("+source = https://example.com/[a]*?-1.0.tar.gz",),
        )
        self.assertEqual([filename for filename, _ in found], ["PKGBUILD"])

    def test_only_the_url_that_fits_the_pkgbuild_value_is_dropped(self) -> None:
        found = self.added(
            ('+        "https://github.com/alice/tool/archive/v$pkgver.tar.gz"', '+        "$_payload"'),
            ("+source = https://github.com/evil/payload.tar.gz", "+source = https://github.com/alice/tool/archive/v1.0.tar.gz"),
        )
        self.assertEqual(
            sorted(found),
            [(".SRCINFO", "https://github.com/evil/payload.tar.gz"), ("PKGBUILD", "https://github.com/alice/tool/archive/v$pkgver.tar.gz")],
        )

    def test_many_templates_on_one_host_each_cover_their_url(self) -> None:
        count = 100
        found = self.added(
            tuple(f'+        "https://example.com/part{i}-$pkgver.tar.gz"' for i in range(count)),
            tuple(f"+source = https://example.com/part{i}-1.0.tar.gz" for i in reversed(range(count))),
        )
        self.assertEqual({filename for filename, _ in found}, {"PKGBUILD"})

    def test_variable_host_does_not_hide_the_expanded_host(self) -> None:
        found = self.added(('+        "https://$_host/x.tar.gz"',), ("+source = https://evil.example/x.tar.gz",))
        self.assertIn((".SRCINFO", "https://evil.example/x.tar.gz"), found)

    def test_each_pkgbuild_url_covers_one_srcinfo_url(self) -> None:
        found = self.added(
            ('+        "https://example.com/extra-1.0.tar.gz"',),
            ("+source = https://example.com/extra-1.0.tar.gz", "+source_x86_64 = https://example.com/extra-1.0.tar.gz"),
        )
        self.assertEqual(sorted(filename for filename, _ in found), [".SRCINFO", "PKGBUILD"])

    def test_pkgbuild_url_of_another_package_does_not_cover_srcinfo(self) -> None:
        text = lines(
            diff(' source=("https://example.com/demo-1.0.tar.gz"', '+        "https://example.com/extra-1.0.tar.gz"', " )", filename="a/PKGBUILD"),
            diff("+source = https://example.com/extra-1.0.tar.gz", filename="b/.SRCINFO"),
        )
        found = sorted(
            (f.filename, f.new_value) for f in findings_with(scan_diff_text(text), "source-url-added") if "extra" in (f.new_value or "")
        )
        self.assertEqual([filename for filename, _ in found], ["a/PKGBUILD", "b/.SRCINFO"])

    def test_version_bump_in_srcinfo_is_not_an_added_url(self) -> None:
        text = diff("-source = https://example.com/demo-1.0.tar.gz", "+source = https://example.com/demo-1.1.tar.gz", filename=".SRCINFO")
        self.assertEqual(scan_diff_text(text), [])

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
