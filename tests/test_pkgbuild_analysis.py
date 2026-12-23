from __future__ import annotations

import time
import unittest

from aur_diff_sentinel.models import Severity
from aur_diff_sentinel.scanner import scan_diff_text, scan_text
from tests.helpers import SAMPLES, ScanTestCase, diff, findings_with, lines


class ChecksumSkipTests(ScanTestCase):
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


class ArrayExpansionTests(unittest.TestCase):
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
