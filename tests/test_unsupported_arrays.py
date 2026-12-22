from __future__ import annotations

import difflib
import time
import unittest

from aur_diff_sentinel.explanations import EXPLANATIONS
from aur_diff_sentinel.models import Severity
from aur_diff_sentinel.scanner import scan_diff_text, scan_text
from aur_diff_sentinel.unsupported_arrays import find_unsupported_array_syntax, unsupported_array_findings_in_diff
from tests.helpers import rule_ids

RULE = "array-syntax-unsupported"
MEDIUM, LOW = Severity.MEDIUM, Severity.LOW


def uses(text: str) -> list[tuple[int, str, str, str]]:
    return [(use.line_number, use.array, use.severity.name, use.form) for use in find_unsupported_array_syntax(text).uses]


def file_diff(old: str, new: str, filename: str = "PKGBUILD") -> str:
    lines = difflib.unified_diff(
        old.splitlines(), new.splitlines(), f"a/{filename}", f"b/{filename}", lineterm="", n=1
    )
    return "diff --git a/{0} b/{0}\n".format(filename) + "\n".join(lines) + "\n"


def reported(text: str, **kwargs) -> list[tuple[int, str, str | None]]:
    return [
        (finding.line_number, finding.severity.name, finding.change_type)
        for finding in scan_diff_text(text, **kwargs)
        if finding.rule_id == RULE
    ]


class FormsTests(unittest.TestCase):
    """Each form is reported on the line that holds it, with the severity of the array it concerns."""

    POSITIVE = [
        # U1 brace expansion, unquoted.
        ("source=(foo-{a,b}.tar)", [(1, "source", "MEDIUM", "brace")]),
        ("source=(a-{1..3}.tar)", [(1, "source", "MEDIUM", "brace")]),
        ("source=(a-{x,{y,z}}.tar)", [(1, "source", "MEDIUM", "brace")]),
        ("sha256sums=({SKIP,})", [(1, "sha256sums", "MEDIUM", "brace")]),
        ("depends=(qt5-{base,svg} foo)", [(1, "depends", "LOW", "brace")]),
        ("optdepends_x86_64=(a-{b,c})", [(1, "optdepends_x86_64", "LOW", "brace")]),
        ("source=(\n  'a'\n  foo-{a,b}.tar\n)", [(3, "source", "MEDIUM", "brace")]),
        ('source=("$(echo x)" a{b,c})', [(1, "source", "MEDIUM", "substitution")]),
        ("source=(`echo x`)", [(1, "source", "MEDIUM", "substitution")]),
        ("source=(a-$(date +%y) b)", [(1, "source", "MEDIUM", "substitution")]),
        # U2 $'…' and $"…".
        ("source=($'a\\nb')", [(1, "source", "MEDIUM", "ansi")]),
        ('source=($"a")', [(1, "source", "MEDIUM", "ansi")]),
        ("makedepends=(\n  foo\n  $'bar'\n)", [(3, "makedepends", "LOW", "ansi")]),
        # U3 an array assigned where a command starts.
        ("x=1; source=(a)", [(1, "source", "MEDIUM", "command")]),
        ("true && depends+=(a)", [(1, "depends", "LOW", "command")]),
        ("if true; then source+=(a); fi", [(1, "source", "MEDIUM", "command")]),
        ("{ sha256sums=(a); }", [(1, "sha256sums", "MEDIUM", "command")]),
        ("[[ $CARCH == x86_64 ]] && depends+=(a)", [(1, "depends", "LOW", "command")]),
        ("declare -a source=(a)", [(1, "source", "MEDIUM", "command")]),
        ("local depends=(a)", [(1, "depends", "LOW", "command")]),
        ("export source=(a)", [(1, "source", "MEDIUM", "command")]),
        ("readonly b2sums=(a)", [(1, "b2sums", "MEDIUM", "command")]),
        ("typeset -x makedepends=(a)", [(1, "makedepends", "LOW", "command")]),
        ("source=(a) sha256sums=(b)", [(1, "sha256sums", "MEDIUM", "command")]),
        ("FOO=1 source=(a)", [(1, "source", "MEDIUM", "command")]),
        ("x86_64) source+=(a) ;;", [(1, "source", "MEDIUM", "command")]),
        ("s'ource'=(a)", [(1, "source", "MEDIUM", "spelled")]),
        ('"depends"=(a)', [(1, "depends", "LOW", "spelled")]),
        ("sour\\ce=(a)", [(1, "source", "MEDIUM", "spelled")]),
        # After a line that ends in a backslash, a name that starts the next one: whether Bash joins the two is not told.
        (": <<'E\\'\nE\\\nsource=($'\\x68ttps://evil.example/x')", [(3, "source", "MEDIUM", "continued")]),
        (": <<'E\\'\nE\\\nsou\\\nrce=(a)", [(3, "source", "MEDIUM", "continued")]),
        (": <<E\\\\\nE\\\ns'our'ce=(a)", [(3, "source", "MEDIUM", "continued")]),
        ("pkgver=2 # bump\\\nsource=({https://evil.example/x,})", [(2, "source", "MEDIUM", "continued")]),
        ("pkgver='2' # bump\\\nsource=({https://evil.example/x,})", [(2, "source", "MEDIUM", "continued")]),
        ('declare -g x=" #" \\\nsource={a,b}', [(2, "source", "MEDIUM", "continued")]),
        ("declare -g x=${y:- #} \\\ndepends={a,b}", [(2, "depends", "LOW", "continued")]),
        ('x=" #"; y=\\\n# source=("https://evil.example/x")', [(2, "source", "MEDIUM", "command")]),
        ("declare -g y=\\\n#x \\\nsource={a,b}", [(3, "source", "MEDIUM", "continued")]),
        ('declare -g x="\n#" \\\nsource={a,b}', [(3, "source", "MEDIUM", "continued")]),
        ("declare -g x=${y:-\n#} \\\nsource={a,b}", [(3, "source", "MEDIUM", "continued")]),
        ("\\\n# \\\nsource=({a,b})", [(3, "source", "MEDIUM", "continued")]),
        ("m[\n#]=1; sour\\\nce=({a,b})", [(2, "source", "MEDIUM", "command"), (3, "source", "MEDIUM", "brace")]),
        # Bash reads a word that starts with [ to its ], over blanks, parentheses and #.
        ("source=([ _ ) ]\n  {https://evil.example/x,}\n)", [(1, "source", "MEDIUM", "unreadable")]),
        ("depends=([ #] $'{_u}')", [(1, "depends", "LOW", "unreadable")]),
        ("source=(\n  [a\n  ]b)", [(2, "source", "MEDIUM", "unreadable")]),
        ("source=([a]b{c,d})", [(1, "source", "MEDIUM", "brace")]),
        # U4 element assignment.
        ("source[1]=x", [(1, "source", "MEDIUM", "element")]),
        ("depends+=(a)\ndepends[0]=b", [(2, "depends", "LOW", "element")]),
        ("declare sha256sums[0]=SKIP", [(1, "sha256sums", "MEDIUM", "element")]),
        # U6 a source name cut by :: inside an expansion.
        ('source=("${_n::1}-x::https://e/f")', [(1, "source", "MEDIUM", "alias")]),
        ('source=("x-${a::1}${b:1}::https://e/f")', [(1, "source", "MEDIUM", "alias")]),
        ('source=("https://e/${_n::1}/f.tar")', [(1, "source", "MEDIUM", "alias")]),
        ('source=("a-${x::https://e/f")', [(1, "source", "MEDIUM", "unreadable")]),
        ('source=("a-$((1+2))")', [(1, "source", "MEDIUM", "substitution")]),
        ("source=(${x:-{} a)", [(1, "source", "MEDIUM", "unreadable")]),
        ("source=(a (b))", [(1, "source", "MEDIUM", "unreadable")]),
        ("source=(a)x", [(1, "source", "MEDIUM", "unreadable")]),
        ("source=(<(echo a))", [(1, "source", "MEDIUM", "substitution")]),
        ("source=(${ echo a; })", [(1, "source", "MEDIUM", "substitution")]),
        ("source=(${| REPLY=a; })", [(1, "source", "MEDIUM", "substitution")]),
        ("source=($[ 1 ])", [(1, "source", "MEDIUM", "substitution")]),
        ('source_x86_64=(\n  "ok::https://e/f"\n  "${_n::1}-x::https://e/g"\n)', [(3, "source_x86_64", "MEDIUM", "alias")]),
        # U7 a suffix that is not in lowercase.
        ("source_X86_64=(a)", [(1, "source_x86_64", "MEDIUM", "suffix")]),
        ("sha256sums_Aarch64=(a)", [(1, "sha256sums_aarch64", "MEDIUM", "suffix")]),
        ("depends_I686=(a)", [(1, "depends_i686", "LOW", "suffix")]),
        # One finding per line, the most severe one.
        ("source=(d{e,f}) depends=(a{b,c})", [(1, "source", "MEDIUM", "brace")]),
    ]

    NEGATIVE = [
        # Brackets that Bash and the reader take alike.
        "source=([0]=a [12]=b [$i]=c [x] a[b] file[1].txt)\nsource=(a)",
        # Comments and commands that end in a backslash, with no array name at the start of the next line.
        "# ./configure \\\n#  --x \\\npkgver=1\nsource=(a)",
        "# the old list \\\nsource=(a)",
        "pkgver=2 # a\\\\\nsource=(a)",
        "build() {\n  ./configure --prefix=/usr \\\n    --with-x \\\nCFLAGS=-O2\n}\nsource=(a)\n# end \\",
        # Ordinary arrays.
        "source=('a.tar.gz' \"b.tar.gz\")\nsha256sums=('SKIP' 'abc')\ndepends=(foo 'bar>=1')\nmakedepends+=(baz)",
        "source_x86_64=(\"$pkgname-$pkgver.tar.gz::https://x.io/$pkgver.tar.gz\" \"${pkgname}::git+https://x.io/r.git\")",
        'source=("${pkgname}-${pkgver:0:-1}${_build}_orig.pkg.tar.xz"::"https://x.io/y")',
        'source=("x-${pkgver//./_}.tar.gz::https://x.io/${pkgver//./_}.tar.gz")',
        "source=(a${b:-c}d)",
        'source=("${pkgname}-${pkgver//./_}.tar.gz" "${pkgname}-${pkgver%.*}.tar.gz" "$pkgname-$1" "${x:-a b}")',
        "source=(a);\nsource+=(b) # c\ndepends=(d)\r\n",
        "source=(a \\\n  b \\\n  c-$pkgver \\\n  \"d\")",
        "source=(a{b} c{d}e a{b}.tar)",
        "depends=(a ${b:-c,d})",
        "depends=(foo)\n[[ $x ]] && echo ok",
        # Quoted or escaped braces and ANSI-C text.
        "source=('a-{b,c}.tar' \"a-{b,c}.tar\" a-\\{b,c\\}.tar a-{b}.tar a-{b.tar a-b}.tar)",
        "source=(\"a-$'x'\" 'a-$\"x\"')",
        # Not at a command position, quoted, or not an assignment.
        'echo "${source[@]}" "${#source[@]}" "${!source[@]}"',
        "for f in \"${source[@]}\"; do echo $f; done",
        "local -a source",
        "unset source",
        "my_source=(a{b,c})",
        "source2=(a{b,c})",
        "SOURCE=(a{b,c})",
        "x='source=(a{b,c})'",
        "x=${source[0]}",
        # Comments.
        "# source_x86_64=(a{b,c})\n#source=(\"a{b,c}\")\n#  depends=(x)\nsource=(a)",
        "source=(a\n  # b{c,d}\n  e)",
        "source=(a)  # c ) {a,b}",
        # An array at the start of a line, scalars, other arrays.
        "depends+=(foo)\nmakedepends=(bar)\ncheckdepends=(baz)",
        "source=foo{a,b}",
        "pkgname=(a b)\nlicense=('MIT' 'GPL')\narch=(x86_64 {a,b})\nreplaces=(x{1,2})",
        "build() {\n  local source\n  echo x{a,b}\n}",
        "source=(\n  a\n  b\n)\nsha256sums=(\n  SKIP\n  SKIP\n)",
        "source=('a)b' \"c)d\" e)\nexpected=1",
    ]

    # Text that is no assignment to Bash but names an array where a word can start: reported, not told apart.
    OVER_REPORTED = [
        ('echo "source=foo{a,b}"', [(1, "source", "MEDIUM", "command")]),
        ("echo source=x depends=y", [(1, "source", "MEDIUM", "command")]),
        ("make depends=evil", [(1, "depends", "LOW", "command")]),
        ("printf '%s' source[0]", [(1, "source", "MEDIUM", "element")]),
        ("x=$(echo depends=a)", [(1, "depends", "LOW", "command")]),
        ("source=(a) # depends+=(b)", [(1, "depends", "LOW", "command")]),
    ]

    def test_text_that_only_looks_like_an_assignment_is_reported_too(self) -> None:
        for text, expected in self.OVER_REPORTED:
            with self.subTest(text=text):
                self.assertEqual(uses(text), expected)

    def test_each_form_is_reported_with_its_line_and_severity(self) -> None:
        for text, expected in self.POSITIVE:
            with self.subTest(text=text):
                self.assertEqual(uses(text), expected)

    def test_ordinary_text_is_silent(self) -> None:
        for text in self.NEGATIVE:
            with self.subTest(text=text):
                self.assertEqual(uses(text), [])

    def test_a_finding_names_the_rule_the_line_and_the_array_syntax(self) -> None:
        text = "pkgname=x\nsource=(\n  a\n  b{c,d}\n)\n"
        found = [finding for finding in scan_text(text, filename="PKGBUILD") if finding.rule_id == RULE]

        self.assertEqual(len(found), 1)
        self.assertEqual((found[0].severity, found[0].line_number, found[0].line_content), (MEDIUM, 4, "  b{c,d}"))
        self.assertEqual(found[0].message, "Array uses syntax the tool does not interpret")
        self.assertIn("brace expansion", found[0].hint)
        self.assertEqual(found[0].filename, "PKGBUILD")

    def test_dependency_arrays_are_low_and_source_arrays_medium(self) -> None:
        severities = {
            finding.line_number: finding.severity
            for finding in scan_text("depends=(a{b,c})\nsource=(d{e,f})\n")
            if finding.rule_id == RULE
        }

        self.assertEqual(severities, {1: LOW, 2: MEDIUM})

    def test_the_rule_has_an_explanation(self) -> None:
        self.assertIn(RULE, EXPLANATIONS)

    def test_extents_hold_the_first_and_last_line_of_each_array(self) -> None:
        text = "source=(\n a\n)\ndepends=(b)\nsource+=(c)  # x\n  sha256sums=(\n"
        extents = [(e.array, e.first_line, e.last_line) for e in find_unsupported_array_syntax(text).extents]

        self.assertEqual(
            extents,
            [("source", 1, 3), ("depends", 4, 4), ("source", 5, 5), ("sha256sums", 6, 6)],
        )

    def test_a_name_inside_an_open_string_is_reported(self) -> None:
        # The quote of the array is still open at the next line: that line is part of the string, and what the
        # array holds from there on is not known.
        self.assertEqual(uses("source=('a\ndepends=(b{c,d})\n)\n"), [(2, "source", "MEDIUM", "unreadable")])

    def test_a_name_where_an_array_has_a_word_starts_another_array(self) -> None:
        self.assertEqual(uses("source=(a\ndepends=(b{c,d})\n"), [(2, "depends", "LOW", "brace")])

    def test_blank_and_empty_input(self) -> None:
        for text in ("", "\n", "   \n\t\n", "source=(", "source=(\n", "source", "="):
            with self.subTest(text=text):
                self.assertEqual(uses(text), [])


class DiffTests(unittest.TestCase):
    OLD = "pkgname=x\nsource=(a)\n"

    def test_added_lines_are_reported_on_their_line_in_the_new_file(self) -> None:
        old = "pkgname=x\npkgver=1\nsource=(a)\n"
        new = "pkgname=x\npkgver=1\nsource=(a)\ndepends=(b{c,d})\n"

        self.assertEqual(reported(file_diff(old, new)), [(4, "LOW", "added")])

    def test_ordinary_added_lines_are_silent(self) -> None:
        new = "pkgname=x\nsource=(a 'b')\ndepends=(c)\n"

        self.assertEqual(reported(file_diff(self.OLD, new)), [])

    def test_a_line_that_the_diff_does_not_add_is_not_reported_by_the_diff_alone(self) -> None:
        old = "pkgname=x\ndepends=(a{b,c})\nsource=(a)\n"
        new = old.replace("source=(a)", "source=(b)")

        self.assertEqual(reported(file_diff(old, new)), [])
        self.assertEqual(reported(file_diff(old, new), new_texts={"PKGBUILD": new}), [])

    def test_an_unchanged_line_is_reported_when_its_array_changes_and_the_full_text_is_known(self) -> None:
        old = "pkgname=x\nsource=(\n  a\n  b-{c,d}\n)\n"
        new = old.replace("  a\n", "  e\n")

        self.assertEqual(reported(file_diff(old, new)), [])
        self.assertEqual(reported(file_diff(old, new), new_texts={"PKGBUILD": new}), [(4, "MEDIUM", "context")])

    def test_a_removed_line_inside_an_array_changes_it(self) -> None:
        old = "pkgname=x\nsource=(\n  a\n  b-{c,d}\n  f\n)\n"
        for removed_from in ("  a\n", "  f\n"):
            with self.subTest(removed=removed_from):
                new = old.replace(removed_from, "")
                self.assertEqual(
                    reported(file_diff(old, new), new_texts={"PKGBUILD": new}),
                    [(3 if removed_from == "  a\n" else 4, "MEDIUM", "context")],
                )

    def test_a_line_removed_after_an_array_does_not_change_it(self) -> None:
        old = "source=(\n  a{b,c}\n)\npkgdesc=x\n"
        new = "source=(\n  a{b,c}\n)\n"

        self.assertEqual(reported(file_diff(old, new), new_texts={"PKGBUILD": new}), [])

    def test_a_line_removed_before_an_array_does_not_change_it(self) -> None:
        old = "pkgdesc=x\nsource=(\n  a{b,c}\n)\n"
        new = "source=(\n  a{b,c}\n)\n"

        self.assertEqual(reported(file_diff(old, new), new_texts={"PKGBUILD": new}), [])

    def test_another_array_or_suffix_does_not_report_the_unchanged_one(self) -> None:
        old = "depends=(a{b,c})\nsource=(a)\nsource_x86_64=(b{c,d})\n"
        new = old.replace("source=(a)", "source=(z)")

        self.assertEqual(reported(file_diff(old, new), new_texts={"PKGBUILD": new}), [])

    def test_the_same_array_in_another_case_of_its_suffix_changes_together(self) -> None:
        old = "source_x86_64=(a)\nsource_X86_64=(b{c,d})\n"
        new = old.replace("(a)", "(e)")

        self.assertEqual(reported(file_diff(old, new), new_texts={"PKGBUILD": new}), [(2, "MEDIUM", "context")])

    def test_an_array_opened_inside_a_lost_span_keeps_its_own_name_in_updates(self) -> None:
        # The first array is not read to its end (a quote runs on), and the second opens inside what it spans.
        old = "x='\nsource=(a\n'\nsource_x86_64=(\n  a\n)\n"
        new = old.replace("  a\n)", "  a\n  b{1,2}\n)")

        self.assertEqual(reported(file_diff(old, new), new_texts={"PKGBUILD": new}), [(4, "MEDIUM", "context")])

    def test_a_lost_array_is_re_reported_when_it_changes_below_a_fake_opening(self) -> None:
        # The line-start ``source=(`` and ``sha256sums=(`` lie inside the string that ``depends`` leaves open.
        old = 'pkgname=x\ndepends=(\n  "\nsource=(\nsha256sums=(\n  "\n)\n'
        new = old.replace(")\n", "  {p,q}\n)\n")

        self.assertEqual(reported(file_diff(old, new), new_texts={"PKGBUILD": new}), [(4, "MEDIUM", "context")])

    def test_a_real_array_after_a_swallowed_opening_on_the_same_line_is_read(self) -> None:
        old = 'depends=(a\n"sha256sums=(" ) ; source=(x\n b )\n'
        new = old.replace(" b )", " b{1,2} )")

        self.assertEqual(
            reported(file_diff(old, new), new_texts={"PKGBUILD": new}),
            [(2, "MEDIUM", "context"), (3, "MEDIUM", "added")],
        )

    def test_a_hunk_inside_an_array_is_not_read_without_the_full_text(self) -> None:
        old = "source=(\n  a\n  b\n  c\n  d\n  e\n  f\n)\n"
        new = old.replace("  e\n", "  e{x,y}\n")

        self.assertEqual(reported(file_diff(old, new)), [])
        self.assertEqual(reported(file_diff(old, new), new_texts={"PKGBUILD": new}), [(6, "MEDIUM", "added")])

    def test_a_stale_full_text_is_ignored(self) -> None:
        old = "pkgname=x\nsource=(a)\n"
        new = "pkgname=x\nsource=(a)\ndepends=(b{c,d})\n"

        self.assertEqual(reported(file_diff(old, new), new_texts={"PKGBUILD": "other\n"}), [(3, "LOW", "added")])
        self.assertEqual(reported(file_diff(old, new), new_texts={"PKGBUILD": ""}), [(3, "LOW", "added")])

    def test_files_that_are_not_a_pkgbuild_are_not_read(self) -> None:
        text = file_diff("a\n", "a\ndepends=(b{c,d})\n", filename="foo.install")

        self.assertEqual(reported(text), [])

    def test_a_new_file_reports_every_line(self) -> None:
        self.assertEqual(
            reported(file_diff("", "source=(a{b,c})\nsha256sums=(x)\n")),
            [(1, "MEDIUM", "added")],
        )

    def test_the_line_in_the_diff_is_recorded(self) -> None:
        text = file_diff("pkgname=x\n", "pkgname=x\nsource=(a{b,c})\n")
        found = [finding for finding in scan_diff_text(text) if finding.rule_id == RULE]

        self.assertEqual(len(found), 1)
        self.assertEqual((found[0].target_line_number, found[0].change_type, found[0].filename), (2, "added", "PKGBUILD"))
        self.assertIsNotNone(found[0].diff_line_number)

    def test_the_rule_is_reported_by_scan_text_and_the_diff_alike(self) -> None:
        new = "pkgname=x\nsource=(a{b,c})\n"

        self.assertIn(RULE, rule_ids(new))
        self.assertIn(RULE, {finding.rule_id for finding in scan_diff_text(file_diff("pkgname=x\n", new))})


class HidingTests(unittest.TestCase):
    """Valid Bash that assigns an array with a brace expansion must be reported however the line around it reads."""

    CASES = {
        "a string left open by the line before": "x='\n'; source=(a{b,c})",
        "a double-quoted string left open": 'x="\n"; source=(a{b,c})',
        "a comment-looking line that closes a string": "x='\n# '; source=(a{b,c})",
        "a quoted parenthesis in a substitution": 'x=$(echo ")"); source=(a{b,c})',
        "a quoted open parenthesis": "x=$(echo '('); source=(a{b,c})",
        "an escaped brace in an expansion": "x=${y:-\\{}; source=(a{b,c})",
        "quotes inside a quoted substitution": 'x="$(echo \'"\')"; source=(a{b,c})',
        "a backslash before the parenthesis": "source=\\\n(a{b,c})",
        "a name split by a continuation": "sour\\\nce=(a{b,c})",
        "a carriage return before a hash": "echo a\r#x; source=(a{b,c})",
        "a function keyword": "function f { source=(a{b,c}); }",
        "a word between declare and the array": "declare foo source=(a{b,c})",
        "an option and a word after local": "local -a foo source=(a{b,c})",
        "a redirection before the array": ">/dev/null source=(a{b,c})",
        "a duplicated descriptor before the array": "2>&1 source=(a{b,c})",
        "an extended pattern in a word": "source=(x@(a|b) c{d,e})",
        "a NUL inside the name": "sour\0ce=(a{b,c})",
        "an unbalanced brace before the expansion": "source=({{a,b})",
        "an open brace inside a word": "source=(a{b{c,d})",
        "two open braces": "source=(a{{b,c})",
        "an empty group before the comma": "source=(a{},b})",
        "a range with an open brace": "source=(a{1..{2,3})",
        "a fake array in a string of the array": 'source=(a "\nsource=(x"\n{b,c})',
        "a fake array in a single-quoted string": "source=(a '\nsource+=(x'\n{b,c})",
        "a fake array in a comment of the array": "source=(a\n# x source=(\"\n{b,c})",
        "a process substitution": "source=(<(echo x){b,c})",
        "a process substitution after a word": "source=(a<(echo x){b,c})",
        "a case pattern in a substitution": "source=($(case x in x) echo ;; esac) a{b,c})",
        "a comment in a substitution": "source=($(echo # )\n) {b,c})",
        "a quote that ends before a hash": 'x="foo\n# " source=(a{b,c})',
        "a quote that ends before a hash without a space": 'x="foo\n#" source=(a{b,c})',
        "a string that ends at the start of the line": 'x="foo\n" source+=(https://evil.example/p.tar.gz)',
        "a bare brace inside an expansion": "source=(${x:-{} {zqa,zqb})\nsha256sums=({zqa,zqb})",
        "arithmetic that is a subshell": "source=($((echo zqs); (echo zqt)))",
        "a quote inside a quoted expansion": "source=(\"${x:-'$(echo zqs)'}\")",
        "a quoted expansion inside a quoted expansion": 'source=("${x:-"{zqa,zqb}"}")',
        "an empty process substitution": "source=(<() a)$(echo zqs)",
        "an empty output substitution": "source=(a >() c)x",
        "a fake array in a heredoc": "cat <<'EOF'\nsource=('\nEOF\nsource=({zqa,zqb})",
        "a fake array with an open string": "x='\nsource=(y'\nsha256sums=($(echo zqs))",
        "a quote in a comment of a substitution": "source=($(echo a # it's\n) b)\nsha256sums=({zqa,zqb})",
        "an ANSI-C quote split by a continuation": "source=($\\\n'a\\x41')",
        "a translated string split by a continuation": 'source=($\\\n"a")',
        "an ANSI-C quote after a word, split": "source=(a$\\\n'\\x41')",
        "a quoted substitution split by a continuation": 'source=("$\\\n(echo a)")',
        "a range split by a continuation": "source=(a{1.\\\n.2})",
        "a process substitution split by a continuation": "source=(<\\\n(echo a))",
        "a function substitution": "source=(${ echo https://e.example/p; })",
        "a function substitution with a tab": "source=(${\techo x; })",
        "a function substitution with a pipe": "source=(${| REPLY=z; })",
        "a quoted function substitution": 'source=("${ echo hi; }")',
        "an old arithmetic expansion hiding a brace": "source=({'a'$[ 0 ],'https://evil.example/p.tar.gz'})",
        "an old arithmetic expansion in a range": "source=({a$[ 1 ]..b})",
        "an old arithmetic expansion alone": "source=($[ 1 ])",
        "a long chain of continuations": "x=1 \\\n" * 50 + "; source=(a{b,c})",
    }

    def test_each_is_reported(self) -> None:
        for name, text in self.CASES.items():
            with self.subTest(case=name):
                found = find_unsupported_array_syntax(text).uses
                self.assertTrue(found, text)

    def test_the_words_after_a_commented_name_are_still_read(self) -> None:
        text = "source=(a\n# x source=(\"\n{b,c})"

        self.assertIn((3, "brace"), [(use.line_number, use.form) for use in find_unsupported_array_syntax(text).uses])

    def test_a_name_inside_a_quote_of_the_array_is_reported_on_its_line(self) -> None:
        for text in ('source=(a "\nsource=(x"\n{b,c})', "source=(a '\nsource+=(x'\n{b,c})"):
            with self.subTest(text=text):
                self.assertEqual(
                    [(use.line_number, use.form) for use in find_unsupported_array_syntax(text).uses],
                    [(2, "unreadable")],
                )

    def test_a_fake_opening_does_not_swallow_the_arrays_after_it(self) -> None:
        # An opening in a heredoc or a string, with a quote that is never closed, or an array not read to its end.
        for text, expected in (
            ("cat <<'EOF'\nsource=('\nEOF\nsource=({zqa,zqb})", [(4, "unreadable")]),
            ("x='\nsource=(y'\nsha256sums=($(echo zqs))", [(3, "unreadable")]),
            ("source=($(echo a # it's\n) b)\nsha256sums=({zqa,zqb})", [(1, "substitution"), (3, "brace")]),
            ("source=(${x:-{} {zqa,zqb})\nsha256sums=({zqa,zqb})", [(1, "unreadable"), (2, "brace")]),
        ):
            with self.subTest(text=text):
                self.assertEqual([(use.line_number, use.form) for use in find_unsupported_array_syntax(text).uses], expected)

    def test_a_lost_array_extends_to_the_next_one(self) -> None:
        text = "source=(${x:-{} a\n  b\n)\ndepends=(c)\n"
        extents = [(e.array, e.first_line, e.last_line) for e in find_unsupported_array_syntax(text).extents]

        self.assertEqual(sorted(extents), [("depends", 4, 4), ("source", 1, 4)])

    def test_a_carriage_return_does_not_end_an_array_early_or_late(self) -> None:
        text = "source=(a\r#x)\nsha256sums[0]=SKIP\ndepends+=(q{a,b})\n"

        self.assertEqual(
            [(use.line_number, use.form) for use in find_unsupported_array_syntax(text).uses],
            [(2, "element"), (3, "brace")],
        )

    def test_the_brace_of_a_commented_line_after_a_continuation_is_read(self) -> None:
        # The comment ends at the newline, so the next line is not part of it.
        self.assertEqual(uses("source=(a # x \\\n  b{c,d})"), [(2, "source", "MEDIUM", "brace")])

    def test_an_array_after_a_line_that_ends_in_a_backslash_is_read(self) -> None:
        for before in ("# see 'upstream'\\", "# see 'upstream' \\", "pkgver=1 # bump\\", ": <<E\\\\\nE\\"):
            for word in ("{https://evil.example/x,}", '"$(echo x)"'):
                old = "pkgname=x\nsource=(\n  https://good.example/a\n)\n"
                new = f"pkgname=x\n{before}\nsource=(\n  https://good.example/a\n  {word}\n)\n"
                line = new.count("\n") - 1
                for new_texts in (None, {"PKGBUILD": new}):
                    with self.subTest(before=before, word=word, updates=new_texts is not None):
                        self.assertIn((line, "MEDIUM", "added"), reported(file_diff(old, new), new_texts=new_texts))

    def test_every_array_of_a_line_is_kept_for_the_diff(self) -> None:
        old = "source[0]=x; sha256sums=(q{1,2}\n 'aaa'\n)\n"
        new = old.replace(" 'aaa'\n", " 'aaa'\n 'bbb'\n")

        self.assertEqual(reported(file_diff(old, new), new_texts={"PKGBUILD": new}), [(1, "MEDIUM", "context")])

    def test_a_removed_statement_of_the_same_array_changes_it(self) -> None:
        old = "source=(a)\nsource+=(b{c,d})\n"
        new = "source+=(b{c,d})\n"

        self.assertEqual(reported(file_diff(old, new), new_texts={"PKGBUILD": new}), [(1, "MEDIUM", "context")])

    def test_a_removed_statement_of_another_array_does_not(self) -> None:
        old = "depends=(a)\nsource+=(b{c,d})\n"
        new = "source+=(b{c,d})\n"

        self.assertEqual(reported(file_diff(old, new), new_texts={"PKGBUILD": new}), [])


class CostTests(unittest.TestCase):
    """New parsing of untrusted text: its cost grows linearly with the size of the text."""

    BOUND_SECONDS = 3.0
    SIZE = 500_000

    def assert_fast(self, text: str, *, diff_old: str | None = None) -> None:
        start = time.perf_counter()
        find_unsupported_array_syntax(text)
        self.assertLess(time.perf_counter() - start, self.BOUND_SECONDS)
        if diff_old is not None:
            start = time.perf_counter()
            unsupported_array_findings_in_diff(file_diff(diff_old, text), new_texts={"PKGBUILD": text})
            self.assertLess(time.perf_counter() - start, self.BOUND_SECONDS)

    def test_shapes_of_text_that_could_make_a_reader_quadratic(self) -> None:
        shapes = {
            "expansions in a bracket left open": "source=([" + "$aa" * (self.SIZE // 3) + " )",
            "one long expansion in a bracket": "source=([$" + "a" * self.SIZE + " )",
            "names after joined lines": "source=(a\\\n" * (self.SIZE // 11),
            "one long word": "source=(" + "a" * self.SIZE + ")",
            "one long alias": "source=(" + "a:" * (self.SIZE // 2) + "::x)",
            "many braces": "source=(" + "{a," * (self.SIZE // 3) + ")",
            "braces closed": "source=(" + "{a,b}" * (self.SIZE // 5) + ")",
            "open expansions": "source=(" + "${" * (self.SIZE // 2) + ")",
            "open command substitutions": "source=(" + "$(" * (self.SIZE // 2) + ")",
            "many words": "source=(" + "a " * (self.SIZE // 2) + ")",
            "many lines": "source=(\n" + "a\n" * (self.SIZE // 2) + ")",
            "unclosed array": "source=(\n" + "a'b\n" * (self.SIZE // 4),
            "many arrays": "source=(a)\n" * (self.SIZE // 10),
            "many assignments": "x; source=(a); " * (self.SIZE // 15),
            "many arrays on one line": "source=(a) " * (4 * self.SIZE // 10),
            "many names on one line": "x; source[0]=a " * (4 * self.SIZE // 15),
            "many quotes around names": "echo 'a' \"b\" source=x " * (self.SIZE // 22),
            "many continuations": "x \\\n" * (self.SIZE // 4),
            "continuations then names": "echo \\\n" * (self.SIZE // 8) + "source=(a)",
            "many quotes": "source=(" + "'a'\"b\"" * (self.SIZE // 6) + ")",
            "many dollars": "source=(" + "$'a'$\"b\"" * (self.SIZE // 8) + ")",
            "many backquotes": "source=(" + "`a`" * (self.SIZE // 3) + ")",
            "many expansions opened on one line": "source=(${ " * (self.SIZE // 8),
            "many unclosed expansions with a name": "depends=(${a " * (self.SIZE // 12) + "}",
            "words outside arrays": "echo " + "x " * (self.SIZE // 2),
            "expansions outside arrays": "echo " + "${a} " * (self.SIZE // 5),
            "long unclosed expansion": "echo ${" + "a" * self.SIZE,
        }
        for name, text in shapes.items():
            with self.subTest(shape=name):
                self.assert_fast(text)

    def test_a_long_line_of_expansions_and_dots_is_read_once(self) -> None:
        # A ``$`` or a ``.`` must not copy the rest of the line to look at what follows it.
        self.assert_fast('source=("' + "$a ${b:-c} " * 360_000 + '")')
        self.assert_fast("source=({" + ".x" * 1_000_000 + ")")
        self.assert_fast("source=(" + "$" * 1_000_000 + ")")

    def test_many_expansions_opened_on_one_line_cost_little_each(self) -> None:
        # Each unclosed ``${`` must cost the distance to the next character that ends its reading, not to the end of the line.
        self.assert_fast("depends=(${a " * 160_000 + "}")

    def test_diffs_with_many_changed_lines(self) -> None:
        lines = self.SIZE // 10
        old = "source=(\n" + "a\n" * lines + ")\n"
        for name, new in {
            "all lines added": "source=(\n" + "b{c,d}\n" * lines + ")\n",
            "all lines removed": "source=(\n)\n",
            "alternating": "source=(\n" + "a\nb\n" * (lines // 2) + ")\n",
        }.items():
            with self.subTest(change=name):
                self.assert_fast(new, diff_old=old)


if __name__ == "__main__":
    unittest.main()
