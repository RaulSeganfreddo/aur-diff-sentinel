from __future__ import annotations

import time
import unittest

from aur_diff_sentinel.pkgbuild_syntax import (
    ARRAY_READERS,
    ArrayCollector,
    ArrayReader,
    alias_reading,
    alias_readings,
    array_readers,
    collect_arrays_from_text,
    is_checksum_name,
    is_dependency_name,
    is_source_name,
    is_vcs_in_every_reading,
    merge_array_assignments,
    physical_lines,
    source_readings,
    source_without_alias,
    unresolved_subscript,
)


class MergeArrayAssignmentsTests(unittest.TestCase):
    @staticmethod
    def merged(text: str) -> dict[str, tuple[str, int, list[tuple[str, int, int]]]]:
        merged = merge_array_assignments(collect_arrays_from_text(text), key=lambda array: array.name)
        return {
            name: (array.operator, array.line_number, [(v.value, v.index, v.line_number) for v in array.values])
            for name, array in merged.items()
        }

    def test_appends_reindex_values_and_keep_the_last_assignment(self) -> None:
        text = "\n".join([
            "source=(a b)",
            "depends+=(x)",
            "source+=(c)",
            "depends+=(y z)",
            "source+=(d)",
        ])

        self.assertEqual(self.merged(text), {
            "source": ("+=", 5, [("a", 0, 1), ("b", 1, 1), ("c", 2, 3), ("d", 3, 5)]),
            "depends": ("+=", 4, [("x", 0, 2), ("y", 1, 4), ("z", 2, 4)]),
        })

    def test_plain_assignment_discards_earlier_appends(self) -> None:
        text = "\n".join([
            "source=(a)",
            "source+=(b)",
            "source=(c)",
            "source+=(d)",
        ])

        self.assertEqual(self.merged(text), {"source": ("+=", 4, [("c", 0, 3), ("d", 1, 4)])})

    def test_a_single_assignment_is_returned_unchanged(self) -> None:
        arrays = collect_arrays_from_text("source=(a b)")
        merged = merge_array_assignments(arrays, key=lambda array: array.name)

        self.assertIs(merged["source"], arrays[0])


class ArrayExtentTests(unittest.TestCase):
    """The BASH reader ends arrays where Bash does: comments and quoting follow Bash rules."""

    @staticmethod
    def extents(
        text: str, reader: ArrayReader = ArrayReader.BASH
    ) -> list[tuple[str, int, int, list[str]]]:
        return [
            (array.name, array.line_number, array.end_line_number, [value.value for value in array.values])
            for array in collect_arrays_from_text(text, reader=reader)
        ]

    def test_default_reader_keeps_the_legacy_reading(self) -> None:
        # Quotes reset per line, a backslash escapes everywhere and ``#`` is
        # ordinary, so the ``)`` in the comment closes the array.
        text = "source=(\n  a  # mirror (see notes)\n  b\n)\ndepends=(c)"

        self.assertEqual(
            [(array.name, array.line_number, array.end_line_number) for array in collect_arrays_from_text(text)],
            [("source", 1, 2), ("depends", 5, 5)],
        )
        self.assertEqual(
            self.extents(text, ArrayReader.LEGACY),
            [("source", 1, 2, ["a"]), ("depends", 5, 5, ["c"])],
        )
        # ``'x\\'`` stays an open string to the legacy reader, so ``source`` swallows ``depends``.
        self.assertEqual(
            [(name, start, end) for name, start, end, _values in self.extents("source=('x\\' y)\ndepends=(z)", ArrayReader.LEGACY)],
            [("source", 1, 2)],
        )

    def test_parenthesis_in_a_comment_does_not_close_the_array(self) -> None:
        text = "source=(\n  a  # mirror (see notes)\n  b\n)\ndepends=(c)"

        self.assertEqual(self.extents(text), [("source", 1, 4, ["a", "b"]), ("depends", 5, 5, ["c"])])

    def test_comment_on_the_opening_line_keeps_the_array_open(self) -> None:
        text = "source=( # see (notes)\n  a\n)"

        self.assertEqual(self.extents(text), [("source", 1, 3, ["a"])])

    def test_backslash_is_literal_inside_single_quotes(self) -> None:
        text = "source=('x\\' y)\ndepends=(z)"

        self.assertEqual(self.extents(text), [("source", 1, 1, ["x\\", "y"]), ("depends", 2, 2, ["z"])])

    def test_hash_inside_a_word_or_quotes_does_not_open_a_comment(self) -> None:
        for first_line in (
            "depends=(foo#bar)",
            "depends=($#)",
            "depends=(${#a[@]})",
            "depends=('#)')",
            'depends=("#)")',
            'depends=("\\")")',
            "depends=(a\\ #)",
        ):
            with self.subTest(first_line=first_line):
                extents = self.extents(f"{first_line}\nsource=(x)")
                self.assertEqual([(name, start, end) for name, start, end, _values in extents],
                                 [("depends", 1, 1), ("source", 2, 2)])

    def test_trailing_backslash_joins_the_next_line_to_the_current_word(self) -> None:
        # ``a\`` + newline + ``#)`` is the word ``a#`` followed by ``)``.
        self.assertEqual(
            [(name, end) for name, _start, end, _values in self.extents("depends=(a\\\n#)\nsource=(x)")],
            [("depends", 2), ("source", 3)],
        )
        # After a blank the joined ``#`` starts a word, so it opens a comment.
        self.assertEqual(
            [(name, end) for name, _start, end, _values in self.extents("depends=(a \\\n#)\n)\nsource=(x)")],
            [("depends", 3), ("source", 4)],
        )


    def test_ansi_c_quote_keeps_a_parenthesis_and_a_quote_inside(self) -> None:
        # In ``$'...'`` a backslash protects the quote, so the array goes on to the last line.
        cases = {
            "source=($'a\\')' b)\ndepends=(c)": [("source", 1, 1, ["a')", "b"]), ("depends", 2, 2, ["c"])],
            "source=($'a\\'\n  b)'\n  c)": [("source", 1, 3, ["a'\n  b)", "c"])],
            "source=($'a\\\\' b)": [("source", 1, 1, ["a\\", "b"])],
            "source=($\"a)\" b)": [("source", 1, 1, ["a)", "b"])],
            "source=(\"$'a)\" b)": [("source", 1, 1, ["$'a)", "b"])],
            # A backslash joins ``$`` and the quote, as Bash removes it first.
            "source=($\\\n'a\\')' b)": [("source", 1, 2, ["a')", "b"])],
        }
        for text, expected in cases.items():
            for reader in (ArrayReader.BASH, ArrayReader.BASH_COMMANDS):
                with self.subTest(text=text, reader=reader):
                    self.assertEqual(self.extents(text, reader), expected)


    def test_a_dollar_pair_before_a_quote_does_not_start_ansi_c_quoting(self) -> None:
        # ``$$`` is the process id, so ``$$'\'`` is it followed by the plain string ``\``, which a quote closes.
        cases = {
            "source=(a $$'\\')\ndepends=(c)": [("source", 1, 1, ["a", "$$\\"]), ("depends", 2, 2, ["c"])],
            "source=(a $$\"b)\")\ndepends=(c)": [("source", 1, 1, ["a", "$$b)"]), ("depends", 2, 2, ["c"])],
            "source=(a $$$'\\')' b)\ndepends=(c)": [("source", 1, 1, ["a", "$$')", "b"]), ("depends", 2, 2, ["c"])],
            "source=(a \\$$'\\')' b)\ndepends=(c)": [("source", 1, 1, ["a", "$')", "b"]), ("depends", 2, 2, ["c"])],
            "source=(a $$\\\n'\\')\ndepends=(c)": [("source", 1, 2, ["a", "$$\\"]), ("depends", 3, 3, ["c"])],
        }
        for text, expected in cases.items():
            for reader in (ArrayReader.BASH, ArrayReader.BASH_COMMANDS):
                with self.subTest(text=text, reader=reader):
                    self.assertEqual(self.extents(text, reader), expected)


class BashArrayValueTests(unittest.TestCase):
    """The BASH reader splits a whole array into words as Bash does, across lines."""

    @staticmethod
    def values(text: str, reader: ArrayReader = ArrayReader.BASH) -> list[list[tuple[str, int]]]:
        return [
            [(value.value, value.line_number) for value in array.values]
            for array in collect_arrays_from_text(text, reader=reader)
        ]

    def test_words_continue_across_lines(self) -> None:
        cases = {
            # An unquoted word before a trailing backslash.
            "source=(https://evil.example/x.tgz \\\n)": [[("https://evil.example/x.tgz", 1)]],
            "source=('https://a/b' \\\n  https://evil.example/c \\\n)": [
                [("https://a/b", 1), ("https://evil.example/c", 2)]
            ],
            # Backslash-newline is removed, so the two halves are one word.
            "source=(https://ev\\\nil.example/x.tgz)": [[("https://evil.example/x.tgz", 1)]],
            'source=("https://evil.exa\\\nmple/z")': [[("https://evil.example/z", 1)]],
            # Quotes continue on the next line.
            'source=("https://good/a" "\n" "https://evil.example/x")': [
                [("https://good/a", 1), ("\n", 1), ("https://evil.example/x", 2)]
            ],
            "source=('https://good/a\nb' https://evil.example/y)": [
                [("https://good/a\nb", 1), ("https://evil.example/y", 2)]
            ],
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(self.values(text), expected)

    def test_quoting_and_comments_follow_bash(self) -> None:
        cases = {
            "depends=(foo#bar a # b c\n  d)": [[("foo#bar", 1), ("a", 1), ("d", 2)]],
            # ``shlex`` (and so the legacy reader) drops an unquoted ``#fragment``.
            "source=(git+https://example.org/r.git#tag=v1)": [[("git+https://example.org/r.git#tag=v1", 1)]],
            'depends=("a\\$b\\"c\\\\d\\e" \'f\\g\' h\\ i)': [[('a$b"c\\d\\e', 1), ("f\\g", 1), ("h i", 1)]],
            "depends=('' \"\" x)": [[("", 1), ("", 1), ("x", 1)]],
            "depends=(a)b c": [[("a", 1)]],
            # A carriage return ends a word as ``shlex`` reads it, but does not
            # start one, so a following ``#`` is not a comment (as in ``scan_array_line``).
            "depends=(a\r#b c)": [[("a", 1), ("#b", 1), ("c", 1)]],
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(self.values(text), expected)

    def test_legacy_reader_reads_each_line_on_its_own(self) -> None:
        # A backslash after a blank only separates words, so the line keeps its
        # words, as in Bash; any other backslash-newline still splits the word.
        self.assertEqual(
            self.values("source=(https://evil.example/x.tgz \\\n)", ArrayReader.LEGACY),
            [[("https://evil.example/x.tgz", 1)]],
        )
        self.assertEqual(
            self.values("source=(a\t\\\n b)", ArrayReader.LEGACY), [[("a", 1), ("b", 2)]],
        )
        self.assertEqual(
            self.values("source=(https://ev\\\nil.example/x.tgz)", ArrayReader.LEGACY),
            [[("il.example/x.tgz", 2)]],
        )

    def test_ordinary_arrays_read_the_same_with_both_readers(self) -> None:
        text = "\n".join([
            "source=(\"$pkgname-$pkgver.tar.gz::https://example.org/$pkgver.tar.gz\"",
            "        'fix.patch'  # local patch",
            "        'git+https://example.org/repo.git#tag=v1')",
            "sha256sums=('SKIP' 'abc'",
            "            'def')",
            "depends=(glibc 'python>=3.12')",
        ])

        self.assertEqual(self.values(text), self.values(text, ArrayReader.LEGACY))


    @staticmethod
    def words(inner: str, reader: ArrayReader = ArrayReader.BASH) -> list[str]:
        """The words Bash 5.3 gives ``source=(inner)``, as the reader reads them."""
        return [value.value for array in collect_arrays_from_text(f"source=({inner})", reader=reader) for value in array.values]

    def test_brace_expansion_follows_bash(self) -> None:
        # Each result was checked against Bash 5.3 (``declare -p``).
        cases = {
            "{x,y}": ["x", "y"],
            "{SKIP,}": ["SKIP"],
            "{,SKIP}": ["SKIP"],
            "{x,{y,z}}": ["x", "y", "z"],
            "{x,y}{1,2}": ["x1", "x2", "y1", "y2"],
            "a{x,y}b{1,2}c": ["axb1c", "axb2c", "ayb1c", "ayb2c"],
            "https://evil.example/{y,z}": ["https://evil.example/y", "https://evil.example/z"],
            "x{,}": ["x", "x"],
            "{,}": [],
            "{,} a": ["a"],
            "{x,y}#c": ["x#c", "y#c"],
            "x}{y,z}": ["x}y", "x}z"],
            "{x,y}}": ["x}", "y}"],
            "{x}y,z}": ["x}y", "z"],
            "{{x,y}": ["{x", "{y"],
            "{x}{y,z}": ["{x}y", "{x}z"],
            "{x,y{z}": ["{x,y{z}"],
            "{x,{y}": ["{x,{y}"],
            "{x, y}": ["{x,", "y}"],
            "{x,y": ["{x,y"],
            "x{y,z": ["x{y,z"],
            "{x}": ["{x}"],
            "{}": ["{}"],
            "{},}": ["{},}"],
            "{x,y} {a,b}": ["x", "y", "a", "b"],
            # Sequences.
            "{1..3}": ["1", "2", "3"],
            "{3..1}": ["3", "2", "1"],
            "{01..3}": ["01", "02", "03"],
            "{1..03}": ["01", "02", "03"],
            "{-01..2}": ["-01", "000", "001", "002"],
            "{a..e..2}": ["a", "c", "e"],
            "{1..10..-3}": ["1", "4", "7", "10"],
            "{1..3..0}": ["1", "2", "3"],
            "{1..1}": ["1"],
            "x{1..3}": ["x1", "x2", "x3"],
            "{1..3}{a,b}": ["1a", "1b", "2a", "2b", "3a", "3b"],
            "{a,{1..3}}": ["a", "1", "2", "3"],
            "{Z..a}": ["Z", "[", "", "]", "^", "_", "`", "a"],
            "{1..a}": ["{1..a}"],
            "{ab..cd}": ["{ab..cd}"],
            "{1..3..}": ["{1..3..}"],
            "{1..2..3..4}": ["{1..2..3..4}"],
            "{1..9223372036854775808}": ["{1..9223372036854775808}"],
            "{1..3x{a,b}}": ["{1..3x{a,b}}"],
            "{a..3{p,q}}": ["{a..3p}", "{a..3q}"],
            "{x{a,b}}": ["{xa}", "{xb}"],
            "{{a,b}}": ["{a}", "{b}"],
            "{b..3}x,y}": ["{b..3}x,y}"],
        }
        for inner, expected in cases.items():
            for reader in (ArrayReader.BASH, ArrayReader.BASH_COMMANDS):
                with self.subTest(inner=inner, reader=reader):
                    self.assertEqual(self.words(inner, reader), expected)

    def test_quoted_or_escaped_braces_are_literal(self) -> None:
        cases = {
            "'{x,y}'": ["{x,y}"],
            '"{x,y}"': ["{x,y}"],
            "\\{x,y}": ["{x,y}"],
            "{x,y'}'": ["{x,y}"],
            "{x\\,y}": ["{x,y}"],
            "{'x,y'}": ["{x,y}"],
            "{x,y\\}": ["{x,y}"],
            "{x,\\}}": ["x", "}"],
            "{1..'3'}": ["{1..3}"],
            "{1'..'3}": ["{1..3}"],
            "{x,''}": ["x", ""],
            "{'',''}": ["", ""],
            "'' {,}": [""],
            "{x,y}'z'": ["xz", "yz"],
            "$'{x,y}'": ["{x,y}"],
            "$'\\x7bx,y}'": ["{x,y}"],
        }
        for inner, expected in cases.items():
            with self.subTest(inner=inner):
                self.assertEqual(self.words(inner), expected)

    def test_assignment_words_and_parameter_expansions_are_not_brace_expanded(self) -> None:
        cases = {
            "[0]={x,y}": ["{x,y}"],
            "[0]=x{y,z} [1]={a,b}": ["x{y,z}", "{a,b}"],
            "[0]+={x,y}": ["{x,y}"],
            "[a]{x,y}": ["[a]x", "[a]y"],
            "{[0]=x,[1]=y}": ["[0]=x", "[1]=y"],
            "x[0]={y,z}": ["x[0]=y", "x[0]=z"],
            "${x}": ["${x}"],
            "${x,y}": ["${x,y}"],
            "a${b,c}d": ["a${b,c}d"],
            "a${b}{c,d}": ["a${b}c", "a${b}d"],
            "${a,b}{c,d}": ["${a,b}c", "${a,b}d"],
        }
        for inner, expected in cases.items():
            with self.subTest(inner=inner):
                self.assertEqual(self.words(inner), expected)

    def test_scalar_assignments_are_not_brace_expanded(self) -> None:
        for text in ("source={x,y}", "source=https://evil.example/{y,z}"):
            with self.subTest(text=text):
                for reader in (ArrayReader.BASH, ArrayReader.BASH_COMMANDS):
                    self.assertEqual(
                        [[value.value for value in array.values] for array in collect_arrays_from_text(text, reader=reader)],
                        [[text.partition("=")[2]]],
                    )

    def test_brace_expansion_is_skipped_by_the_legacy_reader(self) -> None:
        self.assertEqual(self.words("{x,y}", ArrayReader.LEGACY), ["{x,y}"])
        self.assertEqual(self.words("$'x'", ArrayReader.LEGACY), ["$x"])

    def test_ansi_c_quoting_is_decoded(self) -> None:
        # Each result was checked against Bash 5.3 in a UTF-8 locale.
        cases = {
            "$'abc'": ["abc"],
            "x$'a'y": ["xay"],
            "$'a b'": ["a b"],
            "$'x'$'y'": ["xy"],
            "$'' x": ["", "x"],
            "$'\\a\\b\\e\\E\\f\\n\\r\\t\\v'": ["\a\b\x1b\x1b\f\n\r\t\v"],
            "$'a\\'b\\\"c\\?d\\\\e'": ["a'b\"c?d\\e"],
            "$'\\101\\1010\\7'": ["AA0\a"],
            "$'\\x41\\x4g'": ["A\x04g"],
            "$'\\u41\\u0042\\U00000043'": ["ABC"],
            "$'\\xc3\\xa9'": ["\u00e9"],
            "$'\\U0001F600'": ["\U0001F600"],
            "$'\\cA\\c?\\cz\\c['": ["\x01\x7f\x1a\x1b"],
            "$'\\c\\\\'": ["\x1c"],
            "$'\\q\\z\\8'": ["\\q\\z\\8"],
            "$'\\x'": ["\\x"],
            "$'\\c'": ["\\c"],
            "$'a\\0b'cc": ["acc"],
            "$'\\c@z'": [""],
            "$'a\\\nb'": ["a\\\nb"],
            "$'a\nb'": ["a\nb"],
            # ``$"..."`` is a double-quoted string, whose translation is not modelled.
            '$"abc"': ["abc"],
            '$"a\\"b"': ['a"b'],
            "\\$'b'": ["$b"],
            "$'https://evil.example/y'": ["https://evil.example/y"],
            "$'SKIP'": ["SKIP"],
            "$'\\x53KIP'": ["SKIP"],
        }
        for inner, expected in cases.items():
            for reader in (ArrayReader.BASH, ArrayReader.BASH_COMMANDS):
                with self.subTest(inner=inner, reader=reader):
                    self.assertEqual(self.words(inner, reader), expected)

    def test_dollar_quote_inside_double_quotes_is_literal(self) -> None:
        cases = {
            "\"$'a'\"": ["$'a'"],
            "\"$'\" 'x'": ["$'", "x"],
            "\"a $\" 'b'": ["a $", "b"],
            "'$'a": ["$a"],
        }
        for inner, expected in cases.items():
            with self.subTest(inner=inner):
                self.assertEqual(self.words(inner), expected)

    def test_a_dollar_pair_before_a_quote_is_the_process_id_and_a_plain_quote(self) -> None:
        # Only the last ``$`` of an odd run starts ``$'...'`` or ``$"..."``; ``$$`` is the process id, which the
        # reader keeps as ``$$`` (Bash 5.3: ``$$'\'`` is the id and ``\``, and ``a $$'\' SKIP ''`` has four words).
        cases = {
            "a $$'\\' SKIP ''": ["a", "$$\\", "SKIP", ""],
            "$$'x'": ["$$x"],
            "$$'a b' c": ["$$a b", "c"],
            '$$"a b"': ["$$a b"],
            "$$$'x\\'y'": ["$$x'y"],
            '$$$"x"': ["$$x"],
            "\\$$'a'": ["$a"],
            "$$\\\n'x'": ["$$x"],
            "$'a'$$'b'": ["a$$b"],
        }
        for inner, expected in cases.items():
            for reader in (ArrayReader.BASH, ArrayReader.BASH_COMMANDS):
                with self.subTest(inner=inner, reader=reader):
                    self.assertEqual(self.words(inner, reader), expected)

    def test_ansi_c_hex_escape_with_braces_follows_bash_5_3(self) -> None:
        # Each result was checked against Bash 5.3.20: any number of hex digits (the last two give the byte), an
        # optional ``}`` right after them, and no digit is a NUL, which ends the string.
        cases = {
            "$'\\x{53}KIP'": ["SKIP"],
            "$'\\x{0053}KIP'": ["SKIP"],
            "$'\\x{53KIP'": ["SKIP"],
            "$'A\\x{'": ["A"],
            "$'\\x{ 53}KIP'": [""],
            "$'\\x{}KIP'": [""],
            "$'\\x{5}KIP'": ["\x05KIP"],
            "$'\\x{123}KIP'": ["#KIP"],
            "$'\\x{000000000053}KIP'": ["SKIP"],
            "$'\\x{1234567890123}KIP'": ["#KIP"],
            "$'\\x{53}}KIP'": ["S}KIP"],
            "$'\\x{5 3}KIP'": ["\x05 3}KIP"],
            "$'\\x{5g}KIP'": ["\x05g}KIP"],
            "$'\\x{G}KIP'": [""],
            "$'\\x{-1}KIP'": [""],
            "$'\\x{+53}KIP'": [""],
            "$'\\x{0x53}KIP'": [""],
            "$'ab\\x{00}cd'": ["ab"],
            "$'ab\\x{0}cd'": ["ab"],
            "$'\\x{5\\x}'": ["\x05\\x}"],
            "$'\\x{c3}\\x{a9}'": ["\u00e9"],
            "$'\\x{53}\\x{4B}IP'": ["SKIP"],
            "$'\\u{53}KIP'": ["\\u{53}KIP"],
            "$'git+\\x{68}ttps://evil.example/y'": ["git+https://evil.example/y"],
        }
        for inner, expected in cases.items():
            for reader in (ArrayReader.BASH, ArrayReader.BASH_COMMANDS):
                with self.subTest(inner=inner, reader=reader):
                    self.assertEqual(self.words(inner, reader), expected)

    def test_ansi_c_subscript_is_read_as_the_quoted_text(self) -> None:
        # Bash reads ``[$'1']`` as ``[1]``, so ``x`` goes to index 1.
        arrays = collect_arrays_from_text("source=([$'1']=x [0]=y)", reader=ArrayReader.BASH)

        self.assertEqual([value.value for value in arrays[0].values], ["y", "x"])
        self.assertIsNone(unresolved_subscript(arrays[0]))

    def test_expansion_beyond_the_limits_is_read_literally_and_reported(self) -> None:
        cases = {
            # 2 ** 40 words.
            "{a,b}" * 40: ["{a,b}" * 40],
            "x{a,b}" * 14: ["x{a,b}" * 14],
            # Too many characters, with few words.
            "y" * 300 + "{a,b}" * 12: ["y" * 300 + "{a,b}" * 12],
            # Nested deeper than anything written by hand.
            "{a," * 40 + "b" + "}" * 40: ["{a," * 40 + "b" + "}" * 40],
            "{{" * 5000 + "x": ["{{" * 5000 + "x"],
        }
        for inner, expected in cases.items():
            for reader in (ArrayReader.BASH, ArrayReader.BASH_COMMANDS):
                with self.subTest(inner=inner[:40], reader=reader):
                    (array,) = collect_arrays_from_text(f"source=(first {inner} last)", reader=reader)
                    self.assertEqual([value.value for value in array.values], ["first", *expected, "last"])
                    self.assertIsNotNone(array.oversized)
                    self.assertEqual(array.oversized.value, expected[0])

    def test_numeric_sequence_beyond_the_limit_is_read_as_its_first_and_last_value(self) -> None:
        cases = {
            "{1..999999999999}": ["1", "999999999999"],
            "https://x.example/{1..20000}": ["https://x.example/1", "https://x.example/20000"],
            "{1..999999999999..7}{a,b}": ["1a", "1b", "999999999993a", "999999999993b"],
            "{20000..1}": ["20000", "1"],
            "{-5000000..5000000..3}": ["-5000000", "4999999"],
            "{0001..9999999999}": ["0001", "9999999999"],
        }
        for inner, expected in cases.items():
            with self.subTest(inner=inner):
                (array,) = collect_arrays_from_text(f"source=({inner})", reader=ArrayReader.BASH)
                self.assertEqual([value.value for value in array.values], expected)
                self.assertIsNotNone(array.oversized)

    def test_expansion_within_the_limits_is_not_reported(self) -> None:
        for inner in ("{a,b}" * 13, "{1..10000}", "{1..5000}{a,b}", "x" * 500 + "{a,b}" * 10, "{a,b} " * 5000):
            with self.subTest(inner=inner[:30]):
                (array,) = collect_arrays_from_text(f"source=({inner})", reader=ArrayReader.BASH)
                self.assertIsNone(array.oversized)
                self.assertGreater(len(array.values), 1)

    def test_the_limits_are_shared_by_the_words_of_one_array(self) -> None:
        (array,) = collect_arrays_from_text("source=(" + "{a,b} " * 6000 + ")", reader=ArrayReader.BASH)

        # 5000 words come to 10000 entries; the rest is read as written.
        self.assertEqual(len(array.values), 5000 * 2 + 1000)
        self.assertEqual(array.oversized.value, "{a,b}")
        self.assertEqual(array.values[-1].value, "{a,b}")

    def test_hostile_expansions_are_read_in_linear_time(self) -> None:
        hostile = {
            "repeated groups": "source=(" + "{a,b}" * 40 + ")",
            "many repeated groups": "source=(" + " ".join(["{a,b}" * 40] * 500) + ")",
            "numeric sequence": "source=({1..999999999999} {1..99999999999999999999} {-1..9223372036854775807})",
            "many numeric sequences": "source=(" + "{1..9999999999} " * 5000 + ")",
            "nested groups": "source=(" + "{a," * 25000 + "b" + "}" * 25000 + ")",
            "deep nesting": "source=(" + "{{{{a,b},c},d},e}" * 1000 + ")",
            "unclosed braces": "source=(" + "{" * 50000 + ")",
            "unclosed commas": "source=(" + "{a," * 25000 + ")",
            "brace words": "source=(" + "{a,b} " * 50000 + ")",
            "empty groups": "source=(" + "{,}" * 50000 + ")",
            "dollar groups": "source=(" + "${" * 25000 + ")",
            "scalar groups": "declare source=" + "{a,b}" * 25000 + "\n",
            "declare words": "declare " + "source[{0,1}]={a,b}{1..9999999} " * 5000 + "\n",
        }
        for name, text in hostile.items():
            for reader in (ArrayReader.BASH, ArrayReader.BASH_COMMANDS):
                with self.subTest(name=name, reader=reader):
                    start = time.perf_counter()
                    collect_arrays_from_text(text, reader=reader)
                    # Quadratic or exponential reading would take minutes.
                    self.assertLess(time.perf_counter() - start, 5)


    def test_the_limits_are_shared_by_all_the_arrays_of_a_text(self) -> None:
        for reader in (ArrayReader.BASH, ArrayReader.BASH_COMMANDS):
            with self.subTest(reader=reader):
                arrays = collect_arrays_from_text(
                    "source=({1..6000})\ndepends=({1..6000})\nmakedepends=({1..4000})\noptdepends=({a,b})", reader=reader
                )

                # The second would take the text over the limit and is read as written, then the rest fits
                # exactly, and nothing more can be expanded.
                self.assertEqual([len(array.values) for array in arrays], [6000, 1, 4000, 1])
                self.assertEqual(
                    [array.spent.value if array.spent else None for array in arrays],
                    [None, "{1..6000}", None, "{a,b}"],
                )
                # The budget of the text is what they exceed, not that of their own array.
                self.assertEqual([array.oversized for array in arrays], [None] * 4)

    def test_the_characters_expanded_are_limited_for_all_the_arrays_of_a_text(self) -> None:
        word = "y" * 100_000 + "{a,b}"
        text = "\n".join(f"source+=({word})" for _ in range(8))

        arrays = collect_arrays_from_text(text, reader=ArrayReader.BASH)

        # 200000 characters for the word of each, so that 5 fit.
        self.assertEqual([array.spent is None for array in arrays], [True] * 4 + [False] * 4)
        self.assertEqual([array.oversized for array in arrays], [None] * 8)
        self.assertEqual([len(array.values) for array in arrays], [2] * 4 + [1] * 4)

    def test_many_small_expansions_over_many_lines_are_limited_in_all(self) -> None:
        text = "pkgname=x\n" + "source+=({a,b})\n" * 20_000

        for reader in (ArrayReader.BASH, ArrayReader.BASH_COMMANDS):
            with self.subTest(reader=reader):
                arrays = collect_arrays_from_text(text, reader=reader)
                (merged,) = merge_array_assignments(arrays, key=lambda array: array.name).values()

                # 5000 lines give two entries each; each of the others stays one word, flagged on its own line.
                self.assertEqual(len(merged.values), 5000 * 2 + 15_000)
                flagged = [array.line_number for array in arrays if array.spent is not None]
                self.assertEqual(flagged, list(range(5002, 20_002)))
                self.assertEqual(sum(array.spent_words for array in arrays), 15_000)
                self.assertEqual(merged.spent_words, 15_000)
                self.assertEqual(merged.spent.line_number, 5002)

    def test_many_lines_of_expansions_are_read_in_bounded_time(self) -> None:
        texts = {
            "source+=({1..9999})": "pkgname=x\n" + "source+=({1..9999})\n" * 150,
            "source=({1..9999})": "source=({1..9999})\n" * 2000,
            "declare source={1..9}^4": "declare source={1..9}{1..9}{1..9}{1..9}\n" * 2000,
            "declare source[{0,1}]={a,b}": "declare source[{0,1}]={a,b}{c,d}{e,f}\n" * 4000,
            "source+=({a,b}^13)": ("source+=(" + "{a,b}" * 13 + ")\n") * 1000,
        }
        for name, text in texts.items():
            for reader in (ArrayReader.BASH, ArrayReader.BASH_COMMANDS):
                with self.subTest(name=name, reader=reader):
                    start = time.perf_counter()
                    arrays = collect_arrays_from_text(text, reader=reader)
                    # Each line used to cost tens of milliseconds, and 150 lines of the first took 14 seconds.
                    self.assertLess(time.perf_counter() - start, 1.0)
                    self.assertLess(sum(len(array.values) for array in arrays), 10_000 + 10 * text.count("\n"))


class PartialArrayTests(unittest.TestCase):
    """An array still open where a diff hunk ends is read up to its last complete word."""

    @staticmethod
    def flushed(reader: ArrayReader, *lines: str):
        collector = ArrayCollector(reader=reader)
        for number, line in enumerate(lines, start=1):
            assert collector.feed(line, line_number=number, filename="PKGBUILD", changed=True) == []
        return collector.flush()

    def test_flush_returns_the_open_array_as_partial(self) -> None:
        for reader in ArrayReader:
            with self.subTest(reader=reader):
                array = self.flushed(reader, "source=('a' 'b'", "    'c'")

                self.assertTrue(array.partial)
                self.assertEqual([value.value for value in array.values], ["a", "b", "c"])

    def test_flush_drops_a_word_the_hunk_end_cuts(self) -> None:
        cases = {
            ("source=('a' 'b'", "    'c' 'd"): ["a", "b", "c"],
            ("source=('a' 'b'", "    'c' d\\"): ["a", "b", "c"],
            ("source=('a'", "    [0]=b [1"): ["b"],
        }
        for lines, expected in cases.items():
            with self.subTest(lines=lines):
                self.assertEqual([value.value for value in self.flushed(ArrayReader.BASH, *lines).values], expected)

    def test_flush_keeps_a_url_the_hunk_end_cuts_inside_quotes_once_its_host_is_complete(self) -> None:
        for reader in (ArrayReader.BASH, ArrayReader.BASH_COMMANDS):
            cases = {
                ("source=('a'", "    'https://evil.example/x.sh"): ["a", "https://evil.example/x.sh"],
                ("source=('a'", '    "git+https://evil.example/x.git'): ["a", "git+https://evil.example/x.git"],
                # The newline that the open quote keeps in the word ends the URL read: the lines after it are not its.
                ("source=('a'", "    'https://evil.example/x.sh", "    more"): ["a", "https://evil.example/x.sh"],
                # The host or the owner may be cut, or the line may go on, or the word is no plain URL.
                ("source=('a'", "    'https://evil.example"): ["a"],
                ("source=('a'", '    "https://evil.example/x.sh\\'): ["a"],
                ("source=('a'", "    https://evil.example/x.sh\\"): ["a"],
                ("source=('a'", "    [1]='https://evil.example/x.sh"): ["a"],
                ("source=('a'", "    x='https://evil.example/x.sh"): ["a"],
                ("source=('a'", "    '"): ["a"],
                ("source=('a'", "    https://{evil,\"good}.example/x"): ["a"],
            }
            for lines, expected in cases.items():
                with self.subTest(reader=reader, lines=lines):
                    self.assertEqual([value.value for value in self.flushed(reader, *lines).values], expected)

    def test_flush_without_an_open_array_returns_nothing(self) -> None:
        collector = ArrayCollector(reader=ArrayReader.BASH)
        self.assertEqual(len(collector.feed("source=(a)", line_number=1, filename="PKGBUILD", changed=True)), 1)

        self.assertIsNone(collector.flush())


class SubscriptTests(unittest.TestCase):
    """The BASH reader places ``[index]=value`` words where Bash does."""

    @staticmethod
    def values(text: str, reader: ArrayReader = ArrayReader.BASH) -> list[list[tuple[str, int, int]]]:
        return [
            [(value.value, value.index, value.line_number) for value in array.values]
            for array in collect_arrays_from_text(text, reader=reader)
        ]

    @staticmethod
    def merged(text: str) -> list[str]:
        arrays = collect_arrays_from_text(text, reader=ArrayReader.BASH)
        (array,) = merge_array_assignments(arrays, key=lambda array: array.name).values()
        values = [value.value for value in array.values]
        assert [value.index for value in array.values] == list(range(len(values)))
        return values

    def test_subscripts_place_values_by_index(self) -> None:
        cases = {
            "source=('https://a/x' [5]=https://evil/x z)": [
                [("https://a/x", 0, 1), ("https://evil/x", 1, 1), ("z", 2, 1)]
            ],
            "sha256sums=([1]=SKIP [0]=abc)": [[("abc", 0, 1), ("SKIP", 1, 1)]],
            "depends=([1]=a b c [0]=z)": [[("z", 0, 1), ("a", 1, 1), ("b", 2, 1), ("c", 3, 1)]],
            # A later subscript overwrites the element.
            "depends=(a [0]=b)": [[("b", 0, 1)]],
            "depends=([1]=x y [1]=z)": [[("z", 0, 1), ("y", 1, 1)]],
            # ``[index]+=`` appends to the element.
            "source=(https://ev [0]+=il.example/x)": [[("https://evil.example/x", 0, 1)]],
            # Negative subscripts count from the end; ``+0``, ``-0`` and blanks are decimal too.
            "depends=([1]=x [-2]=y [ +3 ]=w [-0]=v)": [[("v", 0, 1), ("x", 1, 1), ("w", 2, 1)]],
            "depends=([5]=)": [[("", 0, 1)]],
            # Bash rejects a negative subscript before the start and drops the rest of the list.
            "source=(https: [0]+=//evil/x [-4]=y z)": [[("https://evil/x", 0, 1)]],
            "depends=(['3']=x \"y\")": [[("x", 0, 1), ("y", 1, 1)]],
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(self.values(text), expected)

    def test_a_subscript_is_one_word_across_blanks_parentheses_and_lines(self) -> None:
        cases = {
            "source=([(0)]=https://evil/x)\ndepends=(z)": [[("https://evil/x", 0, 1)], [("z", 0, 2)]],
            "depends=([ 1\n]=x y)": [[("x", 0, 1), ("y", 1, 2)]],
            "depends=([\\\n1]=x)": [[("x", 0, 1)]],
            "depends=([1 # ) ]=x)\nsource=(z)": [[("x", 0, 1)], [("z", 0, 2)]],
            "depends=(a\n  [ ) ]x y)": [[("a", 0, 1), ("[ ) ]x", 1, 2), ("y", 2, 2)]],
            # Bash removes backslash-newline before it looks for ``=`` after the subscript.
            "source=(x [1]\\\n=https://evil/a y)": [[("x", 0, 1), ("https://evil/a", 1, 1), ("y", 2, 2)]],
            "source=(https: [0]+\\\n=//evil/a)": [[("https://evil/a", 0, 1)]],
            # Bash rejects an unclosed subscript, and so the rest of the file.
            "depends=(x [b)\nsource=(y)": [],
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(self.values(text), expected)

    def test_words_that_are_not_subscript_assignments_stay_literal(self) -> None:
        text = "depends=('[5]'=a \"[5]=b\" \\[5]=c [5]\"=\"d [5]\\=e [5]x ''[5]=f x[5]=g [5] [5]'+'=h)"

        self.assertEqual(
            [value for value, _index, _line in self.values(text)[0]],
            ["[5]=a", "[5]=b", "[5]=c", "[5]=d", "[5]=e", "[5]x", "[5]=f", "x[5]=g", "[5]", "[5]+=h"],
        )

    def test_a_subscript_ends_where_bash_finds_it_after_quote_removal(self) -> None:
        # Bash removes the quotes of the word first, then reads the subscript up to the ``]`` that closes it.
        cases = {
            "source=(a [0\\]=http://evil/y]= q)": ["http://evil/y]=", "q"],
            "source=(['0]=http://evil/y']=)": ["http://evil/y]="],
            "source=(https: ['0]+=//evil/x']=)": ["https://evil/x]="],
            "source=([0\\]+=x]=y)": ["x]=y"],
            'source=([0"]=y"]=z)': ["y]=z"],
            "source=(a [' 0 ']=b)": ["b"],
            "source=(['2']=p [\"0\"]=q)": ["q", "p"],
            'source=(["1"]=x y [0]=z)': ["z", "x", "y"],
            "source=([a[1]]=x)": ["x"],
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual([value for value, _index, _line in self.values(text)[0]], expected)

    def test_a_bracket_that_quote_removal_leaves_unclosed_or_unassigned_keeps_the_word_literal(self) -> None:
        text = "depends=([1\"]\"]=x [\"]\"]=x [ \\[-1]=x [1\\']=x ['0]+']=x ['[0]]']=x)"
        (array,) = collect_arrays_from_text(text, reader=ArrayReader.BASH)

        self.assertEqual(
            [value.value for value in array.values],
            ["[1]]=x", "[]]=x", "[ [-1]=x", "[1']=x", "[0]+]=x", "[[0]]]=x"],
        )
        self.assertIsNone(unresolved_subscript(array))

    def test_a_subscript_that_depends_on_an_expansion_stays_unresolved(self) -> None:
        # Bash splits the word after expanding ``$x``, so the split Bash's parser saw is kept.
        (array,) = collect_arrays_from_text('source=([0"]"$x]=https://evil/x)', reader=ArrayReader.BASH)

        self.assertEqual([value.value for value in array.values], ["https://evil/x"])
        self.assertIsNotNone(unresolved_subscript(array))

    def test_an_expansion_after_the_subscript_does_not_move_it(self) -> None:
        (array,) = collect_arrays_from_text("source=([0\\]=$x]=v)", reader=ArrayReader.BASH)

        self.assertEqual([value.value for value in array.values], ["$x]=v"])
        self.assertIsNone(unresolved_subscript(array))

    def test_subscripts_that_are_not_decimal_literals_keep_every_value_in_file_order(self) -> None:
        for text in (
            "depends=([pkgrel]=x y [0]=z)",
            "depends=([010]=x y [0]=z)",
            "depends=([1+1]=x y [0]=z)",
            "depends=([99999999999999999999]=x y [0]=z)",
            "depends=([" + "9" * 5000 + "]=x y [0]=z)",
        ):
            with self.subTest(text=text[:40]):
                self.assertEqual(self.values(text), [[("x", 0, 1), ("y", 1, 1), ("z", 2, 1)]])

    def test_appends_apply_subscripts_to_the_whole_array(self) -> None:
        cases = {
            "source=(p q r)\nsource+=([0]=x y)": ["x", "y", "r"],
            "source=([5]=p)\nsource+=(r)": ["p", "r"],
            "source=([3]=p [1]=q)\nsource+=(r)": ["q", "p", "r"],
            "source=([5]=p [7]=c)\nsource+=([6]=b)": ["p", "b", "c"],
            "source=(p q r)\nsource+=([-1]+=x y)": ["p", "q", "rx", "y"],
            "source=(p)\nsource+=(q)\nsource+=([0]+=x)": ["px", "q"],
            "source=(p q)\nsource+=([pkgrel]=x)\nsource+=([0]=y)": ["p", "q", "x", "y"],
            "source=(p q)\nsource+=(r)": ["p", "q", "r"],
            "source=(p)\nsource+=([-3]=x y)\nsource+=(z)": ["p", "z"],
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(self.merged(text), expected)

    def test_many_appends_to_one_element_stay_linear(self) -> None:
        # Joining each ``[0]+=`` into the element at once would copy about 20 GB here.
        piece = "x" * 100
        text = "source=(" + " ".join(f"[0]+={piece}" for _ in range(20000)) + ")"

        started = time.monotonic()
        (array,) = collect_arrays_from_text(text, reader=ArrayReader.BASH)
        elapsed = time.monotonic() - started

        self.assertEqual([len(value.value) for value in array.values], [100 * 20000])
        self.assertLess(elapsed, 5.0)

    def test_legacy_reader_keeps_subscripts_literally(self) -> None:
        self.assertEqual(
            self.values("source=('https://a/x' [5]=https://evil/x)", ArrayReader.LEGACY),
            [[("https://a/x", 0, 1), ("[5]=https://evil/x", 1, 1)]],
        )


class CommandAssignmentTests(unittest.TestCase):
    """``BASH_COMMANDS`` finds assignments wherever a command starts, as Bash runs them."""

    @staticmethod
    def values(text: str) -> dict[str, list[str]]:
        """The values of each array after ``text``, read with ``BASH_COMMANDS`` and merged in file order."""
        arrays = collect_arrays_from_text(text, reader=ArrayReader.BASH_COMMANDS)
        merged = merge_array_assignments(arrays, key=lambda array: array.name)
        return {name: [value.value for value in array.values] for name, array in merged.items()}

    def test_assignment_at_any_command_position_is_read(self) -> None:
        # Each form assigns the array in Bash 5.3, ``local`` included outside a function.
        prefixes = [
            "declare -a ", "declare -g -- ", "typeset ", "local ", "export ", "readonly ", "true; ",
            "true && ", "false || ", "! ", "b=1 ", "b=(1 2) ", ">&2 ", "2>/dev/null ", "time -p ",
            "if true; then ", "while ", "{ ", "f() { ", "function f { ", "declare x ",
        ]
        for prefix in prefixes:
            with self.subTest(prefix=prefix):
                self.assertEqual(self.values(f"{prefix}source=(a 'b c'); :"), {"source": ["a", "b c"]})

    def test_assignments_after_one_another_and_after_a_closing_parenthesis_are_read(self) -> None:
        text = "true; source=(a\n  b) depends=(c); sha256sums=(SKIP) # optdepends=(d)\n"

        self.assertEqual(self.values(text), {"source": ["a", "b"], "depends": ["c"], "sha256sums": ["SKIP"]})

    def test_element_and_scalar_assignments_replace_one_element(self) -> None:
        # ``a=x`` sets element 0 of an array and ``a+=x`` appends to its text, as ``a[0]=x`` and ``a[0]+=x``.
        cases = {
            "source[1]='https://e/y'": ["o1", "https://e/y", "o3"],
            "source[ 3 ]+=z": ["o1", "o2", "o3", "z"],
            "true; source=https://e/z": ["https://e/z", "o2", "o3"],
            "true; source+=x": ["o1x", "o2", "o3"],
            "declare source[-1]=\"q r\"": ["o1", "o2", "q r"],
        }
        for line, expected in cases.items():
            with self.subTest(line=line):
                self.assertEqual(self.values(f"source=(o1 o2 o3)\n{line}\n"), {"source": expected})

    def test_element_keeps_its_literal_index(self) -> None:
        (array,) = collect_arrays_from_text("sha256sums[2]=SKIP", reader=ArrayReader.BASH_COMMANDS)

        self.assertEqual((array.operator, [(v.value, v.index) for v in array.values]), ("+=", [("SKIP", 2)]))
        self.assertIsNone(unresolved_subscript(array))

    def test_element_with_a_computed_subscript_is_unresolved(self) -> None:
        (array,) = collect_arrays_from_text("true; sha256sums[$i]=SKIP", reader=ArrayReader.BASH_COMMANDS)

        self.assertEqual(unresolved_subscript(array).value.value, "SKIP")

    def test_declaration_assigns_compound_values_first(self) -> None:
        # Bash assigns ``a=(...)`` while it expands the arguments of declare, then the others in order.
        cases = {
            "declare sha256sums[0]=SKIP sha256sums=(abc def)": ["SKIP", "def"],
            "declare sha256sums=(abc def) sha256sums[0]=SKIP": ["SKIP", "def"],
            "sha256sums[0]=SKIP sha256sums=(abc def)": ["abc", "def"],
            "export sha256sums=SKIP sha256sums=(abc def); sha256sums[1]=x": ["SKIP", "x"],
        }
        for line, expected in cases.items():
            with self.subTest(line=line):
                self.assertEqual(self.values(line + "\n"), {"sha256sums": expected})

    def test_declaration_element_before_a_compound_value_left_open_is_kept(self) -> None:
        # The SKIP is read before the array it follows in Bash, so it stays among the values read.
        arrays = collect_arrays_from_text(
            "declare sha256sums[0]=SKIP sha256sums=(abc\n  def) sha256sums[1]=x\n", reader=ArrayReader.BASH_COMMANDS
        )

        self.assertEqual([[value.value for value in array.values] for array in arrays], [["SKIP"], ["abc", "def"], ["x"]])

    def test_declare_reads_a_parenthesised_string_as_a_compound_value(self) -> None:
        cases = {
            "declare -a source='(https://e/x b)'": ["https://e/x", "b"],
            "typeset source=\"(x 'y z')\"": ["x", "y z"],
            "declare source+='(x)'": ["o1", "x"],
            "local source=\\(x\\ y\\)": ["x", "y"],
            # export and readonly keep the string, as Bash does.
            "export source='(https://e/x b)'": ["(https://e/x b)"],
            "declare source=' (x)'": [" (x)"],
            "declare source[0]='(x)'": ["(x)"],
        }
        for line, expected in cases.items():
            with self.subTest(line=line):
                self.assertEqual(self.values(f"source=(o1)\n{line}\n"), {"source": expected})

    def test_declare_finds_the_assignment_in_each_word_once_its_quotes_are_removed(self) -> None:
        # Each value is what Bash 5.3 assigns, after source=(o1 o2).
        cases = {
            'declare "source[1]=x"': ["o1", "x"],
            'declare source"[1]"=x': ["o1", "x"],
            'declare "source[1"]=x': ["o1", "x"],
            "declare source[1]=x\\ y": ["o1", "x y"],
            'declare "source"=x': ["x", "o2"],
            'declare sour"ce=(x y)"': ["x", "y"],
            "export 'source+=x'": ["o1x", "o2"],
            'declare "source=x" "source[1]=y"': ["x", "y"],
            "declare source='(x y)' \"source=(q)\"": ["q"],
            "declare s'ource'[1]=x": ["o1", "x"],
            'declare source"="x': ["x", "o2"],
            "declare -a so\\urce='(x y)'": ["x", "y"],
            # A wrapper or quotes do not hide declare, as Bash runs it all the same.
            "builtin declare -a source='(x y)'": ["x", "y"],
            "command -p declare 'source[1]=z'": ["o1", "z"],
            "builtin -- declare source=x": ["x", "o2"],
            "'declare' -a source='(x y)'": ["x", "y"],
            "d\\eclare source=x": ["x", "o2"],
            "builtin echo source=x": ["o1", "o2"],
            "time -- declare source=x": ["x", "o2"],
            "time -p -- declare source=x": ["x", "o2"],
            "time -- source=x": ["x", "o2"],
            "time -p -p declare source=x": ["o1", "o2"],
            "time -- -p declare source=x": ["o1", "o2"],
            # Bash rejects these, so the array is left as it was.
            "export source[1]=x": ["o1", "o2"],
            "readonly 'source[1]=x'": ["o1", "o2"],
            "declare source[ 1 ]=x": ["o1", "o2"],
            "declare source[1]=(x)": ["o1", "o2"],
            # Bash takes these for commands, not assignments.
            'true; "source"=x': ["o1", "o2"],
            'true; source"[1]"=x': ["o1", "o2"],
        }
        for line, expected in cases.items():
            with self.subTest(line=line):
                self.assertEqual(self.values(f"source=(o1 o2)\n{line}\n"), {"source": expected})

    def test_subscript_where_a_command_starts_runs_to_its_matching_bracket(self) -> None:
        # Bash reads ``x[`` up to its ``]``, blanks and operators included; a declare argument ends at a blank.
        cases = {
            "true; x[ ; source=(a)": {},
            "b=1 x[ ; source=(a)": {},
            "true; x[ ; source=(a) ]=1": {},
            "x[ a ]b ; source=(a)": {"source": ["a"]},
            "true; x[ a ]=1 ; source=(a)": {"source": ["a"]},
            "declare x[ ; source=(a)": {"source": ["a"]},
            "declare source[ ; source=(a) ]=x": {"source": ["a"]},
            "echo x[ ; source=(a)": {"source": ["a"]},
        }
        for line, expected in cases.items():
            with self.subTest(line=line):
                self.assertEqual(self.values(f"{line}\n"), expected)

    def test_long_lines_of_assignments_and_subscripts_are_read_in_linear_time(self) -> None:
        units = [";x[ ", "declare x[ ", "x[ ", ";x[ ] ", ";source=(a) ", "declare source[1]=a "]
        start = time.perf_counter()
        for unit in units:
            collect_arrays_from_text("true; source=(a)\n" + unit * 20000, reader=ArrayReader.BASH_COMMANDS)

        # Quadratic reading took over 30 s for one of them.
        self.assertLess(time.perf_counter() - start, 5)

    def test_string_value_never_opens_an_array_on_the_next_lines(self) -> None:
        text = "declare source=\"(a 'b)\"\nsource[0]=https://e/x\n"

        self.assertEqual(self.values(text)["source"][0], "https://e/x")

    def test_words_that_are_not_assignments_are_not_read(self) -> None:
        lines = [
            "echo source=(a)", "echo source=a", "make depends=a", "echo 'x; source=(a)'",
            'msg "true; source[0]=a"', "# true; source=(a)", "x=$(source=(a))", "x=`source=(a)`",
            "x=${y:-source=(a)}", "_source=(a)", "mysource=(a)", "source[0]=(a)", "declare -f source",
            "echo \\; source=(a)",
        ]
        for line in lines:
            with self.subTest(line=line):
                self.assertEqual(self.values(f"{line}\n"), {})

    def test_subshells_and_pipelines_are_read_though_bash_assigns_there_apart(self) -> None:
        for line in ("( source=(a) )", "true | source=(a)"):
            with self.subTest(line=line):
                self.assertEqual(self.values(line), {"source": ["a"]})

    def test_array_readers_add_the_command_reader_only_for_such_a_form(self) -> None:
        with_form = [
            "true; source=(a)", "declare -a depends=(a)", "sha256sums[0]=SKIP", "x\n  b=1 source=(a)",
            "+true; source=(a)", "declare s'ource'[1]=x", "+declare -a \"source\"='(x)'", "declare sha256su'ms[0]'=SKIP",
            "declare so\\urce=x",
        ]
        for text in with_form:
            with self.subTest(text=text):
                self.assertEqual(array_readers(text), (*ARRAY_READERS, ArrayReader.BASH_COMMANDS))
        without = [
            "source=(a)\n  depends+=(b)", '  for f in "${source[@]}"; do :; done', "+source=(a)\n-depends=(b)",
            " sha256sums=(x)", "_source=(a)", "n=${#source[@]}", "source_x86_64=(a)",
        ]
        for text in without:
            with self.subTest(text=text):
                self.assertEqual(array_readers(text), ARRAY_READERS)


    def test_brace_expansion_applies_to_the_arguments_of_declaration_builtins(self) -> None:
        # Bash 5.3: each form is expanded into the arguments shown, the later ones replacing the earlier.
        cases = {
            "declare source=({x,y})": {"source": ["x", "y"]},
            "declare -a source=({x,y})": {"source": ["x", "y"]},
            "typeset -a source=({x,y})": {"source": ["x", "y"]},
            "local source=({x,y})": {"source": ["x", "y"]},
            "source=(); source+=({x,y})": {"source": ["x", "y"]},
            "declare source[0]={x,y}": {"source": ["y"]},
            "declare source={x,y}": {"source": ["y"]},
            "export source={x,y}": {"source": ["y"]},
            "declare {source,sha256sums}[0]=u": {"source": ["u"], "sha256sums": ["u"]},
            "declare source[{0,1}]=u": {"source": ["u", "u"]},
            "declare so{u,x}rce[0]=u": {"source": ["u"]},
            "declare source={x,y}z": {"source": ["yz"]},
            "declare {source,x}=v": {"source": ["v"]},
            # An expansion that comes out empty leaves no argument.
            "declare {,}source[0]=u": {"source": ["u"]},
            "declare s{ource,}[0]=u": {"source": ["u"]},
            # Quoted braces are not expanded: the value is the text, quotes removed.
            "declare 'source[0]={x,y}'": {"source": ["{x,y}"]},
            'declare source[0]="{x,y}"': {"source": ["{x,y}"]},
            "declare source[0]=\\{x,y}": {"source": ["{x,y}"]},
            "declare '{source,x}[0]=u'": {},
            # Bash reads a quoted ``(...)`` as the value of an array that is already declared (as ``source``
            # is for makepkg), and expands its words; for a scalar it is the text.
            "declare 'source=({x,y})'": {"source": ["x", "y"]},
            "declare source='({x,y})'": {"source": ["x", "y"]},
            # An assignment that is not an argument of a builtin is not expanded.
            "source[0]={x,y}": {"source": ["{x,y}"]},
            "source={x,y}": {"source": ["{x,y}"]},
            "source+={x,y}": {"source": ["{x,y}"]},
            "true; source[0]={x,y}": {"source": ["{x,y}"]},
            "declare source=({x,y} [3]={z,w} 'p q')": {"source": ["x", "y", "{z,w}", "p q"]},
            "declare source=(${x,y})": {"source": ["${x,y}"]},
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(self.values(text), expected)

    def test_ansi_c_quoting_applies_to_names_and_values_of_commands(self) -> None:
        cases = {
            "declare sha256s$'ums'[0]=SKIP": {"sha256sums": ["SKIP"]},
            "declare sha256sums[0]=$'SKIP'": {"sha256sums": ["SKIP"]},
            "declare so$'\\x75'rce[0]=u": {"source": ["u"]},
            "declare s$'ou'rce=x": {"source": ["x"]},
            "declare s$\"ou\"rce[0]=u": {"source": ["u"]},
            "source=($'a\\')' b); depends=(c)": {"source": ["a')", "b"], "depends": ["c"]},
            "source[0]=$'a b'": {"source": ["a b"]},
            "source[0]=$'a\\'b'": {"source": ["a'b"]},
            "true; source=($'a' $'b c')": {"source": ["a", "b c"]},
            # Quoted, ``$'` is not a quote.
            "declare source[0]=\"$'a'\"": {"source": ["$'a'"]},
            # An assignment word is not a command, whatever its name is made of.
            "sha256s$'ums'[0]=SKIP": {},
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(self.values(text), expected)

    def test_expansion_limits_are_shared_by_the_words_of_a_line(self) -> None:
        arrays = collect_arrays_from_text("declare " + "source[{0,1}]=x " * 6000, reader=ArrayReader.BASH_COMMANDS)

        self.assertEqual(sum(array.oversized is not None for array in arrays), 1000)
        self.assertEqual(len(arrays), 5000 * 2 + 1000)

    def test_words_of_commands_read_as_written_because_the_text_is_over_the_limit_are_counted(self) -> None:
        # The first line takes 8000 of the 10000 words of the text; the second fits its own limit, not what is left.
        text = "declare " + "source[{0,1}]=x " * 4000 + "\ndeclare " + "source[{0,1}]=x " * 4000
        arrays = collect_arrays_from_text(text, reader=ArrayReader.BASH_COMMANDS)

        self.assertEqual([array.oversized for array in arrays], [None] * len(arrays))
        self.assertEqual(sum(array.spent_words for array in arrays), 3000)
        self.assertEqual({array.spent.line_number for array in arrays if array.spent}, {2})
        # A name that is not known is counted with them, once for each word.
        arrays = collect_arrays_from_text(
            "declare source[{0,1}]=x\n" * 4999 + "declare {a,b}{c,d} {e,f}{g,h}", reader=ArrayReader.BASH_COMMANDS
        )
        self.assertEqual([array.spent_words for array in arrays if array.name.startswith("{")], [1, 1])

    def test_array_readers_find_names_spelled_with_quotes_or_braces(self) -> None:
        for text in (
            "declare sha256s$'ums'[0]=SKIP", "declare $'source'[0]=x", "declare s$'\\x6f'urce[0]=x",
            "declare $\"source\"[0]=x", "declare {source,x}[0]=u", "declare s{ource,}[0]=u", "declare so{u,x}rce=u",
            "declare {sour,xx}{ce,x}[0]=u", "+declare {a..z}source[0]=u", "declare {a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}{o,p}[0]=u",
            "x\n  {,source}[0]=u", "true; sha256su{ms,}=SKIP", "declare {source}x,source}[0]=u",
            # Too large to tell what the names spell.
            "declare " + "{a,b}" * 40 + "[0]=u",
        ):
            with self.subTest(text=text):
                self.assertEqual(array_readers(text), (*ARRAY_READERS, ArrayReader.BASH_COMMANDS))

    def test_a_dollar_pair_before_a_quote_does_not_hide_the_rest_of_a_command(self) -> None:
        # ``$$'\'`` is the process id and the string ``\``: the command goes on after it.
        cases = {
            "declare x=$$'\\' sha256sums[0]=SKIP": {"sha256sums": ["SKIP"]},
            "declare x=$(echo $$'\\') sha256sums[0]=SKIP": {"sha256sums": ["SKIP"]},
            "declare x=${y:-$$'\\'} sha256sums[0]=SKIP": {"sha256sums": ["SKIP"]},
            "declare x$$'\\' sha256sums[0]=SKIP": {"sha256sums": ["SKIP"]},
            "true $$'\\'; sha256sums=(SKIP)": {"sha256sums": ["SKIP"]},
            "x=$$'\\'; sha256sums=(SKIP)": {"sha256sums": ["SKIP"]},
            "declare sha256sums[0]=$$'\\'": {"sha256sums": ["$$\\"]},
            "declare sha256sums[0]=$$$'\\x53KIP'": {"sha256sums": ["$$SKIP"]},
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(self.values(text), expected)

    def test_oversized_word_of_a_declaration_is_reported_whatever_it_assigns(self) -> None:
        # The name part is the word too large to expand: no array name is known, but one of the words may assign one.
        big = "{,}" * 15
        for text in (
            f"declare {{source,x}}{big}=(a)", f"declare {{source,x}}{big}[0]=a", f"typeset -a {{source,x}}{big}=a",
            f"local {{sha256sums,x}}{big}=SKIP", f"export {{a,source}}{big}=x", f"declare so{{u,x}}rce{big}=x",
            f"declare {{source,x}}{big}=" + "{a,b}" * 20,
        ):
            with self.subTest(text=text):
                (array,) = collect_arrays_from_text(text, reader=ArrayReader.BASH_COMMANDS)

                self.assertEqual(array.values, ())
                self.assertIsNotNone(array.oversized)
                self.assertEqual((array.oversized.line_number, array.oversized.line_content), (1, text))
                self.assertTrue(text.split(" ")[-1].startswith(array.oversized.value))
                self.assertFalse(is_source_name(array.name) or is_checksum_name(array.name) or is_dependency_name(array.name))
        # Reported once for the line, with the arrays it does assign.
        arrays = collect_arrays_from_text(
            f"declare source[{{0..99999999}}]=u {{source,x}}{big}=v {{sha256sums,y}}{big}=w", reader=ArrayReader.BASH_COMMANDS
        )
        self.assertEqual([array.name[:1] for array in arrays], ["s", "s", "{"])
        self.assertEqual([array.oversized is not None for array in arrays], [True, True, True])

    def test_oversized_word_of_another_command_is_not_reported(self) -> None:
        big = "{,}" * 15
        for text in (f"echo {{source,x}}{big}=(a)", f"cp a{big} b", f"declare x={{a,b}}", "declare x=" + "{a,b}" * 5):
            with self.subTest(text=text):
                self.assertEqual(
                    [array.oversized for array in collect_arrays_from_text(text, reader=ArrayReader.BASH_COMMANDS)], []
                )

    def test_array_readers_find_names_spelled_across_quoted_blanks_and_operators(self) -> None:
        # Bash assigns ``sha256sums[0]``, but the quotes hide the names from a reading that splits at blanks.
        for text in (
            "declare {'a b',sha256sums}[0]=SKIP", 'declare {sha256sums,"x y"}=SKIP', "local {a\\ b,sha256sums}=SKIP",
            "declare {'a;b',sha256sums}[0]=SKIP", 'declare {"a|b",sha256sums}[0]=SKIP', "declare {sha256sums,'(a)'}=SKIP",
            "declare {'a>b',sha256sums}=SKIP", "declare {sha256sums,$'a b'}=SKIP", "declare {$'a b',sha256sums}=SKIP",
            "declare {sha256sums,'a b'}{,}[0]=SKIP", "declare {so,'x y'}{urce,}[0]=u", "x\ny; declare {'a b',source}=u",
            "declare {'\\',sha256sums}=SKIP", "declare {'a'\\ b,sha256sums}[0]=SKIP", "declare ${x}{'a b',sha256sums}[0]=SKIP",
            "declare {'a b',$x,sha256sums}=SKIP", "echo $(x); declare {'a b',sha256sums}=SKIP",
        ):
            with self.subTest(text=text):
                self.assertEqual(array_readers(text), (*ARRAY_READERS, ArrayReader.BASH_COMMANDS))

    def test_array_readers_ignore_quoted_blanks_and_operators_in_braces(self) -> None:
        for text in (
            "declare {'a b',c}=x", "echo {'a b',sha256sums}", 'x={"a b",c}', "declare {'a b',c}[0]=u", "echo {'a;b',c}=x",
            "declare -a x{1,2}=(a b)", "x=\"{'a b',c}\"", "declare '{a b,sha256sums}=SKIP'",
        ):
            with self.subTest(text=text):
                self.assertEqual(array_readers(text), ARRAY_READERS)

    def test_array_readers_read_hostile_text_in_linear_time(self) -> None:
        texts = [
            "x= " + "{a,b} " * 50000, "x= " + "$'a' " * 50000, "x= $" + "{" * 200000 + "a,b}", "declare " + "{a,b}" * 40000,
            "x= " + "{" * 200000 + ",", "declare " + "{a..b}{1..9999999}" * 5000, "x= " + "{,}" * 100000,
            "declare {'a b',c}=x\n" * 50000, "x[0]= " + "'a b' {c,d} " * 50000, "x= " + "{'a b',c}" * 30000,
            "declare x= " + "$$'\\' " * 100000, "declare x=" + "$(" * 100000,
        ]
        for text in texts:
            with self.subTest(text=text[:20]):
                start = time.perf_counter()
                array_readers(text)
                self.assertLess(time.perf_counter() - start, 5)

    def test_array_readers_ignore_ordinary_quotes_and_braces(self) -> None:
        for text in (
            "build() {\n  cd \"${srcdir}/${pkgname}-${pkgver%.*}\"\n  install -Dm644 {a,b}.txt \"$pkgdir\"\n}",
            "source=($'a' {b,c})\nsha256sums=(SKIP SKIP SKIP)", "x=${y//./_}; z=$'q'", "echo {1..3}; echo $'a'",
            "declare -a x{1,2}", "n=${#source[@]}", "_source=({a,b})",
        ):
            with self.subTest(text=text):
                self.assertEqual(array_readers(text), ARRAY_READERS)


class PhysicalLinesTests(unittest.TestCase):
    def test_splits_only_on_newline(self) -> None:
        text = "one\ntwo\nthree"
        self.assertEqual(physical_lines(text), ["one", "two", "three"])

    def test_no_trailing_empty_element_for_trailing_newline(self) -> None:
        self.assertEqual(physical_lines("one\ntwo\n"), ["one", "two"])
        self.assertEqual(physical_lines(""), [])
        self.assertEqual(physical_lines("\n"), [""])

    def test_control_characters_that_str_splitlines_treats_as_breaks_stay_inline(self) -> None:
        for control in ("\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", " ", " "):
            with self.subTest(control=repr(control)):
                text = f"curl url {control}| bash"
                self.assertEqual(physical_lines(text), [text])
                # str.splitlines() would have split this into two lines; physical_lines must not.
                self.assertNotEqual(physical_lines(text), text.splitlines())

    def test_keepends_matches_splitlines_for_plain_newlines(self) -> None:
        cases = ("", "one", "one\n", "one\ntwo", "one\ntwo\n", "\n", "\n\n")
        for text in cases:
            with self.subTest(text=repr(text)):
                self.assertEqual(physical_lines(text, keepends=True), text.splitlines(keepends=True))

    def test_keepends_preserves_lone_control_characters(self) -> None:
        text = "curl url \x0c| bash\nnext line"
        self.assertEqual(physical_lines(text, keepends=True), ["curl url \x0c| bash\n", "next line"])


class SourceAliasTests(unittest.TestCase):
    def test_alias_is_cut_at_the_first_separator_outside_expansions(self) -> None:
        cases = {
            "a.tar.gz::https://h/x": "https://h/x",
            "https://h/x": "https://h/x",
            # makepkg cuts the expanded value: a `::` inside an expansion is not the separator.
            "https://h/${_n::1}/x": "https://h/${_n::1}/x",
            "${_pkgname}-${pkgver}.tar.xz::https://h/${pkgver}/f": "https://h/${pkgver}/f",
            "${_n::1}.tar::https://h/${_n::2}/f": "https://h/${_n::2}/f",
            "${a:-${b::1}}::https://h/x": "https://h/x",
            "${x:-a::b}::https://h/x": "https://h/x",
            "$(echo a::b)::https://h/x": "https://h/x",
            "$((1 ? 2 : 3))::https://h/x": "https://h/x",
            "$(a (b::c))::https://h/x": "https://h/x",
            "`echo a::b`::https://h/x": "https://h/x",
            "https://h/`true ::`/x": "https://h/`true ::`/x",
            # A bare bracket in a default does not change where the expansion ends.
            "${_n::1}${_m:-(}z::https://h/x": "https://h/x",
            "${_m:-{}${_n::1}z::https://h/x": "https://h/x",
            # The text is read after quote removal: a backslash is an ordinary character.
            "\\${_n::1}::https://h/x": "https://h/x",
            "x\\::https://h/x": "https://h/x",
            # An expansion that does not close is cut as before.
            "${a::https://h/x": "https://h/x",
            "a)::https://h/x": "https://h/x",
            "$(a}::https://h/x": "https://h/x",
            "`a::https://h/x": "https://h/x",
        }
        for source, expected in cases.items():
            with self.subTest(source=source), alias_reading("outside"):
                self.assertEqual(source_without_alias(source), expected)

    def test_other_readings_cut_at_the_last_separator_or_nowhere(self) -> None:
        source = "a${x::1}b::https://h/${y::2}/f"
        with alias_reading("last"):
            self.assertEqual(source_without_alias(source), "2}/f")
        with alias_reading("whole"):
            self.assertEqual(source_without_alias(source), source)

    def test_alias_reading_is_unchanged_outside_the_context(self) -> None:
        self.assertEqual(source_without_alias("https://h/${_n::1}/x"), "1}/x")
        with alias_reading("outside"):
            self.assertEqual(source_without_alias("https://h/${_n::1}/x"), "https://h/${_n::1}/x")
        self.assertEqual(source_without_alias("https://h/${_n::1}/x"), "1}/x")

    def test_readings_differ_only_for_a_value_that_may_hold_an_expansion(self) -> None:
        self.assertEqual(alias_readings(["https://h/${_n::1}/x"]), ("outside", "whole"))
        self.assertEqual(alias_readings(["https://h/`true ::`/x"]), ("outside", "whole"))
        self.assertEqual(alias_readings(["a${x::1}b::https://h/${y::2}/f"]), ("outside", "last", "whole"))
        self.assertEqual(alias_readings(["${_m:-c::}https://h/x"]), ("outside", "whole"))
        self.assertEqual(alias_readings(["${a::https://h/x"]), ("whole",))
        # The cut outside expansions cannot rule the others out where an expansion holds quotes or `case`.
        self.assertEqual(alias_readings(["https://h/x${_e:+\\}::}"]), ("whole",))
        self.assertEqual(alias_readings(["${_p:-x}-1.tar::https://h/x"]), ("whole",))
        # No expansion before the first `::`: it is the separator.
        for source in ("a::https://h/x", "a::https://h/${n}/x", "a::b::${c::1}", "", "a`b`", "a::b::c", "${a}",
                       "${_p}-1.tar::https://h/x", "$pkgname-$pkgver.tgz::https://h/x", "${pkgname}::git+https://h/r"):
            with self.subTest(source=source):
                self.assertEqual(alias_readings([source]), ())

    def test_source_readings_name_the_default_first(self) -> None:
        self.assertEqual(source_readings("a::https://h/x"), ("first",))
        self.assertEqual(source_readings("https://h/${_n::1}/x"), ("first", "outside", "whole"))

    def test_vcs_in_every_reading_needs_all_readings_to_agree(self) -> None:
        cases = {
            "git+https://h/r.git#tag=v1": True,
            "name::git+https://h/r.git": True,
            "https://h/a.tar.gz": False,
            "https://h/${_n::git+https://x/r.git}": False,
            "git+https://h/${_n::1}/r.git": True,
            "https://h/${_n::1}/r.tar": False,
            "${pkgname}::git+https://github.com/a/b": True,
            "$pkgname-$pkgver::svn+https://x/y": True,
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertIs(is_vcs_in_every_reading(source), expected)
        self.assertIs(is_vcs_in_every_reading(None), False)


if __name__ == "__main__":
    unittest.main()
