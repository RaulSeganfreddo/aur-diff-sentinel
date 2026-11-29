from __future__ import annotations

import unittest

from aur_diff_sentinel.pkgbuild_syntax import (
    ArrayReader,
    collect_arrays_from_text,
    merge_array_assignments,
    physical_lines,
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

    def test_legacy_reader_is_unchanged(self) -> None:
        # The legacy reading keeps HEAD's per-line values, losses included.
        self.assertEqual(self.values("source=(https://evil.example/x.tgz \\\n)", ArrayReader.LEGACY), [[]])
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


if __name__ == "__main__":
    unittest.main()
