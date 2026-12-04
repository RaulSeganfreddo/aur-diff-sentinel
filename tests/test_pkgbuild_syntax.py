from __future__ import annotations

import time
import unittest

from aur_diff_sentinel.pkgbuild_syntax import (
    ArrayCollector,
    ArrayReader,
    collect_arrays_from_text,
    merge_array_assignments,
    physical_lines,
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


class PartialArrayTests(unittest.TestCase):
    """An array still open where a diff hunk ends is read up to its last complete word."""

    @staticmethod
    def flushed(reader: ArrayReader, *lines: str):
        collector = ArrayCollector(reader=reader)
        for number, line in enumerate(lines, start=1):
            assert collector.feed(line, line_number=number, filename="PKGBUILD", changed=True) is None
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

    def test_flush_without_an_open_array_returns_nothing(self) -> None:
        collector = ArrayCollector(reader=ArrayReader.BASH)
        self.assertIsNotNone(collector.feed("source=(a)", line_number=1, filename="PKGBUILD", changed=True))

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
