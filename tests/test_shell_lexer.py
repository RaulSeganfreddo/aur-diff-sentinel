from __future__ import annotations

import unittest

from aur_diff_sentinel.shell_lexer import (
    QuoteReader,
    command_substitution_spans,
    command_substitutions,
    shell_parts,
    strip_unquoted_comment,
)


class QuoteReaderTests(unittest.TestCase):
    def test_escaped_characters_and_quote_marks_are_not_returned(self) -> None:
        for content, expected in (
            ("a\\;b", [("a", None), ("b", None)]),
            ("'a\\'b", [("a", "'"), ("\\", "'"), ("b", None)]),
            ("$'a\\'b'c", [("$", None), ("a", "$'"), ("b", "$'"), ("c", None)]),
            ("\"a\\\"'\"b", [("a", '"'), ("'", '"'), ("b", None)]),
            ("a\\", [("a", None)]),
            ("", []),
        ):
            with self.subTest(content=content):
                reader = QuoteReader(content)
                self.assertEqual([(char, reader.quote) for _index, char in reader], expected)

    def test_reading_goes_on_from_an_index_set_by_the_caller(self) -> None:
        reader = QuoteReader('"a$(")b"c')
        seen = []
        for index, char in reader:
            seen.append((index, char, reader.quote))
            if char == "$":
                reader.index = 6
        self.assertEqual(seen, [(1, "a", '"'), (2, "$", '"'), (6, "b", '"'), (8, "c", None)])


class LineReaderTests(unittest.TestCase):
    def test_parts_are_split_at_unquoted_operators(self) -> None:
        for content, expected in (
            ("a; b & c && d || e | f |& g", [("a", ";"), ("b", "&"), ("c", "&&"), ("d", "||"), ("e", "|"), ("f", "|&"), ("g", None)]),
            ("a ';' b \"&&\" c \\| d", [("a ';' b \"&&\" c \\| d", None)]),
            (";; a ;", [("a", ";")]),
            ("function \"a b\" { c; }; for 'd e'", [("function \"a b\" { c", ";"), ("}", ";"), ("for 'd e'", None)]),
            ("a ||&>f b", [("a", "||"), ("&>f b", None)]),
            ("", []),
        ):
            with self.subTest(content=content):
                self.assertEqual([part[:2] for part in shell_parts(content)], expected)

    def test_a_comment_starts_only_at_an_unquoted_word_start(self) -> None:
        for content, expected in (
            ("# a", ""), ("a;# b", "a;"), ("a # b", "a"), ("a# b", "a# b"), ("a \\# b", "a \\# b"),
            ("a\\ # b", "a\\ # b"), ("a ''# b", "a ''# b"), ("a ' # ' b", "a ' # ' b"),
        ):
            with self.subTest(content=content):
                self.assertEqual(strip_unquoted_comment(content), expected)

    def test_a_substitution_is_read_once_with_what_it_holds(self) -> None:
        for content, expected in (
            ("$(a $(b)) `c`", ["a $(b)", "c"]),
            ("$(($(a) + 1)) $(b)", ["b"]),
            ("\"$(a \")\")\" <(b) '$(c)'", ['a ")"', "b"]),
            ('"<(a" $(b)', ["b"]),
            ("$(a; b", ["a; b"]),
        ):
            with self.subTest(content=content):
                self.assertEqual(command_substitutions(content), expected)
        self.assertEqual(command_substitution_spans("x $(a) $(b"), [(2, 6, "a"), (7, 10, "b")])
