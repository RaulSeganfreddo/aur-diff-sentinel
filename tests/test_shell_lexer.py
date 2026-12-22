from __future__ import annotations

import unittest

from aur_diff_sentinel.shell_lexer import (
    QuoteReader,
    command_substitution_spans,
    command_substitutions,
    missing_semicolons,
    quoted_payloads,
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

    def test_quoted_payloads(self) -> None:
        for content, expected in (
            ("sh -c 'a b' c", ["a b"]),
            ('sh -ec "a \\"b\\" \\x"', ['a "b" \\x']),
            ("sh -c 'a'\\''b' 'c'", ["a'b", "c"]),
            ("sh -c 'a\\' 'b c'", ["a\\", "b c"]),
            ("sh -c $'a\\'b'", ["a'b"]),
            ('sh -c "a $(b "c d") `e "f"`"', ['a $(b "c d") `e "f"`']),
            ("sh -c 'a", ["a"]),
            ('sh -c "$(a', ["$(a"]),
            ("sh -c '\\", ["\\"]),
            ("sh -c \"\\", ["\\"]),
            ("sh -c a; b 'c d'", []),
            ("sh -x 'a b'", []),
            ("sh 'a b' -c", []),
            ("", []),
        ):
            with self.subTest(content=content):
                words = ["".join(content[index] for index in indices) for indices in quoted_payloads(content)]
                self.assertEqual(words, expected)

    def test_missing_semicolons(self) -> None:
        # "@" marks each place where Bash needs no ``;`` though a command ends there.
        for marked in (
            "if (a) @then b; fi", "if a; then { b; } @else (c) @fi", "if [[ (x) ]] @then b; fi", "for x @do a; done",
            "for ((;;)) @{ a; }", "for((;;))@{ a; }", "if if a; then b; fi @then c; fi", "case x in x) a;; esac @fi",
            "case x in (a) if (b) @then c; fi;; esac", "if time -p (a) @then b; fi", "function f { (a) @}",
            "f() { (a) @}", "f() if (a) @then b; fi", "case x in [[) if (a) @then b; fi;; esac", "echo $$(a) then b",
            "if [[ a ]] @then b; fi", "if (a \"x)\" 'y)') @then b; fi",
            "f() { a; }", "((a)) && { b; }", "echo a } then b", "echo $(a) then b", "echo ${x:-)} then b", "echo '(a) then b'",
            'echo "$(echo "(a) then b")"', "a=(b) then c", "echo ]] then b", "echo @(a) then b", "if (a) >f then b; fi",
            "echo \\) then b", "echo in then b", "echo f() } then b", "for do in x; do a; done", "", ")", "(", "}",
        ):
            with self.subTest(marked=marked):
                places = missing_semicolons(marked.replace("@(", "\0").replace("@", "").replace("\0", "@("))
                expected: list[int] = []
                for index, char in enumerate(marked):
                    if char == "@" and marked[index + 1 : index + 2] != "(":
                        expected.append(index - len(expected))
                self.assertEqual(places, expected)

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
