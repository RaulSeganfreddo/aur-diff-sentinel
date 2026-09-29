from __future__ import annotations

import unittest

from aur_diff_sentinel.pkgbuild_syntax import physical_lines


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
