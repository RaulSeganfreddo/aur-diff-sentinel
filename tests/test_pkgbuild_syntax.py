from __future__ import annotations

import unittest

from aur_diff_sentinel.pkgbuild_syntax import collect_arrays_from_text, merge_array_assignments, physical_lines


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
