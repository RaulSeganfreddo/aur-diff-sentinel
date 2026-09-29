from __future__ import annotations

import unittest
from pathlib import Path

from aur_diff_sentinel.metadata_diff import analyze_metadata_tree_changes
from aur_diff_sentinel.models import Severity
from tests.helpers import TempRootTestCase


class MetadataTreeChangeTests(TempRootTestCase):
    def dirs(self, name: str) -> tuple[Path, Path]:
        old_dir, new_dir = self.root / name / "old", self.root / name / "new"
        old_dir.mkdir(parents=True)
        new_dir.mkdir(parents=True)
        return old_dir, new_dir

    def test_elf_file_with_unsafe_name_is_not_flagged_here(self) -> None:
        # A name with control/format characters is a blocking analysis error
        # raised elsewhere; this finding must never carry the raw name, which
        # could forge report lines.
        old_dir, new_dir = self.dirs("unsafe-elf-name")
        (new_dir / "payload\n  No findings.").write_bytes(b"\x7fELF\xff\x00")
        self.assertEqual(analyze_metadata_tree_changes(old_dir, new_dir), [])

    def test_added_elf_file_is_flagged(self) -> None:
        old_dir, new_dir = self.dirs("added-elf")
        (new_dir / "payload").write_bytes(b"\x7fELF\xff\x00")

        findings = analyze_metadata_tree_changes(old_dir, new_dir)

        self.assertEqual([finding.rule_id for finding in findings], ["aur-metadata-elf-added"])
        self.assertEqual(findings[0].severity, Severity.HIGH)
        self.assertEqual(findings[0].filename, "payload")

    def test_added_non_elf_binary_file_is_not_flagged_here(self) -> None:
        # A changed/added file that cannot be read as UTF-8 is an analysis
        # error raised by unified_diff_dirs, never a soft finding here.
        old_dir, new_dir = self.dirs("added-png")
        (new_dir / "icon.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\xff\xfe\x00")

        self.assertEqual(analyze_metadata_tree_changes(old_dir, new_dir), [])

    def test_changed_elf_file_is_not_flagged_here(self) -> None:
        old_dir, new_dir = self.dirs("changed-elf")
        (old_dir / "payload").write_bytes(b"\x7fELF\xff\x00")
        (new_dir / "payload").write_bytes(b"\x7fELF\xff\x01")

        self.assertEqual(analyze_metadata_tree_changes(old_dir, new_dir), [])

    def test_identical_binary_file_is_skipped_silently(self) -> None:
        old_dir, new_dir = self.dirs("identical-binary")
        payload = b"\xff\xfe identical payload"
        (old_dir / "icon.png").write_bytes(payload)
        (new_dir / "icon.png").write_bytes(payload)

        self.assertEqual(analyze_metadata_tree_changes(old_dir, new_dir), [])

    def test_changed_unrecognized_binary_file_is_not_flagged_here(self) -> None:
        # A changed file that cannot be read as UTF-8 must never be downgraded
        # to a soft finding here; it stays a blocking analysis error, raised by
        # unified_diff_dirs.
        old_dir, new_dir = self.dirs("changed-unrecognized-binary")
        (old_dir / "helper.sh").write_bytes(b"\xff\xfe old")
        (new_dir / "helper.sh").write_bytes(b"\xff\xfe new")

        self.assertEqual(analyze_metadata_tree_changes(old_dir, new_dir), [])

    def test_added_unrecognized_binary_file_is_not_flagged_here(self) -> None:
        old_dir, new_dir = self.dirs("added-unrecognized-binary")
        (new_dir / "helper.sh").write_bytes(b"\xff\xfe new")

        self.assertEqual(analyze_metadata_tree_changes(old_dir, new_dir), [])

    def test_changed_text_file_is_not_flagged(self) -> None:
        old_dir, new_dir = self.dirs("changed-text")
        (old_dir / "notes.txt").write_text("old\n", encoding="utf-8")
        (new_dir / "notes.txt").write_text("new\n", encoding="utf-8")

        self.assertEqual(analyze_metadata_tree_changes(old_dir, new_dir), [])


if __name__ == "__main__":
    unittest.main()
