from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from difflib import SequenceMatcher
from functools import lru_cache
from itertools import accumulate

from aur_diff_sentinel.pkgbuild_diff_parser import DiffArrays
from aur_diff_sentinel.pkgbuild_syntax import (
    ArrayReader,
    ParsedArray,
    collect_arrays_from_text,
    is_pkgbuild,
    merge_array_assignments,
    physical_lines,
)
from aur_diff_sentinel.unified_diff import DiffFile, iter_diff_lines


CONTEXT_LINES = 3
# (tag, old index, new index, text without line ending) for one line of a diff.
Entry = tuple[str, int | None, int | None, str]


def array_context_diff(
    diff_text: str,
    old_texts: Mapping[str, str],
    new_texts: Mapping[str, str],
    *,
    reader: ArrayReader = ArrayReader.LEGACY,
) -> tuple[str | None, list[str]]:
    """Rebuild the PKGBUILD part of ``diff_text`` with whole array assignments in context.

    The normal 3-line context hides the opener of a long multi-line array when a
    value in its middle changes, so array analysis would never see the
    assignment. Here each PKGBUILD hunk is widened, on both the old and the new
    side, to cover every complete array assignment that contains a changed line
    (and only those, not the whole file or arrays that merely share its context). Line numbers stay real old/new file line numbers.

    ``reader`` decides where each array assignment ends, so each reader needs its own view.

    ``old_texts`` and ``new_texts`` map diff file names to their full text. The
    result contains only PKGBUILD files and is meant for array analysis alone.
    ``None`` with an error is returned if a text needed for that is missing, so
    the caller keeps the plain diff and reports analysis as incomplete.
    """
    files = dict.fromkeys(line.file for line in iter_diff_lines(diff_text) if is_pkgbuild(line.filename))
    sections: list[str] = []
    errors: list[str] = []
    for file in files:
        old_text = _text_for(file.old_filename, old_texts, "baseline", errors)
        new_text = _text_for(file.new_filename, new_texts, "candidate", errors)
        if old_text is None or new_text is None:
            continue
        sections.extend(_file_section(file, old_text, new_text, reader))
    if errors:
        return None, errors
    return ("\n".join(sections) if sections else None), []


def effective_array_changes(
    diff_text: str,
    old_texts: Mapping[str, str],
    new_texts: Mapping[str, str],
    *,
    reader: ArrayReader = ArrayReader.LEGACY,
) -> tuple[DiffArrays, ...]:
    """Compare the effective value of every array of each changed PKGBUILD.

    An array's effective value is its last ``=`` assignment in the whole file
    plus the ``+=`` appends after it. Removing a later override changes it
    without touching the lines of the values that become effective, so no diff
    view would show them. Every array whose effective value changed is
    compared, whatever the diff touched: the diff views compare against dead
    assignments too, so editing a dead assignment or reordering assignments
    must not hide the change. One ``DiffArrays`` per file holds, as removed
    and added, the old and new effective value of each array whose values
    changed, and every effective value as state. Values keep their real line
    numbers. Function bodies are not told apart: an assignment counts in file
    order wherever it is.

    Files whose text is missing are left out: ``array_context_diff`` reports them.
    """
    files = dict.fromkeys(line.file for line in iter_diff_lines(diff_text) if is_pkgbuild(line.filename))
    changes: list[DiffArrays] = []
    for file in files:
        old_text = "" if file.old_filename is None else old_texts.get(file.old_filename)
        new_text = "" if file.new_filename is None else new_texts.get(file.new_filename)
        if old_text is None or new_text is None:
            continue
        old = _effective_arrays(old_text, file.filename, "-", reader)
        new = _effective_arrays(new_text, file.filename, "+", reader)
        changed = [
            name for name in dict.fromkeys([*old, *new])
            if _array_values(old.get(name)) != _array_values(new.get(name))
        ]
        if not changed:
            continue
        changes.append(
            DiffArrays(
                removed=tuple(old[name] for name in changed if name in old),
                added=tuple(new[name] for name in changed if name in new),
                old_state=_in_file_order(old),
                new_state=_in_file_order(new),
            )
        )
    return tuple(changes)


def _effective_arrays(
    text: str,
    filename: str | None,
    sign: str,
    reader: ArrayReader,
) -> dict[str, ParsedArray]:
    merged = merge_array_assignments(
        collect_arrays_from_text(text, filename=filename, reader=reader, sign=sign),
        key=lambda array: array.name,
    )
    # Each value is now complete: the rules must not append it to another array.
    return {name: replace(array, operator="=", changed=True) for name, array in merged.items()}


def _array_values(array: ParsedArray | None) -> tuple[str, ...] | None:
    return None if array is None else tuple(value.value for value in array.values)


def _in_file_order(arrays: dict[str, ParsedArray]) -> tuple[ParsedArray, ...]:
    # Rules that take the last array of a group (any checksum algorithm of a
    # suffix) then pick the one assigned last, as in the file.
    return tuple(sorted(arrays.values(), key=lambda array: array.line_number))


def _text_for(
    filename: str | None,
    texts: Mapping[str, str],
    source: str,
    errors: list[str],
) -> str | None:
    if filename is None:
        return ""
    text = texts.get(filename)
    if text is None:
        errors.append(
            f"{source} metadata {filename}: could not be re-read for array analysis"
        )
    return text


def _file_section(file: DiffFile, old_text: str, new_text: str, reader: ArrayReader) -> list[str]:
    entries = _aligned_entries(old_text, new_text)
    hunks = _render_hunks(
        entries,
        _shown_entries(entries, old_text, new_text, reader),
    )
    if not hunks:
        return []
    return [
        f"--- a/{file.old_filename}" if file.old_filename else "--- /dev/null",
        f"+++ b/{file.new_filename}" if file.new_filename else "+++ /dev/null",
        *hunks,
    ]


def forget_aligned_texts() -> None:
    """Drop the cached alignments once every reader has seen a package's files."""
    _aligned_entries.cache_clear()


# Every reader view of a file pair aligns the same lines: keep the last few
# alignments so difflib runs once per pair, not once per reader.
@lru_cache(maxsize=4)
def _aligned_entries(old_text: str, new_text: str) -> tuple[Entry, ...]:
    """List every line as (tag, old index, new index, text) in diff order."""
    # Same comparison as the cached diff (``unified_diff_dirs``), so changed lines agree.
    old_lines = physical_lines(old_text, keepends=True)
    new_lines = physical_lines(new_text, keepends=True)
    entries: list[Entry] = []
    for tag, old_start, old_end, new_start, new_end in SequenceMatcher(
        None, old_lines, new_lines
    ).get_opcodes():
        if tag == "equal":
            entries.extend(
                (" ", old_start + n, new_start + n, old_lines[old_start + n].rstrip("\n"))
                for n in range(old_end - old_start)
            )
        else:
            entries.extend(("-", n, None, old_lines[n].rstrip("\n")) for n in range(old_start, old_end))
            entries.extend(("+", None, n, new_lines[n].rstrip("\n")) for n in range(new_start, new_end))
    return tuple(entries)


def _shown_entries(
    entries: tuple[Entry, ...],
    old_text: str,
    new_text: str,
    reader: ArrayReader,
) -> list[bool]:
    count = len(entries)
    window = [0] * (count + 1)
    for position, (tag, *_rest) in enumerate(entries):
        if tag != " ":
            window[max(0, position - CONTEXT_LINES)] += 1
            window[min(count, position + CONTEXT_LINES + 1)] -= 1
    in_context = [total > 0 for total in accumulate(window[:count])]

    # Entry position of every old/new line, to turn an array's line range into a span.
    position_of_old: dict[int, int] = {}
    position_of_new: dict[int, int] = {}
    for position, (_tag, old_index, new_index, _text) in enumerate(entries):
        if old_index is not None:
            position_of_old[old_index + 1] = position
        if new_index is not None:
            position_of_new[new_index + 1] = position

    # Only a changed line widens an array: one that merely shares context with a
    # hunk stays as the plain diff shows it, so unrelated neighbours are not pulled in.
    changed_before = [0, *accumulate(tag != " " for tag, *_rest in entries)]
    extra = [0] * (count + 1)
    for text, position_of in ((old_text, position_of_old), (new_text, position_of_new)):
        for array in collect_arrays_from_text(text, reader=reader):
            start = position_of.get(array.line_number)
            end = position_of.get(array.end_line_number)
            if start is None or end is None or start > end:
                continue
            if changed_before[end + 1] > changed_before[start]:
                extra[start] += 1
                extra[end + 1] -= 1
    return [
        context or covered > 0
        for context, covered in zip(in_context, accumulate(extra[:count]))
    ]


def _render_hunks(
    entries: tuple[Entry, ...],
    shown: list[bool],
) -> list[str]:
    hunks: list[str] = []
    old_seen = new_seen = 0
    position = 0
    while position < len(entries):
        if not shown[position]:
            _tag, old_index, new_index, _text = entries[position]
            old_seen += old_index is not None
            new_seen += new_index is not None
            position += 1
            continue
        old_before, new_before = old_seen, new_seen
        body: list[str] = []
        while position < len(entries) and shown[position]:
            tag, old_index, new_index, text = entries[position]
            if old_index is not None:
                old_seen += 1
            if new_index is not None:
                new_seen += 1
            body.append(tag + text)
            position += 1
        old_count, new_count = old_seen - old_before, new_seen - new_before
        hunks.append(
            f"@@ -{old_before + 1 if old_count else old_before},{old_count} "
            f"+{new_before + 1 if new_count else new_before},{new_count} @@"
        )
        hunks.extend(body)
    return hunks
