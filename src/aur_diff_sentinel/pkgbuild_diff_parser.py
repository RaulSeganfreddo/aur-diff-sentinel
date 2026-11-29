from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from aur_diff_sentinel.pkgbuild_syntax import (
    ArrayCollector,
    ArrayReader,
    ArrayValue,
    ParsedArray,
    array_suffix,
    dependency_group,
    dependency_name,
    is_checksum_name,
    is_dependency_name,
    is_pkgbuild,
    is_source_name,
    merge_array_assignments,
)
from aur_diff_sentinel.unified_diff import iter_diff_lines


@dataclass(frozen=True)
class DiffArrays:
    removed: tuple[ParsedArray, ...]
    added: tuple[ParsedArray, ...]
    old_state: tuple[ParsedArray, ...]
    new_state: tuple[ParsedArray, ...]

    @property
    def removed_values(self) -> list[ArrayValue]:
        return [value for array in self.removed for value in array.values]

    @property
    def added_values(self) -> list[ArrayValue]:
        return [value for array in self.added for value in array.values]

    def by_filename(self) -> tuple[DiffArrays, ...]:
        filenames = dict.fromkeys(
            array.filename
            for arrays in (self.old_state, self.new_state, self.removed, self.added)
            for array in arrays
        )
        return tuple(
            DiffArrays(
                removed=tuple(array for array in self.removed if array.filename == filename),
                added=tuple(array for array in self.added if array.filename == filename),
                old_state=tuple(array for array in self.old_state if array.filename == filename),
                new_state=tuple(array for array in self.new_state if array.filename == filename),
            )
            for filename in filenames
        )


def collect_diff_arrays(text: str, *, reader: ArrayReader = ArrayReader.LEGACY) -> DiffArrays:
    changed: dict[str, list[ParsedArray]] = {"-": [], "+": []}
    states: dict[str, list[ParsedArray]] = {"-": [], "+": []}
    collectors = {"-": ArrayCollector(sign="-", reader=reader), "+": ArrayCollector(sign="+", reader=reader)}
    current_hunk: int | None = None

    for line in iter_diff_lines(text):
        if line.hunk_index != current_hunk:
            for collector in collectors.values():
                collector.reset()
            current_hunk = line.hunk_index
        if not is_pkgbuild(line.filename):
            for collector in collectors.values():
                collector.reset()
            continue

        if line.change_type == "removed":
            _feed(
                collectors["-"], line.content, line.line_number, line.filename, True,
                changed["-"], states["-"],
            )
        elif line.change_type == "added":
            _feed(
                collectors["+"], line.content, line.line_number, line.filename, True,
                changed["+"], states["+"],
            )
        else:
            old_line = line.old_line_number if line.old_line_number is not None else line.line_number
            new_line = line.new_line_number if line.new_line_number is not None else line.line_number
            _feed(collectors["-"], line.content, old_line, line.filename, False, changed["-"], states["-"])
            _feed(collectors["+"], line.content, new_line, line.filename, False, changed["+"], states["+"])

    return DiffArrays(
        removed=tuple(changed["-"]),
        added=tuple(changed["+"]),
        old_state=tuple(states["-"]),
        new_state=tuple(states["+"]),
    )


def _feed(
    collector: ArrayCollector,
    content: str,
    line_number: int,
    filename: str | None,
    changed: bool,
    changed_arrays: list[ParsedArray],
    state_arrays: list[ParsedArray],
) -> None:
    array = collector.feed(
        content,
        line_number=line_number,
        filename=filename,
        changed=changed,
    )
    if array is None:
        return
    state_arrays.append(array)
    if array.changed:
        changed_arrays.append(array)


def source_arrays_by_suffix(arrays: tuple[ParsedArray, ...]) -> dict[str, ParsedArray]:
    return _arrays_by_suffix(arrays, is_source_name)


def checksum_arrays_by_suffix(arrays: tuple[ParsedArray, ...]) -> dict[str, ParsedArray]:
    """Map each suffix to its last assigned checksum array, whatever the algorithm."""
    return _arrays_by_suffix(arrays, is_checksum_name)


def checksum_arrays_by_algorithm(
    arrays: tuple[ParsedArray, ...],
) -> dict[tuple[str, str | None], ParsedArray]:
    """Map each (suffix, algorithm) pair to its checksum array, appends merged."""
    return merge_array_assignments(
        (array for array in arrays if is_checksum_name(array.name)),
        key=lambda array: (array.suffix.lower(), array.checksum_algorithm),
    )


def _arrays_by_suffix(
    arrays: tuple[ParsedArray, ...],
    predicate: Callable[[str], bool],
) -> dict[str, ParsedArray]:
    return merge_array_assignments(
        (array for array in arrays if predicate(array.name)),
        key=lambda array: array.suffix.lower(),
    )


def dependency_values_by_name(arrays: tuple[ParsedArray, ...]) -> dict[str, list[ArrayValue]]:
    by_array = merge_array_assignments(
        (array for array in arrays if is_dependency_name(array.name)),
        key=lambda array: array.name.lower(),
    )
    dependencies: dict[str, list[ArrayValue]] = {}
    for array in by_array.values():
        dependencies.setdefault(dependency_group(array.name), []).extend(array.values)
    return dependencies


def dependency_groups_by_name(
    dependencies: dict[str, list[ArrayValue]],
) -> dict[str, str]:
    """Map each dependency name to the first group, in order, that lists it."""
    groups: dict[str, str] = {}
    for group, values in dependencies.items():
        for value in values:
            groups.setdefault(dependency_name(value.value), group)
    return groups


def paired_array_value(
    value: ArrayValue,
    arrays_by_suffix: dict[str, ParsedArray],
) -> str | None:
    array = arrays_by_suffix.get(array_suffix(value.name).lower())
    if array is None or value.index >= len(array.values):
        return None
    return array.values[value.index].value
