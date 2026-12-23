from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from aur_diff_sentinel.models import Finding, Severity, merge_array_findings
from aur_diff_sentinel.pkgbuild_diff_parser import DiffArrays
from aur_diff_sentinel.pkgbuild_syntax import (
    ArrayReader,
    ArrayValue,
    ParsedArray,
    array_readers,
    collect_arrays_from_text,
    is_checksum_name,
    is_source_name,
    is_vcs_in_every_reading,
    merge_array_assignments,
    unresolved_subscript,
)
from aur_diff_sentinel.rule_catalog import CATALOG, diff_finding, rule_finding

SPENT_EXPANSION_HINT = (
    "The brace expansions of this file together exceed what is read here, so this word and the others "
    "counted in the message were read as written; review the arrays manually."
)


def _spent_expansions(arrays: Iterable[ParsedArray]) -> tuple[ArrayValue, dict[str, str]] | None:
    """Return the first word read literally because the budget of the whole text was spent, with its texts.

    These words are reported once for all together: a file made of them would otherwise bury the report.
    """
    first: ArrayValue | None = None
    count = 0
    for array in arrays:
        if array.spent is not None:
            first = array.spent if first is None else first
            count += array.spent_words
    if first is None:
        return None
    message = CATALOG["array-expansion-too-large"].message
    if count > 1:
        message += f"; {count - 1} more {'word' if count == 2 else 'words'} in this file were also read as written"
    return first, {"message": message, "hint": SPENT_EXPANSION_HINT}


def _file_finding(rule_id: str, value: ArrayValue, filename: str | None, **details: Any) -> Finding:
    return rule_finding(
        rule_id, line_number=value.line_number, line_content=value.line_content, filename=filename, **details,
    )


def analyze_array_subscripts(text: str, *, filename: str | None = None) -> list[Finding]:
    """Report arrays with a subscript that is not a decimal literal or a brace expansion too large to read.

    Each is reported once per assignment (``array-subscript-unresolved``,
    ``array-expansion-too-large``), but for the words read as written because
    the expansions of the whole file exceeded the limit: they are reported once
    for each reading, on the first of them, with their count.

    Arrays are read as Bash does, and also with ``BASH_COMMANDS`` when ``array_readers`` asks for it.
    """
    findings: list[Finding] | None = None
    for reader in array_readers(text):
        if reader is ArrayReader.LEGACY:
            continue
        reader_findings = []
        arrays = collect_arrays_from_text(text, filename=filename, reader=reader)
        for array in arrays:
            element = unresolved_subscript(array)
            if element is not None:
                reader_findings.append(_file_finding("array-subscript-unresolved", element.value, filename))
            if array.oversized is not None:
                reader_findings.append(_file_finding("array-expansion-too-large", array.oversized, filename))
        if (spent := _spent_expansions(arrays)) is not None:
            first, texts = spent
            reader_findings.append(_file_finding("array-expansion-too-large", first, filename, **texts))
        # The Bash reading's findings are kept as they are, order included.
        findings = reader_findings if findings is None else merge_array_findings(findings, reader_findings)
    return findings or []


def find_unresolved_subscripts(arrays: DiffArrays) -> list[Finding]:
    """Report changed arrays of the candidate with a subscript that is not a decimal literal."""
    findings: list[Finding] = []
    for array in arrays.added:
        element = unresolved_subscript(array)
        if element is not None:
            findings.append(diff_finding("array-subscript-unresolved", element.value, new_value=element.value.value))
    return findings


def find_oversized_expansions(arrays: DiffArrays) -> list[Finding]:
    """Report arrays of the candidate with a brace expansion too large to read in full.

    These are the changed arrays and, when a source or checksum array changed,
    the others too: a word read approximately in an unchanged array may hide
    what the change adds to the sources. Words read as written because the
    expansions of the whole file exceeded the limit are reported once, on the first.
    """
    reported = list(arrays.added)
    if any(is_source_name(array.name) or is_checksum_name(array.name) for array in (*arrays.removed, *arrays.added)):
        changed = {id(array) for array in arrays.added}
        reported.extend(array for array in arrays.new_state if id(array) not in changed)
    findings = [
        diff_finding("array-expansion-too-large", array.oversized, new_value=array.oversized.value)
        for array in reported
        if array.oversized is not None
    ]
    if (spent := _spent_expansions(reported)) is not None:
        first, texts = spent
        findings.append(diff_finding("array-expansion-too-large", first, new_value=first.value, **texts))
    return findings


def analyze_pkgbuild_checksums(text: str, *, filename: str | None = None) -> list[Finding]:
    """Report skipped checksums, reading array extents with every array reader.

    A PKGBUILD can desynchronise any single reading of where arrays end, so the
    findings of all readers are united, without duplicates.
    """
    findings: list[Finding] | None = None
    for reader in array_readers(text):
        arrays = collect_arrays_from_text(text, filename=filename, reader=reader)
        reader_findings = _checksum_skips(arrays, filename, str.lower)
        if any(array.suffix != array.suffix.lower() for array in arrays):
            # makepkg reads the suffix as spelled: a decoy in another case must
            # not stand in for the array it reads.
            reader_findings = merge_array_findings(reader_findings, _checksum_skips(arrays, filename, str))
        # The first reader's findings are kept as they are, order included.
        findings = reader_findings if findings is None else merge_array_findings(findings, reader_findings)
    return findings or []


def _checksum_skips(
    all_arrays: list[ParsedArray], filename: str | None, suffix_key: Callable[[str], str],
) -> list[Finding]:
    arrays = merge_array_assignments(
        all_arrays,
        key=lambda array: (array.filename, array.name.removesuffix(array.suffix) + suffix_key(array.suffix)),
    ).values()
    sources = {
        (array.filename, suffix_key(array.suffix)): array
        for array in arrays
        if is_source_name(array.name)
    }

    findings: list[Finding] = []
    for array in arrays:
        if not is_checksum_name(array.name):
            continue
        source_array = sources.get((array.filename, suffix_key(array.suffix)))
        for checksum in (value for value in array.values if value.value == "SKIP"):
            source = None
            if source_array is not None and checksum.index < len(source_array.values):
                source = source_array.values[checksum.index].value
            findings.append(_file_finding("checksum-skip", checksum, filename, **vcs_skip_details(source)))
    return findings


def vcs_skip_details(source: str | None) -> dict[str, Any]:
    """What replaces the catalog's severity and hint when the skipped checksum is that of a VCS source."""
    if not is_vcs_in_every_reading(source):
        return {}
    return {
        "severity": Severity.MEDIUM,
        "hint": "SKIP is common for VCS sources, but the source should still be reviewed.",
    }
