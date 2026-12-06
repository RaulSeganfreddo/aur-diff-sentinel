from __future__ import annotations

from collections.abc import Callable, Iterable

from aur_diff_sentinel.diff_findings import diff_finding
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

UNRESOLVED_SUBSCRIPT_MESSAGE = "Array subscript could not be read"
UNRESOLVED_SUBSCRIPT_HINT = (
    "Bash computes this subscript when the PKGBUILD runs, so the array was read in file order "
    "and may not hold the values makepkg uses."
)


OVERSIZED_EXPANSION_MESSAGE = "Array brace expansion is too large to read in full"
OVERSIZED_EXPANSION_HINT = (
    "Bash expands this word into more entries than are read here, so the array was read with the word "
    "as written (or a numeric sequence as its first and last value); review the array manually."
)
SPENT_EXPANSION_HINT = (
    "The brace expansions of this file together exceed what is read here, so this word and the others "
    "counted in the message were read as written; review the arrays manually."
)


def _spent_expansions(arrays: Iterable[ParsedArray]) -> tuple[ArrayValue, str, str] | None:
    """Return the first word read literally because the budget of the whole text was spent, with its message and hint.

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
    message = OVERSIZED_EXPANSION_MESSAGE
    if count > 1:
        message += f"; {count - 1} more {'word' if count == 2 else 'words'} in this file were also read as written"
    return first, message, SPENT_EXPANSION_HINT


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
                reader_findings.append(
                    Finding(
                        rule_id="array-subscript-unresolved",
                        severity=Severity.MEDIUM,
                        message=UNRESOLVED_SUBSCRIPT_MESSAGE,
                        line_number=element.value.line_number,
                        line_content=element.value.line_content,
                        hint=UNRESOLVED_SUBSCRIPT_HINT,
                        filename=filename,
                    )
                )
            if array.oversized is not None:
                reader_findings.append(
                    Finding(
                        rule_id="array-expansion-too-large",
                        severity=Severity.MEDIUM,
                        message=OVERSIZED_EXPANSION_MESSAGE,
                        line_number=array.oversized.line_number,
                        line_content=array.oversized.line_content,
                        hint=OVERSIZED_EXPANSION_HINT,
                        filename=filename,
                    )
                )
        if (spent := _spent_expansions(arrays)) is not None:
            first, message, hint = spent
            reader_findings.append(
                Finding(
                    rule_id="array-expansion-too-large",
                    severity=Severity.MEDIUM,
                    message=message,
                    line_number=first.line_number,
                    line_content=first.line_content,
                    hint=hint,
                    filename=filename,
                )
            )
        # The Bash reading's findings are kept as they are, order included.
        findings = reader_findings if findings is None else merge_array_findings(findings, reader_findings)
    return findings or []


def find_unresolved_subscripts(arrays: DiffArrays) -> list[Finding]:
    """Report changed arrays of the candidate with a subscript that is not a decimal literal."""
    findings: list[Finding] = []
    for array in arrays.added:
        element = unresolved_subscript(array)
        if element is not None:
            findings.append(
                diff_finding(
                    rule_id="array-subscript-unresolved",
                    severity=Severity.MEDIUM,
                    message=UNRESOLVED_SUBSCRIPT_MESSAGE,
                    hint=UNRESOLVED_SUBSCRIPT_HINT,
                    location=element.value,
                    old_value=None,
                    new_value=element.value.value,
                )
            )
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
        diff_finding(
            rule_id="array-expansion-too-large",
            severity=Severity.MEDIUM,
            message=OVERSIZED_EXPANSION_MESSAGE,
            hint=OVERSIZED_EXPANSION_HINT,
            location=array.oversized,
            old_value=None,
            new_value=array.oversized.value,
        )
        for array in reported
        if array.oversized is not None
    ]
    if (spent := _spent_expansions(reported)) is not None:
        first, message, hint = spent
        findings.append(
            diff_finding(
                rule_id="array-expansion-too-large",
                severity=Severity.MEDIUM,
                message=message,
                hint=hint,
                location=first,
                old_value=None,
                new_value=first.value,
            )
        )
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
            severity = Severity.MEDIUM if is_vcs_in_every_reading(source) else Severity.HIGH
            findings.append(
                Finding(
                    rule_id="checksum-skip",
                    severity=severity,
                    message="Checksum verification skipped",
                    line_number=checksum.line_number,
                    line_content=checksum.line_content,
                    hint=checksum_skip_hint(severity),
                    filename=filename,
                )
            )
    return findings


def checksum_skip_hint(severity: Severity, *, added: bool = False) -> str:
    if severity == Severity.MEDIUM:
        return "SKIP is common for VCS sources, but the source should still be reviewed."
    if added:
        return "A newly skipped checksum weakens source verification."
    return "SKIP skips source verification and should be reviewed carefully."
