from __future__ import annotations

from collections.abc import Callable

from aur_diff_sentinel.diff_findings import diff_finding
from aur_diff_sentinel.models import Finding, Severity, merge_array_findings
from aur_diff_sentinel.pkgbuild_diff_parser import DiffArrays
from aur_diff_sentinel.pkgbuild_syntax import (
    ArrayReader,
    ParsedArray,
    array_readers,
    collect_arrays_from_text,
    is_checksum_name,
    is_source_name,
    is_vcs_source,
    merge_array_assignments,
    unresolved_subscript,
)

UNRESOLVED_SUBSCRIPT_MESSAGE = "Array subscript could not be read"
UNRESOLVED_SUBSCRIPT_HINT = (
    "Bash computes this subscript when the PKGBUILD runs, so the array was read in file order "
    "and may not hold the values makepkg uses."
)


def analyze_array_subscripts(text: str, *, filename: str | None = None) -> list[Finding]:
    """Report arrays with a subscript that is not a decimal literal, once per assignment.

    Arrays are read as Bash does, and also with ``BASH_COMMANDS`` when ``array_readers`` asks for it.
    """
    findings: list[Finding] | None = None
    for reader in array_readers(text):
        if reader is ArrayReader.LEGACY:
            continue
        reader_findings = []
        for array in collect_arrays_from_text(text, filename=filename, reader=reader):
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
            severity = Severity.MEDIUM if is_vcs_source(source) else Severity.HIGH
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
