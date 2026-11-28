from __future__ import annotations

from collections.abc import Callable

from aur_diff_sentinel.dependency_diff import (
    dedupe_srcinfo_dependency_findings,
    find_dependency_changes,
    find_srcinfo_dependency_changes,
)
from aur_diff_sentinel.metadata_diff import find_added_metadata_files
from aur_diff_sentinel.models import Finding, Severity
from aur_diff_sentinel.pkgbuild_diff_parser import collect_diff_arrays
from aur_diff_sentinel.source_checksum_diff import (
    compare_source_urls,
    dedupe_srcinfo_source_findings,
    find_added_checksum_skips,
    find_checksum_algorithm_weakening,
    find_checksum_count_mismatches,
    find_removed_checksum_arrays,
    find_srcinfo_source_changes,
)


def analyze_source_diff(
    text: str,
    *,
    is_aur_package: Callable[[str], bool] | None = None,
    array_text: str | None = None,
) -> list[Finding]:
    """Analyze a source diff.

    ``array_text`` is an optional second view of the same PKGBUILD changes with
    whole changed arrays in context (see ``array_context_diff``). Its array
    findings are added to those of ``text``, never substituted for them: the
    array rules merge every assignment they can see, so a wider view alone
    could hide what the plain diff reports. Every other check reads ``text``.
    """
    findings: list[Finding] = find_added_metadata_files(text)
    array_findings = _array_findings(text, is_aur_package)
    if array_text is not None:
        array_findings = _merge_array_findings(
            _array_findings(array_text, is_aur_package), array_findings
        )
    findings.extend(array_findings)
    findings.extend(
        dedupe_srcinfo_dependency_findings(
            findings,
            find_srcinfo_dependency_changes(text, is_aur_package=is_aur_package),
        )
    )
    findings.extend(
        dedupe_srcinfo_source_findings(
            findings,
            find_srcinfo_source_changes(text),
        )
    )

    return findings


def _array_findings(
    text: str,
    is_aur_package: Callable[[str], bool] | None,
) -> list[Finding]:
    findings: list[Finding] = []
    for scoped_arrays in collect_diff_arrays(text).by_filename():
        findings.extend(compare_source_urls(scoped_arrays.removed_values, scoped_arrays.added_values))
        findings.extend(find_removed_checksum_arrays(scoped_arrays))
        findings.extend(find_checksum_algorithm_weakening(scoped_arrays))
        findings.extend(find_checksum_count_mismatches(scoped_arrays))
        findings.extend(find_added_checksum_skips(scoped_arrays))
        findings.extend(find_dependency_changes(scoped_arrays, is_aur_package=is_aur_package))
    return findings


def _merge_array_findings(preferred: list[Finding], other: list[Finding]) -> list[Finding]:
    """Union two views' findings without reporting the same thing twice.

    Findings of one rule about one value at one location are matched up in
    order of severity: each pair is reported once, with the ``preferred``
    wording unless the other view rates it more severely, and unpaired findings
    from either view are kept.
    """
    severities = list(Severity)  # most severe first

    def grouped(findings: list[Finding]) -> dict[tuple[object, ...], list[Finding]]:
        groups: dict[tuple[object, ...], list[Finding]] = {}
        for finding in findings:
            key = (
                finding.rule_id, finding.filename, finding.line_number,
                finding.change_type, finding.new_value if finding.new_value is not None else finding.old_value,
            )
            groups.setdefault(key, []).append(finding)
        for group in groups.values():
            group.sort(key=lambda finding: severities.index(finding.severity))
        return groups

    merged = grouped(preferred)
    for key, others in grouped(other).items():
        group = merged.setdefault(key, [])
        for index, finding in enumerate(others):
            if index >= len(group):
                group.append(finding)
            elif severities.index(finding.severity) < severities.index(group[index].severity):
                group[index] = finding
    return [finding for group in merged.values() for finding in group]
