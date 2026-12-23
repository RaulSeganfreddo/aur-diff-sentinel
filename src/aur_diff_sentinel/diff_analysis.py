from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence

from aur_diff_sentinel.dependency_diff import (
    dedupe_srcinfo_dependency_findings,
    find_dependency_changes,
    find_srcinfo_dependency_changes,
)
from aur_diff_sentinel.metadata_diff import find_added_metadata_files
from aur_diff_sentinel.models import Finding, merge_array_findings
from aur_diff_sentinel.pkgbuild_analysis import find_oversized_expansions, find_unresolved_subscripts
from aur_diff_sentinel.pkgbuild_diff_parser import DiffArrays, collect_diff_arrays
from aur_diff_sentinel.pkgbuild_syntax import ArrayReader, array_readers
from aur_diff_sentinel.source_checksum_diff import (
    compare_source_urls,
    dedupe_srcinfo_source_findings,
    find_added_checksum_skips,
    find_checksum_algorithm_weakening,
    find_checksum_count_mismatches,
    find_removed_checksum_arrays,
    find_srcinfo_source_changes,
)


# Over whole files, a name listed in two groups or a split package's own
# depends would report these on most updates; the diff views still report them.
EFFECTIVE_VIEW_SKIPPED_RULES = frozenset({"dependency-moved", "dependency-removed"})


def analyze_source_diff(
    text: str,
    *,
    is_aur_package: Callable[[str], bool] | None = None,
    array_texts: Mapping[ArrayReader, str] | None = None,
    effective_arrays: Mapping[ArrayReader, Sequence[DiffArrays]] | None = None,
) -> list[Finding]:
    """Analyze a source diff.

    ``array_texts`` optionally maps an array reader to a second view of the same
    PKGBUILD changes with whole changed arrays in context (see
    ``array_context_diffs``), built with that reader's array extents. Its array
    findings are added to those of ``text``, never substituted for them: the
    array rules merge every assignment they can see, so a wider view alone
    could hide what the plain diff reports. Every other check reads ``text``.
    For a reader without such a view, the findings of ``text`` read with
    arrays cut by the end of a hunk (``collect_diff_arrays(partial=True)``)
    are added in the same way.

    ``effective_arrays`` optionally maps an array reader to the changed
    effective array values of whole files (see ``effective_array_changes``).
    Their findings are added in the same way, except group changes and
    removals of dependencies (``EFFECTIVE_VIEW_SKIPPED_RULES``).

    The array rules run once per array reader and the findings are united: a
    PKGBUILD can open an array inside a string and so desynchronise any single
    reading, and the legacy reading's findings must never be lost to the more
    faithful one (or the other way round). ``BASH_COMMANDS`` runs when
    ``array_readers`` asks for it on ``text`` or a view was built with it.
    """
    findings: list[Finding] = find_added_metadata_files(text)
    array_findings: list[Finding] | None = None
    wanted = {*array_readers(text), *(array_texts or {}), *(effective_arrays or {})}
    for reader in (reader for reader in ArrayReader if reader in wanted):
        array_text = array_texts.get(reader) if array_texts else None
        reader_findings = _array_findings(text, is_aur_package, reader, partial=array_text is None)
        if array_text is not None:
            reader_findings = merge_array_findings(
                _array_findings(array_text, is_aur_package, reader), reader_findings
            )
        effective = effective_arrays.get(reader) if effective_arrays else None
        if effective:
            effective_findings = [
                finding
                for finding in _findings_for_arrays(effective, is_aur_package)
                if finding.rule_id not in EFFECTIVE_VIEW_SKIPPED_RULES
            ]
            reader_findings = merge_array_findings(reader_findings, effective_findings)
        # The first reader's findings are kept as they are, order included.
        array_findings = (
            reader_findings if array_findings is None else merge_array_findings(array_findings, reader_findings)
        )
    findings.extend(array_findings or [])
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
    reader: ArrayReader,
    *,
    partial: bool = False,
) -> list[Finding]:
    """Return the findings of the arrays in ``text``.

    With ``partial`` the findings of arrays still open where their hunk ends,
    read up to there, are added. Both readings are kept: the reader cannot
    tell an array the hunk cuts from one it cannot close.
    """
    arrays = collect_diff_arrays(text, reader=reader, partial=True)
    findings = _findings_for_arrays(arrays.complete().by_filename(), is_aur_package)
    if partial and any(array.partial for array in (*arrays.old_state, *arrays.new_state)):
        findings = merge_array_findings(findings, _findings_for_arrays(arrays.by_filename(), is_aur_package))
        if any(array.cut for array in (*arrays.old_state, *arrays.new_state)):
            # A URL kept where a quote is cut may pair with another and hide what the reading without it reports.
            uncut = collect_diff_arrays(text, reader=reader, partial=True, keep_cut=False)
            findings = merge_array_findings(findings, _findings_for_arrays(uncut.by_filename(), is_aur_package))
    return findings


def _checksum_findings(arrays: DiffArrays) -> list[Finding]:
    findings = find_removed_checksum_arrays(arrays)
    findings.extend(find_checksum_algorithm_weakening(arrays))
    findings.extend(find_checksum_count_mismatches(arrays))
    findings.extend(find_added_checksum_skips(arrays))
    return findings


def _findings_for_arrays(
    arrays_by_file: Iterable[DiffArrays],
    is_aur_package: Callable[[str], bool] | None,
) -> list[Finding]:
    findings: list[Finding] = []
    for scoped_arrays in arrays_by_file:
        findings.extend(compare_source_urls(scoped_arrays.removed_values, scoped_arrays.added_values))
        checksum_findings = _checksum_findings(scoped_arrays)
        if scoped_arrays.has_mixed_case_suffix():
            # makepkg reads the suffix as spelled: a decoy in another case must
            # not stand in for the array it reads.
            checksum_findings = merge_array_findings(
                checksum_findings, _checksum_findings(scoped_arrays.with_exact_suffixes()),
            )
        findings.extend(checksum_findings)
        findings.extend(find_dependency_changes(scoped_arrays, is_aur_package=is_aur_package))
        findings.extend(find_unresolved_subscripts(scoped_arrays))
        findings.extend(find_oversized_expansions(scoped_arrays))
    return findings
