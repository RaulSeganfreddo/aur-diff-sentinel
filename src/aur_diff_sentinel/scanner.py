from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import replace

from aur_diff_sentinel.correlation import sequence_findings, with_composite_findings
from aur_diff_sentinel.diff_analysis import analyze_source_diff
from aur_diff_sentinel.models import Finding, Rule, SourceLine
from aur_diff_sentinel.pkgbuild_analysis import analyze_array_subscripts, analyze_pkgbuild_checksums
from aur_diff_sentinel.pkgbuild_diff_parser import DiffArrays
from aur_diff_sentinel.pkgbuild_syntax import ArrayReader
from aur_diff_sentinel.rules import RULES
from aur_diff_sentinel.shell_analysis import with_semicolons
from aur_diff_sentinel.shell_lexer import strip_unquoted_comment
from aur_diff_sentinel.source_lines import (
    is_full_line_comment,
    source_lines_from_diff,
    source_lines_from_text,
)
from aur_diff_sentinel.unified_diff import iter_diff_files
from aur_diff_sentinel.unsupported_arrays import (
    unsupported_array_findings,
    unsupported_array_findings_in_diff,
)


def scan_lines(
    lines: Iterable[SourceLine],
    rules: Sequence[Rule] = RULES,
) -> list[Finding]:
    materialized = list(lines)
    joined = _join_continuations(materialized)
    findings = _scan_lines_once(joined, rules)
    if len(joined) != len(materialized):
        # Joining backslash continuations turns several physical lines into one
        # logical line, which anchored rules (``^`` or after a separator) can
        # miss when the command itself starts on a continuation line. Scan the
        # physical reading as well and union the two: an extra finding is
        # acceptable, a missing one is not. Exact duplicates are dropped below.
        findings = [*findings, *_scan_lines_once(materialized, rules)]
    return _dedupe_findings(findings)


def _scan_lines_once(
    lines: Iterable[SourceLine],
    rules: Sequence[Rule],
) -> list[Finding]:
    findings: list[Finding] = []

    for line in lines:
        if is_full_line_comment(line.content):
            continue
        # A line that leaves out a ``;`` is read as it is and with the ``;``
        # written; as below, the second reading can only add findings.
        for content in dict.fromkeys((line.content, with_semicolons(line.content))):
            matcher_line = line if content == line.content else replace(line, content=content)
            code = strip_unquoted_comment(content)
            regex_line = matcher_line if code == content else replace(line, content=code)
            for rule in rules:
                candidate = matcher_line if rule.matcher is not None else regex_line
                if rule.matches(candidate):
                    findings.append(
                        Finding.from_source(
                            line,
                            rule_id=rule.id,
                            severity=rule.severity,
                            message=rule.message,
                            hint=rule.hint,
                        )
                    )

    return _dedupe_findings(findings)


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    """Drop exact-duplicate findings, keeping the first occurrence.

    ``scan_diff_text`` scans diff-added lines once under the per-hunk function
    context and once under the full-file context (see
    ``source_lines_from_diff``), so a context-independent rule (e.g.
    ``curl-pipe-shell``) can otherwise match the same physical line twice.
    """
    seen: set[tuple[str, str | None, int, int | None, int | None, str | None]] = set()
    deduped: list[Finding] = []
    for finding in findings:
        key = (
            finding.rule_id,
            finding.filename,
            finding.line_number,
            finding.diff_line_number,
            finding.target_line_number,
            finding.change_type,
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)
    return deduped


def _join_continuations(lines: Iterable[SourceLine]) -> list[SourceLine]:
    """Merge backslash-continued physical lines into one logical line each.

    A run of consecutive, same-file, contiguously-numbered lines ending in an
    unescaped trailing backslash is joined into a single ``SourceLine`` anchored at
    the first line of the run, so rules see the full logical shell command (e.g. a
    pipeline split across lines) exactly once instead of as disconnected fragments.
    """
    materialized = list(lines)
    joined: list[SourceLine] = []
    total = len(materialized)
    index = 0

    while index < total:
        current = materialized[index]
        if not _ends_with_continuation(current.content):
            joined.append(current)
            index += 1
            continue

        parts = [_strip_continuation(current.content)]
        cursor = index + 1
        while cursor < total and _is_contiguous(materialized[cursor - 1], materialized[cursor]):
            next_line = materialized[cursor]
            if _ends_with_continuation(next_line.content):
                parts.append(_strip_continuation(next_line.content))
                cursor += 1
                continue
            parts.append(next_line.content)
            cursor += 1
            break

        joined.append(replace(current, content=" ".join(parts)))
        index = cursor

    return joined


def _is_contiguous(previous: SourceLine, current: SourceLine) -> bool:
    return current.filename == previous.filename and current.line_number == previous.line_number + 1


def _ends_with_continuation(content: str) -> bool:
    # A line with a comment stripped from it never continues: any trailing
    # backslash left over belonged to the comment (or to escaping whitespace
    # immediately before it), not to a real line continuation.
    if strip_unquoted_comment(content) != content:
        return False
    trailing_backslashes = len(content) - len(content.rstrip("\\"))
    return trailing_backslashes % 2 == 1


def _strip_continuation(content: str) -> str:
    return content[:-1].rstrip()


def scan_text(
    text: str,
    rules: Sequence[Rule] = RULES,
    filename: str | None = None,
    *,
    scriptlet_files: Collection[str] | None = None,
    include_contextual: bool | None = None,
) -> list[Finding]:
    include_contextual = rules is RULES if include_contextual is None else include_contextual
    lines = source_lines_from_text(text, filename=filename, scriptlet_files=scriptlet_files)
    findings = scan_lines(lines, rules=rules)
    if include_contextual:
        findings.extend(sequence_findings(lines))
        findings.extend(analyze_pkgbuild_checksums(text, filename=filename))
        findings.extend(analyze_array_subscripts(text, filename=filename))
        findings.extend(unsupported_array_findings(text, filename=filename))
        findings = with_composite_findings(findings, filenames=(filename,))
    return _sort_findings(findings)


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    ordered = sorted(
        enumerate(findings),
        key=lambda item: (item[1].filename or "", item[1].line_number, item[0]),
    )
    return [finding for _index, finding in ordered]


def scan_diff_text(
    text: str,
    rules: Sequence[Rule] = RULES,
    filename: str | None = None,
    *,
    scriptlet_files: Collection[str] | None = None,
    is_aur_package: Callable[[str], bool] | None = None,
    include_contextual: bool | None = None,
    new_texts: Mapping[str, str] | None = None,
    array_diff_texts: Mapping[ArrayReader, str] | None = None,
    effective_arrays: Mapping[ArrayReader, Sequence[DiffArrays]] | None = None,
) -> list[Finding]:
    include_contextual = rules is RULES if include_contextual is None else include_contextual
    lines = source_lines_from_diff(text, filename=filename, scriptlet_files=scriptlet_files)
    line_findings = scan_lines(lines, rules=rules)
    if include_contextual:
        line_findings.extend(sequence_findings(lines))
    if new_texts is not None:
        # The per-hunk tracker can miss a function header outside the diff window
        # while the full-file tracker can be confused by a stray brace, so scan
        # the added lines under both readings and union the findings: each
        # reading keeps its backslash continuations contiguous, and deduping on
        # rule/location prevents double reporting.
        full_file_lines = source_lines_from_diff(
            text, filename=filename, scriptlet_files=scriptlet_files, new_texts=new_texts
        )
        line_findings = _dedupe_findings(
            [*line_findings, *scan_lines(full_file_lines, rules=rules)]
        )
        if include_contextual:
            line_findings = _dedupe_findings(
                [*line_findings, *sequence_findings(full_file_lines)]
            )
    diff_findings = analyze_source_diff(
        text,
        is_aur_package=is_aur_package,
        array_texts=array_diff_texts,
        effective_arrays=effective_arrays,
    )
    contextual_skip_locations = {
        (finding.filename, finding.line_number)
        for finding in diff_findings
        if finding.rule_id == "checksum-skip-added"
    }
    filtered_line_findings = [
        finding
        for finding in line_findings
        if not (
            finding.rule_id == "checksum-skip"
            and (finding.filename, finding.line_number) in contextual_skip_locations
        )
    ]
    findings = [*filtered_line_findings, *diff_findings]
    if include_contextual:
        findings.extend(unsupported_array_findings_in_diff(text, new_texts=new_texts))
        findings = with_composite_findings(
            findings,
            filenames=(file.filename for file in iter_diff_files(text)),
        )
    return _sort_findings(findings)
