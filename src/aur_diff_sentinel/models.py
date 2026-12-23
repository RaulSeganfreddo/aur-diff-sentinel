from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from re import Pattern
from typing import Callable


class Severity(StrEnum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@dataclass(frozen=True)
class Rule:
    id: str
    severity: Severity
    pattern: Pattern[str] | None
    message: str
    hint: str
    matcher: Callable[["SourceLine"], bool] | None = None

    def matches(self, line: "SourceLine") -> bool:
        if self.matcher is not None:
            return self.matcher(line)
        return bool(self.pattern and self.pattern.search(line.content))


@dataclass(frozen=True)
class SourceLine:
    line_number: int
    content: str
    filename: str | None = None
    source_type: str = "file"
    diff_line_number: int | None = None
    target_line_number: int | None = None
    change_type: str | None = None
    function_name: str | None = None
    execution_context: str | None = None


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    line_number: int
    line_content: str
    hint: str
    filename: str | None = None
    source_type: str = "file"
    diff_line_number: int | None = None
    target_line_number: int | None = None
    change_type: str | None = None
    function_name: str | None = None
    execution_context: str | None = None
    old_value: str | None = None
    new_value: str | None = None

    @classmethod
    def from_source(
        cls,
        source: SourceLine,
        *,
        rule_id: str,
        severity: Severity,
        message: str,
        hint: str,
    ) -> Finding:
        return cls(
            rule_id,
            severity,
            message,
            source.line_number,
            source.content,
            hint,
            source.filename,
            source.source_type,
            source.diff_line_number,
            source.target_line_number,
            source.change_type,
            source.function_name,
            source.execution_context,
        )


def dedupe_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Keep one finding of each rule about the same values at the same place: the most severe, where the first was.

    The texts, the line as read and its context do not count: one line is read in more than one way.
    Of two as severe, one that names the function is kept over one that does not.
    ``merge_array_findings`` is for the findings of two views, and keeps what a single view reports twice.
    """
    severities = list(Severity)  # most severe first
    kept: dict[tuple[object, ...], Finding] = {}
    for finding in findings:
        key = (
            finding.rule_id,
            finding.filename,
            finding.line_number,
            finding.diff_line_number,
            finding.target_line_number,
            finding.change_type,
            finding.old_value,
            finding.new_value,
        )
        first = kept.setdefault(key, finding)
        if (severities.index(finding.severity), finding.function_name is None) < (
            severities.index(first.severity),
            first.function_name is None,
        ):
            kept[key] = finding
    return list(kept.values())


def merge_array_findings(preferred: list[Finding], other: list[Finding]) -> list[Finding]:
    """Union two sets of array findings without reporting the same thing twice.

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
