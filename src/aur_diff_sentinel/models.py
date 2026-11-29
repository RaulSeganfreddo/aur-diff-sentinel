from __future__ import annotations

import re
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

    @classmethod
    def regex(
        cls,
        *,
        id: str,
        severity: Severity,
        pattern: str,
        message: str,
        hint: str,
        flags: int = re.IGNORECASE,
    ) -> "Rule":
        return cls(id, severity, re.compile(pattern, flags), message, hint)

    @classmethod
    def contextual(
        cls,
        *,
        id: str,
        severity: Severity,
        matcher: Callable[["SourceLine"], bool],
        message: str,
        hint: str,
    ) -> "Rule":
        return cls(id, severity, None, message, hint, matcher)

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
