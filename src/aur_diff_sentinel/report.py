from __future__ import annotations

import re
import unicodedata
from collections import Counter

from aur_diff_sentinel.models import Finding, Severity
from aur_diff_sentinel.pkgbuild_syntax import physical_lines
from aur_diff_sentinel.provider import validate_package_name
from aur_diff_sentinel.rule_catalog import CATALOG
from aur_diff_sentinel.update_review import NO_CACHED_BASELINE, PackageReview, UpdateReviewResult


REASON_LIMIT = 3
_MARKDOWN_ESCAPE_RE = re.compile(r"([\\`*_{}\[\]()<>#!|~])")
_MARKDOWN_ACTIVE_RE = re.compile(r"!(?=\[)|<(?=[A-Za-z/!?])")
_TERMINAL_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})
_TERMINAL_SAFE_KEEP = frozenset({"\n", "\t"})


def terminal_safe(text: str) -> str:
    """Neutralize control/format characters that could manipulate a terminal.

    Package-controlled text (PKGBUILD lines, versions, notes, error messages) is
    never safe to print raw: ANSI escapes (``\\x1b...``) can rewrite prior output
    and bidirectional overrides (e.g. U+202E) can visually reorder text. ``\\n``
    and ``\\t`` are preserved for readable multi-line/aligned output; every other
    character in Unicode categories Cc, Cf, Zl, or Zp (this includes ``\\r``) is
    replaced with a visible escape sequence instead of being emitted raw.
    """
    result: list[str] = []
    for char in text:
        if char in _TERMINAL_SAFE_KEEP:
            result.append(char)
            continue
        if unicodedata.category(char) in _TERMINAL_UNSAFE_CATEGORIES:
            codepoint = ord(char)
            if codepoint < 0x100:
                result.append(f"\\x{codepoint:02x}")
            elif codepoint <= 0xFFFF:
                result.append(f"\\u{codepoint:04x}")
            else:
                result.append(f"\\U{codepoint:08x}")
        else:
            result.append(char)
    return "".join(result)


def _single_line(value: str) -> str:
    """Keep one report value on one line.

    ``terminal_safe`` preserves ``\\n`` and ``\\t`` because it runs on whole
    reports, so a value that can carry external text (for example a Git error
    quoting a package-controlled file name) must be flattened before it is
    joined, or it could forge report lines.
    """
    return value.replace("\n", "\\n").replace("\t", "\\t")


def format_findings(findings: list[Finding], *, verbose: bool = False, explain: bool = False) -> str:
    lines: list[str] = []
    counts = Counter(finding.severity for finding in findings)

    if findings:
        for severity in (Severity.HIGH, Severity.MEDIUM, Severity.LOW):
            severity_findings = [
                finding for finding in findings if finding.severity == severity
            ]
            if not severity_findings:
                continue

            lines.append(severity.value)
            for finding in severity_findings:
                lines.append(f"- {_location(finding)} {finding.rule_id:<26} {finding.message}")
                if explain:
                    explanation = _format_explanation(finding)
                    if explanation:
                        lines.append(explanation)
                if verbose:
                    lines.append(f"  line: {finding.line_content}")
                    if finding.execution_context or finding.function_name:
                        lines.append(f"  context: {_finding_context(finding)}")
                    if finding.old_value is not None:
                        lines.append(f"  old: {finding.old_value}")
                    if finding.new_value is not None:
                        lines.append(f"  new: {finding.new_value}")
                    if finding.hint:
                        lines.append(f"  hint: {finding.hint}")
            lines.append("")

    lines.append("Summary: " + ", ".join(f"{severity.value} {counts[severity]}" for severity in Severity))
    lines.append(_format_verdict(findings, counts))
    if not findings:
        lines.append("Manual review is still recommended.")

    return "\n".join(lines)


def format_update_review(result: UpdateReviewResult, *, verbose: bool = False, explain: bool = False) -> str:
    if not result.reviews:
        if result.cache_refresh:
            lines = ["No reviewed metadata was ready to refresh."]
            if not result.pending_update_count:
                lines.insert(0, "No pending AUR updates found.")
            lines.append("No packages were updated.")
            return "\n".join(lines)
        return "\n".join(
            [
                "No AUR updates found.",
                "No packages were updated.",
            ]
        )

    if result.cache_refresh:
        lines = _format_cache_refresh_header(result)
    else:
        lines = [f"AUR updates found: {len(result.reviews)}", ""]
        lines.extend(_format_attention_summary(result.reviews))

    visible_reviews = [
        review
        for review in result.reviews
        if _should_show_review(result, review, verbose=verbose)
    ]
    for review in visible_reviews:
        lines.append(
            f"{review.update.package}: {_single_line(review.update.old_version)} -> "
            f"{_single_line(review.update.new_version)}"
        )
        for note in review.notes:
            lines.append(f"  note: {_single_line(note)}")
        for error in review.analysis_errors:
            lines.append(f"  warning: {_single_line(error)}")

        if review.findings:
            finding_report = format_findings(review.findings, verbose=verbose, explain=explain)
            lines.append(
                "\n".join(f"  {line}" if line else "" for line in physical_lines(finding_report))
            )
        elif review.analysis_errors:
            lines.append("  Analysis incomplete.")
        else:
            lines.append("  No findings.")
        lines.append("")

    if result.analysis_incomplete:
        lines.append("Some package metadata could not be analyzed.")
        if result.cache_refresh:
            lines.append("Review baselines were not refreshed for incomplete analyses.")
        else:
            lines.append("Existing review baselines were not changed.")
    elif result.refresh_blocked:
        lines.append(
            "Findings were detected, so matching installed baselines were not refreshed."
        )
        lines.append(
            "If you intentionally accept this state, rerun with: "
            "aur-diff-sentinel baseline refresh --force"
        )
    elif result.cache_refresh:
        refreshed_count = sum(1 for review in result.reviews if review.baseline_refreshed)
        if not refreshed_count:
            if visible_reviews:
                lines.append("Review baselines were not refreshed.")
            else:
                lines.append("No baseline refreshes needed.")
    else:
        lines.append("Existing review baselines were not changed.")

    lines.append("No packages were updated.")
    return "\n".join(lines)


def format_investigation_problems(review: PackageReview) -> str:
    """Say why an incomplete analysis cannot be investigated."""
    return "\n".join(
        [
            f"The analysis of {review.update.package} is incomplete:",
            *(f"  warning: {_single_line(error)}" for error in review.analysis_errors),
        ]
    )


def format_investigation_preview(
    review: PackageReview, *, size: int, files: list[str], named_only: list[str], model: str
) -> str:
    """Describe what would be sent, and to whom, before the user is asked."""
    counts = Counter(finding.severity for finding in review.findings)
    lines = [
        f"Package:  {_investigated_update(review)}",
        "Findings: " + ", ".join(f"{severity.value} {counts[severity]}" for severity in Severity),
    ]
    lines.extend(f"Note:     {_single_line(note)}" for note in review.notes)
    lines.append(f"To send:  {size} bytes: the scanner report, the diff if there is one, and these files")
    lines.extend(f"  {name}" for name in files)
    lines.extend(f"  {name} (not text: only its name)" for name in named_only)
    lines.extend(
        [
            f"To:       Anthropic, through Claude Code and your account (model {model})",
            "",
            "Claude Code adds your account email, the system version, the shell and the date.",
            "Claude gets no tools and cannot open pages, files or downloads.",
        ]
    )
    return "\n".join(lines)


def format_investigation_comment(review: PackageReview, *, text: str, model: str) -> str:
    """Frame an AI answer so that it cannot be read as a verdict of this tool.

    A space breaks images and HTML tags: package text could make the model write
    one, and a Markdown viewer would load it from a remote server.
    """
    return "\n".join(
        [
            f"# AI comment on {_investigated_update(review)}",
            "",
            f"> Advisory and not verified. Written by {model} from the cached AUR metadata only.",
            "> It can be wrong, incomplete, or misled by the text of the package.",
            "",
            _MARKDOWN_ACTIVE_RE.sub(r"\g<0> ", text),
            "",
            "---",
            "",
            "This comment is not a safety verdict. Manual review is still required.",
            "No packages were updated.",
        ]
    )


def _investigated_update(review: PackageReview) -> str:
    update = review.update
    new_version = _single_line(update.new_version)
    if update.old_version == NO_CACHED_BASELINE:
        return f"{update.package} {new_version} (no previous version to compare)"
    return f"{update.package} {_single_line(update.old_version)} -> {new_version}"


def format_review_packet(result: UpdateReviewResult) -> str:
    """Format a deterministic Markdown aid for manual review of pending updates."""
    reviews_with_findings = sum(bool(review.findings) for review in result.reviews)
    incomplete_reviews = sum(bool(review.analysis_errors) for review in result.reviews)
    highest_severity = next(
        (
            severity.value
            for severity in Severity
            if any(finding.severity == severity for finding in result.findings)
        ),
        "NONE",
    )
    lines = [
        "# aur-diff-sentinel review packet",
        "",
        "> This packet is an aid for manual review, not a verdict that a package is safe or malicious.",
        "",
        "## Summary",
        "",
        f"- **Updates:** {len(result.reviews)}",
        f"- **Packages with findings:** {reviews_with_findings}",
        f"- **Incomplete analyses:** {incomplete_reviews}",
        f"- **Maximum severity:** {highest_severity}",
        "",
    ]

    if result.reviews:
        for review in result.reviews:
            _append_packet_review(lines, review)
    else:
        lines.extend(
            [
                "## Packages",
                "",
                "No pending AUR updates were found.",
                "",
            ]
        )

    lines.extend(["---", "", "No packages were updated."])
    return "\n".join(lines)


def _append_packet_review(lines: list[str], review: PackageReview) -> None:
    package = review.update.package
    validate_package_name(package)
    severity = _highest_severity(review)
    lines.extend(
        [
            f"## Package: {_escape_markdown(package)}",
            "",
            f"- **AUR:** https://aur.archlinux.org/packages/{package}",
            f"- **Previous version:** {_escape_markdown(review.update.old_version)}",
            f"- **Candidate version:** {_escape_markdown(review.update.new_version)}",
            f"- **Analysis:** {'incomplete' if review.analysis_errors else 'complete'}",
            f"- **Attention:** {severity.value if severity is not None else 'NONE'}",
            "",
            "### Notes",
            "",
        ]
    )
    _append_packet_text_list(lines, review.notes)
    lines.extend(["### Analysis errors", ""])
    _append_packet_text_list(lines, review.analysis_errors)
    lines.extend(["### Findings", ""])

    if review.findings:
        finding_number = 0
        for finding_severity in Severity:
            severity_findings = [
                finding for finding in review.findings if finding.severity == finding_severity
            ]
            if not severity_findings:
                continue
            lines.extend([f"#### {finding_severity.value}", ""])
            for finding in severity_findings:
                finding_number += 1
                _append_packet_finding(lines, finding, finding_number)
    else:
        lines.extend(
            [
                "No configured patterns were detected in the available analysis for this package. "
                "Manual review is still required.",
                "",
            ]
        )

    lines.extend(["### Files to inspect", ""])
    filenames = sorted(
        {finding.filename for finding in review.findings if finding.filename is not None}
    )
    if filenames:
        lines.extend(f"- {_escape_markdown(filename)}" for filename in filenames)
        lines.append("")
    else:
        lines.extend(["None identified from findings.", ""])

    lines.extend(["### Manual review checklist", ""])
    checklist = _packet_checklist(review.findings)
    if checklist:
        lines.extend(f"- {_escape_markdown(item)}" for item in checklist)
        lines.append("")
    else:
        lines.extend(["No rule-specific checklist items were generated.", ""])


def _append_packet_text_list(lines: list[str], values: list[str]) -> None:
    if values:
        lines.extend(f"- {_escape_markdown(value)}" for value in values)
        lines.append("")
    else:
        lines.extend(["None.", ""])


def _append_packet_finding(lines: list[str], finding: Finding, number: int) -> None:
    lines.extend(
        [
            f"**Finding {number}**",
            "",
            f"- **Location:** {_escape_markdown(_location(finding))}",
            f"- **Rule ID:** {_escape_markdown(finding.rule_id)}",
            f"- **Message:** {_escape_markdown(finding.message)}",
            "",
        ]
    )
    _append_untrusted_evidence(lines, "Matched line", finding.line_content)
    if finding.old_value is not None:
        _append_untrusted_evidence(lines, "Old value", finding.old_value)
    if finding.new_value is not None:
        _append_untrusted_evidence(lines, "New value", finding.new_value)


def _append_untrusted_evidence(lines: list[str], label: str, value: str) -> None:
    lines.extend(
        [
            f"**{label} (untrusted package-controlled evidence):**",
            "",
        ]
    )
    evidence_lines = physical_lines(value)
    if not evidence_lines:
        lines.append("    (empty)")
    else:
        lines.extend(f"    {line}" if line else "    (blank line)" for line in evidence_lines)
    lines.append("")


def _packet_checklist(findings: list[Finding]) -> list[str]:
    checklist: list[str] = []
    for severity in Severity:
        for finding in findings:
            if finding.severity != severity:
                continue
            info = CATALOG.get(finding.rule_id)
            if info is not None and info.inspect not in checklist:
                checklist.append(info.inspect)
    return checklist


def _escape_markdown(value: str) -> str:
    normalized = " ".join(physical_lines(value))
    return _MARKDOWN_ESCAPE_RE.sub(r"\\\1", normalized)


def _format_cache_refresh_header(result: UpdateReviewResult) -> list[str]:
    refreshed_count = sum(1 for review in result.reviews if review.baseline_refreshed)
    if refreshed_count:
        return [
            f"Review baselines refreshed: {refreshed_count}",
            "",
        ]
    lines: list[str] = []
    if not result.pending_update_count:
        lines.append("No pending AUR updates found.")
    lines.extend(
        [
            "Reviewed metadata was checked for refresh candidates.",
            "",
        ]
    )
    return lines


def _should_show_review(
    result: UpdateReviewResult,
    review: PackageReview,
    *,
    verbose: bool,
) -> bool:
    if not review.findings and not review.notes and not review.analysis_errors:
        return False
    if verbose or not result.cache_refresh:
        return True
    return not _is_already_matching_refresh_review(review)


def _is_already_matching_refresh_review(review: PackageReview) -> bool:
    return (
        not review.findings
        and not review.analysis_errors
        and not review.baseline_refreshed
        and not review.refresh_blocked
        and review.notes == ["Review baseline already matches reviewed metadata."]
    )


def _format_attention_summary(reviews: list[PackageReview]) -> list[str]:
    lines: list[str] = []
    groups = [
        (
            f"{severity.value.title()} attention:",
            [review for review in reviews if _highest_severity(review) == severity],
            _format_attention_item,
        )
        for severity in (Severity.HIGH, Severity.MEDIUM, Severity.LOW)
    ]
    groups.extend(
        (
            ("Incomplete analysis:", [review for review in reviews if review.analysis_errors], _package_item),
            (
                "No findings:",
                [review for review in reviews if not review.findings and not review.analysis_errors],
                _package_item,
            ),
        )
    )
    for title, group, formatter in groups:
        if group:
            lines.extend((title, *(formatter(review) for review in group), ""))

    if any(review.findings or review.analysis_errors or review.notes for review in reviews):
        lines.append("Details:")
        lines.append("")

    return lines


def _highest_severity(review: PackageReview) -> Severity | None:
    severities = {finding.severity for finding in review.findings}
    return next((severity for severity in Severity if severity in severities), None)


def _format_attention_item(review: PackageReview) -> str:
    return f"- {review.update.package}: {_reason_summary(review.findings)}"


def _package_item(review: PackageReview) -> str:
    return f"- {review.update.package}"


def _reason_summary(findings: list[Finding]) -> str:
    reasons: list[str] = []
    for severity in (Severity.HIGH, Severity.MEDIUM, Severity.LOW):
        for finding in findings:
            if finding.severity != severity:
                continue
            info = CATALOG.get(finding.rule_id)
            reason = finding.message.lower() if info is None else info.summary
            if reason not in reasons:
                reasons.append(reason)

    shown = reasons[:REASON_LIMIT]
    remaining = len(reasons) - len(shown)
    if remaining:
        shown.append(f"+{remaining} more")
    return ", ".join(shown)


def _format_explanation(finding: Finding) -> str:
    info = CATALOG.get(finding.rule_id)
    if info is None:
        return ""
    return "\n".join(
        [
            "",
            f"  What:    {info.what}",
            f"  Why:     {info.why}",
            f"  Inspect: {info.inspect}",
        ]
    )


def _finding_context(finding: Finding) -> str:
    parts = [
        part
        for part in (finding.function_name, f"({finding.execution_context})" if finding.execution_context else None)
        if part
    ]
    return " ".join(parts) if parts else "unknown"


def _location(finding: Finding) -> str:
    if finding.filename:
        return f"{finding.filename}:{finding.line_number}"
    return f"line {finding.line_number}"


def _format_verdict(findings: list[Finding], counts: Counter[Severity]) -> str:
    if counts[Severity.HIGH]:
        return "Verdict: manual review strongly recommended."
    if findings:
        return "Verdict: manual review recommended."
    return "Verdict: no obvious high-risk patterns detected."
