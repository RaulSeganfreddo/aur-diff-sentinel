from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable

from aur_diff_sentinel.correlation import review_units
from aur_diff_sentinel.diff_findings import diff_finding
from aur_diff_sentinel.models import Finding, Severity
from aur_diff_sentinel.pkgbuild_diff_parser import (
    DiffArrays,
    dependency_groups_by_name,
    dependency_values_by_name,
)
from aur_diff_sentinel.pkgbuild_syntax import (
    ArrayValue,
    dependency_group,
    dependency_name,
    is_dependency_name,
    srcinfo_key_value,
)
from aur_diff_sentinel.provider import looks_like_aur_package_name
from aur_diff_sentinel.unified_diff import iter_diff_lines


OPTIONAL_GROUP = "optdepends"

JS_TOOLING_DEPENDENCIES = {"bun", "npm", "nodejs", "yarn", "pnpm"}

BUILD_TOOL_DEPENDENCIES = {
    "cargo", "rustup",
    "python-pip", "python-pipx", "pip", "pipx",
    "go",
    "ruby", "rubygems", "gem", "bundler",
    "dotnet-sdk", "dotnet-runtime",
    "luarocks",
    "opam",
    "stack", "cabal-install",
    "composer",
    "raku", "zef",
}

DEPENDENCY_ADDED_RULE_IDS = frozenset({
    "javascript-tooling-dependency-added",
    "build-tool-dependency-added",
    "aur-dependency-added",
    "dependency-added",
})

DEPENDENCY_DETAILS = {
    "javascript-tooling-dependency-added": (
        "JavaScript tooling",
        "New JavaScript tooling dependencies can be legitimate, but should be reviewed with install scripts and hooks.",
    ),
    "build-tool-dependency-added": (
        "Build-tool",
        "New build-tool dependencies can fetch or execute external code and should be reviewed.",
    ),
    "aur-dependency-added": (
        "AUR",
        "New AUR dependencies expand the package's trust boundary and should be reviewed.",
    ),
    "dependency-added": ("", "New dependencies should be reviewed for packaging intent."),
}


def _classify_new_dependency(
    name: str,
    *,
    is_aur_package: Callable[[str], bool] | None = None,
) -> tuple[str, Severity]:
    if name in JS_TOOLING_DEPENDENCIES:
        return "javascript-tooling-dependency-added", Severity.MEDIUM
    if name in BUILD_TOOL_DEPENDENCIES:
        return "build-tool-dependency-added", Severity.MEDIUM
    if looks_like_aur_package_name(name) or (is_aur_package is not None and is_aur_package(name)):
        return "aur-dependency-added", Severity.MEDIUM
    return "dependency-added", Severity.LOW


def find_dependency_changes(
    arrays: DiffArrays,
    *,
    is_aur_package: Callable[[str], bool] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    old_dependencies = dependency_values_by_name(arrays.old_state)
    old_groups = dependency_groups_by_name(old_dependencies)
    old_listing_groups: dict[str, set[str]] = {}
    for group, values in old_dependencies.items():
        for value in values:
            old_listing_groups.setdefault(dependency_name(value.value), set()).add(group)
    old_required = {
        dependency_name(value.value)
        for group, values in old_dependencies.items()
        if group != OPTIONAL_GROUP
        for value in values
    }
    new_dependencies = dependency_values_by_name(arrays.new_state)
    new_all = {dependency_name(value.value) for values in new_dependencies.values() for value in values}
    old_optional = _optional_counts(old_dependencies)
    new_optional = _optional_counts(new_dependencies)

    for value in arrays.added_values:
        if not is_dependency_name(value.name) or not value.value:
            continue
        name = dependency_name(value.value)
        if name in old_groups:
            old_group = old_groups[name]
            new_group = dependency_group(value.name)
            if new_group not in old_listing_groups[name]:
                findings.append(
                    diff_finding(
                        rule_id="dependency-moved",
                        severity=Severity.LOW,
                        message=f"Dependency moved to {value.name}",
                        hint="Dependency group changes should be checked for packaging intent.",
                        location=value,
                        old_value=old_group,
                        new_value=new_group,
                    )
                )
            # A name that was only optional, or that left an optdepends array,
            # is a new required dependency. Counts from a hunk-cut array may
            # be short: that only adds findings.
            left_optional = old_optional[name] > new_optional[name]
            if new_group == OPTIONAL_GROUP or (name in old_required and not left_optional):
                continue
            findings.append(_new_dependency_finding(value, is_aur_package, old_group=OPTIONAL_GROUP))
            continue
        findings.append(_new_dependency_finding(value, is_aur_package))

    # An array cut by the end of a diff hunk may hold a removed name further down.
    for value in (value for array in arrays.removed if not array.partial for value in array.values):
        if not is_dependency_name(value.name) or not value.value:
            continue
        name = dependency_name(value.value)
        if name in new_all:
            continue
        findings.append(
            diff_finding(
                rule_id="dependency-removed",
                severity=Severity.LOW,
                message=f"Dependency removed: {name}",
                hint="Removed dependencies may be normal packaging churn, but can change review context.",
                location=value,
                old_value=name,
                new_value=None,
            )
        )

    return findings


def _optional_counts(dependencies: dict[str, list[ArrayValue]]) -> Counter[str]:
    return Counter(dependency_name(value.value) for value in dependencies.get(OPTIONAL_GROUP, ()))


def find_srcinfo_dependency_changes(
    text: str,
    *,
    is_aur_package: Callable[[str], bool] | None = None,
) -> list[Finding]:
    added: list[ArrayValue] = []
    removed_names: dict[str | None, set[str]] = {}
    removed_optional: Counter[tuple[str | None, str]] = Counter()
    added_optional: Counter[tuple[str | None, str]] = Counter()
    # Names removed from, or left unchanged in, a required group of the file.
    old_required: dict[str | None, set[str]] = {}

    for line in iter_diff_lines(text):
        value = srcinfo_dependency_value(
            line.content,
            line.filename,
            line.line_number,
            sign={"removed": "-", "added": "+"}.get(line.change_type, " "),
        )
        if value is None:
            continue
        optional = dependency_group(value.name) == OPTIONAL_GROUP
        if line.change_type == "added":
            added.append(value)
            if optional:
                added_optional[(value.filename, dependency_name(value.value))] += 1
            continue
        if line.change_type == "removed":
            removed_names.setdefault(value.filename, set()).add(dependency_name(value.value))
            if optional:
                removed_optional[(value.filename, dependency_name(value.value))] += 1
        if not optional:
            old_required.setdefault(value.filename, set()).add(dependency_name(value.value))

    findings: list[Finding] = []
    for value in added:
        name = dependency_name(value.value)
        old_group = None
        if name in removed_names.get(value.filename, set()):
            # A name removed from optdepends and added to a required group is new,
            # unless it was also required and stays only required.
            key = (value.filename, name)
            left_optional = removed_optional[key] > added_optional[key]
            if dependency_group(value.name) == OPTIONAL_GROUP or (
                name in old_required.get(value.filename, set()) and not left_optional
            ):
                continue
            old_group = OPTIONAL_GROUP
        findings.append(_new_dependency_finding(value, is_aur_package, old_group=old_group))
    return findings


SRCINFO_DEPENDENCY_RE = re.compile(
    r"^\s*(depends(?:_[a-z0-9_]+)?|makedepends(?:_[a-z0-9_]+)?|"
    r"checkdepends(?:_[a-z0-9_]+)?|optdepends(?:_[a-z0-9_]+)?)\s*=\s*(\S+)"
)


def srcinfo_dependency_value(
    content: str,
    filename: str | None,
    line_number: int = 0,
    *,
    sign: str = "",
) -> ArrayValue | None:
    return srcinfo_key_value(content, filename, line_number, sign=sign, pattern=SRCINFO_DEPENDENCY_RE)


def dedupe_srcinfo_dependency_findings(
    existing: list[Finding],
    srcinfo_findings: list[Finding],
) -> list[Finding]:
    units = review_units(
        finding.filename for finding in [*existing, *srcinfo_findings]
    )
    pkgbuild_added = [
        finding
        for finding in existing
        if finding.rule_id in DEPENDENCY_ADDED_RULE_IDS
        and (finding.filename == "PKGBUILD" or bool(finding.filename and finding.filename.endswith("/PKGBUILD")))
    ]
    pkgbuild_dependency_values = {
        (units[finding.filename], finding.new_value) for finding in pkgbuild_added if finding.old_value is None
    }
    # A formerly optional dependency covers one .SRCINFO finding of the same
    # rule, group and name, so it never hides an unrelated .SRCINFO addition.
    # Identical PKGBUILD findings count once: ``updates`` merges them later.
    promoted = Counter(
        (units[filename], rule_id, severity, message)
        for filename, rule_id, severity, message, _line, _old, _new in {
            (
                finding.filename,
                finding.rule_id,
                finding.severity,
                finding.message,
                finding.line_number,
                finding.old_value,
                finding.new_value,
            )
            for finding in pkgbuild_added
            if finding.old_value is not None
        }
    )

    kept: list[Finding] = []
    for finding in srcinfo_findings:
        if (units[finding.filename], finding.new_value) in pkgbuild_dependency_values:
            continue
        key = (units[finding.filename], finding.rule_id, finding.severity, finding.message)
        if promoted[key]:
            promoted[key] -= 1
            continue
        kept.append(finding)
    return kept


def _new_dependency_finding(
    value: ArrayValue,
    is_aur_package: Callable[[str], bool] | None,
    *,
    old_group: str | None = None,
) -> Finding:
    name = dependency_name(value.value)
    rule_id, severity = _classify_new_dependency(name, is_aur_package=is_aur_package)
    label, hint = DEPENDENCY_DETAILS[rule_id]
    subject = f"{label} dependency" if label else "Dependency"
    return diff_finding(
        rule_id=rule_id,
        severity=severity,
        message=f"{subject} added to {dependency_group(value.name)}: {name}",
        hint=hint,
        location=value,
        old_value=old_group,
        new_value=name,
    )
