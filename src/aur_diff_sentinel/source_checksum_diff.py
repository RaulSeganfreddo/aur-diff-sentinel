from __future__ import annotations

import re
from collections import deque
from collections.abc import Callable
from urllib.parse import unquote
from aur_diff_sentinel.correlation import review_units
from aur_diff_sentinel.diff_findings import diff_finding
from aur_diff_sentinel.models import Finding, Severity, merge_array_findings
from aur_diff_sentinel.pkgbuild_analysis import checksum_skip_hint
from aur_diff_sentinel.pkgbuild_diff_parser import (
    DiffArrays,
    checksum_arrays_by_algorithm,
    checksum_arrays_by_suffix,
    paired_array_value,
    source_arrays_by_suffix,
)
from aur_diff_sentinel.pkgbuild_syntax import (
    ArrayValue,
    ParsedArray,
    array_suffix,
    checksum_algorithm,
    is_checksum_name,
    is_pkgbuild,
    is_source_name,
    is_vcs_source,
    parse_url,
    source_without_alias,
    srcinfo_key_value,
)
from aur_diff_sentinel.unified_diff import iter_diff_lines


SRCINFO_SOURCE_RE = re.compile(r"^\s*(source(?:_[a-z0-9_]+)?)\s*=\s*(\S+)")
SRCINFO_URL_RULE_IDS = frozenset({
    "source-domain-changed",
    "https-to-http-downgrade",
    "vcs-ref-unpinned",
    "source-owner-changed",
})
FORGE_HOSTS = frozenset({
    "github.com",
    "codeload.github.com",
    "raw.githubusercontent.com",
    "gitlab.com",
    "codeberg.org",
    "bitbucket.org",
    "gitea.com",
    "git.sr.ht",
    "gitlab.gnome.org",
    "gitlab.freedesktop.org",
    "invent.kde.org",
    "salsa.debian.org",
    "gitlab.archlinux.org",
    "raw.github.com",
    "gist.github.com",
    "gist.githubusercontent.com",
    "api.github.com",
})
FORGE_OWNER_AFTER = {"api.github.com": "repos"}
UNENCRYPTED_SOURCE_SCHEMES = frozenset({"http", "ftp", "git", "svn", "bzr", "rsync"})
VCS_URL_SCHEMES = frozenset({"git", "svn", "bzr"})
PINNED_VCS_REFS = frozenset({"commit", "tag", "revision"})
URL_USERINFO_RE = re.compile(r"[A-Za-z0-9._~%!$&'()*+,;=:-]*")


CHECKSUM_STRENGTH = {
    "md5": 1,
    "sha1": 2,
    "sha224": 3,
    "sha256": 4,
    "sha384": 5,
    "sha512": 6,
    "b2": 7,
}


def compare_source_urls(
    removed: list[ArrayValue],
    added: list[ArrayValue],
) -> list[Finding]:
    """Compare source URLs, keeping the HTTP(S)-only comparison and adding one over every scheme with a host."""
    findings = _compare_url_groups(
        _source_url_groups(removed), _source_url_groups(added), _append_url_change_findings,
    )
    host_findings = _compare_url_groups(
        _host_source_groups(removed), _host_source_groups(added), _append_host_change_findings,
    )
    host_findings.extend(_unpinned_vcs_findings(removed, added))
    return merge_array_findings(findings, host_findings)


def _compare_url_groups(
    old_groups: dict[tuple[str | None, str], list[ArrayValue]],
    new_groups: dict[tuple[str | None, str], list[ArrayValue]],
    append_change_findings: Callable[[list[Finding], ArrayValue, ArrayValue], None],
) -> list[Finding]:
    findings: list[Finding] = []

    for key, new_urls in new_groups.items():
        old_list = old_groups.get(key, [])
        old_by_canonical: dict[str, deque[int]] = {}
        for index, old_url in enumerate(old_list):
            old_by_canonical.setdefault(source_without_alias(old_url.value), deque()).append(index)
        matched_old: set[int] = set()
        unmatched_new: list[ArrayValue] = []
        for new_url in new_urls:
            candidates = old_by_canonical.get(source_without_alias(new_url.value))
            if candidates:
                matched_old.add(candidates.popleft())
            else:
                unmatched_new.append(new_url)
        old_urls = [url for index, url in enumerate(old_list) if index not in matched_old]

        paired_count = min(len(old_urls), len(unmatched_new))
        for old_url, new_url in zip(old_urls[:paired_count], unmatched_new[:paired_count]):
            append_change_findings(findings, old_url, new_url)
        for new_url in unmatched_new[paired_count:]:
            findings.append(
                diff_finding(
                    rule_id="source-url-added",
                    severity=Severity.MEDIUM,
                    message="Source URL added",
                    hint="New source URLs should be reviewed before updating.",
                    location=new_url,
                    old_value=None,
                    new_value=new_url.value,
                )
            )

    return findings


def _source_url_groups(values: list[ArrayValue]) -> dict[tuple[str | None, str], list[ArrayValue]]:
    groups: dict[tuple[str | None, str], list[ArrayValue]] = {}
    for value in values:
        if is_source_name(value.name) and parse_url(source_without_alias(value.value)).scheme in {"http", "https"}:
            groups.setdefault((value.filename, array_suffix(value.name)), []).append(value)
    return groups


def _host_source_groups(values: list[ArrayValue]) -> dict[tuple[str | None, str], list[ArrayValue]]:
    groups: dict[tuple[str | None, str], list[ArrayValue]] = {}
    for value in values:
        if is_source_name(value.name) and _source_endpoint(value.value) is not None:
            groups.setdefault((value.filename, array_suffix(value.name)), []).append(value)
    return groups


def _source_endpoint(source: str) -> tuple[str, str] | None:
    """Return the transport scheme (without a ``git+``-style prefix) and host of a source URL."""
    parsed = parse_url(source_without_alias(source))
    scheme = parsed.scheme.rpartition("+")[2]
    host = _netloc_host(parsed.netloc)
    if not scheme or not host or scheme == "file":
        return None
    return scheme, host


def _netloc_host(netloc: str) -> str:
    """Lowercase a netloc without plain userinfo; unusual userinfo keeps the whole netloc."""
    userinfo, separator, host = netloc.rpartition("@")
    if separator and URL_USERINFO_RE.fullmatch(userinfo):
        return host.lower()
    return netloc.lower()


def _repository_key(repository: str) -> tuple[str, str] | None:
    """Identify a VCS repository by host and path, ignoring spelling that names the same one."""
    parsed = parse_url(repository)
    host = _netloc_host(parsed.netloc)
    path = parsed.path.rstrip("/")
    path = path.removesuffix(".git").rstrip("/")
    return (host, path) if host or path else None


def _append_host_change_findings(
    findings: list[Finding],
    old_url: ArrayValue,
    new_url: ArrayValue,
) -> None:
    old_endpoint = _source_endpoint(old_url.value)
    new_endpoint = _source_endpoint(new_url.value)
    if old_endpoint is None or new_endpoint is None:
        return
    (old_scheme, old_host), (new_scheme, new_host) = old_endpoint, new_endpoint
    if old_scheme == "https" and new_scheme in UNENCRYPTED_SOURCE_SCHEMES:
        findings.append(
            diff_finding(
                rule_id="https-to-http-downgrade",
                severity=Severity.HIGH,
                message=f"Source URL changed from HTTPS to {new_scheme.upper()}",
                hint="A transport security downgrade should be reviewed carefully.",
                location=new_url,
                old_value=old_url.value,
                new_value=new_url.value,
            )
        )
    if old_host != new_host:
        findings.append(
            diff_finding(
                rule_id="source-domain-changed",
                severity=Severity.HIGH,
                message=f"Source domain changed from {old_host} to {new_host}",
                hint="A changed source host can indicate a meaningful upstream or supply-chain change.",
                location=new_url,
                old_value=old_url.value,
                new_value=new_url.value,
            )
        )
        return
    owner_change = _owner_change(old_url.value, new_url.value)
    if owner_change is not None:
        host, old_owner, new_owner = owner_change
        findings.append(
            diff_finding(
                rule_id="source-owner-changed",
                severity=Severity.HIGH,
                message=f"Source owner on {host} changed from {old_owner} to {new_owner}",
                hint="Another account on the same forge can publish unrelated code and should be reviewed.",
                location=new_url,
                old_value=old_url.value,
                new_value=new_url.value,
            )
        )


def _owner_change(old_source: str, new_source: str) -> tuple[str, str, str] | None:
    """Return ``(forge, old owner, new owner)`` when a forge source moves to another account."""
    old_parsed = parse_url(source_without_alias(old_source))
    new_parsed = parse_url(source_without_alias(new_source))
    host = _netloc_host(old_parsed.netloc)
    if host != _netloc_host(new_parsed.netloc):
        return None
    forge = _forge_host(host)
    if forge not in FORGE_HOSTS:
        return None
    old_owners = _path_owners(forge, old_parsed.path)
    moved = [owner for owner in _path_owners(forge, new_parsed.path) if owner not in old_owners]
    if not moved:
        return None
    return forge, old_owners[0] or "no owner", moved[0] or "no owner"


def _forge_host(host: str) -> str:
    """Spell a host as the forge list does: no userinfo, port, trailing dot, ``www.`` or percent-encoding."""
    host = unquote(host.rpartition("@")[2]).lower()
    return re.sub(r":[0-9]*$", "", host).rstrip(".").removeprefix("www.")


def _path_owners(forge: str, path: str) -> list[str]:
    """Return the owner segment of a forge path, read with and without percent-decoding before dot segments.

    A path without an owner yields ``""``, so moving to or from an owner-less URL is a change too.
    """
    owners: list[str] = []
    for decode_first in (True, False):
        segments: list[str] = []
        for segment in (unquote(path) if decode_first else path).split("/"):
            if segment == "..":
                if segments:
                    segments.pop()
            elif segment not in {"", "."}:
                segments.append(segment if decode_first else unquote(segment))
        if forge in FORGE_OWNER_AFTER and segments[:1] and segments[0].lower() == FORGE_OWNER_AFTER[forge]:
            segments = segments[1:]
        owner = segments[0].lower() if segments else ""
        if owner not in owners:
            owners.append(owner)
    return owners


def _unpinned_vcs_findings(removed: list[ArrayValue], added: list[ArrayValue]) -> list[Finding]:
    """Report VCS sources whose repository was pinned to a commit, tag or revision and no longer is."""
    pinned: dict[tuple[object, ...], tuple[ArrayValue, str]] = {}
    previous: set[tuple[object, ...]] = set()
    for value in removed:
        ref = _vcs_ref(value)
        if ref is None:
            continue
        repository, fragment = ref
        group = (value.filename, array_suffix(value.name), repository)
        previous.add((*group, fragment))
        if _is_pinned_ref(fragment):
            pinned.setdefault(group, (value, fragment))

    findings: list[Finding] = []
    for value in added:
        ref = _vcs_ref(value)
        if ref is None or _is_pinned_ref(ref[1]):
            continue
        repository, fragment = ref
        group = (value.filename, array_suffix(value.name), repository)
        old = pinned.get(group)
        if old is None or (*group, fragment) in previous:
            continue
        old_value, old_ref = old
        findings.append(
            diff_finding(
                rule_id="vcs-ref-unpinned",
                severity=Severity.MEDIUM,
                message=f"VCS source ref changed from {old_ref} to {fragment or 'the default branch'}",
                hint="A branch ref can change the fetched code without a PKGBUILD update and should be reviewed.",
                location=value,
                old_value=old_value.value,
                new_value=value.value,
            )
        )
    return findings


def _vcs_ref(value: ArrayValue) -> tuple[tuple[str, str], str] | None:
    """Split a VCS source into its repository key and its ref fragment, without ``?signed``."""
    if not is_source_name(value.name):
        return None
    source = source_without_alias(value.value)
    if not is_vcs_source(source) and parse_url(source).scheme not in VCS_URL_SCHEMES:
        return None
    repository, _, fragment = source.partition("#")
    key = _repository_key(repository)
    if key is None:
        return None
    return key, fragment.partition("?")[0]


def _is_pinned_ref(ref: str) -> bool:
    return ref.partition("=")[0].lower() in PINNED_VCS_REFS


def _append_url_change_findings(
    findings: list[Finding],
    old_url: ArrayValue,
    new_url: ArrayValue,
) -> None:
    old_parsed = parse_url(source_without_alias(old_url.value))
    new_parsed = parse_url(source_without_alias(new_url.value))
    old_domain = old_parsed.netloc.lower()
    new_domain = new_parsed.netloc.lower()
    if old_parsed.scheme.lower() == "https" and new_parsed.scheme.lower() == "http":
        findings.append(
            diff_finding(
                rule_id="https-to-http-downgrade",
                severity=Severity.HIGH,
                message="Source URL changed from HTTPS to HTTP",
                hint="A transport security downgrade should be reviewed carefully.",
                location=new_url,
                old_value=old_url.value,
                new_value=new_url.value,
            )
        )
    if old_domain and new_domain and old_domain != new_domain:
        findings.append(
            diff_finding(
                rule_id="source-domain-changed",
                severity=Severity.HIGH,
                message=f"Source domain changed from {old_domain} to {new_domain}",
                hint="A changed source host can indicate a meaningful upstream or supply-chain change.",
                location=new_url,
                old_value=old_url.value,
                new_value=new_url.value,
            )
        )


def find_srcinfo_source_changes(text: str) -> list[Finding]:
    removed: list[ArrayValue] = []
    added: list[ArrayValue] = []

    for line in iter_diff_lines(text):
        if line.change_type not in {"removed", "added"}:
            continue
        value = srcinfo_key_value(
            line.content,
            line.filename,
            line.line_number,
            sign="-" if line.change_type == "removed" else "+",
            pattern=SRCINFO_SOURCE_RE,
        )
        if value is None:
            continue
        (removed if line.change_type == "removed" else added).append(value)

    return [
        finding
        for finding in compare_source_urls(removed, added)
        if finding.rule_id != "source-url-added"
    ]


def dedupe_srcinfo_source_findings(
    existing: list[Finding],
    srcinfo_findings: list[Finding],
) -> list[Finding]:
    units = review_units(
        finding.filename for finding in [*existing, *srcinfo_findings]
    )
    pkgbuild_url_changes = {
        (units[finding.filename], finding.rule_id, _srcinfo_dedupe_key(finding))
        for finding in existing
        if finding.rule_id in SRCINFO_URL_RULE_IDS and is_pkgbuild(finding.filename)
    }
    return [
        finding
        for finding in srcinfo_findings
        if (units[finding.filename], finding.rule_id, _srcinfo_dedupe_key(finding)) not in pkgbuild_url_changes
    ]


def _srcinfo_dedupe_key(finding: Finding) -> tuple[object, ...]:
    if finding.rule_id == "vcs-ref-unpinned":
        repository = source_without_alias(finding.new_value or "").partition("#")[0]
        return ("repository", _repository_key(repository))
    if finding.rule_id == "source-owner-changed":
        owner_change = _owner_change(finding.old_value or "", finding.new_value or "")
        if owner_change is not None:
            return ("owner", owner_change)
    return _domain_scheme_key(finding)


def _domain_scheme_key(finding: Finding) -> tuple[str, str]:
    old_parsed = parse_url(source_without_alias(finding.old_value or ""))
    new_parsed = parse_url(source_without_alias(finding.new_value or ""))
    return (
        f"{old_parsed.scheme.lower()}://{old_parsed.netloc.lower()}",
        f"{new_parsed.scheme.lower()}://{new_parsed.netloc.lower()}",
    )


def find_removed_checksum_arrays(arrays: DiffArrays) -> list[Finding]:
    findings: list[Finding] = []
    new_checksums_by_suffix = checksum_arrays_by_suffix(arrays.new_state)

    for old_array in arrays.removed:
        if is_checksum_name(old_array.name) and old_array.suffix.lower() not in new_checksums_by_suffix:
            findings.append(
                diff_finding(
                    rule_id="checksum-array-removed",
                    severity=Severity.HIGH,
                    message="Checksum array was removed",
                    hint="Removing checksums weakens source verification and should be reviewed.",
                    location=old_array,
                    old_value=old_array.name,
                    new_value=None,
                )
            )

    return findings


def find_checksum_algorithm_weakening(arrays: DiffArrays) -> list[Finding]:
    findings: list[Finding] = []
    old_checksums = checksum_arrays_by_suffix(arrays.old_state)
    changed_new_checksums = checksum_arrays_by_suffix(arrays.added)

    for suffix, new_array in changed_new_checksums.items():
        old_array = old_checksums.get(suffix)
        if old_array is None:
            continue

        old_algorithm = old_array.checksum_algorithm
        new_algorithm = new_array.checksum_algorithm
        if old_algorithm is None or new_algorithm is None:
            continue
        if CHECKSUM_STRENGTH[new_algorithm] >= CHECKSUM_STRENGTH[old_algorithm]:
            continue

        findings.append(_weakening_finding(old_array, new_array))

    # The comparison above pairs the last assigned arrays of a suffix, whatever
    # their algorithms, so dropping the strongest of several arrays could go
    # unreported. Compare the strongest algorithm before and after as well.
    old_by_suffix = _checksum_arrays_per_suffix(arrays.old_state)
    new_by_suffix = _checksum_arrays_per_suffix(arrays.new_state)
    reported = {(finding.line_number, finding.old_value, finding.new_value) for finding in findings}
    for suffix in _changed_suffixes(arrays, is_checksum_name):
        old_array = max(old_by_suffix.get(suffix, ()), key=_checksum_strength, default=None)
        new_array = max(new_by_suffix.get(suffix, ()), key=_checksum_strength, default=None)
        if old_array is None or new_array is None:
            continue
        if _checksum_strength(new_array) >= _checksum_strength(old_array):
            continue
        finding = _weakening_finding(old_array, new_array)
        if (finding.line_number, finding.old_value, finding.new_value) not in reported:
            findings.append(finding)

    return findings


def _weakening_finding(old_array: ParsedArray, new_array: ParsedArray) -> Finding:
    return diff_finding(
        rule_id="checksum-algorithm-weakened",
        severity=Severity.HIGH,
        message=f"Checksum algorithm changed from {old_array.name} to {new_array.name}",
        hint="Changing to a weaker checksum algorithm reduces review confidence.",
        location=new_array,
        old_value=old_array.name,
        new_value=new_array.name,
    )


def _changed_suffixes(arrays: DiffArrays, predicate: Callable[[str], bool]) -> dict[str, None]:
    """Suffixes, in order, of the changed arrays whose names match ``predicate``."""
    return dict.fromkeys(
        array.suffix.lower() for array in (*arrays.removed, *arrays.added) if predicate(array.name)
    )


def _checksum_strength(array: ParsedArray) -> int:
    return CHECKSUM_STRENGTH[array.checksum_algorithm or ""]


def _checksum_arrays_per_suffix(arrays: tuple[ParsedArray, ...]) -> dict[str, list[ParsedArray]]:
    """The checksum arrays of each suffix, one per algorithm."""
    per_suffix: dict[str, list[ParsedArray]] = {}
    for (suffix, _), array in checksum_arrays_by_algorithm(arrays).items():
        per_suffix.setdefault(suffix, []).append(array)
    return per_suffix


def find_checksum_count_mismatches(arrays: DiffArrays) -> list[Finding]:
    findings: list[Finding] = []
    source_arrays = source_arrays_by_suffix(arrays.new_state)
    checksum_arrays = checksum_arrays_by_suffix(arrays.new_state)

    for suffix, source_array in source_arrays.items():
        checksum_array = checksum_arrays.get(suffix)
        if checksum_array is not None and _counts_differ(source_array, checksum_array):
            findings.append(_count_mismatch_finding(source_array, checksum_array))

    # Every algorithm is checked, not only the last assigned array of a suffix.
    reported = {finding.line_number for finding in findings}
    for (suffix, _), checksum_array in checksum_arrays_by_algorithm(arrays.new_state).items():
        source_array = source_arrays.get(suffix)
        if (
            source_array is not None
            and checksum_array.line_number not in reported
            and _counts_differ(source_array, checksum_array)
        ):
            findings.append(_count_mismatch_finding(source_array, checksum_array))
            reported.add(checksum_array.line_number)

    return findings


def _counts_differ(source_array: ParsedArray, checksum_array: ParsedArray) -> bool:
    return bool(source_array.values) and bool(checksum_array.values) and (
        len(source_array.values) != len(checksum_array.values)
    )


def _count_mismatch_finding(source_array: ParsedArray, checksum_array: ParsedArray) -> Finding:
    return diff_finding(
        rule_id="checksum-count-mismatch",
        severity=Severity.MEDIUM,
        message="Source and checksum counts differ",
        hint="Each source entry should normally have a matching checksum entry.",
        location=checksum_array,
        old_value=str(len(source_array.values)),
        new_value=str(len(checksum_array.values)),
    )


def find_added_checksum_skips(arrays: DiffArrays) -> list[Finding]:
    old_checksums_by_suffix = checksum_arrays_by_suffix(arrays.old_state)
    old_checksums_by_algorithm = checksum_arrays_by_algorithm(arrays.old_state)
    new_sources_by_suffix = source_arrays_by_suffix(arrays.new_state)
    findings: list[Finding] = []

    for new_value in (value for value in arrays.added_values if is_checksum_name(value.name) and value.value):
        if new_value.value != "SKIP":
            continue
        old_value = paired_array_value(new_value, old_checksums_by_suffix)
        if old_value == "SKIP":
            # The value above may come from another algorithm's array: a SKIP
            # replacing a real checksum must not hide behind an old SKIP there.
            same_algorithm = old_checksums_by_algorithm.get(
                (array_suffix(new_value.name).lower(), checksum_algorithm(new_value.name))
            )
            if same_algorithm is not None:
                old_value = _value_at(same_algorithm, new_value.index)
        if old_value != "SKIP":
            source_value = paired_array_value(new_value, new_sources_by_suffix)
            findings.append(_skip_added_finding(new_value, old_value, source_value))

    findings.extend(_inherited_checksum_skips(arrays, findings))
    return findings


def _inherited_checksum_skips(arrays: DiffArrays, reported: list[Finding]) -> list[Finding]:
    """Report SKIPs that now apply to a source the baseline verified, or lacked.

    Deleting a source and a checksum, or replacing a source, moves an existing
    SKIP onto another source without adding one, so each SKIP of a suffix whose
    sources or checksums changed is checked against the source it now covers.
    """
    old_sources = source_arrays_by_suffix(arrays.old_state)
    new_sources = source_arrays_by_suffix(arrays.new_state)
    old_checksums = checksum_arrays_by_algorithm(arrays.old_state)
    old_checksums_per_suffix = _checksum_arrays_per_suffix(arrays.old_state)
    changed = _changed_suffixes(arrays, lambda name: is_source_name(name) or is_checksum_name(name))
    severities = list(Severity)  # most severe first
    # The most severe checksum-skip-added already reported on each line.
    reported_lines: dict[tuple[str | None, int], int] = {}
    for finding in reported:
        line = (finding.filename, finding.line_number)
        reported_lines[line] = min(reported_lines.get(line, len(severities)), severities.index(finding.severity))
    old_positions: dict[str, dict[str, list[int]]] = {}
    previous: dict[tuple[str, str | None, str], str | None] = {}
    findings: list[Finding] = []

    for (suffix, algorithm), new_array in checksum_arrays_by_algorithm(arrays.new_state).items():
        new_source = new_sources.get(suffix)
        if suffix not in changed or new_source is None:
            continue
        if suffix not in old_positions:
            # Without an old source array, every source is new to the baseline.
            positions: dict[str, list[int]] = {}
            old_source = old_sources.get(suffix)
            for old in old_source.values if old_source is not None else ():
                positions.setdefault(_source_identity(old.value), []).append(old.index)
            old_positions[suffix] = positions
        same_algorithm = old_checksums.get((suffix, algorithm))
        compared = [same_algorithm] if same_algorithm is not None else old_checksums_per_suffix.get(suffix, [])
        for value in new_array.values:
            if value.value != "SKIP" or value.index >= len(new_source.values):
                continue
            source = new_source.values[value.index].value
            identity = _source_identity(source)
            key = (suffix, algorithm, identity)
            if key not in previous:
                previous[key] = _first_verified_checksum(old_positions[suffix].get(identity), compared)
            old_value = previous[key]
            if old_value == "SKIP":
                continue
            finding = _skip_added_finding(value, old_value, source)
            line = (value.filename, value.line_number)
            # A line already reported at least as severely is not reported again.
            if reported_lines.get(line, len(severities)) > severities.index(finding.severity):
                findings.append(finding)
                reported_lines[line] = severities.index(finding.severity)

    return findings


def _first_verified_checksum(positions: list[int] | None, old_arrays: list[ParsedArray]) -> str | None:
    """``"SKIP"`` if the baseline skipped the source at every position, else its old checksum.

    A source the baseline lacked, or had no checksum for, gives ``None``. The
    old array of the same algorithm decides when there is one; otherwise every
    old checksum of the source must be SKIP.
    """
    if not positions:
        return None
    for index in positions:
        for old_value in [_value_at(array, index) for array in old_arrays] or [None]:
            if old_value != "SKIP":
                return old_value
    return "SKIP"


def _source_identity(source: str) -> str:
    """Compare sources without their alias, and VCS sources without the ref."""
    source = source_without_alias(source)
    if is_vcs_source(source):
        source = source.partition("#")[0]
    return source


def _value_at(array: ParsedArray, index: int) -> str | None:
    return array.values[index].value if index < len(array.values) else None


def _skip_added_finding(new_value: ArrayValue, old_value: str | None, source: str | None) -> Finding:
    severity = Severity.MEDIUM if is_vcs_source(source) else Severity.HIGH
    return diff_finding(
        rule_id="checksum-skip-added",
        severity=severity,
        message="Checksum SKIP added",
        hint=checksum_skip_hint(severity, added=True),
        location=new_value,
        old_value=old_value,
        new_value=new_value.value,
    )
