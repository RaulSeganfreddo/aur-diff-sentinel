from __future__ import annotations

import re
from collections import deque
from collections.abc import Callable
from fnmatch import fnmatchcase
from functools import lru_cache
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
    alias_reading,
    alias_readings,
    array_suffix,
    checksum_algorithm,
    is_checksum_name,
    is_pkgbuild,
    is_source_name,
    is_vcs_in_every_reading,
    is_vcs_source,
    parse_url,
    source_readings,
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
NEW_SOURCE_URL_RULE_IDS = frozenset({
    "source-url-added",
    "source-domain-changed",
    "https-to-http-downgrade",
    "source-owner-changed",
    "vcs-ref-unpinned",
})
SHELL_EXPANSION_RE = re.compile(r"(\$(?:\{[^}]*\}|\([^)]*\)|[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?$!-]))")
TEMPLATE_MATCH_LIMIT = 64
TEMPLATE_MAX_LENGTH = 4096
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
    """Compare source URLs, keeping the HTTP(S)-only comparison and adding one over every scheme with a host.

    A source with a ``::`` that may sit in an expansion (``${_n::1}``) is read more than once, with its
    alias cut at its first ``::`` and in the other ways ``alias_readings`` names, and the findings are united.
    """
    findings = _compare_urls(removed, added)
    for reading in alias_readings(value.value for value in (*removed, *added)):
        with alias_reading(reading):
            findings = merge_array_findings(findings, _compare_urls(removed, added))
    return findings


def _compare_urls(
    removed: list[ArrayValue],
    added: list[ArrayValue],
) -> list[Finding]:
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

    return compare_source_urls(removed, added)


def dedupe_srcinfo_source_findings(
    existing: list[Finding],
    srcinfo_findings: list[Finding],
) -> list[Finding]:
    units = review_units(
        finding.filename for finding in [*existing, *srcinfo_findings]
    )
    pkgbuild_url_changes = {
        (units[finding.filename], finding.rule_id, key)
        for finding in existing
        if finding.rule_id in SRCINFO_URL_RULE_IDS and is_pkgbuild(finding.filename)
        for key in _pkgbuild_dedupe_keys(finding)
    }
    # makepkg cuts an alias in the expanded value, and ``.SRCINFO`` holds that value.
    with alias_reading("outside"):
        covered = _srcinfo_urls_reported_by_pkgbuild(existing, srcinfo_findings, units)
    return [
        finding
        for index, finding in enumerate(srcinfo_findings)
        if index not in covered
        and (units[finding.filename], finding.rule_id, _srcinfo_dedupe_key(finding)) not in pkgbuild_url_changes
    ]


def _srcinfo_urls_reported_by_pkgbuild(
    existing: list[Finding],
    srcinfo_findings: list[Finding],
    units: dict[str | None, str | None],
) -> set[int]:
    """Return the indexes of ``.SRCINFO`` added URLs that match, one to one, a new URL the PKGBUILD reported.

    A URL matches the same value, or a PKGBUILD value whose variables each stand for
    part of one path segment; every other added URL is kept.
    """
    reported: dict[tuple[str | None, str | None, int, str], str] = {}
    for finding in existing:
        if finding.rule_id in NEW_SOURCE_URL_RULE_IDS and finding.new_value and is_pkgbuild(finding.filename):
            key = (units[finding.filename], finding.filename, finding.line_number, finding.new_value)
            reported.setdefault(key, source_without_alias(finding.new_value))
    exact: dict[tuple[str | None, str], int] = {}
    # Templates by package and endpoint, then by the literal text before their first variable.
    templates: dict[tuple[str | None, tuple[str, str] | None], dict[str, list[str]]] = {}
    for (unit, _filename, _line, _value), url in reported.items():
        exact[(unit, url)] = exact.get((unit, url), 0) + 1
        if "$" in url:
            prefix = url[: url.index("$")]
            templates.setdefault((unit, _source_endpoint(url)), {}).setdefault(prefix, []).append(url)
    prefix_lengths = {key: sorted({len(prefix) for prefix in group}) for key, group in templates.items()}

    added = [
        (index, units[finding.filename], source_without_alias(finding.new_value or ""))
        for index, finding in enumerate(srcinfo_findings)
        if finding.rule_id == "source-url-added"
    ]
    covered: set[int] = set()
    for index, unit, url in added:
        if exact.get((unit, url), 0) > 0:
            exact[(unit, url)] -= 1
            covered.add(index)
    for index, unit, url in added:
        if index in covered:
            continue
        key = (unit, _source_endpoint(url))
        group = templates.get(key, {})
        attempts = 0
        for length in prefix_lengths.get(key, [])[:TEMPLATE_MATCH_LIMIT]:
            candidates = group.get(url[:length], [])
            for position, template in enumerate(candidates[: TEMPLATE_MATCH_LIMIT - attempts]):
                attempts += 1
                if exact[(unit, template)] > 0 and _matches_template(template, url):
                    exact[(unit, template)] -= 1
                    candidates[position] = candidates[-1]
                    candidates.pop()
                    covered.add(index)
                    break
            if index in covered or attempts >= TEMPLATE_MATCH_LIMIT:
                break
    return covered


def _matches_template(template: str, url: str) -> bool:
    """Match a URL against a PKGBUILD value whose variables each cover part of one path segment.

    A segment made only of variables, or a variable in a forge's owner segment, matches
    nothing: the PKGBUILD finding would not show which account or path the URL names.
    """
    if len(template) > TEMPLATE_MAX_LENGTH or len(url) > TEMPLATE_MAX_LENGTH:
        return False
    endpoint = _source_endpoint(template)
    segments = _template_segments(template, _forge_host(endpoint[1]) if endpoint else "")
    url_segments = url.split("/")
    if segments is None or len(segments) != len(url_segments):
        return False
    for (pattern, has_variable), url_segment in zip(segments, url_segments):
        if not has_variable:
            if pattern != url_segment:
                return False
            continue
        decoded = unquote(url_segment)
        if decoded in {".", ".."} or "/" in decoded or "\\" in decoded:
            return False
        if not fnmatchcase(url_segment, pattern):
            return False
    return True


@lru_cache(maxsize=1024)
def _template_segments(template: str, forge: str) -> tuple[tuple[str, bool], ...] | None:
    """Split a PKGBUILD URL into ``(fnmatch pattern, has a variable)`` per ``/`` segment.

    ``forge`` is the template's host as the forge list spells it, or empty. Returns None when a variable
    fills a whole segment or a forge's owner segment.
    """
    segments: list[tuple[list[str], bool, bool]] = [([], False, False)]
    for position, piece in enumerate(SHELL_EXPANSION_RE.split(template)):
        if position % 2:
            pattern, _has_variable, has_literal = segments[-1]
            segments[-1] = ([*pattern, "*"], True, has_literal)
            continue
        for part_index, part in enumerate(piece.split("/")):
            if part_index:
                segments.append(([], False, False))
            if part:
                pattern, has_variable, _has_literal = segments[-1]
                segments[-1] = ([*pattern, re.sub(r"([*?\[])", r"[\1]", part)], has_variable, True)
    owner_index = 3 + (forge in FORGE_OWNER_AFTER)
    for index, (_pattern, has_variable, has_literal) in enumerate(segments):
        if has_variable and (not has_literal or (forge in FORGE_HOSTS and index == owner_index)):
            return None
    return tuple(("".join(pattern), has_variable) for pattern, has_variable, _ in segments)


def _pkgbuild_dedupe_keys(finding: Finding) -> set[tuple[object, ...]]:
    """Return the key of a ``PKGBUILD`` finding under each reading of its alias.

    A reading that cuts the value where it holds no host gives a key that names no URL; it is left out, or
    a ``.SRCINFO`` finding about another host with the same gap would match it.
    """
    keys = {_srcinfo_dedupe_key(finding)}
    readings = alias_readings((finding.old_value or "", finding.new_value or ""))
    for reading in readings:
        with alias_reading(reading):
            keys.add(_srcinfo_dedupe_key(finding))
    return {key for key in keys if _names_a_host(key)} if readings else keys


def _names_a_host(key: tuple[object, ...]) -> bool:
    if key[0] == "owner":
        return True
    if key[0] == "repository":
        return key[1] is not None and bool(key[1][0])  # type: ignore[index]
    return not any(str(part).endswith("://") for part in key)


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
    new_checksums_by_suffix = checksum_arrays_by_suffix(arrays.new_state, arrays.suffix_key)

    for old_array in arrays.removed:
        if is_checksum_name(old_array.name) and arrays.suffix_key(old_array.suffix) not in new_checksums_by_suffix:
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
    """Report a suffix whose strongest verifying checksum algorithm got weaker.

    makepkg verifies the sources with every algorithm that has checksums, so
    adding a weaker array beside a stronger one weakens nothing, while emptying
    the stronger one does.
    """
    findings: list[Finding] = []
    old_by_suffix = _checksum_arrays_per_suffix(arrays.old_state, arrays.suffix_key)
    new_by_suffix = _checksum_arrays_per_suffix(arrays.new_state, arrays.suffix_key)
    for suffix in _changed_suffixes(arrays, is_checksum_name):
        old_array = _strongest_verifying(old_by_suffix.get(suffix, ()))
        new_array = _strongest_verifying(new_by_suffix.get(suffix, ()))
        if old_array is None or new_array is None:
            continue
        if _checksum_strength(new_array) >= _checksum_strength(old_array):
            continue
        findings.append(_weakening_finding(old_array, new_array))

    findings.extend(_hidden_emptied_checksums(arrays, old_by_suffix, new_by_suffix, findings))
    return findings


def _hidden_emptied_checksums(
    arrays: DiffArrays,
    old_by_suffix: dict[str, list[ParsedArray]],
    new_by_suffix: dict[str, list[ParsedArray]],
    reported: list[Finding],
) -> list[Finding]:
    """Report an emptied checksum array whose old assignment lies outside the hunk.

    A diff shows ``b2sums=()`` without the ``b2sums`` it empties when that one
    is far away, so the comparison above cannot see that b2 verified before.
    An emptied array stronger than every array that still verifies is taken as
    the algorithm the baseline used.
    """
    reported_suffixes = {arrays.suffix_key(array_suffix(finding.new_value or "")) for finding in reported}
    findings: list[Finding] = []
    for emptied in arrays.added:
        if not is_checksum_name(emptied.name) or emptied.values or emptied.partial:
            continue
        suffix = arrays.suffix_key(emptied.suffix)
        if suffix in reported_suffixes or any(
            array.checksum_algorithm == emptied.checksum_algorithm for array in old_by_suffix.get(suffix, ())
        ):
            continue
        new_array = _strongest_verifying(new_by_suffix.get(suffix, ()))
        if new_array is None or _checksum_strength(new_array) >= _checksum_strength(emptied):
            continue
        findings.append(_weakening_finding(emptied, new_array))
        reported_suffixes.add(suffix)
    return findings


def _strongest_verifying(arrays: list[ParsedArray] | tuple[()]) -> ParsedArray | None:
    """The strongest array that makepkg verifies with: an empty one verifies nothing.

    An array cut by the end of a hunk may hold more values, so it counts.
    """
    return max(
        (array for array in arrays if array.values or array.partial), key=_checksum_strength, default=None,
    )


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
        arrays.suffix_key(array.suffix) for array in (*arrays.removed, *arrays.added) if predicate(array.name)
    )


def _checksum_strength(array: ParsedArray) -> int:
    return CHECKSUM_STRENGTH[array.checksum_algorithm or ""]


def _checksum_arrays_per_suffix(
    arrays: tuple[ParsedArray, ...], suffix_key: Callable[[str], str],
) -> dict[str, list[ParsedArray]]:
    """The checksum arrays of each suffix, one per algorithm."""
    per_suffix: dict[str, list[ParsedArray]] = {}
    for (suffix, _), array in checksum_arrays_by_algorithm(arrays, suffix_key).items():
        per_suffix.setdefault(suffix, []).append(array)
    return per_suffix


def find_checksum_count_mismatches(arrays: DiffArrays) -> list[Finding]:
    findings: list[Finding] = []
    source_arrays = source_arrays_by_suffix(arrays.new_state, arrays.suffix_key)
    checksum_arrays = checksum_arrays_by_suffix(arrays.new_state, arrays.suffix_key)

    for suffix, source_array in source_arrays.items():
        checksum_array = checksum_arrays.get(suffix)
        if checksum_array is not None and _counts_differ(source_array, checksum_array):
            findings.append(_count_mismatch_finding(source_array, checksum_array))

    # Every algorithm is checked, not only the last assigned array of a suffix.
    reported = {finding.line_number for finding in findings}
    for (suffix, _), checksum_array in checksum_arrays_by_algorithm(arrays.new_state, arrays.suffix_key).items():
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
    # A partial array is cut by the end of a diff hunk, so its count is unknown.
    if source_array.partial or checksum_array.partial:
        return False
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
    key = arrays.suffix_key
    old_checksums_by_suffix = checksum_arrays_by_suffix(arrays.old_state, key)
    old_checksums_by_algorithm = checksum_arrays_by_algorithm(arrays.old_state, key)
    new_sources_by_suffix = source_arrays_by_suffix(arrays.new_state, key)
    findings: list[Finding] = []

    for new_value in (value for value in arrays.added_values if is_checksum_name(value.name) and value.value):
        if new_value.value != "SKIP":
            continue
        # makepkg checks each algorithm on its own, so a SKIP replaces the old
        # value of its own algorithm; another algorithm's array stands in only
        # when the baseline had none of this one.
        same_algorithm = old_checksums_by_algorithm.get(
            (key(array_suffix(new_value.name)), checksum_algorithm(new_value.name))
        )
        if same_algorithm is not None:
            old_value = _value_at(same_algorithm, new_value.index)
        else:
            old_value = paired_array_value(new_value, old_checksums_by_suffix, key)
        if old_value != "SKIP":
            source_value = paired_array_value(new_value, new_sources_by_suffix, key)
            findings.append(_skip_added_finding(new_value, old_value, source_value))

    findings.extend(_inherited_checksum_skips(arrays, findings))
    return findings


def _inherited_checksum_skips(arrays: DiffArrays, reported: list[Finding]) -> list[Finding]:
    """Report SKIPs that now apply to a source the baseline verified, or lacked.

    Deleting a source and a checksum, or replacing a source, moves an existing
    SKIP onto another source without adding one, so each SKIP of a suffix whose
    sources or checksums changed is checked against the source it now covers.
    """
    old_sources = source_arrays_by_suffix(arrays.old_state, arrays.suffix_key)
    new_sources = source_arrays_by_suffix(arrays.new_state, arrays.suffix_key)
    old_checksums = checksum_arrays_by_algorithm(arrays.old_state, arrays.suffix_key)
    old_checksums_per_suffix = _checksum_arrays_per_suffix(arrays.old_state, arrays.suffix_key)
    changed = _changed_suffixes(arrays, lambda name: is_source_name(name) or is_checksum_name(name))
    severities = list(Severity)  # most severe first
    # The most severe checksum-skip-added already reported on each line.
    reported_lines: dict[tuple[str | None, int], int] = {}
    for finding in reported:
        line = (finding.filename, finding.line_number)
        reported_lines[line] = min(reported_lines.get(line, len(severities)), severities.index(finding.severity))
    old_positions: dict[str, dict[tuple[tuple[str, str], ...], list[int]]] = {}
    previous: dict[tuple[str, str | None, tuple[tuple[str, str], ...]], str | None] = {}
    findings: list[Finding] = []

    for (suffix, algorithm), new_array in checksum_arrays_by_algorithm(arrays.new_state, arrays.suffix_key).items():
        new_source = new_sources.get(suffix)
        if suffix not in changed or new_source is None:
            continue
        if suffix not in old_positions:
            # Without an old source array, every source is new to the baseline.
            positions: dict[tuple[tuple[str, str], ...], list[int]] = {}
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


def _source_identity(source: str) -> tuple[tuple[str, str], ...]:
    """Compare sources without their alias, and VCS sources without the ref.

    The identity holds the source as each reading of its alias sees it, with the
    name of the reading, so two sources match only when they match in all of them.
    """
    identities = []
    for reading in source_readings(source):
        with alias_reading(reading):
            value = source_without_alias(source)
            if is_vcs_source(value):
                value = value.partition("#")[0]
            identities.append((reading, value))
    return tuple(identities)


def _value_at(array: ParsedArray, index: int) -> str | None:
    return array.values[index].value if index < len(array.values) else None


def _skip_added_finding(new_value: ArrayValue, old_value: str | None, source: str | None) -> Finding:
    severity = Severity.MEDIUM if is_vcs_in_every_reading(source) else Severity.HIGH
    return diff_finding(
        rule_id="checksum-skip-added",
        severity=severity,
        message="Checksum SKIP added",
        hint=checksum_skip_hint(severity, added=True),
        location=new_value,
        old_value=old_value,
        new_value=new_value.value,
    )
