from __future__ import annotations

import filecmp
import functools
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from aur_diff_sentinel.array_context_diff import array_views
from aur_diff_sentinel.cache import (
    MAX_METADATA_SCAN_BYTES,
    AurCache,
    CacheMutationError,
    describe_rejected_metadata_path,
    describe_unsafe_metadata_path,
    has_unsafe_path_characters,
    install_script_references,
    metadata_file_paths,
    read_metadata_text,
    rejected_metadata_paths,
)
from aur_diff_sentinel.metadata_diff import analyze_metadata_tree_changes
from aur_diff_sentinel.models import Finding, dedupe_findings
from aur_diff_sentinel.provider import AurUpdate, is_aur_package, installed_version
from aur_diff_sentinel.scanner import scan_diff_text, scan_text
from aur_diff_sentinel.unified_diff import iter_diff_files


NO_CACHED_BASELINE = "none"

InstalledVersionGetter = Callable[[str], str | None]
AurPackageChecker = Callable[[str], bool]


@dataclass(frozen=True)
class RefreshCandidate:
    update: AurUpdate
    latest_dir: Path


@dataclass
class PackageReview:
    update: AurUpdate
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    analysis_errors: list[str] = field(default_factory=list)
    baseline_refreshed: bool = False
    refresh_blocked: bool = False


@dataclass
class UpdateReviewResult:
    reviews: list[PackageReview]
    cache_refresh: bool = False
    pending_update_count: int = 0

    @property
    def findings(self) -> list[Finding]:
        return [finding for review in self.reviews for finding in review.findings]

    @property
    def has_findings(self) -> bool:
        return any(review.findings for review in self.reviews)

    @property
    def refresh_blocked(self) -> bool:
        return any(review.refresh_blocked for review in self.reviews)

    @property
    def analysis_incomplete(self) -> bool:
        return any(review.analysis_errors for review in self.reviews)


@dataclass(frozen=True)
class CachedReview:
    """One package analyzed again from the cache; ``diff_text`` is None without a baseline."""

    review: PackageReview
    latest_dir: Path
    diff_text: str | None = None
    same_as_baseline: bool = False


def review_cached_package(
    package: str,
    cache: AurCache,
    *,
    aur_package_checker: AurPackageChecker = is_aur_package,
) -> CachedReview:
    """Analyze again a package cached by ``updates``, without fetching or writing anything."""
    latest_dir = cache.latest_dir(package)
    if not latest_dir.is_dir():
        raise RuntimeError(
            f"no cached metadata for {package}; "
            "run `aur-diff-sentinel updates` first, while its update is pending"
        )
    has_baseline = cache.has_baseline(package)
    old_version = cache.baseline_version(package) if has_baseline else NO_CACHED_BASELINE
    new_version = cache.latest_version(package)
    review = PackageReview(AurUpdate(package, old_version or "unknown", new_version or "unknown"))
    if old_version is None:
        review.analysis_errors.append("cached baseline version could not be determined")
    if new_version is None:
        review.analysis_errors.append("cached candidate version could not be determined")
    if review.analysis_errors:
        return CachedReview(review, latest_dir)

    if not has_baseline:
        review.notes.append(
            "No review baseline is cached: current AUR metadata was scanned, without an update diff."
        )
        review.findings, review.analysis_errors = _scan_latest_metadata(latest_dir)
        return CachedReview(review, latest_dir)
    review.findings, review.analysis_errors, diff_text = _review_metadata_changes(
        cache, package, latest_dir, functools.lru_cache(maxsize=None)(aur_package_checker)
    )
    same_as_baseline = _same_metadata(cache.baseline_dir(package), latest_dir)
    return CachedReview(review, latest_dir, diff_text, same_as_baseline)


def _same_metadata(old_dir: Path, new_dir: Path) -> bool:
    """Compare names and bytes: an added empty file, for example, leaves no trace in a text diff."""
    names, new_names = (
        {path.relative_to(root) for path in metadata_file_paths(root)} for root in (old_dir, new_dir)
    )
    return names == new_names and all(
        filecmp.cmp(old_dir / name, new_dir / name, shallow=False) for name in names
    )


def review_updates(
    updates: list[AurUpdate],
    cache: AurCache,
    *,
    aur_package_checker: AurPackageChecker = is_aur_package,
) -> UpdateReviewResult:
    """Review updates without installing packages or advancing existing baselines."""
    aur_package_checker = functools.lru_cache(maxsize=None)(aur_package_checker)
    reviews: list[PackageReview] = []

    for update in updates:
        latest_dir, failed_review = _fetch_candidate_metadata(update, cache)
        if failed_review is not None:
            reviews.append(failed_review)
            continue
        assert latest_dir is not None
        review = PackageReview(update=update)
        baseline_available = cache.has_baseline(update.package)

        if not baseline_available:
            try:
                initialized = cache.initialize_baseline_from_installed_version(update, latest_dir)
            except CacheMutationError:
                raise
            except RuntimeError as exc:
                review.analysis_errors.append(f"baseline reconstruction failed: {exc}")
                review.notes.append("Review baseline was not reconstructed; candidate metadata was not analyzed.")
                reviews.append(review)
                continue
            if initialized:
                baseline_available = True
                review.notes.append(
                    f"Initialized review baseline for installed version {update.old_version}."
                )
            else:
                review.notes.append(
                    f"No review baseline could be found for installed version {update.old_version}."
                )
                review.notes.append(
                    "Current AUR metadata was scanned, but no update diff was reviewed."
                )
        if baseline_available:
            review.findings, review.analysis_errors, _ = _review_metadata_changes(
                cache, update.package, latest_dir, aur_package_checker
            )
        else:
            review.findings, review.analysis_errors = _scan_latest_metadata(latest_dir)

        reviews.append(review)

    return UpdateReviewResult(reviews=reviews)


def refresh_reviewed_baselines(
    updates: list[AurUpdate],
    cache: AurCache,
    *,
    force: bool = False,
    installed_version_getter: InstalledVersionGetter | None = None,
    aur_package_checker: AurPackageChecker = is_aur_package,
) -> UpdateReviewResult:
    """Refresh only complete reviewed metadata matching installed versions."""
    installed_version_getter = installed_version_getter or installed_version
    aur_package_checker = functools.lru_cache(maxsize=None)(aur_package_checker)
    reviews: list[PackageReview] = []
    for candidate in _refresh_candidates(updates, cache):
        if isinstance(candidate, PackageReview):
            reviews.append(candidate)
            continue
        reviews.append(
            _refresh_candidate(
                candidate,
                cache,
                force=force,
                installed_version_getter=installed_version_getter,
                aur_package_checker=aur_package_checker,
            )
        )

    return UpdateReviewResult(
        reviews=reviews,
        cache_refresh=True,
        pending_update_count=len(updates),
    )


def _refresh_candidates(
    updates: list[AurUpdate],
    cache: AurCache,
) -> list[RefreshCandidate | PackageReview]:
    candidates: list[RefreshCandidate | PackageReview] = []
    pending_packages: set[str] = set()

    for update in updates:
        pending_packages.add(update.package)
        latest_dir, failed_review = _fetch_candidate_metadata(update, cache)
        if failed_review is not None:
            failed_review.refresh_blocked = True
            failed_review.notes.append("Review baseline was not refreshed.")
            candidates.append(failed_review)
            continue
        assert latest_dir is not None
        latest_version = cache.latest_version(update.package)
        if latest_version is None:
            candidates.append(PackageReview(
                update=AurUpdate(update.package, update.old_version, update.new_version),
                analysis_errors=["cached candidate version could not be determined"],
                notes=["Review baseline was not refreshed."],
                refresh_blocked=True,
            ))
            continue
        candidates.append(
            RefreshCandidate(
                update=AurUpdate(update.package, update.old_version, latest_version),
                latest_dir=latest_dir,
            )
        )

    for package in cache.reviewed_cached_packages():
        if package in pending_packages:
            continue
        baseline_version = cache.baseline_version(package)
        latest_version = cache.latest_version(package)
        if baseline_version is None or latest_version is None:
            errors = []
            if baseline_version is None:
                errors.append("cached baseline version could not be determined")
            if latest_version is None:
                errors.append("cached candidate version could not be determined")
            candidates.append(PackageReview(
                update=AurUpdate(package, baseline_version or "unknown", latest_version or "unknown"),
                analysis_errors=errors,
                notes=["Review baseline was not refreshed."],
                refresh_blocked=True,
            ))
            continue
        candidates.append(
            RefreshCandidate(
                update=AurUpdate(package, baseline_version, latest_version),
                latest_dir=cache.latest_dir(package),
            )
        )

    for package in cache.cached_candidate_packages():
        if package in pending_packages:
            continue
        latest_version = cache.latest_version(package)
        if latest_version is None:
            candidates.append(PackageReview(
                update=AurUpdate(package, "none", "unknown"),
                analysis_errors=["cached candidate version could not be determined"],
                notes=["Review baseline was not refreshed."],
                refresh_blocked=True,
            ))
            continue
        candidates.append(
            RefreshCandidate(
                update=AurUpdate(package, "none", latest_version),
                latest_dir=cache.latest_dir(package),
            )
        )

    return candidates


def _fetch_candidate_metadata(
    update: AurUpdate,
    cache: AurCache,
) -> tuple[Path | None, PackageReview | None]:
    try:
        return cache.fetch_latest(update), None
    except CacheMutationError:
        raise
    except RuntimeError as exc:
        return None, PackageReview(
            update=update,
            notes=["Candidate metadata was not analyzed."],
            analysis_errors=[f"candidate metadata fetch failed: {exc}"],
        )


def _refresh_candidate(
    candidate: RefreshCandidate,
    cache: AurCache,
    *,
    force: bool,
    installed_version_getter: InstalledVersionGetter,
    aur_package_checker: AurPackageChecker,
) -> PackageReview:
    update = candidate.update
    review = PackageReview(update=update)
    has_baseline = cache.has_baseline(update.package)

    if has_baseline and update.old_version == update.new_version:
        review.notes.append("Review baseline already matches reviewed metadata.")
        return review

    current_installed_version = installed_version_getter(update.package)
    if current_installed_version != update.new_version:
        if current_installed_version is None:
            review.notes.append("Installed package version could not be determined.")
        else:
            review.notes.append(
                f"Installed version is {current_installed_version}, "
                f"but reviewed metadata is {update.new_version}."
            )
        review.notes.append("Review baseline was not refreshed.")
        return review

    if has_baseline:
        review.findings, review.analysis_errors, _ = _review_metadata_changes(
            cache, update.package, candidate.latest_dir, aur_package_checker
        )
    else:
        review.findings, review.analysis_errors = _scan_latest_metadata(candidate.latest_dir)
    if review.analysis_errors:
        review.refresh_blocked = True
        review.notes.append("Review baseline was not refreshed because analysis was incomplete.")
        return review
    if review.findings and not force:
        review.refresh_blocked = True
        review.notes.append("Review baseline was not refreshed.")
        return review

    cache.refresh_baseline(update, candidate.latest_dir)
    review.baseline_refreshed = True
    if has_baseline:
        review.notes.append(
            f"Refreshed review baseline for installed version {update.new_version}."
        )
    else:
        review.notes.append(
            f"Initialized review baseline from reviewed metadata for installed version {update.new_version}."
        )
    return review


def _review_metadata_changes(
    cache: AurCache,
    package: str,
    latest_dir: Path,
    aur_package_checker: AurPackageChecker,
) -> tuple[list[Finding], list[str], str]:
    diff_text, errors = cache.diff_baseline_to_latest(package, latest_dir)
    scriptlet_files = install_script_references(latest_dir)
    findings: list[Finding] = []
    if diff_text:
        new_texts = _new_texts_from_latest_dir(diff_text, latest_dir)
        old_texts = _old_texts_from_baseline_dir(diff_text, cache.baseline_dir(package))
        views, array_errors = array_views(diff_text, old_texts, new_texts)
        errors = [*errors, *array_errors]
        findings = scan_diff_text(
            diff_text,
            scriptlet_files=scriptlet_files,
            is_aur_package=aur_package_checker,
            new_texts=new_texts,
            array_views=views,
        )
    findings.extend(analyze_metadata_tree_changes(cache.baseline_dir(package), latest_dir))
    return dedupe_findings(findings), list(dict.fromkeys(errors)), diff_text


def _new_texts_from_latest_dir(diff_text: str, latest_dir: Path) -> dict[str, str]:
    """Map each diff file present in ``latest_dir`` to its full new-version text.

    Lets ``scan_diff_text`` derive an added line's function context from the
    complete candidate file instead of only the diff's local hunk context.
    Files outside ``latest_dir`` (deleted files, unreadable or oversized
    metadata) are simply omitted; the diff-local tracker is used for them. A
    path is also omitted, rather than trusted, unless it stays under
    ``latest_dir`` once resolved, no component of it (including the file
    itself) is a symlink, and it is a regular file: this is only a best-effort
    context hint, so a diff-mentioned filename must never be allowed to read
    an arbitrary path via a symlinked directory. The read itself is bounded to
    ``MAX_METADATA_SCAN_BYTES + 1`` bytes rather than trusting ``stat()``
    size, since a special file (e.g. a ``/dev/zero``-like target) can report a
    size of 0 while still yielding unbounded content.
    """
    return _diff_file_texts(
        (file.new_filename for file in iter_diff_files(diff_text)), latest_dir
    )


def _old_texts_from_baseline_dir(diff_text: str, baseline_dir: Path) -> dict[str, str]:
    """Map each diff file present in ``baseline_dir`` to its full old-version text.

    Applies the same path, symlink and size safeguards as
    ``_new_texts_from_latest_dir``.
    """
    return _diff_file_texts(
        (file.old_filename for file in iter_diff_files(diff_text)), baseline_dir
    )


def _diff_file_texts(filenames: Iterable[str | None], directory: Path) -> dict[str, str]:
    texts: dict[str, str] = {}
    resolved_root = directory.resolve()
    for relative_path in filenames:
        if not relative_path:
            continue
        path = Path(relative_path)
        if path.is_absolute() or ".." in path.parts:
            continue
        candidate = directory / path
        if not _is_safe_candidate_file(candidate, directory, resolved_root):
            continue
        text = _read_bounded_text(candidate)
        if text is not None:
            texts[relative_path] = text
    return texts


def _is_safe_candidate_file(candidate: Path, latest_dir: Path, resolved_root: Path) -> bool:
    current = candidate
    while current != latest_dir:
        if current.is_symlink():
            return False
        parent = current.parent
        if parent == current:
            return False  # walked past the filesystem root without reaching latest_dir
        current = parent
    try:
        resolved_candidate = candidate.resolve()
    except OSError:
        return False
    if resolved_candidate != resolved_root and resolved_root not in resolved_candidate.parents:
        return False
    return candidate.is_file()


def _read_bounded_text(path: Path) -> str | None:
    try:
        with path.open("rb") as file:
            payload = file.read(MAX_METADATA_SCAN_BYTES + 1)
    except OSError:
        return None
    if len(payload) > MAX_METADATA_SCAN_BYTES:
        return None
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _scan_latest_metadata(latest_dir: Path) -> tuple[list[Finding], list[str]]:
    """Scan a candidate tree with no review baseline yet (bootstrap/first scan).

    Every allowed metadata file is treated exactly like a changed/added file in
    ``unified_diff_dirs``: a path with unsafe characters, a symlink, and a file
    that is not valid UTF-8 or exceeds the scan limit are all analysis errors,
    and every readable text file is rule-scanned with the ``install=`` scriptlet
    context. This keeps the no-baseline bootstrap scan exactly as strict as the
    diff path, so it can never silently skip metadata content.
    """
    findings: list[Finding] = []
    errors: list[str] = [
        f"candidate metadata {_display_path(relative)}: symbolic links are not analyzed"
        for relative in _symlinked_paths(latest_dir)
    ]
    errors.extend(
        describe_rejected_metadata_path(relative)
        for relative in rejected_metadata_paths(latest_dir)
    )
    scriptlet_files = install_script_references(latest_dir)
    for path in metadata_file_paths(latest_dir):
        relative = path.relative_to(latest_dir)
        if has_unsafe_path_characters(relative):
            errors.append(describe_unsafe_metadata_path(relative))
            continue
        text, error = read_metadata_text(path, relative, "candidate")
        if error:
            errors.append(error)
            continue
        findings.extend(
            scan_text(text, filename=relative.as_posix(), scriptlet_files=scriptlet_files)
        )

    findings.extend(analyze_metadata_tree_changes(latest_dir / ".aur-sentinel-empty-baseline", latest_dir))
    return dedupe_findings(findings), list(dict.fromkeys(errors))


def _display_path(relative: Path) -> str:
    """Render a package-controlled path in a message without unsafe characters.

    A name containing control/format characters (git allows ``\\n`` in file
    names) would otherwise inject lines into the reviewer-facing report; such a
    path is quoted instead.
    """
    text = relative.as_posix()
    return repr(text) if has_unsafe_path_characters(relative) else text


def _symlinked_paths(latest_dir: Path) -> list[Path]:
    """Return every symlink under ``latest_dir`` (excluding ``.git``), sorted.

    Bootstrapping a baseline must never silently skip a symlink: a symlink
    would never otherwise be read and never block analysis, unlike
    ``unified_diff_dirs``, which blocks on every symlink.
    """
    if not latest_dir.exists():
        return []
    return sorted(
        path.relative_to(latest_dir)
        for path in latest_dir.rglob("*")
        if path.is_symlink() and ".git" not in path.relative_to(latest_dir).parts
    )
