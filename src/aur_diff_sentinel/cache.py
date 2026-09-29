from __future__ import annotations

import difflib
import filecmp
import os
import re
import shutil
import tempfile
import unicodedata
from collections.abc import Callable
from pathlib import Path

from aur_diff_sentinel.pkgbuild_syntax import physical_lines, split_array_values
from aur_diff_sentinel.provider import (
    AurUpdate,
    BytesCommandRunner,
    CommandRunner,
    default_bytes_runner,
    default_runner,
    validate_package_name,
)


Fetcher = Callable[[AurUpdate, Path], None]
INSTALL_FIELD_RE = re.compile(r"^\s*install\s*=\s*(.*)$", re.MULTILINE)

BASELINE_VERSION_FILE = ".aur-sentinel-baseline-version"
MAX_METADATA_SCAN_BYTES = 512 * 1024
VERSION_FIELD_RE = re.compile(r"^(epoch|pkgver|pkgrel)\s*=\s*(.*?)\s*$")
# Unicode categories that can manipulate a terminal or forge report lines
# (control, format, line separator, paragraph separator) when embedded in a
# package-controlled file name. A metadata path containing any of these is
# always an analysis error, never silently skipped or copied into a baseline.
_PATH_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})


class CacheMutationError(RuntimeError):
    """A cache write or rollback failure that must abort the current operation."""


def default_cache_root() -> Path:
    xdg_cache_home = os.environ.get("XDG_CACHE_HOME")
    if xdg_cache_home:
        return Path(xdg_cache_home) / "aur-diff-sentinel"
    return Path.home() / ".cache" / "aur-diff-sentinel"


class AurCache:
    def __init__(
        self,
        root: Path | None = None,
        *,
        runner: CommandRunner = default_runner,
        bytes_runner: BytesCommandRunner = default_bytes_runner,
        fetcher: Fetcher | None = None,
    ) -> None:
        self.root = root or default_cache_root()
        self.runner = runner
        self.bytes_runner = bytes_runner
        self.fetcher = fetcher or self._default_fetcher

    def baseline_dir(self, package: str) -> Path:
        return self._package_dir("baselines", package)

    def latest_dir(self, package: str) -> Path:
        return self._package_dir("latest", package)

    def reviewed_cached_packages(self) -> list[str]:
        baseline_root = self.root / "baselines"
        latest_root = self.root / "latest"
        if not baseline_root.exists() or not latest_root.exists():
            return []
        return sorted(
            path.name
            for path in latest_root.iterdir()
            if path.is_dir()
            and is_valid_package_name(path.name)
            and (baseline_root / path.name).is_dir()
        )

    def cached_candidate_packages(self) -> list[str]:
        """Valid package names cached under ``latest/`` that have no review baseline yet."""
        baseline_root = self.root / "baselines"
        latest_root = self.root / "latest"
        if not latest_root.exists():
            return []
        return sorted(
            path.name
            for path in latest_root.iterdir()
            if path.is_dir()
            and is_valid_package_name(path.name)
            and not (baseline_root / path.name).is_dir()
        )

    def fetch_latest(self, update: AurUpdate) -> Path:
        latest_dir = self.latest_dir(update.package)
        _replace_tree(
            latest_dir,
            self.root,
            lambda staging: self.fetcher(update, staging),
        )
        return latest_dir

    def has_baseline(self, package: str) -> bool:
        return self.baseline_dir(package).exists()

    def baseline_version(self, package: str) -> str | None:
        version_file = self.baseline_dir(package) / BASELINE_VERSION_FILE
        text, problem = read_metadata(version_file)
        if problem is not None:
            return None
        version = text.strip()
        return version or None

    def latest_version(self, package: str) -> str | None:
        latest_dir = self.latest_dir(package)
        for path_name in (".SRCINFO", "PKGBUILD"):
            path = latest_dir / path_name
            text, problem = read_metadata(path)
            if problem is not None:
                continue
            version = metadata_version(text)
            if version:
                return version
        return None

    def initialize_baseline_from_installed_version(
        self,
        update: AurUpdate,
        latest_dir: Path,
    ) -> bool:
        commit = find_commit_for_version(
            latest_dir, update.old_version, runner=self.runner, bytes_runner=self.bytes_runner
        )
        if commit is None:
            return False

        baseline_dir = self.baseline_dir(update.package)
        def populate(staging: Path) -> None:
            snapshot_commit(latest_dir, commit, staging, runner=self.runner, bytes_runner=self.bytes_runner)
            (staging / BASELINE_VERSION_FILE).write_text(update.old_version, encoding="utf-8")

        _replace_tree(baseline_dir, self.root, populate)
        return True

    def refresh_baseline(self, update: AurUpdate, latest_dir: Path) -> None:
        baseline_dir = self.baseline_dir(update.package)
        def populate(staging: Path) -> None:
            copy_metadata_tree(latest_dir, staging)
            (staging / BASELINE_VERSION_FILE).write_text(update.new_version, encoding="utf-8")

        _replace_tree(baseline_dir, self.root, populate)

    def prune_package(self, package: str) -> None:
        for path in (self.baseline_dir(package), self.latest_dir(package)):
            if path.exists():
                shutil.rmtree(path)

    def diff_baseline_to_latest(
        self, package: str, latest_dir: Path
    ) -> tuple[str, list[str]]:
        return unified_diff_dirs(self.baseline_dir(package), latest_dir)

    def _default_fetcher(self, update: AurUpdate, target: Path) -> None:
        result = self.runner(
            [
                "git",
                "clone",
                "--quiet",
                f"https://aur.archlinux.org/{update.package}.git",
                str(target),
            ]
        )
        if result.returncode != 0:
            error = result.stderr.strip() or result.stdout.strip() or "unknown git error"
            raise RuntimeError(f"failed to fetch {update.package}: {error}")

    def _package_dir(self, namespace: str, package: str) -> Path:
        validate_package_name(package)
        root = self.root / namespace
        path = root / package
        _ensure_path_within(path, self.root)
        return path


def find_commit_for_version(
    repo_dir: Path,
    version: str,
    *,
    runner: CommandRunner = default_runner,
    bytes_runner: BytesCommandRunner = default_bytes_runner,
) -> str | None:
    result = runner(["git", "-C", str(repo_dir), "rev-list", "HEAD"])
    if result.returncode != 0:
        raise RuntimeError("failed to enumerate baseline history")

    for commit in result.stdout.splitlines():
        tree = runner(["git", "-C", str(repo_dir), "ls-tree", "--name-only", commit])
        if tree.returncode != 0:
            raise RuntimeError(f"failed to list baseline commit {commit}")
        available = set(tree.stdout.splitlines())
        for path in (".SRCINFO", "PKGBUILD"):
            if path not in available:
                continue
            file_result = bytes_runner(["git", "-C", str(repo_dir), "show", f"{commit}:{path}"])
            if file_result.returncode != 0:
                raise RuntimeError(f"failed to read baseline metadata {commit}:{path}")
            text = file_result.stdout.decode("utf-8", errors="replace")
            if metadata_version(text) == version:
                return commit

    return None


def snapshot_commit(
    repo_dir: Path,
    commit: str,
    target: Path,
    *,
    runner: CommandRunner = default_runner,
    bytes_runner: BytesCommandRunner = default_bytes_runner,
) -> None:
    paths_result = runner(["git", "-C", str(repo_dir), "ls-tree", "-r", "--name-only", commit])
    if paths_result.returncode != 0:
        error = paths_result.stderr.strip() or paths_result.stdout.strip() or "unknown git error"
        raise RuntimeError(f"failed to list files for baseline commit: {error}")

    target.mkdir(parents=True, exist_ok=True)
    for relative_path in paths_result.stdout.splitlines():
        path_obj = Path(relative_path)
        if not _is_metadata_path_allowed(path_obj):
            continue
        if has_unsafe_path_characters(path_obj):
            raise RuntimeError(describe_unsafe_metadata_path(path_obj))
        file_result = bytes_runner(["git", "-C", str(repo_dir), "show", f"{commit}:{relative_path}"])
        if file_result.returncode != 0:
            raise RuntimeError(f"failed to read baseline metadata {commit}:{relative_path}")
        destination = target / relative_path
        _ensure_path_within(destination, target)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(file_result.stdout)


def metadata_version(text: str) -> str | None:
    epoch: str | None = None
    epoch_present = False
    pkgver: str | None = None
    pkgrel: str | None = None

    for raw_line in physical_lines(text):
        match = VERSION_FIELD_RE.match(raw_line.strip())
        if match is None:
            continue
        name, raw_value = match.groups()
        value = _unquote_metadata_value(raw_value)
        if name == "epoch":
            epoch = value
            epoch_present = True
        elif name == "pkgver":
            pkgver = value
        else:
            pkgrel = value

    if not pkgver or not pkgrel:
        return None
    if not epoch_present:
        return f"{pkgver}-{pkgrel}"
    if epoch is None or not epoch.isdecimal():
        return None
    normalized_epoch = int(epoch)
    prefix = f"{normalized_epoch}:" if normalized_epoch else ""
    return f"{prefix}{pkgver}-{pkgrel}"


def _unquote_metadata_value(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def copy_metadata_tree(source: Path, target: Path) -> None:
    target.mkdir(parents=True, exist_ok=True)
    for path in _metadata_paths(source):
        relative_path = path.relative_to(source)
        if has_unsafe_path_characters(relative_path):
            raise RuntimeError(describe_unsafe_metadata_path(relative_path))
        destination = target / relative_path
        _ensure_path_within(destination, target)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, destination)


def unified_diff_dirs(old_dir: Path, new_dir: Path) -> tuple[str, list[str]]:
    """Return a bounded text diff and any files that could not be analyzed.

    Files that are byte-identical are skipped without reading them as text, so a
    binary file untouched by an update never blocks review. Any changed or added
    file that is not valid UTF-8 or exceeds the scan limit is an analysis error,
    so content is never silently hidden from review. Symlinks and I/O errors
    always block analysis. A path whose name contains a terminal
    control/format character is always an analysis error (never analyzed), so it
    can never forge report output. A candidate file skipped by name (see
    ``rejected_metadata_paths``) is an analysis error for the same reason. A
    file deleted by the update no longer exists in the candidate, so its
    baseline-side read problem is not reported: there is no current content to
    review, and reporting it would block every later refresh permanently.
    """
    lines: list[str] = []
    errors: list[str] = [
        describe_rejected_metadata_path(relative_path)
        for relative_path in rejected_metadata_paths(new_dir)
    ]
    for relative_path in sorted(_relative_metadata_paths(old_dir) | _relative_metadata_paths(new_dir)):
        if has_unsafe_path_characters(relative_path):
            errors.append(describe_unsafe_metadata_path(relative_path))
            continue

        old_path = old_dir / relative_path
        new_path = new_dir / relative_path
        old_exists = old_path.exists() or old_path.is_symlink()
        new_exists = new_path.exists() or new_path.is_symlink()

        if (
            old_exists
            and new_exists
            and not old_path.is_symlink()
            and not new_path.is_symlink()
        ):
            try:
                if filecmp.cmp(old_path, new_path, shallow=False):
                    continue
            except OSError:
                pass  # fall through so the read below surfaces the I/O error

        old_text, old_error = _diff_metadata_text(old_path, relative_path, "baseline")
        new_text, new_error = _diff_metadata_text(new_path, relative_path, "candidate")
        if old_error and not new_exists:
            # Deleted by the update: keeping the error would block every later
            # refresh from the same baseline without any content left to review.
            old_error = None
        errors.extend(error for error in (old_error, new_error) if error)
        if old_error or new_error:
            continue
        if old_exists == new_exists and old_text == new_text:
            continue

        old_lines = physical_lines(old_text, keepends=True)
        new_lines = physical_lines(new_text, keepends=True)
        lines.extend(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"a/{relative_path.as_posix()}" if old_exists else "/dev/null",
                tofile=f"b/{relative_path.as_posix()}" if new_exists else "/dev/null",
                lineterm="",
            )
        )

    return "\n".join(line.rstrip("\n") for line in lines), errors


def _metadata_paths(root: Path, *, include_symlinks: bool = False) -> list[Path]:
    if not root.exists():
        return []
    return [
        path
        for path in root.rglob("*")
        if (path.is_file() or include_symlinks and path.is_symlink())
        and (include_symlinks or not path.is_symlink())
        and _is_metadata_path_allowed(path.relative_to(root))
    ]


def _relative_metadata_paths(root: Path) -> set[Path]:
    return {path.relative_to(root) for path in _metadata_paths(root, include_symlinks=True)}


def read_metadata_text(
    path: Path,
    relative_path: Path,
    source: str,
) -> tuple[str, str | None]:
    """Read bounded UTF-8 metadata, returning a user-facing error instead of hiding it."""
    text, problem = read_metadata(path)
    if problem is None:
        return text, None
    return "", f"{source} metadata {relative_path}: {problem}"


def read_metadata(path: Path) -> tuple[str, str | None]:
    """Read bounded UTF-8 metadata without newline translation.

    Returns ``(text, problem)``: a non-UTF-8 or oversize file, a symlink, and
    an I/O error all yield a problem, so callers must treat every problem as
    an analysis error rather than silently skipping the file.
    """
    if path.is_symlink():
        return "", "symbolic links are not analyzed"
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return "", None
    except OSError as exc:
        return "", f"cannot be read: {exc}"
    if size > MAX_METADATA_SCAN_BYTES:
        return "", f"exceeds the {MAX_METADATA_SCAN_BYTES}-byte scan limit"
    try:
        return path.read_bytes().decode("utf-8"), None
    except OSError as exc:
        return "", f"cannot be read: {exc}"
    except UnicodeDecodeError:
        return "", "is not valid UTF-8"


def _diff_metadata_text(
    path: Path,
    relative_path: Path,
    source: str,
) -> tuple[str, str | None]:
    """Read metadata for ``unified_diff_dirs``, surfacing every problem as an error."""
    return read_metadata_text(path, relative_path, source)


def install_script_references(directory: Path) -> set[str]:
    """Return the ``install=`` scriptlet filenames declared by PKGBUILD/.SRCINFO.

    Used only as the scriptlet execution context for rules; it never influences
    analysis completeness. Each value is parsed with ``split_array_values`` so
    quoting is handled (``install="foo".gif`` yields ``foo.gif``, and
    ``install=foo.install`` yields ``foo.install``).
    """
    references: set[str] = set()
    for name in ("PKGBUILD", ".SRCINFO"):
        text, error = read_metadata_text(directory / name, Path(name), "metadata")
        if error:
            continue
        for raw_value in INSTALL_FIELD_RE.findall(text):
            references.update(split_array_values(raw_value))
    return references


def has_unsafe_path_characters(path: Path) -> bool:
    """Return whether any component of ``path`` contains a control/format character.

    Such characters (Unicode categories Cc, Cf, Zl, Zp -- including ``\\n``
    and ``\\r``) let a package-controlled file name manipulate a terminal or
    forge report output (e.g. an extra ``Summary:`` line). A path like this is
    always an analysis error and is never analyzed, copied into a baseline, or
    silently skipped.
    """
    return any(
        unicodedata.category(char) in _PATH_UNSAFE_CATEGORIES
        for part in path.parts
        for char in part
    )


def describe_unsafe_metadata_path(path: Path) -> str:
    """Return the analysis-error message for a path flagged by ``has_unsafe_path_characters``."""
    return (
        f"metadata path {path.as_posix()!r} contains characters unsafe for reporting "
        "and was not analyzed"
    )


def metadata_file_paths(root: Path) -> list[Path]:
    """Return every allowed (non-symlink) metadata file under ``root``."""
    return _metadata_paths(root)


def rejected_metadata_paths(root: Path) -> list[Path]:
    """Return metadata paths under ``root`` that are skipped by name.

    ``_is_metadata_path_allowed`` drops a file whose name contains a backslash
    or matches the sentinel's own baseline marker. Skipping is right for the
    cache's own bookkeeping and for writes, but on the candidate side it would
    silently exclude package content (an install scriptlet named
    ``evil\\helper.install``, or a package shipping
    ``.aur-sentinel-baseline-version``), so callers turn these into analysis
    errors instead.
    """
    if not root.exists():
        return []
    rejected: list[Path] = []
    for path in root.rglob("*"):
        relative = path.relative_to(root)
        if path.is_dir() and not path.is_symlink():
            continue
        if ".git" in relative.parts or _is_metadata_path_allowed(relative):
            continue
        rejected.append(relative)
    return sorted(rejected)


def describe_rejected_metadata_path(path: Path) -> str:
    """Return the analysis-error message for a path dropped by name."""
    return (
        f"metadata path {path.as_posix()!r} is reserved or unsupported by name "
        "and was not analyzed"
    )


def is_valid_package_name(package: str) -> bool:
    try:
        validate_package_name(package)
    except RuntimeError:
        return False
    return True


def _is_metadata_path_allowed(path: Path) -> bool:
    return (
        bool(path.parts)
        and not path.is_absolute()
        and ".." not in path.parts
        and "\\" not in path.as_posix()
        and ".git" not in path.parts
        and path.name != BASELINE_VERSION_FILE
    )


def _ensure_path_within(path: Path, root: Path) -> None:
    resolved_path = path.resolve()
    resolved_root = root.resolve()
    if resolved_path != resolved_root and resolved_root not in resolved_path.parents:
        raise CacheMutationError(f"refusing to write outside cache directory: {path}")


def _replace_tree(
    target: Path,
    root: Path,
    populate: Callable[[Path], None],
) -> None:
    """Roll back handled replacement failures; this is not crash- or concurrency-atomic."""
    _ensure_path_within(target, root)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix=f".{target.name}-", dir=target.parent))
    except OSError as exc:
        raise CacheMutationError(f"failed to prepare cache replacement for {target}: {exc}") from exc
    staging = work / "new"
    backup = work / "old"
    preserve_backup = False
    try:
        populate(staging)
        if not staging.is_dir():
            raise RuntimeError(f"cache staging tree was not created: {target}")
        if target.exists() or target.is_symlink():
            target.rename(backup)
        try:
            staging.rename(target)
        except OSError as exc:
            if backup.exists() or backup.is_symlink():
                try:
                    backup.rename(target)
                except OSError as rollback_error:
                    preserve_backup = True
                    raise CacheMutationError(
                        f"failed to replace cache tree and rollback; backup preserved at {backup}: "
                        f"{rollback_error}"
                    ) from exc
            raise
    except OSError as exc:
        raise CacheMutationError(f"failed to replace cache tree {target}: {exc}") from exc
    finally:
        if not preserve_backup:
            shutil.rmtree(work, ignore_errors=True)
