"""Collect the text that ``investigate`` sends: findings, diff and package files."""

from __future__ import annotations

import codecs
import secrets
from dataclasses import dataclass
from pathlib import Path

from aur_diff_sentinel.cache import metadata_file_paths
from aur_diff_sentinel.pkgbuild_syntax import physical_lines
from aur_diff_sentinel.report import format_update_review, terminal_safe
from aur_diff_sentinel.update_review import CachedReview, UpdateReviewResult


MAX_EVIDENCE_BYTES = 100_000

_WITH_DIFF = (
    "The files after the update are shown with line numbers, which are not part of the files. "
    "A file shown there that is not in the diff did not change in this update, unless it is empty."
)
_WITHOUT_DIFF = (
    "No previous version is available, so there is no diff: describe what the package does now "
    "and do not guess what changed. The files are shown with line numbers, which are not part "
    "of the files."
)


@dataclass(frozen=True)
class Evidence:
    text: str
    files: list[str]
    named_only: list[str]

    @property
    def size(self) -> int:
        return len(self.text.encode("utf-8"))


def build_evidence(cached: CachedReview) -> Evidence:
    """Return the complete text to send, or raise: it is never cut to fit the limit.

    Package text cannot pass for the text around it: the closing marker holds a
    random token, file lines start with their number, and diff lines with their
    diff sign. Control characters are sent as visible escapes.
    """
    if cached.review.analysis_errors:
        raise RuntimeError("the analysis is incomplete")

    report = format_update_review(
        UpdateReviewResult([cached.review]), verbose=True, explain=True
    )
    parts = [f"# Scanner report\n\n{report}"]
    if cached.diff_text is not None:
        parts.append(f"# Metadata diff, reviewed version to candidate\n\n{cached.diff_text}")

    files: list[str] = []
    named_only: list[str] = []
    for path in sorted(metadata_file_paths(cached.latest_dir)):
        name = path.relative_to(cached.latest_dir).as_posix()
        text = _read_text(path, name)
        if text is None:
            named_only.append(name)
            content = "(not text, not included)"
        else:
            files.append(name)
            content = _numbered(text) or "(empty file)"
        parts.append(f"# File after the update: {name}\n\n{content}")

    token = secrets.token_hex(8)
    introduction = _WITHOUT_DIFF if cached.diff_text is None else _WITH_DIFF
    evidence = Evidence(
        text=terminal_safe(
            f"{introduction}\n\n=== BEGIN EVIDENCE {token} ===\n\n"
            + "\n\n".join(parts)
            + f"\n\n=== END EVIDENCE {token} ===\n"
        ),
        files=files,
        named_only=named_only,
    )
    try:
        size = evidence.size
    except UnicodeEncodeError as exc:
        raise RuntimeError("a metadata file name is not valid UTF-8") from exc
    if size > MAX_EVIDENCE_BYTES:
        raise _too_large(f"the text to send is {size} bytes")
    return evidence


def _numbered(text: str) -> str:
    return "\n".join(
        f"{number:4} | {line}" for number, line in enumerate(physical_lines(text), start=1)
    )


def _read_text(path: Path, name: str) -> str | None:
    """Return the text of one file, or None when it is not text.

    Only a file that the update did not change can be something else than text
    here: a changed one already made the analysis incomplete.
    """
    try:
        with path.open("rb") as file:
            payload = file.read(MAX_EVIDENCE_BYTES + 1)
    except OSError as exc:
        raise RuntimeError(f"cannot read cached metadata {name}: {exc}") from exc
    complete = len(payload) <= MAX_EVIDENCE_BYTES
    try:
        text = codecs.getincrementaldecoder("utf-8")().decode(payload, final=complete)
    except UnicodeDecodeError:
        return None
    if not complete:
        raise _too_large(f"{name} alone is larger")
    return text


def _too_large(reason: str) -> RuntimeError:
    return RuntimeError(f"{reason}; the limit is {MAX_EVIDENCE_BYTES} bytes, and the text is never cut")
