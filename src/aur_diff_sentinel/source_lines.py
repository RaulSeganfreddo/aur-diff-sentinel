from __future__ import annotations

import re
from collections.abc import Collection, Mapping

from aur_diff_sentinel.models import SourceLine
from aur_diff_sentinel.pkgbuild_syntax import physical_lines
from aur_diff_sentinel.shell_analysis import opening_quote, strip_unquoted_comment
from aur_diff_sentinel.unified_diff import iter_diff_lines


# makepkg runs these inside the build; ``package_<pkgname>`` covers split packages.
BUILD_FUNCTIONS = {"prepare", "build", "check", "package", "pkgver", "verify"}
SCRIPTLET_FUNCTIONS = {
    "pre_install",
    "post_install",
    "pre_upgrade",
    "post_upgrade",
    "pre_remove",
    "post_remove",
}
FUNCTION_START_RE = re.compile(
    r"^\s*(?:function\s+)?"
    r"(prepare|build|check|package(?:_[A-Za-z0-9@._+-]+)?|pkgver|verify"
    r"|pre_install|post_install|pre_upgrade|post_upgrade|pre_remove|post_remove)"
    r"\s*(?:\(\s*\)\s*)?\{"
)


def is_full_line_comment(content: str) -> bool:
    return content.lstrip().startswith("#")


def source_lines_from_text(
    text: str,
    filename: str | None = None,
    *,
    scriptlet_files: Collection[str] | None = None,
) -> list[SourceLine]:
    tracker = FunctionContextTracker(filename, scriptlet_files=scriptlet_files)
    lines: list[SourceLine] = []

    for index, line in enumerate(physical_lines(text), start=1):
        function_name, execution_context = tracker.annotate(line)
        lines.append(
            SourceLine(
                line_number=index,
                content=line,
                filename=filename,
                source_type="file",
                function_name=function_name,
                execution_context=execution_context,
            )
        )

    return lines


def source_lines_from_diff(
    text: str,
    filename: str | None = None,
    *,
    scriptlet_files: Collection[str] | None = None,
    new_texts: Mapping[str, str] | None = None,
) -> list[SourceLine]:
    """Parse added/context diff lines, annotating added lines with function context.

    Context is tracked per hunk by default, so a function header outside the
    diff's context window is invisible to it. When ``new_texts`` maps a diff
    filename to its full new-version text and the full-file line at the added
    line's position has identical content, the context comes from a tracker run
    over that full file instead; otherwise (file missing from ``new_texts``, or
    a stale mapping) it falls back to the per-hunk tracker. Either way each
    added line is emitted exactly once, so backslash continuations stay
    contiguous and joinable.

    Because the two trackers can disagree (the per-hunk tracker missing a
    function header outside its window, or a stray brace confusing the
    full-file tracker), callers that can afford both readings should call this
    function twice, once with and once without ``new_texts``, and union the
    findings (deduping on rule/location) so a context-sensitive rule is not
    silently suppressed by the tracker that got it wrong.
    """
    lines: list[SourceLine] = []
    tracker = FunctionContextTracker(filename, scriptlet_files=scriptlet_files)
    current_hunk_index: int | None = None
    full_file_contexts: dict[str, dict[int, SourceLine]] = {}

    def full_context(diff_filename: str | None, line_number: int | None, content: str) -> tuple[str | None, str | None] | None:
        if new_texts is None or diff_filename is None or line_number is None:
            return None
        cached = full_file_contexts.get(diff_filename)
        if cached is None:
            new_text = new_texts.get(diff_filename)
            cached = (
                {
                    source_line.line_number: source_line
                    for source_line in source_lines_from_text(
                        new_text, filename=diff_filename, scriptlet_files=scriptlet_files
                    )
                }
                if new_text is not None
                else {}
            )
            full_file_contexts[diff_filename] = cached
        full_line = cached.get(line_number)
        if full_line is None or full_line.content != content:
            return None
        return full_line.function_name, full_line.execution_context

    for line in iter_diff_lines(text, fallback_filename=filename):
        if line.filename != tracker.filename or line.hunk_index != current_hunk_index:
            tracker = FunctionContextTracker(line.filename, scriptlet_files=scriptlet_files)
            current_hunk_index = line.hunk_index
        if line.change_type == "added":
            function_name, execution_context = tracker.annotate(line.content)
            full_scoped_context = full_context(line.filename, line.new_line_number, line.content)
            if full_scoped_context is not None:
                function_name, execution_context = full_scoped_context
            lines.append(
                SourceLine(
                    line_number=line.line_number,
                    content=line.content,
                    filename=line.filename,
                    source_type="diff",
                    diff_line_number=line.diff_line_number,
                    target_line_number=line.new_line_number,
                    change_type="added",
                    function_name=function_name,
                    execution_context=execution_context,
                )
            )
            continue

        if line.change_type == "context":
            tracker.annotate(line.content)

    return lines


class FunctionContextTracker:
    def __init__(
        self,
        filename: str | None = None,
        *,
        scriptlet_files: Collection[str] | None = None,
    ) -> None:
        self.filename = filename
        self.scriptlet_files = set(scriptlet_files or ())
        self.function_name: str | None = None
        self.brace_depth = 0

    def annotate(self, content: str) -> tuple[str | None, str | None]:
        if is_full_line_comment(content):
            return self.function_name, self._execution_context(self.function_name)

        function_match = None
        if self.function_name is None:
            function_match = FUNCTION_START_RE.match(content)
            if function_match:
                self.function_name = function_match.group(1)
                self.brace_depth = _brace_delta(content)

        function_name = self.function_name

        if self.function_name is not None:
            if function_match is None:
                self.brace_depth += _brace_delta(content)
            if self.brace_depth <= 0:
                self.function_name = None
                self.brace_depth = 0

        return function_name, self._execution_context(function_name)

    def _execution_context(self, function_name: str | None) -> str | None:
        if self.filename and self.filename.endswith(".hook"):
            return "hook"
        basename = self.filename.rsplit("/", maxsplit=1)[-1] if self.filename else None
        if function_name in SCRIPTLET_FUNCTIONS or bool(
            self.filename
            and (
                self.filename.endswith(".install")
                or self.filename in self.scriptlet_files
                or basename in self.scriptlet_files
            )
        ):
            return "scriptlet"
        if function_name in BUILD_FUNCTIONS or (
            function_name is not None and function_name.startswith("package_")
        ):
            return "build"
        return None


def _brace_delta(content: str) -> int:
    """Count unquoted, unescaped, uncommented ``{``/``}`` net nesting change.

    Braces inside single or double quotes, escaped braces, and braces inside
    a trailing comment do not affect real shell block nesting and must not be
    counted, or a function context tracker can lose track of an enclosing
    function body (e.g. a string literal containing ``"{"``).
    """
    code = strip_unquoted_comment(content)
    delta = 0
    quote: str | None = None
    escape = False
    for index, char in enumerate(code):
        if escape:
            escape = False
            continue
        if char == "\\" and quote != "'":
            escape = True
            continue
        if quote is not None:
            if char == quote[-1]:
                quote = None
            continue
        if char in {"'", '"'}:
            quote = opening_quote(code, index)
            continue
        if char == "{":
            delta += 1
        elif char == "}":
            delta -= 1
    return delta
