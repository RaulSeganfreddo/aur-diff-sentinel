from __future__ import annotations

import re
from array import array
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace

from aur_diff_sentinel.models import Finding, Severity
from aur_diff_sentinel.pkgbuild_syntax import (
    _ARRAY_NAMES,
    _alias_separator,
    is_dependency_name,
    is_pkgbuild,
    is_source_name,
    physical_lines,
)
from aur_diff_sentinel.unified_diff import DiffLine, iter_diff_lines

RULE_ID = "array-syntax-unsupported"
MESSAGE = "Array uses syntax the tool does not interpret"
_HINT_TAIL = (
    " Work out by hand what Bash assigns to the array and check every source, checksum and dependency it holds."
)
HINTS = {
    "brace": "A word of the array holds a brace expansion, which Bash turns into several entries.",
    "ansi": "A word of the array holds $'...' or $\"...\", which Bash decodes before it reads the entry.",
    "spelled": "The array name is written with quotes or backslashes (s'ource'=), which Bash reads as the plain name.",
    "substitution": "A word of the array holds a command substitution, so its entries are known only when the PKGBUILD runs.",
    "unreadable": "The array holds a construct the tool does not read to its end (a nested expansion, a parenthesis in a word, a [ that starts a word, an array opened inside it).",
    "command": "The array name is not at the start of its line: it may be assigned inside a command line.",
    "continued": "The line before ends in a backslash, which joins the two lines or not: the array may be assigned here.",
    "element": "An element of the array is assigned by subscript.",
    "alias": "A source holds :: inside an expansion, so the name before the cut is not the text that precedes the first ::.",
    "suffix": "The architecture suffix of the array name is not in lowercase, so makepkg reads another array.",
}
_SEVERITIES = list(Severity)  # most severe first
_Flag = Callable[[int, str, str], None]

# A watched array name followed by ``[``, ``=`` or ``+=``, where a word can start: after blanks, ``;``, ``&``, ``|``,
# parentheses or a backquote. The text is read with its quotes and backslashes removed, so the spelling does not hide it.
_USE_RE = re.compile(rf"(?<![^\s;&|()`])(?P<name>{_ARRAY_NAMES})(?P<op>\[|\+?=)")
_QUOTING_RE = re.compile(r"[\\'\"]")
# The same name at a known place, whatever stands before it, looked for no further than an architecture suffix takes.
_NAME_RE = re.compile(rf"(?P<name>{_ARRAY_NAMES})(?P<op>\[|\+?=)")
_LONGEST_NAME = 64
_CLOSING_RE = re.compile(r"['\"`})\]]")
_RESTART = -1
# What a ``${...}`` that is read holds: no nesting, no quote, no substitution, up to the first ``}``.
_SIMPLE_EXPANSION_RE = re.compile(r"[^{$`()\\'\"}]*\}")
# A ``[...]`` at the start of an array word that Bash and the reader take alike. Bash reads any other to its ``]``
# whatever it holds: blanks, parentheses, ``#``.
_PLAIN_BRACKET_RE = re.compile(r"\[(?:[^\s\[\]()#'\"\\$`{<>;&|]|\$(?=\w))*\]")
_LOST = -2


@dataclass(frozen=True)
class UnsupportedUse:
    """A line that uses array syntax the tool does not read.

    ``array`` is the array it is reported for and ``arrays`` every array the line
    uses it for, as written, in lowercase, architecture suffix included.
    """

    line_number: int
    array: str
    severity: Severity
    form: str
    arrays: frozenset[str]


@dataclass(frozen=True)
class ArrayExtent:
    array: str
    first_line: int
    last_line: int


@dataclass(frozen=True)
class UnsupportedArrays:
    """The lines of a text that use array syntax the tool does not read, and where its arrays lie.

    ``uses`` holds at most one entry per line, the most severe.
    """

    uses: tuple[UnsupportedUse, ...]
    extents: tuple[ArrayExtent, ...]


@dataclass(frozen=True)
class _Opening:
    """An array opened by ``name=(``: where its name starts, and where its ``(`` is (0-based line and column)."""

    name: str
    line: int
    paren_line: int
    paren_column: int


def find_unsupported_array_syntax(text: str) -> UnsupportedArrays:
    """Find the watched arrays (source, checksums, dependencies) written with syntax the readers do not interpret.

    The text is read in two passes, without expanding anything. The first looks
    for the names of the arrays in the text, whatever surrounds them: it keeps no
    state, so nothing that comes before can make it miss a name. The second reads
    the words of each array that was opened, with their quotes, and looks at how
    they are spelled. Comments inside arrays are skipped.
    """
    lines = physical_lines(text.replace("\0", ""))
    uses: dict[int, tuple[Severity, str, str, set[str]]] = {}
    extents: list[ArrayExtent] = []

    def flag(line_number: int, name: str, form: str) -> None:
        severity = Severity.LOW if is_dependency_name(name) else Severity.MEDIUM
        known = uses.get(line_number)
        if known is None:
            uses[line_number] = (severity, name.lower(), form, {name.lower()})
            return
        known[3].add(name.lower())
        if _SEVERITIES.index(severity) < _SEVERITIES.index(known[0]):
            uses[line_number] = (severity, name.lower(), form, known[3])

    openings = _read_names(lines, flag)
    opened: _OpenArray | None = None
    # Arrays not read to their end: name and first line. What follows one is not known, so it runs to the end of the text.
    lost: list[tuple[str, int]] = []

    def after(array: _OpenArray, end: int, line: str, number: int) -> None:
        extents.append(ArrayExtent(array.name.lower(), array.first_line, number))
        if end < len(line) and line[end] not in " \t\r;&|)":
            flag(number, array.name, "unreadable")  # Bash has no such text after an array

    for index, line in enumerate(lines):
        number = index + 1
        here = openings.get(index, [])
        position = 0
        if opened is not None:
            array = opened
            end = array.feed(line, 0, number, flag, restart_at=here[0].paren_column if here else None)
            if end == _RESTART:
                # ``name=(`` where a word of the open array starts: Bash has no such word in an array, so the open
                # array was not read as Bash reads it.
                extents.append(ArrayExtent(array.name.lower(), array.first_line, max(array.first_line, number - 1)))
                opened = None
            else:
                opened = None
                reached = len(line) if end is None else array.stopped_at if end == _LOST else end
                if array.swallowed:
                    # A ``name=(`` that the array reads inside a quote or a word: each is reported, and none is read.
                    # The array that reads it is reported too: it is the one whose value is not known.
                    flag(number, array.name, "unreadable")
                    for opening in here:
                        if opening.paren_column < reached:
                            flag(number, opening.name, "unreadable")
                            lost.append((opening.name, opening.line + 1))
                if end == _LOST or (end is None and array.swallowed):
                    lost.append((array.name, array.first_line))
                    position = reached
                elif end is None:
                    opened = array
                    array.end_line(number, flag)
                    continue
                else:
                    after(array, end, line, number)
                    position = end
        for opening in here:
            if opening.paren_column < position:
                continue
            array = opened = _OpenArray(opening.name, opening.line + 1)
            end = array.feed(line, opening.paren_column + 1, number, flag)
            if end == _LOST:
                lost.append((array.name, array.first_line))
                opened, position = None, array.stopped_at
            elif end is None:
                break
            else:
                after(array, end, line, number)
                opened, position = None, end
        if opened is not None:
            opened.end_line(number, flag)
    if opened is not None:
        opened.end_word(flag)
        extents.append(ArrayExtent(opened.name.lower(), opened.first_line, len(lines)))
    extents.extend(ArrayExtent(name.lower(), first, max(first, len(lines))) for name, first in lost)
    found = tuple(
        UnsupportedUse(number, name, severity, form, frozenset(arrays))
        for number, (severity, name, form, arrays) in uses.items()
    )
    return UnsupportedArrays(found, tuple(extents))


def _continues(line: str, joined: bool) -> bool:
    """Whether ``line`` is read joined to the next one: it ends in an odd number of backslashes and is no comment.

    A line that starts with ``#`` is none if it is itself ``joined`` to the one before (``y=\\`` and ``#``), or if
    it lies in a string or an expansion left open above and closes it, so one that holds a closing character is joined.
    """
    if (len(line) - len(line.rstrip("\\"))) % 2 == 0:
        return False
    return joined or not line.lstrip().startswith("#") or _CLOSING_RE.search(line) is not None


def _read_names(lines: list[str], flag: _Flag) -> dict[int, list[_Opening]]:
    """Flag the uses of array names that are not plain assignments at the start of a line; return the arrays opened.

    Lines that Bash joins are read together. A name is looked for in the text
    without its quotes and backslashes, wherever it stands: a name that is not at the
    start of its line, an element assignment, a suffix that is not in lowercase and a name spelled
    with quotes or backslashes are flagged. A ``name=(`` is an opening.

    Bash does not join a line that ends in a comment, or in the delimiter of a
    here-document (``E\\``), so a name that starts a joined line is flagged too.
    """
    openings: dict[int, list[_Opening]] = {}
    index = 0
    while index < len(lines):
        last = index
        while last + 1 < len(lines) and _continues(lines[last], last > index):
            last += 1
        if last == index:
            text, starts = lines[index], [0]
        else:
            parts = [*(line[:-1] for line in lines[index:last]), lines[last]]
            text = "".join(parts)
            starts = [0]
            for part in parts[:-1]:
                starts.append(starts[-1] + len(part))
        _read_joined(text, starts, index, flag, openings)
        index = last + 1
    return openings


def _read_joined(text: str, starts: list[int], first: int, flag: _Flag, openings: dict[int, list[_Opening]]) -> None:
    if "=" not in text and "[" not in text:
        return
    cleaned = _QUOTING_RE.sub("", text)
    matches = list(_USE_RE.finditer(cleaned))
    if not matches and len(starts) == 1:
        return
    # ``removed[k]`` is the place in ``cleaned`` where the k-th removed character stood.
    quoting = array("q", (found.start() for found in _QUOTING_RE.finditer(text)))
    removed = array("q", (place - count for count, place in enumerate(quoting)))
    # What starts the line is read in the text as written: a quote before a name is not the start of the line.
    lead = len(text) - len(text.lstrip())
    # A name right after the ``#`` of a line that starts with one is commented out. That is all that is skipped:
    # such a line can lie inside a string that an earlier line left open, and carry code after the quote closes.
    commented = len(text) - len(text.lstrip(" \t#")) if text.lstrip().startswith("#") else -1

    def original(position: int) -> int:
        return position + bisect_right(removed, position)

    # A name that starts a joined line, right after the text of the line before (``bump\\`` and ``source=(``).
    known = {match.start() for match in matches}
    for start in starts[1:]:
        place = start - bisect_left(quoting, start)
        if place not in known and (match := _NAME_RE.match(cleaned, place, place + _LONGEST_NAME)) is not None:
            matches.append(match)
            known.add(place)
    matches.sort(key=lambda match: match.start())
    seen = first
    for match in matches:
        name, op = match["name"], match["op"]
        start, end = match.start(), match.end()
        origin = original(start)
        line = first + bisect_right(starts, origin) - 1
        if origin == commented and line == first + bisect_right(starts, lead) - 1:
            continue
        number = line + 1
        if line != seen:
            seen = line
            if not text[starts[line - first] : origin].strip():
                flag(number, name, "continued")
        if op == "[":
            flag(number, name, "element")
        else:
            suffix = name[name.index("_") :] if "_" in name else ""
            if suffix != suffix.lower():
                flag(number, name, "suffix")
        if original(end - 1) - origin != end - 1 - start:
            flag(number, name, "spelled")
        if origin != lead:
            flag(number, name, "command")
        if op != "[" and cleaned[end : end + 1] == "(" and original(end) == original(end - 1) + 1:
            paren = original(end)
            paren_line = first + bisect_right(starts, paren) - 1
            openings.setdefault(paren_line, []).append(
                _Opening(name, line, paren_line, paren - starts[paren_line - first])
            )


@dataclass
class _OpenArray:
    """A watched array between its ``(`` and its ``)``, read word by word over any number of lines.

    Only plain words are read: quotes, backslashes, comments and ``${name...}`` without anything nested in it.
    A command or process substitution, ``$'...'``, a parenthesis in a word or a nested expansion is reported
    and the array is not read any further (``feed`` returns ``_LOST``).
    """

    name: str
    first_line: int
    quote: str | None = None
    continued: bool = False
    word: list[str] = field(default_factory=list)
    in_word: bool = False
    word_line: int = 0
    brace_open: bool = False
    # A ``name=(`` was found inside a quote or a word of this array; where reading stopped.
    swallowed: bool = False
    stopped_at: int = 0

    def _add(self, char: str, number: int) -> None:
        if not self.in_word:
            self.in_word, self.word_line = True, number
        self.word.append(char)

    def end_word(self, flag: _Flag) -> None:
        if self.in_word and is_source_name(self.name):
            text = "".join(self.word)
            first = text.find("::")
            if first >= 0 and _alias_separator(text) != first:
                flag(self.word_line, self.name, "alias")
        self.word.clear()
        self.in_word = False
        self.brace_open = False

    def end_line(self, number: int, flag: _Flag) -> None:
        if self.continued:
            self.continued = False
        elif self.quote is None:
            self.end_word(flag)
        else:
            self._add("\n", number)

    def _stop(self, index: int, number: int, flag: _Flag, form: str) -> int:
        flag(number, self.name, form)
        self.stopped_at = index
        return _LOST

    def _expansion(self, line: str, index: int, number: int, flag: _Flag) -> int | None:
        """Read the ``$`` at ``line[index]``; return the index of the last character it takes, None if it is not read."""
        following = line[index + 1 : index + 2]
        if following == "{" and line[index + 2 : index + 3] not in {" ", "\t", "|"}:
            found = _SIMPLE_EXPANSION_RE.match(line, index + 2)
            if found is None:
                return None
            end = found.end() - 1
            for char in line[index : end + 1]:
                self._add(char, number)
            return end
        if following in {"{", "(", "["} or (following == "\\" and index + 2 == len(line)):
            # A substitution (``$(``, ``${ cmd; }``, ``${| cmd; }``), an old arithmetic ``$[ ]``, or a ``$`` whose
            # next character a line continuation hides.
            return None
        self._add("$", number)
        return index

    @staticmethod
    def _unread_form(line: str, index: int) -> str:
        """The form to report for a ``$`` that ``_expansion`` did not read."""
        after = line[index + 1 : index + 3]
        return "substitution" if after[:1] in {"(", "["} or after in {"{ ", "{\t", "{|"} else "unreadable"

    def feed(self, line: str, index: int, number: int, flag: _Flag, *, restart_at: int | None = None) -> int | None:
        """Read ``line`` from ``index``; return the index after the closing ``)``, None at the end of the line,
        ``_RESTART`` at ``restart_at`` when a new ``name=(`` starts a word there, or ``_LOST`` when it stops reading.
        """
        size = len(line)
        self.continued = False
        while index < size:
            if index == restart_at:
                if self.quote is None and "".join(self.word).endswith("="):
                    return _RESTART
                self.swallowed = True
            char = line[index]
            following = line[index + 1 : index + 2]
            if self.quote == "'":
                if char == "'":
                    self.quote = None
                else:
                    self._add(char, number)
            elif char == "\\":
                if following:
                    self._add(following, number)
                    index += 1
                else:
                    self.continued = True
            elif self.quote == '"':
                if char == '"':
                    self.quote = None
                elif char == "`":
                    return self._stop(index, number, flag, "substitution")
                elif char == "$":
                    taken = self._expansion(line, index, number, flag)
                    if taken is None:
                        return self._stop(index, number, flag, self._unread_form(line, index))
                    index = taken
                else:
                    self._add(char, number)
            elif char in " \t":
                self.end_word(flag)
            elif char == ")":
                self.end_word(flag)
                return index + 1
            elif char == "#" and not self.in_word:
                return None
            elif char in {"'", '"'}:
                self.quote = char
                self._add("", number)
            elif char == "`" or (char in "<>" and following == "("):
                return self._stop(index, number, flag, "substitution")
            elif char == "(":
                return self._stop(index, number, flag, "unreadable")
            elif char == "[" and not self.in_word:
                plain = _PLAIN_BRACKET_RE.match(line, index)
                if plain is None:
                    return self._stop(index, number, flag, "unreadable")
                for part in plain[0]:
                    self._add(part, number)
                index = plain.end() - 1
            elif char == "$":
                if following in {"'", '"'}:
                    return self._stop(index, number, flag, "ansi")
                taken = self._expansion(line, index, number, flag)
                if taken is None:
                    return self._stop(index, number, flag, self._unread_form(line, index))
                index = taken
            else:
                if char == "{":
                    self.brace_open = True
                elif self.brace_open and (char == "," or (char == "." and (following == "." or (following == "\\" and index + 2 == size)))):
                    # No need for the braces to balance: Bash expands the group it can close, and the rest as written.
                    flag(number, self.name, "brace")
                self._add(char, number)
            index += 1
        return None


def _finding(use: UnsupportedUse, filename: str | None, content: str, **location: object) -> Finding:
    return Finding(
        rule_id=RULE_ID,
        severity=use.severity,
        message=MESSAGE,
        line_number=use.line_number,
        line_content=content,
        hint=HINTS[use.form] + _HINT_TAIL,
        filename=filename,
        **location,  # type: ignore[arg-type]
    )


def unsupported_array_findings(text: str, *, filename: str | None = None) -> list[Finding]:
    """Report every use of unsupported array syntax in a whole file."""
    lines = physical_lines(text)
    return [
        _finding(use, filename, lines[use.line_number - 1])
        for use in find_unsupported_array_syntax(text).uses
    ]


def unsupported_array_findings_in_diff(
    text: str,
    *,
    new_texts: Mapping[str, str] | None = None,
) -> list[Finding]:
    """Report the uses of unsupported array syntax that a unified diff of PKGBUILDs adds.

    A diff alone shows each hunk: its added and context lines are read as a text
    of their own, so an array that opens before the hunk is not seen. With the
    full new text of the file (``new_texts``, as ``updates`` has it) the whole
    file is read, and a use on a line that the diff leaves unchanged is also
    reported when an array it concerns (name and suffix, in any case) has a
    line added or removed, because the value of the array may depend on it.
    """
    per_file: dict[str, list[DiffLine]] = {}
    for line in iter_diff_lines(text):
        if line.filename is not None and is_pkgbuild(line.filename):
            per_file.setdefault(line.filename, []).append(line)
    findings: list[Finding] = []
    for filename, lines in per_file.items():
        new_text = (new_texts or {}).get(filename)
        if new_text is not None and _matches(physical_lines(new_text), lines):
            findings.extend(_whole_file_findings(filename, new_text, lines))
        else:
            findings.extend(_hunk_findings(filename, lines))
    return findings


def _matches(new_lines: list[str], lines: list[DiffLine]) -> bool:
    """Whether every added line of the diff is at its place in the full new text."""
    return all(
        line.new_line_number is not None
        and 0 < line.new_line_number <= len(new_lines)
        and new_lines[line.new_line_number - 1] == line.content
        for line in lines
        if line.change_type == "added"
    )


def _added_finding(use: UnsupportedUse, filename: str, line: DiffLine) -> Finding:
    return _finding(
        use,
        filename,
        line.content,
        source_type="diff",
        diff_line_number=line.diff_line_number,
        target_line_number=line.new_line_number,
        change_type="added",
    )


def _hunk_findings(filename: str, lines: list[DiffLine]) -> list[Finding]:
    findings: list[Finding] = []
    hunks: dict[int, list[DiffLine]] = {}
    for line in lines:
        if line.change_type != "removed":
            hunks.setdefault(line.hunk_index, []).append(line)
    for hunk in hunks.values():
        first = hunk[0].new_line_number or 1
        found = find_unsupported_array_syntax("\n".join(line.content for line in hunk))
        for use in found.uses:
            line = hunk[use.line_number - 1]
            if line.change_type == "added":
                findings.append(_added_finding(replace(use, line_number=first + use.line_number - 1), filename, line))
    return findings


def _whole_file_findings(filename: str, new_text: str, lines: list[DiffLine]) -> list[Finding]:
    new_lines = physical_lines(new_text)
    found = find_unsupported_array_syntax(new_text)
    added = {line.new_line_number: line for line in lines if line.change_type == "added"}
    changed = _changed_arrays(found.extents, lines)
    findings: list[Finding] = []
    for use in found.uses:
        line = added.get(use.line_number)
        if line is not None:
            findings.append(_added_finding(use, filename, line))
        elif use.arrays & changed:
            findings.append(
                _finding(
                    use,
                    filename,
                    new_lines[use.line_number - 1],
                    source_type="diff",
                    target_line_number=use.line_number,
                    change_type="context",
                )
            )
    return findings


def _changed_arrays(extents: tuple[ArrayExtent, ...], lines: list[DiffLine]) -> set[str]:
    """The arrays of the new text with a line added or removed inside them, or a line removed that names them.

    Positions are doubled so that a removed line, which lies between two lines of
    the new text, can sit between them: an added line ``n`` is at ``2 * n``, a
    removed line before line ``n`` is at ``2 * n - 1``.
    """
    positions: list[int] = []
    names: set[str] = set()
    pending = 0  # removed lines read since the last line of the new text
    previous: int | None = None  # the last line of the new text read in this hunk
    hunk: int | None = None

    def flush(after: int | None) -> None:
        nonlocal pending
        if after is not None and pending:
            positions.append(2 * after - 1)
        pending = 0

    for line in lines:
        if line.hunk_index != hunk:
            flush(None if previous is None else previous + 1)
            hunk, previous = line.hunk_index, None
        if line.change_type == "removed":
            pending += 1
            names.update(_names_in(line.content))
        elif line.new_line_number is not None:
            flush(line.new_line_number)
            previous = line.new_line_number
            if line.change_type == "added":
                positions.append(2 * line.new_line_number)
    flush(None if previous is None else previous + 1)
    return _arrays_holding(extents, sorted(positions)) | names


def _names_in(line: str) -> set[str]:
    """The arrays that a line names where a word can start, in lowercase."""
    if "=" not in line and "[" not in line:
        return set()
    return {match["name"].lower() for match in _USE_RE.finditer(_QUOTING_RE.sub("", line))}


def _arrays_holding(extents: tuple[ArrayExtent, ...], positions: list[int]) -> set[str]:
    return {
        extent.array
        for extent in extents
        if (index := bisect_left(positions, 2 * extent.first_line)) < len(positions)
        and positions[index] <= 2 * extent.last_line
    }
