from __future__ import annotations

import re
import shlex
from collections.abc import Callable, Hashable, Iterable, Iterator
from dataclasses import dataclass, replace
from enum import Enum
from typing import NamedTuple, TypeVar
from urllib.parse import ParseResult, urlparse


HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")
ARRAY_START_RE = re.compile(
    r"^\s*(source(?:_[a-z0-9_]+)?|depends(?:_[a-z0-9_]+)?|"
    r"makedepends(?:_[a-z0-9_]+)?|checkdepends(?:_[a-z0-9_]+)?|"
    r"optdepends(?:_[a-z0-9_]+)?|"
    r"(?:md5|sha1|sha224|sha256|sha384|sha512|b2)sums(?:_[a-z0-9_]+)?)"
    r"\s*(\+?=)\s*(.*)$",
    re.IGNORECASE,
)
SOURCE_ARRAY_RE = re.compile(r"^source(?P<suffix>_[a-z0-9_]+)?$", re.IGNORECASE)
DEPENDENCY_ARRAY_RE = re.compile(
    r"^(?P<group>depends|makedepends|checkdepends|optdepends)(?P<suffix>_[a-z0-9_]+)?$",
    re.IGNORECASE,
)
CHECKSUM_ARRAY_RE = re.compile(
    r"^(?P<algorithm>md5|sha1|sha224|sha256|sha384|sha512|b2)sums(?P<suffix>_[a-z0-9_]+)?$",
    re.IGNORECASE,
)
QUOTED_VALUE_RE = re.compile(r"""(['"])(.*?)\1""")


class LineState(NamedTuple):
    """How a line of an array starts: inside a quote, at the start of a word, inside a ``[subscript]``."""

    quote: str | None = None
    word_start: bool = True
    subscript_depth: int = 0


LINE_START = LineState()


class ArrayReader(Enum):
    """How the extent of an array assignment is read.

    The array rules cannot see shell state outside arrays, so no single reading
    is safe against a PKGBUILD written to desynchronise it. Callers that need
    every finding run both readers and union the results.

    ``LEGACY`` reads each line on its own: quotes never continue onto the next
    line, a backslash escapes everywhere and ``#`` is an ordinary character.
    ``BASH`` follows Bash (see ``scan_array_line``). ``LEGACY`` is the default.
    """

    LEGACY = "legacy"
    BASH = "bash"


ARRAY_READERS = (ArrayReader.LEGACY, ArrayReader.BASH)
# Unquoted characters after which a ``#`` starts a word, and so a comment.
_WORD_BREAKS = frozenset(" \t|&;(<>")
# Unquoted characters that end a word of an array.
_BLANKS = frozenset(" \t\n\r")
# Characters a backslash escapes inside double quotes.
_DOUBLE_QUOTE_ESCAPES = frozenset('$`"\\\n')
# Array subscripts read without arithmetic: decimal literals Bash cannot wrap around.
_DECIMAL_SUBSCRIPT_RE = re.compile(r"[ \t\n]*([+-]?(?:0|[1-9][0-9]{0,17}))[ \t\n]*")
VCS_PREFIXES = ("git+", "hg+", "svn+", "bzr+")
ArrayKey = TypeVar("ArrayKey", bound=Hashable)


@dataclass(frozen=True)
class ArrayValue:
    name: str
    value: str
    index: int
    line_number: int
    line_content: str
    filename: str | None = None
    sign: str = ""

    @property
    def suffix(self) -> str:
        return array_suffix(self.name)


@dataclass(frozen=True)
class ArrayElement:
    """A word of an array as written, with its ``[subscript]=`` or ``[subscript]+=`` removed."""

    value: ArrayValue
    subscript: str | None = None
    append: bool = False


@dataclass(frozen=True)
class ParsedArray:
    name: str
    operator: str
    filename: str | None
    line_number: int
    line_content: str
    values: tuple[ArrayValue, ...]
    sign: str = ""
    changed: bool = False
    end_line_number: int = 0
    # The words in file order, kept only when one has a subscript, so that
    # ``+=`` appends can be placed as Bash places them. A merged array kept in
    # file order has the words of all its assignments.
    elements: tuple[ArrayElement, ...] = ()
    # Read only up to the end of a diff hunk: the closing ``)`` lies outside it,
    # so the values are a prefix of the array (see ``ArrayCollector.flush``).
    partial: bool = False

    @property
    def suffix(self) -> str:
        return array_suffix(self.name)

    @property
    def checksum_algorithm(self) -> str | None:
        return checksum_algorithm(self.name)


@dataclass
class _ArrayBlock:
    name: str
    operator: str
    filename: str | None
    line_number: int
    line_content: str
    # (line number, content, state the line starts in)
    lines: list[tuple[int, str, LineState]]
    sign: str
    changed: bool
    next_state: LineState = LINE_START
    reader: ArrayReader = ArrayReader.LEGACY
    partial: bool = False


class ArrayCollector:
    def __init__(self, *, sign: str = "", reader: ArrayReader = ArrayReader.LEGACY) -> None:
        self.sign = sign
        self.reader = reader
        self.active: _ArrayBlock | None = None

    def reset(self) -> None:
        self.active = None

    def feed(
        self,
        content: str,
        *,
        line_number: int,
        filename: str | None,
        changed: bool,
    ) -> ParsedArray | None:
        if self.active is not None:
            state = self.active.next_state
            self.active.lines.append((line_number, content, state))
            self.active.changed |= changed
            closing, self.active.next_state = _scan_line(content, state, self.reader)
            if closing is not None:
                return self._finish()
            return None

        match = ARRAY_START_RE.match(content)
        if match is None:
            return None
        block = _ArrayBlock(
            name=match.group(1),
            operator=match.group(2),
            filename=filename,
            line_number=line_number,
            line_content=content,
            lines=[(line_number, content, LINE_START)],
            sign=self.sign,
            changed=changed,
            reader=self.reader,
        )
        rest = match.group(3)
        closing, block.next_state = _scan_line(rest, LINE_START, self.reader)
        if "(" in rest and closing is None:
            self.active = block
            return None
        return _parsed_array(block)

    def flush(self) -> ParsedArray | None:
        """Return the array still open, read up to the last line fed, and reset.

        The array is marked ``partial``: its values are those of the lines fed,
        without a last word the end of those lines cuts (an open quote, a line
        continuation or an open subscript).
        """
        block = self.active
        if block is None:
            return None
        self.active = None
        block.partial = True
        return _parsed_array(block)

    def _finish(self) -> ParsedArray:
        block = self.active
        if block is None:
            raise RuntimeError("array collector has no active block")
        self.active = None
        return _parsed_array(block)


def physical_lines(text: str, *, keepends: bool = False) -> list[str]:
    """Split ``text`` into physical lines the way a shell would: only on ``"\\n"``.

    Unlike ``str.splitlines()``, this does not treat ``\\r``, ``\\x0b``, ``\\x0c``,
    ``\\x1c``-``\\x1e``, ``\\x85``, ``\\u2028``, or ``\\u2029`` as line breaks, so a
    package line such as ``curl url \\x0c| bash`` stays on a single logical line,
    matching how bash itself would execute it. A lone ``\\r`` remains part of the
    line content (both ``shlex`` and the ``\\s`` regex class already treat it as
    ordinary whitespace).
    """
    if not text:
        return []
    pieces = text.split("\n")
    trailing_newline = pieces[-1] == ""
    if trailing_newline:
        pieces.pop()
    if not keepends:
        return pieces
    lines = [piece + "\n" for piece in pieces]
    if not trailing_newline and lines:
        lines[-1] = lines[-1][:-1]
    return lines


def collect_arrays_from_text(
    text: str,
    *,
    filename: str | None = None,
    reader: ArrayReader = ArrayReader.LEGACY,
    sign: str = "",
) -> list[ParsedArray]:
    collector = ArrayCollector(sign=sign, reader=reader)
    arrays: list[ParsedArray] = []
    for line_number, content in enumerate(physical_lines(text), start=1):
        array = collector.feed(
            content,
            line_number=line_number,
            filename=filename,
            changed=True,
        )
        if array is not None:
            arrays.append(array)
    return arrays


def merge_array_assignments(
    arrays: Iterable[ParsedArray],
    *,
    key: Callable[[ParsedArray], ArrayKey],
) -> dict[ArrayKey, ParsedArray]:
    # Assignments are collected per key and joined once, so many ``+=`` appends stay linear.
    latest: dict[ArrayKey, ParsedArray] = {}
    assignments: dict[ArrayKey, list[ParsedArray]] = {}
    for array in arrays:
        array_key = key(array)
        if array.operator != "+=" or array_key not in latest:
            assignments[array_key] = [array]
        else:
            assignments[array_key].append(array)
        latest[array_key] = array
    merged: dict[ArrayKey, ParsedArray] = {}
    for array_key, array in latest.items():
        appended = assignments[array_key]
        if len(appended) == 1:
            merged[array_key] = array
            continue
        elements = array.elements
        if any(assignment.elements for assignment in appended):
            chain = [tuple(_array_elements(assignment)) for assignment in appended]
            values, placed = _bash_array_values(chain)
            if not placed:
                # Kept in file order, the merged array reads the same as all its words in one assignment.
                elements = tuple(element for assignment in chain for element in assignment)
        else:
            values = []
            for assignment in appended:
                offset = len(values)
                values.extend(replace(value, index=offset + value.index) for value in assignment.values)
        partial = any(assignment.partial for assignment in appended)
        merged[array_key] = replace(array, values=tuple(values), elements=elements, partial=partial)
    return merged


def unresolved_subscript(array: ParsedArray) -> ArrayElement | None:
    """Return the first element whose subscript is not a decimal literal.

    Bash computes such a subscript when the PKGBUILD runs, so the values of the
    array are kept in file order and may not be those makepkg uses.
    """
    return next(
        (
            element
            for element in array.elements
            if element.subscript is not None and _DECIMAL_SUBSCRIPT_RE.fullmatch(element.subscript) is None
        ),
        None,
    )


def _array_elements(array: ParsedArray) -> Iterable[ArrayElement]:
    return array.elements or (ArrayElement(value) for value in array.values)


def _bash_array_values(assignments: Iterable[Iterable[ArrayElement]]) -> tuple[list[ArrayValue], bool]:
    """Place the elements of an assignment and its ``+=`` appends at their Bash indices.

    A word without a subscript goes after the last index assigned (an append
    starts after the highest index), ``[i]=`` replaces element ``i``,
    ``[i]+=`` appends to its text and a negative ``i`` counts from the end.
    A negative ``i`` before the start of the array ends its assignment, as
    Bash rejects it there. Subscripts are read only as decimal literals: if
    one is anything else, every value is kept in file order.
    """
    # Each element as its last word and the texts joined into it, joined once at the end.
    slots: dict[int, tuple[ArrayValue, list[str]]] = {}
    in_file_order: list[ArrayValue] = []
    top = 0  # one more than the highest index assigned
    placed = True
    for elements in assignments:
        next_index: int | None = top
        for element in elements:
            in_file_order.append(element.value)
            if not placed or next_index is None:
                continue
            index = next_index
            if element.subscript is not None:
                literal = _DECIMAL_SUBSCRIPT_RE.fullmatch(element.subscript)
                if literal is None:
                    placed = False
                    continue
                index = int(literal.group(1))
                if index < 0:
                    index += top
                if index < 0:
                    next_index = None
                    continue
            texts = slots[index][1] if element.append and index in slots else []
            texts.append(element.value.value)
            slots[index] = (element.value, texts)
            next_index = index + 1
            top = max(top, next_index)
    if not placed:
        return [replace(value, index=position) for position, value in enumerate(in_file_order)], placed
    values = []
    for position, index in enumerate(sorted(slots)):
        value, texts = slots[index]
        values.append(replace(value, index=position, value=texts[0] if len(texts) == 1 else "".join(texts)))
    return values, placed


def _parsed_array(block: _ArrayBlock) -> ParsedArray:
    words = _bash_array_words(block) if block.reader is ArrayReader.BASH else _legacy_array_words(block)
    values = [
        ArrayValue(
            name=block.name,
            value=word.value,
            index=index,
            line_number=word.line_number,
            line_content=word.line_content,
            filename=block.filename,
            sign=block.sign,
        )
        for index, word in enumerate(words)
    ]
    elements: tuple[ArrayElement, ...] = ()
    if any(word.subscript is not None for word in words):
        elements = tuple(
            ArrayElement(value, word.subscript, word.append) for value, word in zip(values, words, strict=True)
        )
        values, _placed = _bash_array_values([elements])
    return ParsedArray(
        name=block.name,
        operator=block.operator,
        filename=block.filename,
        line_number=block.line_number,
        line_content=block.line_content,
        values=tuple(values),
        sign=block.sign,
        changed=block.changed,
        end_line_number=block.lines[-1][0],
        elements=elements,
        partial=block.partial,
    )


class _Word(NamedTuple):
    value: str
    line_number: int
    line_content: str
    # The text inside a leading ``[subscript]=`` (``None`` without one), and whether it was ``+=``.
    subscript: str | None = None
    append: bool = False


def _legacy_array_words(block: _ArrayBlock) -> list[_Word]:
    words: list[_Word] = []
    for line_number, content, _state in block.lines:
        assignment = ARRAY_START_RE.match(content)
        value_text = _legacy_array_value_text(assignment.group(3) if assignment else content)
        for token in split_array_values(value_text, quoted_fallback=True) if value_text else ():
            words.append(_Word(token, line_number, content))
    return words


def _bash_array_words(block: _ArrayBlock) -> list[_Word]:
    """Split a whole array into words as Bash does.

    Quotes, comments and the closing ``)`` follow ``scan_array_line``, but over
    all the lines at once, so a word continues on the next line inside quotes
    or after a trailing backslash (Bash removes backslash-newline). Inside
    double quotes a backslash escapes only ``$``, a backquote, ``"``, ``\\``
    and the newline. A carriage return ends a word, as ``shlex`` reads it. Each
    word keeps the line it starts on.

    A ``[`` that starts a word opens a subscript, which runs to the matching
    ``]`` across blanks, ``)``, ``#`` and lines. Followed by an unquoted ``=``
    or ``+=`` it makes the word an assignment, which ``_array_word`` splits.
    """
    words: list[_Word] = []
    word: list[str] | None = None
    word_line = (block.line_number, block.line_content)
    quote: str | None = None
    word_start = True
    depth = 0  # nesting of the ``[...]`` that starts a word
    subscript: list[str] | None = None  # its text, if it starts the current word
    after_subscript = ""  # "]" right after the subscript, "+" after ``]+``
    assignment: _Assignment | None = None
    closed = False
    chars = _array_chars(block)
    for char, line in chars:
        if depth and subscript is not None:
            subscript.append(char)
        # Bash removes backslash-newline first, so it keeps ``]`` or ``]+`` waiting for ``=``.
        held = after_subscript
        if after_subscript:
            if char == "=" and subscript is not None and word is not None:
                assignment = _Assignment("".join(subscript), len("".join(word)) + 1, after_subscript == "+")
            after_subscript = "+" if char == "+" and after_subscript == "]" else ""
        if quote == "'":
            if char == "'":
                quote = None
                continue
        elif quote == '"':
            if char == '"':
                quote = None
                continue
            if char == "\\":
                following = next(chars, ("\n", line))[0]
                if following == "\n":
                    continue
                char = following if following in _DOUBLE_QUOTE_ESCAPES else char + following
        elif char == "\\":
            char = next(chars, ("\n", line))[0]
            if char == "\n":
                if depth and subscript is not None:
                    subscript.pop()
                after_subscript = held
                continue
            word_start = False
        elif char in {"'", '"'}:
            quote = char
            word_start = False
            char = ""
        elif depth:
            if char == "[":
                depth += 1
            elif char == "]":
                depth -= 1
                if not depth and subscript is not None:
                    subscript.pop()
                    after_subscript = "]"
        elif char == "[" and word_start:
            depth = 1
            word_start = False
            subscript = [] if word is None else None
        elif char == ")":
            closed = True
            break
        elif char in _BLANKS or (char == "#" and word_start):
            if char == "#":
                char = next((c for c, _line in chars if c == "\n"), "\n")
            if word is not None:
                words.append(_array_word("".join(word), word_line, assignment))
                word, subscript, assignment = None, None, None
            word_start = char != "\r"
            continue
        else:
            word_start = char in _WORD_BREAKS
        if word is None:
            word, word_line = [], line
        word.append(char)
    # Each line ends with a newline, so a partial array still in a word was cut inside it.
    if word is not None and (closed or not block.partial):
        words.append(_array_word("".join(word), word_line, assignment))
    return words


class _Assignment(NamedTuple):
    """The ``[subscript]=`` Bash's parser sees in the raw text of a word."""

    subscript: str  # raw text inside the brackets
    value_start: int  # where the value starts in the word without quotes
    append: bool


def _array_word(text: str, line: tuple[int, str], assignment: _Assignment | None) -> _Word:
    """Split ``[subscript]=value`` off a word without quotes as Bash does.

    Bash's parser marks the word as an assignment from its raw text, then Bash
    removes the quotes and reads the subscript again, up to the ``]`` that
    closes it. Without ``]=`` or ``]+=`` there the word is a literal value.
    When the word holds an expansion, which may add or move a ``]``, the split
    the parser saw is kept: that subscript is never a decimal literal, so it is
    reported as unresolved.
    """
    if assignment is None:
        return _Word(text, *line)
    end = _subscript_end(text)
    if end is not None:
        for operator in ("=", "+="):
            if text.startswith(operator, end + 1):
                return _Word(text[end + 1 + len(operator) :], *line, text[1:end], operator == "+=")
    if "$" in text or "`" in text:
        return _Word(text[assignment.value_start :], *line, assignment.subscript, assignment.append)
    return _Word(text, *line)


def _subscript_end(text: str) -> int | None:
    """Return the index of the ``]`` that closes the ``[`` starting ``text``, as Bash's ``skipsubscript``.

    Brackets nest, a backslash escapes the next character, and quotes are
    skipped to their end (to the end of the text when left open).
    """
    depth = 0
    index = 0
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == "'":
            closing = text.find("'", index + 1)
            index = len(text) if closing < 0 else closing + 1
            continue
        if char == '"':
            index += 1
            while index < len(text) and text[index] != '"':
                index += 2 if text[index] == "\\" else 1
            index += 1
            continue
        if char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if not depth:
                return index
        index += 1
    return None


def _array_chars(block: _ArrayBlock) -> Iterator[tuple[str, tuple[int, str]]]:
    """Yield each character of an array after its ``(``, with its line, newlines included."""
    for position, (line_number, content, _state) in enumerate(block.lines):
        text = content
        if position == 0:
            assignment = ARRAY_START_RE.match(content)
            text = assignment.group(3) if assignment else content
            if text.startswith("("):
                text = text[1:]
        line = (line_number, content)
        for char in text:
            yield char, line
        yield "\n", line


def filename_from_diff_header(line: str) -> str | None:
    """Return the path of a ``---``/``+++`` header, keeping spaces in the name.

    The path ends at the first tab: GNU diff puts one before the timestamp and
    git adds one after a name containing spaces. Splitting on any whitespace
    instead would let ``PKGBUILD x`` pass for ``PKGBUILD``. A relative name
    never starts with ``/dev/null``, so a space-separated date after it is
    still the missing side of an added or deleted file.
    """
    _marker, separator, rest = line.partition(" ")
    path = rest.split("\t", maxsplit=1)[0].rstrip("\r")
    if not separator or not path or path == "/dev/null" or path.startswith("/dev/null "):
        return None
    return path[2:] if path.startswith(("a/", "b/")) else path


def is_pkgbuild(filename: str | None) -> bool:
    return filename == "PKGBUILD" or bool(filename and filename.endswith("/PKGBUILD"))


def is_srcinfo(filename: str | None) -> bool:
    return filename == ".SRCINFO" or bool(filename and filename.endswith("/.SRCINFO"))


def srcinfo_key_value(
    content: str,
    filename: str | None,
    line_number: int = 0,
    *,
    sign: str = "",
    pattern: re.Pattern[str],
) -> ArrayValue | None:
    """Extract a ``key = value`` pair from a ``.SRCINFO`` line matching ``pattern``.

    ``pattern`` must capture the key in group 1 and the (whitespace-delimited)
    value in group 2. Returns ``None`` for non-``.SRCINFO`` files or lines that
    do not match.
    """
    if not is_srcinfo(filename):
        return None
    match = pattern.match(content)
    if not match:
        return None
    return ArrayValue(
        name=match.group(1),
        value=match.group(2),
        index=0,
        line_number=line_number,
        line_content=content,
        filename=filename,
        sign=sign,
    )


def is_source_name(name: str) -> bool:
    return SOURCE_ARRAY_RE.match(name) is not None


def is_checksum_name(name: str) -> bool:
    return CHECKSUM_ARRAY_RE.match(name) is not None


def is_dependency_name(name: str) -> bool:
    return DEPENDENCY_ARRAY_RE.match(name) is not None


def array_suffix(name: str) -> str:
    for pattern in (SOURCE_ARRAY_RE, CHECKSUM_ARRAY_RE):
        if match := pattern.match(name):
            return match.group("suffix") or ""
    return ""


def checksum_algorithm(name: str) -> str | None:
    if match := CHECKSUM_ARRAY_RE.match(name):
        return match.group("algorithm").lower()
    return None


def dependency_group(name: str) -> str:
    if match := DEPENDENCY_ARRAY_RE.match(name):
        return match.group("group").lower()
    return name.lower()


def dependency_name(value: str) -> str:
    return value.split(":", maxsplit=1)[0].split("<", maxsplit=1)[0].split(">", maxsplit=1)[0].split("=", maxsplit=1)[0].strip()


def is_vcs_source(source: str | None) -> bool:
    if source is None:
        return False
    lowered = source_without_alias(source).lower()
    return lowered.startswith(VCS_PREFIXES) or parse_url(lowered).path.endswith(".git")


URL_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*")
URL_NETLOC_END_RE = re.compile(r"[/?#]")


def parse_url(url: str) -> ParseResult:
    """Parse a URL like ``urlparse``, falling back to a plain split where it raises.

    ``urlparse`` rejects some netlocs (an unbalanced ``[``, characters that
    change under NFKC normalization) that package metadata can still contain;
    the fallback keeps their scheme and host comparable instead of failing.
    """
    try:
        return urlparse(url)
    except ValueError:
        scheme, separator, rest = url.partition("://")
        if not separator or not URL_SCHEME_RE.fullmatch(scheme):
            return ParseResult("", "", url, "", "", "")
        end = URL_NETLOC_END_RE.search(rest)
        netloc, remainder = (rest, "") if end is None else (rest[: end.start()], rest[end.start():])
        path, _, fragment = remainder.partition("#")
        path, _, query = path.partition("?")
        return ParseResult(scheme.lower(), netloc, path, "", query, fragment)


def source_without_alias(source: str) -> str:
    alias, separator, value = source.partition("::")
    return value if separator else alias


def split_array_values(segment: str, *, quoted_fallback: bool = False) -> list[str]:
    try:
        return shlex.split(segment, comments=True, posix=True)
    except ValueError:
        if quoted_fallback:
            return [match.group(2) for match in QUOTED_VALUE_RE.finditer(segment)]
        return []


def _scan_line(content: str, state: LineState, reader: ArrayReader) -> tuple[int | None, LineState]:
    if reader is ArrayReader.LEGACY:
        return _legacy_closing_paren_index(content), LINE_START
    return scan_array_line(content, state=state)


def _legacy_array_value_text(content: str) -> str:
    content = content.strip()
    if content.startswith("("):
        content = content[1:]
    closing_paren_index = _legacy_closing_paren_index(content)
    if closing_paren_index is not None:
        content = content[:closing_paren_index]
    return content.strip()


def _legacy_closing_paren_index(content: str) -> int | None:
    quote: str | None = None
    escape = False
    for index, char in enumerate(content):
        if escape:
            escape = False
            continue
        if char == "\\":
            escape = True
            continue
        if quote is not None:
            if char == quote:
                quote = None
            continue
        if char in {"'", '"'}:
            quote = char
            continue
        if char == ")":
            return index
    return None


def scan_array_line(content: str, *, state: LineState = LINE_START) -> tuple[int | None, LineState]:
    """Read one line of an array as Bash does and find where the array closes.

    Returns the index of the first ``)`` outside quotes and comments (``None``
    if the array stays open) and the state the next line starts in. ``state``
    is the state ``content`` itself starts in.

    A backslash protects the next character outside quotes and inside double
    quotes, but is literal inside single quotes, so ``'x\\'`` is closed. Quotes
    left open continue on the next line. An unquoted ``#`` opens a comment only
    at the start of a word: ``foo#bar``, ``$#`` and ``${#a[@]}`` stay words. A
    trailing backslash joins the next line to the current word, so a ``#``
    there does not open a comment. A ``[`` at the start of a word opens a
    subscript up to the matching ``]``, inside which ``)``, blanks, ``#`` and
    newlines are ordinary characters.
    """
    quote, word_start, depth = state
    escape = False
    for index, char in enumerate(content):
        if escape:
            escape = False
            word_start = False
            continue
        if quote == "'":
            if char == "'":
                quote = None
            continue
        if char == "\\":
            if quote is None and index == len(content) - 1:
                return None, LineState(None, word_start, depth)
            escape = True
            continue
        if quote == '"':
            if char == '"':
                quote = None
            continue
        if char in {"'", '"'}:
            quote = char
            word_start = False
            continue
        if depth:
            if char == "[":
                depth += 1
            elif char == "]":
                depth -= 1
            continue
        if char == "[" and word_start:
            depth = 1
            word_start = False
            continue
        if char == ")":
            return index, LINE_START
        if char in _WORD_BREAKS:
            word_start = True
            continue
        if char == "#" and word_start:
            return None, LINE_START
        word_start = False
    # The newline ends the word unless it is quoted or inside a subscript.
    return None, LineState(quote, quote is None and not depth, depth)
