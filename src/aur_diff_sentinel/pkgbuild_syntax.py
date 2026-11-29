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
    """How a line of an array starts: inside a quote, and at the start of a word."""

    quote: str | None = None
    word_start: bool = True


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
    # Values grow in a list per key, so many ``+=`` appends stay linear.
    latest: dict[ArrayKey, ParsedArray] = {}
    values: dict[ArrayKey, list[ArrayValue]] = {}
    appended_keys: set[ArrayKey] = set()
    for array in arrays:
        array_key = key(array)
        if array.operator != "+=" or array_key not in latest:
            latest[array_key] = array
            values[array_key] = list(array.values)
            appended_keys.discard(array_key)
            continue
        collected = values[array_key]
        offset = len(collected)
        collected.extend(replace(value, index=offset + value.index) for value in array.values)
        latest[array_key] = array
        appended_keys.add(array_key)
    return {
        array_key: replace(array, values=tuple(values[array_key])) if array_key in appended_keys else array
        for array_key, array in latest.items()
    }


def _parsed_array(block: _ArrayBlock) -> ParsedArray:
    words = _bash_array_words(block) if block.reader is ArrayReader.BASH else _legacy_array_words(block)
    values = tuple(
        ArrayValue(
            name=block.name,
            value=token,
            index=index,
            line_number=line_number,
            line_content=content,
            filename=block.filename,
            sign=block.sign,
        )
        for index, (token, line_number, content) in enumerate(words)
    )
    return ParsedArray(
        name=block.name,
        operator=block.operator,
        filename=block.filename,
        line_number=block.line_number,
        line_content=block.line_content,
        values=values,
        sign=block.sign,
        changed=block.changed,
        end_line_number=block.lines[-1][0],
    )


# (value, line number, line content) of each word of an array
_ArrayWords = list[tuple[str, int, str]]


def _legacy_array_words(block: _ArrayBlock) -> _ArrayWords:
    words: _ArrayWords = []
    for line_number, content, _state in block.lines:
        assignment = ARRAY_START_RE.match(content)
        value_text = _legacy_array_value_text(assignment.group(3) if assignment else content)
        for token in split_array_values(value_text, quoted_fallback=True) if value_text else ():
            words.append((token, line_number, content))
    return words


def _bash_array_words(block: _ArrayBlock) -> _ArrayWords:
    """Split a whole array into words as Bash does.

    Quotes, comments and the closing ``)`` follow ``scan_array_line``, but over
    all the lines at once, so a word continues on the next line inside quotes
    or after a trailing backslash (Bash removes backslash-newline). Inside
    double quotes a backslash escapes only ``$``, a backquote, ``"``, ``\\``
    and the newline. A carriage return ends a word, as ``shlex`` reads it. Each
    word keeps the line it starts on.
    """
    words: _ArrayWords = []
    word: list[str] | None = None
    word_line = (block.line_number, block.line_content)
    quote: str | None = None
    word_start = True
    chars = _array_chars(block)
    for char, line in chars:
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
                continue
            word_start = False
        elif char in {"'", '"'}:
            quote = char
            word_start = False
            char = ""
        elif char == ")":
            break
        elif char in _BLANKS or (char == "#" and word_start):
            if char == "#":
                char = next((c for c, _line in chars if c == "\n"), "\n")
            if word is not None:
                words.append(("".join(word), *word_line))
                word = None
            word_start = char != "\r"
            continue
        else:
            word_start = char in _WORD_BREAKS
        if word is None:
            word, word_line = [], line
        word.append(char)
    if word is not None:
        words.append(("".join(word), *word_line))
    return words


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
    there does not open a comment.
    """
    quote, word_start = state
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
                return None, LineState(None, word_start)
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
        if char == ")":
            return index, LINE_START
        if char in _WORD_BREAKS:
            word_start = True
            continue
        if char == "#" and word_start:
            return None, LINE_START
        word_start = False
    # The newline ends the word unless it is quoted.
    return None, LineState(quote, quote is None)
