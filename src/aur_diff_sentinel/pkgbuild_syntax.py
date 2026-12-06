from __future__ import annotations

import re
import shlex
from collections.abc import Callable, Hashable, Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from enum import Enum
from typing import NamedTuple, TypeVar
from urllib.parse import ParseResult, urlparse

from aur_diff_sentinel.bash_expansion import (
    SYNTAX_CHARS,
    ExpansionBudget,
    UnquotedWord,
    decode_ansi_c,
    expand_braces,
    unquote_word,
)


HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")
# Bash and makepkg tell ``source`` from ``SOURCE``, so the names are matched
# exactly; an architecture suffix such as ``_x86_64`` is read in any case.
_SUFFIX = r"(?i:_[a-z0-9_]+)"
_ARRAY_NAMES = (
    rf"source(?:{_SUFFIX})?|depends(?:{_SUFFIX})?|"
    rf"makedepends(?:{_SUFFIX})?|checkdepends(?:{_SUFFIX})?|"
    rf"optdepends(?:{_SUFFIX})?|"
    rf"(?:md5|sha1|sha224|sha256|sha384|sha512|b2)sums(?:{_SUFFIX})?"
)
ARRAY_START_RE = re.compile(rf"^\s*({_ARRAY_NAMES})\s*(\+?=)\s*(.*)$")
_ARRAY_NAME_RE = re.compile(_ARRAY_NAMES)
# An array name followed by a subscript or an assignment operator, outside a ``${...}`` or ``$name``.
_QUOTE_CHARS_RE = re.compile(r"[\\'\"]")
# The start of a URL up to the ``/`` that ends its host: what a word cut by the end of a hunk must show to be read.
_CUT_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^/\s]+/")
# What a word needs to spell something else: ``$'`` or ``$"``, or a ``{`` that is no ``${``.
_SPELLING_RE = re.compile(r"\$['\"]|(?<!\$)\{|(?<=\\\$)\{")
# The characters that end a word of a command line (see ``_word_end``), and a word without any that quote or expand.
_SEPARATORS = " \t\r;&|()<>"
_SEPARATORS_RE = re.compile(r"[ \t\r;&|()<>]+")
_PLAIN_WORD_RE = re.compile(r"[^ \t\r;&|()<>'\"\\`$]+")
# Expansions of a word, for the readers' gate: beyond them the word may spell anything.
_SPELLED_BUDGET = (64, 4096)
# How many words of a text the gate reads for what they spell, before it takes any text for a command form.
_SPELLED_WORDS = 2000
_ARRAY_NAME_USE_RE = re.compile(rf"(?<![\w${{#!])(?:{_ARRAY_NAMES})(\[|\+?=)")
SOURCE_ARRAY_RE = re.compile(rf"^source(?P<suffix>{_SUFFIX})?$")
DEPENDENCY_ARRAY_RE = re.compile(rf"^(?P<group>depends|makedepends|checkdepends|optdepends)(?P<suffix>{_SUFFIX})?$")
CHECKSUM_ARRAY_RE = re.compile(rf"^(?P<algorithm>md5|sha1|sha224|sha256|sha384|sha512|b2)sums(?P<suffix>{_SUFFIX})?$")
QUOTED_VALUE_RE = re.compile(r"""(['"])(.*?)\1""")


class LineState(NamedTuple):
    """How a line of an array starts: inside a quote, at the start of a word, inside a ``[subscript]``.

    The quote is ``'``, ``"`` or ``"$'"`` (for ``$'...'``). ``dollar`` is set
    when the line before ended in ``$`` and a backslash, which Bash joins to this line.
    """

    quote: str | None = None
    word_start: bool = True
    subscript_depth: int = 0
    dollar: bool = False


LINE_START = LineState()


class ArrayReader(Enum):
    """How the extent of an array assignment is read.

    The array rules cannot see shell state outside arrays, so no single reading
    is safe against a PKGBUILD written to desynchronise it. Callers that need
    every finding run both readers and union the results.

    ``LEGACY`` reads each line on its own: quotes never continue onto the next
    line, a backslash escapes everywhere and ``#`` is an ordinary character.
    ``BASH`` follows Bash (see ``scan_array_line``): it also decodes ``$'...'``
    and expands braces in the words of ``name=(...)`` (see ``expand_braces``),
    which ``LEGACY`` never does. ``LEGACY`` is the default. Both read only
    assignments at the start of a line.

    ``BASH_COMMANDS`` reads arrays as ``BASH`` does, but finds assignments
    wherever a line starts a command (see ``_command_assignments``): after
    ``;``, ``&&``, ``if`` or ``{``, after other assignments and after
    ``declare`` and its kin, including after the ``)`` that closes another
    array. ``name[i]=value`` is read as ``name+=([i]=value)``, and
    ``name=value`` as ``name+=([0]=value)``, as Bash assigns them to an array.
    A command inside ``( )`` or a pipeline is read too, though Bash runs it in
    a subshell. Callers add it only when ``array_readers`` finds such a form.
    """

    LEGACY = "legacy"
    BASH = "bash"
    BASH_COMMANDS = "bash-commands"


ARRAY_READERS = (ArrayReader.LEGACY, ArrayReader.BASH)


def array_readers(*texts: str) -> tuple[ArrayReader, ...]:
    """Return the readers for ``texts``: ``ARRAY_READERS``, plus ``BASH_COMMANDS`` when it may read more.

    That is when an array name is followed by a subscript, or by ``=`` or
    ``+=`` after other text on its line (a diff line's ``+``, ``-`` or space
    aside). Elsewhere ``BASH_COMMANDS`` finds only the assignments ``BASH``
    reads, so it is left out to keep the cost of ordinary files.
    """
    if any(_has_command_form_in(text) for text in texts):
        return (*ARRAY_READERS, ArrayReader.BASH_COMMANDS)
    return ARRAY_READERS


def _has_command_form_in(text: str) -> bool:
    """Whether ``text`` has a command form, also once its words are quote-removed and expanded.

    A declare argument names its array once quotes are removed, as in
    ``s'ource'=x``, or ``$'...'`` is decoded and braces are expanded, as in
    ``declare {source,x}[0]=u``. Only the lines with such a word are read
    again, split into words as ``_command_assignments`` does.
    """
    if _has_command_form(text) or _has_command_form(_QUOTE_CHARS_RE.sub("", text)):
        return True
    done = 0
    allowance = _SPELLED_WORDS
    for match in _SPELLING_RE.finditer(text):
        if match.start() < done:
            continue
        start = text.rfind("\n", 0, match.start()) + 1
        done = text.find("\n", match.end())
        done = len(text) if done < 0 else done
        line = text[start:done]
        # The name of an array is followed by ``[`` or ``=``, which no expansion makes but a ``$'...'`` can.
        if "=" not in line and "[" not in line and "$'" not in line:
            continue
        view, too_large, words = _spelled_line(line, allowance)
        allowance -= words
        if too_large or (view is not None and _has_command_form(view)):
            return True
    return False


def _spelled_line(line: str, allowance: int) -> tuple[str | None, bool, int]:
    """Return ``line`` with each word quote-removed and brace-expanded, and what that took.

    Also returned are whether a word is too large and how many words were read.
    The line is ``None`` when no word changes. A word is a limited expansion:
    beyond its limits, or more than ``allowance`` words, it may spell anything.
    """
    spelled: list[tuple[int, int, str]] = []
    too_large = False
    words = 0
    index, length = 0, len(line)
    while index < length:
        if (separator := _SEPARATORS_RE.match(line, index)) is not None:
            index = separator.end()
            continue
        start = index
        plain = _PLAIN_WORD_RE.match(line, index)
        if plain is not None and (plain.end() == length or line[plain.end()] in _SEPARATORS):
            index = plain.end()
        else:
            index = max(_word_end(line, index)[0], index + 1)
        word = line[start:index]
        # Only ``$'...'``, ``$"..."`` and a brace group with a ``,`` or ``..`` spell anything else.
        if "$'" not in word and '$"' not in word and not ("{" in word and ("," in word or ".." in word)):
            continue
        words += 1
        if words > allowance:
            return None, True, words
        unquoted = unquote_word(word)
        expansion = expand_braces(unquoted, ExpansionBudget(*_SPELLED_BUDGET))
        if expansion is None:
            spelling = unquoted.text
        else:
            too_large |= expansion.oversized
            spelling = " ".join(expansion.words)
        if spelling != word:
            spelled.append((start, index, spelling))
    if not spelled:
        return None, too_large, words
    pieces: list[str] = []
    position = 0
    for start, end, spelling in spelled:
        pieces += (line[position:start], spelling)
        position = end
    pieces.append(line[position:])
    return "".join(pieces), too_large, words


def _has_command_form(text: str) -> bool:
    for match in _ARRAY_NAME_USE_RE.finditer(text):
        if match.group(1) == "[":
            return True
        prefix = text[text.rfind("\n", 0, match.start()) + 1 : match.start()]
        if prefix[1:].strip() if prefix[:1] in "+- " else prefix.strip():
            return True
    return False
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
    # The last word of a partial array is one the hunk end cut inside quotes, and it is read up to there.
    cut: bool = False
    # The first word whose brace expansion is cut short by a limit (see ``expand_braces``): it is read
    # as written, or as the first and last of a numeric sequence.
    oversized: ArrayValue | None = None
    # The first word read literally because the budget of the whole text was spent (see ``Expansion.spent``),
    # and how many words of this array were: they are reported together, not one by one.
    spent: ArrayValue | None = None
    spent_words: int = 0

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
    # With ``partial``, whether a URL left open inside quotes is read up to the end of the lines (see ``_cut_url_is_known``).
    keep_cut: bool = True
    cut: bool = False
    # The first line from the value's ``(``, when the assignment does not start the line.
    first_text: str | None = None


class ArrayCollector:
    def __init__(self, *, sign: str = "", reader: ArrayReader = ArrayReader.LEGACY) -> None:
        self.sign = sign
        self.reader = reader
        self.active: _ArrayBlock | None = None
        # What brace expansion may still produce in all the text this collector reads.
        self.budget = ExpansionBudget()
        # How the line goes on after the active array closes (``BASH_COMMANDS`` only).
        self._resume = _CommandMode.COMMAND

    def reset(self) -> None:
        self.active = None

    def feed(
        self,
        content: str,
        *,
        line_number: int,
        filename: str | None,
        changed: bool,
    ) -> list[ParsedArray]:
        """Read one more line and return the arrays it completes (several only with ``BASH_COMMANDS``)."""
        arrays: list[ParsedArray] = []
        start, mode = 0, _CommandMode.COMMAND
        if self.active is not None:
            state = self.active.next_state
            self.active.lines.append((line_number, content, state))
            self.active.changed |= changed
            closing, self.active.next_state = _scan_line(content, state, self.reader)
            if closing is None:
                return arrays
            arrays.append(self._finish())
            if self.reader is not ArrayReader.BASH_COMMANDS:
                return arrays
            # Text right after the ``)`` stays in the assignment's word, as Bash reads it.
            start, mode = max(_word_end(content, closing + 1)[0], closing + 1), self._resume
        elif self.reader is not ArrayReader.BASH_COMMANDS:
            array = self._feed_line_start(content, line_number, filename, changed)
            return [] if array is None else [array]

        for assignment in _command_assignments(content, start, mode, self.budget):
            if not assignment.name:
                arrays.append(
                    _oversized_array(assignment, line_number, content, filename=filename, sign=self.sign, changed=changed)
                )
                continue
            if not assignment.compound:
                arrays.append(
                    _element_array(assignment, line_number, content, filename=filename, sign=self.sign, changed=changed)
                )
                continue
            block = self._block(assignment.name, assignment.operator, line_number, content, filename, changed)
            block.first_text = assignment.text
            closing, block.next_state = _scan_line(assignment.text, LINE_START, self.reader)
            if closing is None and not assignment.whole:
                self.active, self._resume = block, assignment.mode
                break
            arrays.append(_parsed_array(block, self.budget))
        return arrays

    def _feed_line_start(
        self, content: str, line_number: int, filename: str | None, changed: bool
    ) -> ParsedArray | None:
        match = ARRAY_START_RE.match(content)
        if match is None:
            return None
        block = self._block(match.group(1), match.group(2), line_number, content, filename, changed)
        rest = match.group(3)
        closing, block.next_state = _scan_line(rest, LINE_START, self.reader)
        if "(" in rest and closing is None:
            self.active = block
            return None
        return _parsed_array(block, self.budget)

    def _block(
        self, name: str, operator: str, line_number: int, content: str, filename: str | None, changed: bool
    ) -> _ArrayBlock:
        return _ArrayBlock(
            name=name,
            operator=operator,
            filename=filename,
            line_number=line_number,
            line_content=content,
            lines=[(line_number, content, LINE_START)],
            sign=self.sign,
            changed=changed,
            reader=self.reader,
        )

    def flush(self, *, keep_cut: bool = True) -> ParsedArray | None:
        """Return the array still open, read up to the last line fed, and reset.

        The array is marked ``partial``: its values are those of the lines fed,
        without a last word the end of those lines cuts (an open quote, a line
        continuation or an open subscript). With ``keep_cut`` that word is kept
        when the quote it is in is open and it starts with a URL whose host is
        complete (see ``_cut_url_is_known``), and the array is marked ``cut``.
        """
        block = self.active
        if block is None:
            return None
        self.active = None
        block.partial = True
        block.keep_cut = keep_cut
        return _parsed_array(block, self.budget)

    def _finish(self) -> ParsedArray:
        block = self.active
        if block is None:
            raise RuntimeError("array collector has no active block")
        self.active = None
        return _parsed_array(block, self.budget)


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
        arrays.extend(collector.feed(content, line_number=line_number, filename=filename, changed=True))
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
        cut = any(assignment.cut for assignment in appended)
        oversized = next((assignment.oversized for assignment in appended if assignment.oversized), None)
        spent = next((assignment.spent for assignment in appended if assignment.spent), None)
        merged[array_key] = replace(
            array, values=tuple(values), elements=elements, partial=partial, cut=cut, oversized=oversized,
            spent=spent, spent_words=sum(assignment.spent_words for assignment in appended),
        )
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


def _parsed_array(block: _ArrayBlock, budget: ExpansionBudget) -> ParsedArray:
    words = _legacy_array_words(block) if block.reader is ArrayReader.LEGACY else _bash_array_words(block, budget)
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
    all_values = values
    elements: tuple[ArrayElement, ...] = ()
    if any(word.subscript is not None for word in words):
        elements = tuple(
            ArrayElement(value, word.subscript, word.append) for value, word in zip(values, words, strict=True)
        )
        values, _placed = _bash_array_values([elements])
    oversized = next((value for value, word in zip(all_values, words, strict=True) if word.oversized), None)
    spent = next((value for value, word in zip(all_values, words, strict=True) if word.spent), None)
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
        cut=block.cut,
        oversized=oversized,
        spent=spent,
        spent_words=sum(word.spent for word in words),
    )


class _Word(NamedTuple):
    value: str
    line_number: int
    line_content: str
    # The text inside a leading ``[subscript]=`` (``None`` without one), and whether it was ``+=``.
    subscript: str | None = None
    append: bool = False
    # Cut short because its brace expansion exceeds the limit of its array, or ``spent``: read literally
    # because the budget of the whole text was used up.
    oversized: bool = False
    spent: bool = False


def _legacy_array_words(block: _ArrayBlock) -> list[_Word]:
    words: list[_Word] = []
    for line_number, content, _state in block.lines:
        assignment = ARRAY_START_RE.match(content)
        value_text = _without_continuation(
            _legacy_array_value_text(assignment.group(3) if assignment else content)
        )
        for token in split_array_values(value_text, quoted_fallback=True) if value_text else ():
            words.append(_Word(token, line_number, content))
    return words


def _without_continuation(value_text: str) -> str:
    """Drop a line-ending backslash that follows a blank.

    Bash removes the backslash and the newline, and the blank before them ends
    the word, so the words on the line are read as without it. Any other
    trailing backslash is left as it is.
    """
    if value_text[-2:] in {" \\", "\t\\"}:
        return value_text[:-2].rstrip()
    return value_text


def _bash_array_words(block: _ArrayBlock, total: ExpansionBudget) -> list[_Word]:
    """Split a whole array into words as Bash does.

    Quotes, comments and the closing ``)`` follow ``scan_array_line``, but over
    all the lines at once, so a word continues on the next line inside quotes
    or after a trailing backslash (Bash removes backslash-newline). Inside
    double quotes a backslash escapes only ``$``, a backquote, ``"``, ``\\``
    and the newline. ``$'...'`` is decoded (``decode_ansi_c``) and ``$"..."`` is
    read as ``"..."``. A carriage return ends a word, as ``shlex`` reads it.
    Each word keeps the line it starts on.

    A ``[`` that starts a word opens a subscript, which runs to the matching
    ``]`` across blanks, ``)``, ``#`` and lines. Followed by an unquoted ``=``
    or ``+=`` it makes the word an assignment, which ``_array_word`` splits.

    A word of ``(...)`` that is no assignment goes through brace expansion
    (``expand_braces``), as Bash does for ``name=(...)``; its limits are those
    of one array, and of ``total`` for all the arrays of the text.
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
    expandable = _first_text(block).startswith("(")
    budget = ExpansionBudget(total=total)
    # The positions in the word of its quoted special characters and of its quotes, for ``expand_braces``.
    protected: set[int] = set()
    quotes: list[int] = []
    ansi: list[str] = []  # the text of the ``$'...'`` being read
    # The last character was a ``$`` of the word that ends an odd run of them: ``$'`` and ``$"`` are quotes
    # after it, while ``$$'`` is the process id and a plain quote.
    after_dollar = False
    chars = _array_chars(block)

    def end_word() -> None:
        nonlocal word, subscript, assignment
        text = "".join(word or ())
        expansion = None
        if expandable and assignment is None and "{" in text:
            expansion = expand_braces(UnquotedWord(text, protected, quotes), budget)
        if expansion is None:
            words.append(_array_word(text, word_line, assignment))
        else:
            words.extend(
                _Word(value, *word_line, oversized=expansion.oversized and not expansion.spent, spent=expansion.spent)
                for value in expansion.words
            )
        word, subscript, assignment = None, None, None
        protected.clear()
        quotes.clear()

    for char, line in chars:
        if depth and subscript is not None:
            subscript.append(char)
        dollar, after_dollar = after_dollar, False
        # Bash removes backslash-newline first, so it keeps ``]`` or ``]+`` waiting for ``=``.
        held = after_subscript
        if after_subscript:
            if char == "=" and subscript is not None and word is not None:
                assignment = _Assignment("".join(subscript), len("".join(word)) + 1, after_subscript == "+")
            after_subscript = "+" if char == "+" and after_subscript == "]" else ""
        literal = False
        if quote == "$'":
            if char == "'":
                quote = None
                for decoded in decode_ansi_c("".join(ansi)):
                    if decoded in SYNTAX_CHARS and word is not None:
                        protected.add(len(word))
                    if word is not None:
                        word.append(decoded)
                ansi.clear()
                if word is not None:
                    quotes.append(len(word))
                continue
            ansi.append(char)
            if char == "\\":
                ansi.append(next(chars, ("\n", line))[0])
            continue
        if quote == "'":
            if char == "'":
                quote = None
                if word is not None:
                    quotes.append(len(word))
                continue
            literal = True
        elif quote == '"':
            if char == '"':
                quote = None
                if word is not None:
                    quotes.append(len(word))
                continue
            literal = True
            if char == "\\":
                following = next(chars, ("\n", line))[0]
                if following == "\n":
                    continue
                if following in _DOUBLE_QUOTE_ESCAPES:
                    char = following
                else:
                    word.append(char)
                    char = following
        elif char == "\\":
            char = next(chars, ("\n", line))[0]
            if char == "\n":
                if depth and subscript is not None:
                    subscript.pop()
                after_subscript = held
                after_dollar = dollar
                continue
            word_start = False
            literal = True
            if word is None:
                word, word_line = [], line
            quotes.append(len(word))
        elif char in {"'", '"'}:
            if word is None:
                word, word_line = [], line
            elif dollar and word:
                word.pop()
            quote = "$'" if char == "'" and dollar else char
            quotes.append(len(word))
            word_start = False
            continue
        elif depth:
            if char == "[":
                depth += 1
            elif char == "]":
                depth -= 1
                if not depth and subscript is not None:
                    subscript.pop()
                    after_subscript = "]"
            after_dollar = char == "$" and not dollar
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
                end_word()
            word_start = char != "\r"
            continue
        else:
            word_start = char in _WORD_BREAKS
            after_dollar = char == "$" and not dollar
        if word is None:
            word, word_line = [], line
        if literal and char in SYNTAX_CHARS:
            protected.add(len(word))
        word.append(char)
    if quote == "$'" and ansi:
        for decoded in decode_ansi_c("".join(ansi)):
            if decoded in SYNTAX_CHARS and word is not None:
                protected.add(len(word))
            if word is not None:
                word.append(decoded)
    # Each line ends with a newline, so a partial array still in a word was cut inside it.
    if word is not None and (closed or not block.partial):
        end_word()
    elif word is not None and block.keep_cut and _cut_url_is_known(word, quote, depth, block.lines[-1][1]):
        # The quote keeps the newlines in the word: what follows the first one is other lines of the hunk, not the URL.
        del word[word.index("\n") :]
        end_word()
        block.cut = True
    return words


def _cut_url_is_known(word: list[str], quote: str | None, depth: int, last_line: str) -> bool:
    """Whether a word left open by the end of a partial array starts with a URL whose host is complete.

    Inside quotes the text read so far is a prefix of the value Bash assigns, so a scheme and a host that a ``/`` closes
    are exactly the ones the whole value has. A backslash that ends the last line, or text outside quotes, may
    cut the host or the owner short, which would report a domain that was never added.
    """
    if quote not in {"'", '"'} or depth or not word or word[-1] != "\n" or len(last_line) - len(last_line.rstrip("\\")) & 1:
        return False
    if "{" in word:  # a brace expansion runs before the quote is removed, so the visible text may not be a prefix
        return False
    return _CUT_URL_RE.match("".join(word)) is not None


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


def _subscript_end(text: str, start: int = 0) -> int | None:
    """Return the index of the ``]`` that closes the ``[`` at ``start``, as Bash's ``skipsubscript``.

    Brackets nest, a backslash escapes the next character, and quotes are
    skipped to their end (to the end of the text when left open).
    """
    depth = 0
    index = start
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


def _first_text(block: _ArrayBlock) -> str:
    """Return the first line of an array from its ``(``, or from the value of a line-start assignment."""
    if block.first_text is not None:
        return block.first_text
    assignment = ARRAY_START_RE.match(block.line_content)
    return assignment.group(3) if assignment else block.line_content


def _array_chars(block: _ArrayBlock) -> Iterator[tuple[str, tuple[int, str]]]:
    """Yield each character of an array after its ``(``, with its line, newlines included."""
    for position, (line_number, content, _state) in enumerate(block.lines):
        text = content
        if position == 0:
            text = _first_text(block)
            if text.startswith("("):
                text = text[1:]
        line = (line_number, content)
        for char in text:
            yield char, line
        yield "\n", line


class _CommandMode(Enum):
    """What the next word of a line can be, for ``_command_assignments``."""

    COMMAND = "command"  # an assignment, a keyword or the command name
    DECLARATION = "declaration"  # an argument of ``declare``, ``typeset`` or ``local``, which may be an assignment
    EXPORT = "export"  # an argument of ``export`` or ``readonly``, which may be an assignment but to no element
    ARGUMENTS = "arguments"  # an argument of any other command


class _CommandAssignment(NamedTuple):
    """An assignment to an array name, found by ``_command_assignments``."""

    name: str
    operator: str
    mode: _CommandMode  # the mode the line goes on in after the assignment
    compound: bool
    # A compound value: the line from its ``(``. Otherwise the single value, quotes removed.
    text: str
    subscript: str = "0"
    # A compound value read from a string: it never goes on to the next line.
    whole: bool = False
    # The word it comes from exceeds a limit of brace expansion (see ``expand_braces``), or ``spent``: it was
    # read literally because the budget of the whole text was used up.
    oversized: bool = False
    spent: bool = False


# Those that read a value such as ``'(a b)'`` of an array as a compound one, then the others.
_DECLARATION_BUILTINS = {
    "declare": _CommandMode.DECLARATION,
    "typeset": _CommandMode.DECLARATION,
    "local": _CommandMode.DECLARATION,
    "export": _CommandMode.EXPORT,
    "readonly": _CommandMode.EXPORT,
}
# Words after which a command can start.
_COMMAND_KEYWORDS = frozenset({"!", "{", "}", "if", "then", "else", "elif", "do", "while", "until", "time"})
# Builtins that run the command in their arguments, as ``builtin declare``.
_COMMAND_WRAPPERS = frozenset({"builtin", "command"})
_COMMAND_BLANKS = frozenset(" \t\r")
_COMMAND_OPERATORS = frozenset(";&|()")
_IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_REDIRECTION_RE = re.compile(r"[0-9]*(?:&>>|&>|<<<|<<-|<<|<>|<&|>&|>>|>\||<|>)-?")
# ``{fd}< file``: a redirection that opens a file descriptor into the variable ``fd``.
_VARIABLE_REDIRECTION_RE = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}" + _REDIRECTION_RE.pattern)


def _command_assignments(
    content: str, index: int, mode: _CommandMode, total: ExpansionBudget
) -> Iterator[_CommandAssignment]:
    """Yield the assignments to array names that start a command in ``content`` from ``index``.

    The line is split into words and operators with Bash quoting, and only
    this line is seen: it starts a new command. After ``;``, ``&``, ``|``,
    ``(`` or ``)``, a keyword such as ``then`` or ``{``, or an assignment, a
    word can be an assignment; after ``declare``, ``typeset``, ``local``,
    ``export`` or ``readonly`` every word can. A redirection keeps the mode.
    ``$(...)``, ``${...}`` and backquotes are part of their word and are not
    read inside, as Bash runs them apart. A compound value ends the search
    when the line does not close it; the caller reads it on. A
    ``name[i]=(...)`` is skipped, as Bash rejects it. Where a command starts,
    ``name[`` opens a subscript up to its matching ``]``, blanks included: one
    the line does not close ends the search, as Bash reads on into it.

    The arguments of ``declare`` and its kin are split into words, and each is
    an assignment once its quotes are removed (``"source[1]=x"``), as Bash
    finds it when the builtin runs; only an unquoted ``name=(`` opens a
    compound value. Bash assigns compound values while it expands the
    arguments, before the others, so within such a command the other
    assignments are yielded after them. One the line leaves in a compound
    value still open is yielded before it: its value is read all the same.
    ``declare``, ``typeset`` and ``local`` also read a value that is ``(...)``
    once its quotes are removed as a compound one, when the variable is an
    array (an array name is taken to be one); ``export`` and ``readonly``
    reject a subscript.
    """
    length = len(content)
    budget = ExpansionBudget(total=total)
    unreadable = False  # a word cut short by a limit has been yielded as ``_oversized_array`` reads it
    # ``time`` or its ``-p`` just before, which may be followed by ``-p`` (after ``time``) and ``--``.
    after_time = ""
    after_wrapper = False
    deferred: list[_CommandAssignment] = []
    while index < length:
        char = content[index]
        if char in _COMMAND_BLANKS:
            index += 1
            continue
        if redirection := _REDIRECTION_RE.match(content, index):
            index = redirection.end()
            while index < length and content[index] in _COMMAND_BLANKS:
                index += 1
            index = max(_word_end(content, index)[0], index)
            continue
        if char in _COMMAND_OPERATORS:
            yield from deferred
            deferred.clear()
            mode = _CommandMode.COMMAND
            index += 1
            continue
        if char == "#":
            break
        if mode is _CommandMode.ARGUMENTS:
            assignment = None
        elif mode is _CommandMode.COMMAND:
            name_match = _IDENTIFIER_RE.match(content, index)
            if name_match is not None and content.startswith("[", name_match.end()):
                closing = _subscript_end(content, name_match.end())
                if closing is None:
                    # Bash reads the rest of the line, and more, as the subscript.
                    break
                if not content.startswith(("=", "+="), closing + 1):
                    # Not an assignment: Bash's word goes on after the subscript, blanks and all.
                    index = max(_word_end(content, closing + 1)[0], closing + 1)
                    mode, after_time = _CommandMode.ARGUMENTS, ""
                    continue
            assignment = _assignment_word(content, index)
        else:
            # Bash splits the arguments of declare into words, then finds the
            # assignment in each once its quotes are removed. Only an unquoted
            # ``name=(`` is a compound value.
            end, open_quote = _word_end(content, index)
            word = content[index:end]
            assignment = _assignment_word(word, 0)
            if assignment is not None and assignment[3] == len(word) and content.startswith("(", end):
                assignment = (*assignment[:3], end)
            else:
                index = max(end, index + 1)
                reparsing = mode is _CommandMode.DECLARATION
                for text, oversized, spent in _expanded_word(word + open_quote, budget):
                    found = _assignment_word(text, 0)
                    # export and readonly reject a subscript.
                    if found is not None and _ARRAY_NAME_RE.fullmatch(found[0]) and (found[1] is None or reparsing):
                        name, subscript, operator, value_start = found
                        deferred.append(
                            _element_assignment(
                                name, subscript, operator, mode, text[value_start:],
                                reparsing=reparsing, oversized=oversized, spent=spent,
                            )
                        )
                    elif spent:
                        # Each such word is counted, and reported with the others of its file.
                        deferred.append(_CommandAssignment("", "+=", mode, False, text, spent=True))
                    elif oversized and not unreadable:
                        # What the word comes to is not known, and may assign an array: report the line once.
                        unreadable = True
                        deferred.append(_CommandAssignment("", "+=", mode, False, text, oversized=True))
                continue
        if assignment is not None:
            name, subscript, operator, value_start = assignment
            tracked = _ARRAY_NAME_RE.fullmatch(name) is not None
            if content.startswith("(", value_start):
                closing = _compound_end(content, value_start)
                if closing is None:
                    # The caller stops at a compound value left open.
                    yield from deferred
                    deferred.clear()
                    if tracked and subscript is None:
                        yield _CommandAssignment(name, operator, mode, True, content[value_start:])
                    return
                if tracked and subscript is None:
                    yield _CommandAssignment(name, operator, mode, True, content[value_start : closing + 1])
                # Text right after the ``)`` stays in the assignment's word, as Bash reads it.
                index = max(_word_end(content, closing + 1)[0], closing + 1)
                continue
            index, open_quote = _word_end(content, value_start)
            if tracked:
                text = _remove_quotes(content[value_start:index] + open_quote)
                yield _element_assignment(name, subscript, operator, mode, text, reparsing=False)
            continue
        end = max(_word_end(content, index)[0], index + 1)
        word = content[index:end]
        if word in {"{", "}"}:
            yield from deferred
            deferred.clear()
            mode = _CommandMode.COMMAND
        elif mode is _CommandMode.COMMAND:
            # Quotes do not hide a builtin's name, but they do a keyword's.
            name = _remove_quotes(word)
            time_option = (after_time == "time" and word == "-p") or (after_time != "" and word == "--")
            if name in _DECLARATION_BUILTINS:
                mode = _DECLARATION_BUILTINS[name]
            elif name in _COMMAND_WRAPPERS or (after_wrapper and name.startswith("-")):
                after_wrapper = True
            elif word not in _COMMAND_KEYWORDS and not time_option:
                mode = _CommandMode.ARGUMENTS
            after_time = word if word == "time" or (time_option and word == "-p") else ""
            after_wrapper = after_wrapper and mode is _CommandMode.COMMAND and name not in _COMMAND_KEYWORDS
        index = end
    yield from deferred


def command_words(content: str, assigned: list[str] | None = None) -> Iterator[list[str]]:
    """Yield the commands of ``content`` as the raw words from the name of each on.

    Commands are found as ``_command_assignments`` finds them (and the mode
    machine is mirrored here, not shared, so that the readers stay as they
    are): after ``;``, ``&``, ``|``, ``(``, ``)``, ``{`` or ``}``, and after
    prefix assignments, redirections, keywords, ``time`` and its options and
    ``builtin`` or ``command``, none of which is yielded. The words are not
    quote-removed or expanded: a command name that braces or ``$'...'`` spell
    only comes out once the caller expands it, and so does a ``builtin`` or
    ``command`` it spells. The rest of the line is not read after a ``#`` that
    starts a word, a ``name[`` that the line does not close, or a compound
    value it leaves open. The values of the prefix assignments, as written,
    are added to ``assigned`` if it is given.
    """
    length = len(content)
    index = 0
    mode = _CommandMode.COMMAND
    after_time = ""
    after_wrapper = False
    words: list[str] = []
    while index < length:
        char = content[index]
        if char in _COMMAND_BLANKS:
            index += 1
            continue
        if redirection := (_VARIABLE_REDIRECTION_RE.match(content, index) or _REDIRECTION_RE.match(content, index)):
            index = redirection.end()
            while index < length and content[index] in _COMMAND_BLANKS:
                index += 1
            index = max(_word_end(content, index)[0], index)
            continue
        if char in _COMMAND_OPERATORS:
            if words:
                yield words
            words, mode = [], _CommandMode.COMMAND
            index += 1
            continue
        if char == "#":
            break
        if mode is _CommandMode.COMMAND:
            name_match = _IDENTIFIER_RE.match(content, index)
            if name_match is not None and content.startswith("[", name_match.end()):
                closing = _subscript_end(content, name_match.end())
                if closing is None:
                    break
                if not content.startswith(("=", "+="), closing + 1):
                    # Not an assignment: the word goes on after the subscript, and names the command.
                    end = max(_word_end(content, closing + 1)[0], closing + 1)
                    words, mode, after_time = [content[index:end]], _CommandMode.ARGUMENTS, ""
                    index = end
                    continue
            assignment = _assignment_word(content, index)
            if assignment is not None:
                value_start = assignment[3]
                if content.startswith("(", value_start):
                    closing = _compound_end(content, value_start)
                    if closing is None:
                        break
                    index = max(_word_end(content, closing + 1)[0], closing + 1)
                else:
                    index = _word_end(content, value_start)[0]
                    if assigned is not None:
                        assigned.append(content[value_start:index])
                continue
        end = max(_word_end(content, index)[0], index + 1)
        word = content[index:end]
        if mode in {_CommandMode.DECLARATION, _CommandMode.EXPORT}:
            # An unquoted ``name=(`` opens a compound value, which is no command.
            assignment = _assignment_word(word, 0)
            words.append(word)
            if assignment is not None and assignment[3] == len(word) and content.startswith("(", end):
                closing = _compound_end(content, end)
                if closing is None:
                    break
                end = max(_word_end(content, closing + 1)[0], closing + 1)
        elif word in {"{", "}"}:
            if words:
                yield words
            words, mode = [], _CommandMode.COMMAND
        elif mode is _CommandMode.COMMAND:
            # Quotes do not hide a builtin's name, but they do a keyword's.
            name = _remove_quotes(word)
            time_option = (after_time == "time" and word == "-p") or (after_time != "" and word == "--")
            if name in _DECLARATION_BUILTINS:
                mode = _DECLARATION_BUILTINS[name]
                words = [word]
            elif name in _COMMAND_WRAPPERS or (after_wrapper and name.startswith("-")):
                after_wrapper = True
            elif word not in _COMMAND_KEYWORDS and not time_option:
                mode = _CommandMode.ARGUMENTS
                words = [word]
            after_time = word if word == "time" or (time_option and word == "-p") else ""
            after_wrapper = after_wrapper and mode is _CommandMode.COMMAND and name not in _COMMAND_KEYWORDS
        else:
            words.append(word)
        index = end
    if words:
        yield words


_NESTED_IN_SUBSCRIPT_RE = re.compile(r"\$[({]|`")


def parameter_assignments(content: str) -> Iterator[str]:
    """Yield the target (``name`` or ``name[subscript]``) of each ``${target=...}`` or ``${target:=...}`` in ``content``.

    Only an array name that the readers track is a target.

    Such an expansion assigns the variable when it is unset or, with ``:``,
    empty. It is looked for as text, anywhere in the line: no quote, comment or
    nesting is read, because Bash reads them in ways a line cannot follow (a
    ``#`` or a quote inside ``$(…)``, a ``}`` in a ``case`` pattern). So it is
    also found in a comment or in single quotes, which only adds findings.
    Subscripts are read up to a limit in all, and one beyond it is reported as
    the name alone.
    """
    length = len(content)
    work = 4 * length + 1024  # what the subscripts may take to read in all, so that the cost stays linear
    index = content.find("${")
    # Where the last ``]=`` or ``]:=`` is: one search for all the subscripts.
    last_assigning = max(content.rfind("]="), content.rfind("]:=")) if index >= 0 else -1
    while index >= 0:
        name = _IDENTIFIER_RE.match(content, index + 2)
        # Only the name of an array is looked for, so that no other subscript is read.
        if name is not None and _ARRAY_NAME_RE.fullmatch(name.group()):
            position = name.end()
            if content.startswith("[", position):
                closing = _subscript_end(content, position)
                work -= (length if closing is None else closing) - position
                if work < 0:
                    # Too many subscripts, or too long: Bash may assign any of them.
                    yield name.group()
                    return
                if closing is None or (
                    _NESTED_IN_SUBSCRIPT_RE.search(content, position, closing) and last_assigning > position
                ):
                    # ``${source[$(: ])0]=x}``: a ``]`` inside ``$(…)``, a backquote or ``${…}`` ends the subscript
                    # in the line as read here, not in Bash. A later ``]=`` or ``]:=`` may be the one that does.
                    yield name.group()
                position = -1 if closing is None else closing + 1
            if position >= 0 and content.startswith(("=", ":="), position):
                yield content[index + 2 : position]
        index = content.find("${", index + 2)


def _compound_end(content: str, start: int) -> int | None:
    """Return the index of the ``)`` that closes the compound value at ``start``, as ``scan_array_line``.

    Growing windows of the line are read, so that many values on one long line
    cost linear time: the first ``)`` found in a window is the one in the line.
    """
    size = 256
    while True:
        closing, _state = scan_array_line(content[start : start + size])
        if closing is not None:
            return start + closing
        if start + size >= len(content):
            return None
        size *= 4


def _element_assignment(
    name: str,
    subscript: str | None,
    operator: str,
    mode: _CommandMode,
    text: str,
    *,
    reparsing: bool,
    oversized: bool = False,
    spent: bool = False,
) -> _CommandAssignment:
    """The assignment of ``text``, quotes removed, to ``name`` or one of its elements.

    With ``reparsing`` (``declare`` and its kin) a value that is ``(...)`` is a compound one.
    """
    if reparsing and subscript is None and text.startswith("(") and text.endswith(")"):
        return _CommandAssignment(name, operator, mode, True, text, whole=True, oversized=oversized, spent=spent)
    return _CommandAssignment(
        name, operator, mode, False, text, "0" if subscript is None else subscript,
        oversized=oversized, spent=spent,
    )


def _oversized_array(
    assignment: _CommandAssignment,
    line_number: int,
    content: str,
    *,
    filename: str | None,
    sign: str,
    changed: bool,
) -> ParsedArray:
    """Return an array of no name and no values that only carries a word of a command cut short by a limit.

    The word is read as written, and might assign an array once expanded: the
    array only reports it (``ParsedArray.oversized``). Its name, which no array
    name can match, tells one word from another, so that a new one is a change.
    """
    value = ArrayValue("", assignment.text, 0, line_number, content, filename, sign)
    return ParsedArray(
        name="{" + assignment.text,
        operator="+=",
        filename=filename,
        line_number=line_number,
        line_content=content,
        values=(),
        sign=sign,
        changed=changed,
        end_line_number=line_number,
        oversized=None if assignment.spent else value,
        spent=value if assignment.spent else None,
        spent_words=int(assignment.spent),
    )


def _expanded_word(word: str, budget: ExpansionBudget) -> list[tuple[str, bool, bool]]:
    """Return the words an argument of ``declare`` and its kin comes to: quotes removed, braces expanded.

    Bash expands the braces of such an argument as of any command's, so
    ``declare a={x,y}`` is two arguments. Each comes with whether a limit
    of ``expand_braces`` cut its expansion short, and whether that was the
    budget of the whole text (``Expansion.spent``).
    """
    unquoted = unquote_word(word)
    expansion = expand_braces(unquoted, budget)
    if expansion is None:
        return [(unquoted.text, False, False)]
    return [(text, expansion.oversized, expansion.spent) for text in expansion.words]


def _assignment_word(content: str, index: int) -> tuple[str, str | None, str, int] | None:
    """Read ``name=``, ``name+=``, ``name[subscript]=`` or ``name[subscript]+=`` at ``index``.

    Returns the name, the subscript as written, ``=`` or ``+=`` and where the
    value starts. The subscript runs to its matching ``]`` in ``content``.
    """
    match = _IDENTIFIER_RE.match(content, index)
    if match is None:
        return None
    position = match.end()
    subscript = None
    if content.startswith("[", position):
        closing = _subscript_end(content, position)
        if closing is None:
            return None
        subscript = content[position + 1 : closing]
        position = closing + 1
    for operator in ("=", "+="):
        if content.startswith(operator, position):
            return match.group(), subscript, operator, position + len(operator)
    return None


def _word_end(content: str, index: int) -> tuple[int, str]:
    """Return where the word starting at ``index`` ends, and the quote the end of the line leaves open."""
    length = len(content)
    dollars = 0  # the unescaped ``$`` right before ``index``: ``$'`` is a quote after an even number of them
    while index < length:
        char = content[index]
        run, dollars = dollars, 0
        if char in _COMMAND_BLANKS or char in _COMMAND_OPERATORS or char in "<>":
            return index, ""
        if char == "\\":
            index += 2
        elif char in {"'", '"', "`"} or (char == "$" and not run % 2 and content.startswith("'", index + 1)):
            quote = content[index + 1] if char == "$" else char
            # Only a plain single quote takes a backslash literally.
            index = _quote_end(content, index + 1 + (char == "$"), quote, escapes=char != "'")
            if index < 0:
                return length, quote if quote != "`" else ""
        elif char == "$" and content.startswith(("(", "{"), index + 1):
            index = _group_end(content, index + 1)
        else:
            dollars = run + 1 if char == "$" else 0
            index += 1
    return length, ""


def _quote_end(content: str, index: int, quote: str, *, escapes: bool = True) -> int:
    """Return the index after the ``quote`` that closes at or after ``index``, or -1."""
    while index < len(content):
        char = content[index]
        if char == quote:
            return index + 1
        index += 2 if char == "\\" and escapes else 1
    return -1


def _group_end(content: str, index: int) -> int:
    """Return the index after the bracket matching the ``(`` or ``{`` at ``index``, quotes skipped."""
    opening = content[index]
    closing = ")" if opening == "(" else "}"
    depth = 0
    dollars = 0  # the unescaped ``$`` right before ``index``: ``$'`` is a quote after an even number of them
    while index < len(content):
        char = content[index]
        run, dollars = dollars, 0
        if char == "\\":
            index += 2
            continue
        if char in {"'", '"', "`"} or (char == "$" and not run % 2 and content.startswith("'", index + 1)):
            ansi = char == "$"
            index = _quote_end(content, index + 1 + ansi, "'" if ansi else char, escapes=ansi or char != "'")
            if index < 0:
                return len(content)
            continue
        if char == opening:
            depth += 1
        elif char == closing:
            depth -= 1
            if not depth:
                return index + 1
        elif char == "$":
            dollars = run + 1
        index += 1
    return len(content)


def _remove_quotes(word: str) -> str:
    """Remove the quotes and backslashes of a word as Bash's quote removal does (``$'...'`` is decoded)."""
    return unquote_word(word).text


def _element_array(
    assignment: _CommandAssignment,
    line_number: int,
    content: str,
    *,
    filename: str | None,
    sign: str,
    changed: bool,
) -> ParsedArray:
    """Return ``name[i]=value`` (or ``name=value``, at index 0) as the append ``name+=([i]=value)``.

    ``name[i]+=value`` appends to the text of element ``i``, as ``name+=([i]+=value)``.
    """
    # The value keeps a literal index, so that it is compared with the entry it replaces.
    literal = _DECIMAL_SUBSCRIPT_RE.fullmatch(assignment.subscript)
    index = max(int(literal.group(1)), 0) if literal else 0
    value = ArrayValue(assignment.name, assignment.text, index, line_number, content, filename, sign)
    element = ArrayElement(value, assignment.subscript, assignment.operator == "+=")
    return ParsedArray(
        name=assignment.name,
        operator="+=",
        filename=filename,
        line_number=line_number,
        line_content=content,
        values=(value,),
        sign=sign,
        changed=changed,
        end_line_number=line_number,
        elements=(element,),
        oversized=value if assignment.oversized and not assignment.spent else None,
        spent=value if assignment.spent else None,
        spent_words=int(assignment.spent),
    )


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


def is_array_target(text: str) -> bool:
    """Whether ``text`` names an array the readers track, or an element of one: ``source`` or ``sha256sums_x86_64[1]``."""
    name, bracket, rest = text.partition("[")
    return _ARRAY_NAME_RE.fullmatch(name) is not None and (not bracket or rest.endswith("]"))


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


ALIAS_READINGS = ("outside", "last", "whole")
_PLAIN_REFERENCE_RE = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})")
_ALIAS_READING: ContextVar[str] = ContextVar("alias_reading", default="first")


def source_without_alias(source: str) -> str:
    """Drop the ``name::`` alias of a source: makepkg cuts the value at its first ``::``.

    That is the default reading of the text. makepkg cuts the expanded value, so a
    ``::`` inside an expansion (``${_n::1}``) is no separator there; inside
    ``alias_reading()`` the alias is read in another way (see ``ALIAS_READINGS``).
    """
    reading = _ALIAS_READING.get()
    if reading != "first":
        return _alias_read(source, reading)
    alias, separator, value = source.partition("::")
    return value if separator else alias


@contextmanager
def alias_reading(reading: str) -> Iterator[None]:
    """Read the alias of a source in one of ``ALIAS_READINGS`` instead of at its first ``::``."""
    token = _ALIAS_READING.set(reading)
    try:
        yield
    finally:
        _ALIAS_READING.reset(token)


def alias_readings(sources: Iterable[str]) -> tuple[str, ...]:
    """Return the readings of ``ALIAS_READINGS`` that differ from the default one for some of ``sources``.

    Only a source whose text before its first ``::`` may hold an expansion with something in it (``$(``,
    ``${x:-…``, a backquote) is read again: with none, or with only plain references (``$name``, ``${name}``),
    that ``::`` is the separator. The splitter that finds the cut outside expansions does not see quotes or
    ``case`` patterns inside an expansion, so its agreement with the first ``::`` does not rule the other
    readings out.
    """
    differing: dict[str, None] = {}
    for source in sources:
        head, separator, default = source.partition("::")
        if not separator or ("$" not in _PLAIN_REFERENCE_RE.sub("", head) and "`" not in head):
            continue
        for reading in ALIAS_READINGS:
            if reading not in differing and _alias_read(source, reading) != default:
                differing[reading] = None
    return tuple(differing)


def source_readings(source: str) -> tuple[str, ...]:
    """Return the default reading of ``source`` and the others that differ, as names for ``alias_reading()``."""
    return ("first", *alias_readings((source,)))


def is_vcs_in_every_reading(source: str | None) -> bool:
    """Whether ``source`` is a VCS source however its alias is cut; used where a VCS source gets a lower severity."""
    if source is None:
        return False
    for reading in source_readings(source):
        with alias_reading(reading):
            if not is_vcs_source(source):
                return False
    return True


def _alias_read(source: str, reading: str) -> str:
    """Cut the alias off ``source``: ``outside`` at the first ``::`` outside expansions (the first one when they do
    not close), ``last`` at the last ``::``, ``whole`` nowhere. Each is the right cut for some value, and one of
    them stands in where another cannot tell the expansions apart."""
    if reading == "last":
        return source.rpartition("::")[2]
    if reading == "whole":
        return source
    index = _alias_separator(source)
    if index is None:
        return source.partition("::")[2] if "::" in source else source
    return source[index + 2 :] if index >= 0 else source


def _alias_separator(source: str) -> int | None:
    """Return the index of the first ``::`` outside expansions, -1 when there is none, None when they do not close.

    The text is read after quote removal, so a backslash is an ordinary character. Inside ``${…}`` only a nested
    expansion and the closing brace count; inside ``$(…)`` the parentheses do too.
    """
    closers: list[str] = []
    in_backquotes = False
    index = 0
    while index < len(source):
        char = source[index]
        if in_backquotes:
            in_backquotes = char != "`"
        elif char == "`":
            in_backquotes = True
        elif char == "$" and source[index + 1 : index + 2] in {"{", "("}:
            closers.append("}" if source[index + 1] == "{" else ")")
            index += 1
        elif closers:
            if char == "(" and closers[-1] == ")":
                closers.append(")")
            elif char == closers[-1]:
                closers.pop()
        elif source.startswith("::", index):
            return index
        index += 1
    return None if closers or in_backquotes else -1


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
    quotes, but is literal inside single quotes, so ``'x\\'`` is closed. Inside
    ``$'...'`` a backslash protects the next character too, so ``$'x\\''`` is
    still open; ``$"..."`` is a double-quoted string. Quotes left open continue
    on the next line. An unquoted ``#`` opens a comment only
    at the start of a word: ``foo#bar``, ``$#`` and ``${#a[@]}`` stay words. A
    trailing backslash joins the next line to the current word, so a ``#``
    there does not open a comment. A ``[`` at the start of a word opens a
    subscript up to the matching ``]``, inside which ``)``, blanks, ``#`` and
    newlines are ordinary characters.
    """
    quote, word_start, depth, after_dollar = state
    escape = False
    for index, char in enumerate(content):
        dollar, after_dollar = after_dollar, False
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
                return None, LineState(None, word_start, depth, dollar)
            escape = True
            continue
        if quote == '"':
            if char == '"':
                quote = None
            continue
        if quote == "$'":
            if char == "'":
                quote = None
            continue
        if char in {"'", '"'}:
            quote = "$'" if char == "'" and dollar else char
            word_start = False
            continue
        if depth:
            if char == "[":
                depth += 1
            elif char == "]":
                depth -= 1
            after_dollar = char == "$" and not dollar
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
        after_dollar = char == "$" and not dollar
    # The newline ends the word unless it is quoted or inside a subscript.
    return None, LineState(quote, quote is None and not depth, depth)
