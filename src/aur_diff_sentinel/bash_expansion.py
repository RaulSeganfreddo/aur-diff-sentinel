from __future__ import annotations

import re
from bisect import bisect_left
from dataclasses import dataclass
from typing import NamedTuple

# What the array readers expand for one array (or one command line), and in
# all for one text: beyond either limit a word is read literally instead (see
# ``expand_braces``).
MAX_WORDS = 10_000
MAX_CHARS = 1_000_000
# Brace groups nested deeper than this are not expanded.
_MAX_DEPTH = 32
# Scanning steps allowed per character of a word: nested groups rescan their
# text and an unclosed ``{`` rescans the rest of the word, so this bounds the work.
_STEPS_PER_CHAR = 20
# The characters whose quoted or escaped spelling must be told from the plain one.
SYNTAX_CHARS = frozenset("{},.$")
_DOUBLE_QUOTE_ESCAPES = frozenset('$`"\\\n')
_ESCAPES = {
    "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v",
    "\\": "\\", "'": "'", '"': '"', "?": "?",
}
_OCTAL_DIGITS = frozenset("01234567")
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_HEX_ESCAPE_DIGITS = {"x": 2, "u": 4, "U": 8}
_INTEGER_RE = re.compile(r"[+-]?[0-9]+")
_INT64 = 1 << 63


def decode_ansi_c(body: str) -> str:
    """Decode the text between the quotes of ``$'...'`` as Bash does, in a UTF-8 locale.

    ``\\a \\b \\e \\E \\f \\n \\r \\t \\v \\\\ \\' \\" \\?``, ``\\nnn``, ``\\xHH``,
    ``\\x{H...}`` (Bash 5.3), ``\\uHHHH``, ``\\UHHHHHHHH`` and ``\\cX`` are replaced;
    any other backslash stays. A NUL ends the text, and bytes that are not
    UTF-8 become U+FFFD.
    """
    if "\\" not in body:
        return body
    out = bytearray()
    index, length = 0, len(body)
    while index < length:
        char = body[index]
        index += 1
        if char != "\\" or index >= length:
            out += char.encode("utf-8", "surrogatepass")
            continue
        escape = body[index]
        index += 1
        if escape in _ESCAPES:
            data = _ESCAPES[escape].encode()
        elif escape in _OCTAL_DIGITS:
            end = index
            while end < length and end < index + 2 and body[end] in _OCTAL_DIGITS:
                end += 1
            data = bytes([int(body[index - 1 : end], 8) & 255])
            index = end
        elif escape == "x" and body.startswith("{", index):
            # Bash 5.3: as many hex digits as follow, of which the last two give the byte (the value wraps
            # around), then an optional ``}``. No digit is a NUL.
            end = index + 1
            while end < length and body[end] in _HEX_DIGITS:
                end += 1
            data = bytes([int(body[max(index + 1, end - 2) : end], 16)]) if end > index + 1 else b"\0"
            index = end + body.startswith("}", end)
        elif escape in _HEX_ESCAPE_DIGITS:
            end = index
            while end < length and end < index + _HEX_ESCAPE_DIGITS[escape] and body[end] in _HEX_DIGITS:
                end += 1
            code = int(body[index:end], 16) if end > index else None
            if code is None:
                data = b"\\" + escape.encode()
            elif escape == "x":
                data = bytes([code & 255])
            else:
                data = ("\ufffd" if code > 0x10FFFF else chr(code)).encode("utf-8", "surrogatepass")
            index = end
        elif escape == "c" and index < length:
            target = body[index]
            index += 1
            if target == "\\" and body[index : index + 1] == "\\":
                index += 1
            data = bytes([0x7F if target == "?" else ord(target.upper()) & 0x1F])
        else:
            data = b"\\" + escape.encode("utf-8", "surrogatepass")
        if data == b"\0":
            break
        out += data
    return out.decode("utf-8", "replace")


class UnquotedWord(NamedTuple):
    """A word with its quotes removed, and what brace expansion needs to know about the quotes.

    ``protected`` holds the positions in ``text`` of the characters of
    ``SYNTAX_CHARS`` that were quoted or escaped, and ``quotes`` the positions
    where a quote or an escape starts or ends, in order.
    """

    text: str
    protected: set[int]
    quotes: list[int]


def unquote_word(word: str) -> UnquotedWord:
    """Remove the quotes and backslashes of ``word`` as Bash's quote removal does.

    ``$'...'`` is decoded (see ``decode_ansi_c``) and ``$"..."`` is read as
    ``"..."``, so the ``$`` goes. A quote the word leaves open runs to its end.
    """
    chars: list[str] = []
    protected: set[int] = set()
    quotes: list[int] = []
    quote: str | None = None
    dollar = False
    index, length = 0, len(word)

    def literal(text: str) -> None:
        for char in text:
            if char in SYNTAX_CHARS:
                protected.add(len(chars))
            chars.append(char)

    while index < length:
        char = word[index]
        index += 1
        after_dollar, dollar = dollar, False
        if quote == "'":
            if char == "'":
                quote = None
                quotes.append(len(chars))
            else:
                literal(char)
        elif quote == '"':
            if char == '"':
                quote = None
                quotes.append(len(chars))
            elif char == "\\" and index < length and word[index] in _DOUBLE_QUOTE_ESCAPES:
                literal(word[index])
                index += 1
            else:
                literal(char)
        elif char == "\\":
            quotes.append(len(chars))
            if index < length:
                literal(word[index])
                index += 1
        elif char == "'" and after_dollar:
            chars.pop()
            quotes.append(len(chars))
            end = index
            while end < length and word[end] != "'":
                end += 2 if word[end] == "\\" else 1
            literal(decode_ansi_c(word[index:end]))
            quotes.append(len(chars))
            index = end + 1
        elif char in {"'", '"'}:
            if char == '"' and after_dollar:
                chars.pop()
            quote = char
            quotes.append(len(chars))
        else:
            chars.append(char)
            # Only the last ``$`` of an odd run can begin ``$'`` or ``$"``: ``$$`` is the process id.
            dollar = char == "$" and not after_dollar
    return UnquotedWord("".join(chars), protected, quotes)


@dataclass
class ExpansionBudget:
    """What is left to expand for one array (or command line): its expansions together stay within these limits.

    ``total`` is the budget of the whole text the array is read from: it is
    charged too, so that all the arrays of a text together stay within its limits.
    """

    words: int = MAX_WORDS
    chars: int = MAX_CHARS
    total: ExpansionBudget | None = None

    def remaining(self) -> tuple[int, int]:
        """Return how many words and characters may still be expanded, whichever budget is smaller."""
        if self.total is None:
            return self.words, self.chars
        words, chars = self.total.remaining()
        return min(self.words, words), min(self.chars, chars)

    def charge(self, words: int, chars: int) -> None:
        self.words -= words
        self.chars -= chars
        if self.total is not None:
            self.total.charge(words, chars)


class Expansion(NamedTuple):
    """The words ``expand_braces`` reads, and whether a limit made it read less than Bash expands.

    ``spent`` is set, with ``oversized``, when the word was read literally because the
    budget of the whole text left too little for it, while that of its own array would have allowed more.
    """

    words: list[str]
    oversized: bool
    spent: bool = False


class _TooLarge(Exception):
    pass


# A node is ("lit", text, quoted), ("alt", [nodes, ...]) (one list per
# alternative) or ("rng", start, step, count, width, is_integer).
_Node = tuple


def expand_braces(
    word: UnquotedWord,
    budget: ExpansionBudget,
) -> Expansion | None:
    """Expand the braces of a word as Bash does, or return ``None`` if there is nothing to expand.

    Bash expands ``{a,b}``, ``{1..3}``, ``{01..10..2}`` and ``{a..e}`` in a word
    outside quotes, also nested and in sequence (``{a,b}{1,2}`` makes four
    words), and leaves ``{a}``, ``{}``, ``{a,b`` and ``${...}`` alone. Words
    that come out empty are dropped, unless quoted. The result is charged to
    ``budget``.

    A word that would exceed the budget, or is too deeply nested, or costs too
    much to scan, is read literally and ``oversized`` is set (and ``spent`` when
    the budget of the whole text is the one it exceeds). A numeric sequence
    that alone exceeds the budget is read as its first and last value, with
    ``oversized`` set. Cost stays linear in the word plus the output allowed.
    """
    if "{" not in word.text:
        return None
    engine = _Engine(word, budget)
    try:
        nodes = engine.parse(0, len(word.text), 0)
        if not engine.expanded:
            return None
        words, chars = engine.measure_sequence(nodes)
        if words > engine.limit_words or chars > engine.limit_chars:
            return Expansion([word.text], True)
        if words > engine.spare_words or chars > engine.spare_chars:
            return Expansion([word.text], True, True)
        results = engine.build(nodes)
    except _TooLarge:
        return Expansion([word.text], True)
    budget.charge(len(results), sum(len(text) for text, _quoted in results))
    return Expansion([text for text, quoted in results if text or quoted], engine.truncated)


class _Engine:
    """Brace expansion of one word, following Bash's ``brace_expand`` over its text without quotes."""

    def __init__(self, word: UnquotedWord, budget: ExpansionBudget) -> None:
        self.text = word.text
        self.protected = word.protected
        self.quotes = word.quotes
        self.budget = budget
        # A word is measured against the budget of its array; it is "spent" only if it fits that but not what is left of the text.
        self.limit_words, self.limit_chars = budget.words, budget.chars
        self.spare_words, self.spare_chars = budget.remaining()
        self.steps = _STEPS_PER_CHAR * len(word.text) + 256
        self.truncated = False
        self.expanded = False

    # -- parsing --

    def parse(self, start: int, end: int, depth: int) -> list[_Node]:
        """Read ``text[start:end]`` as a sequence of literals and brace groups.

        An open brace with no matching close, or whose group is not a list or a
        sequence, is literal text; the rest of the word is still read.
        """
        if depth > _MAX_DEPTH:
            raise _TooLarge
        nodes: list[_Node] = []
        pending: list[str] = []
        pending_quoted = False
        literal_start = position = call_start = start
        while (opening := self._find_open(position, end, call_start)) is not None:
            closing = self._find_close(opening, end)
            if closing is None:
                position = call_start = opening + 1
                continue
            parts = self._split(opening + 1, closing)
            if len(parts) > 1:
                group: _Node | None = ("alt", [self.parse(first, last, depth + 1) for first, last in parts])
            else:
                group = self._sequence(opening + 1, closing)
            if group is None:
                # Not a sequence either: a would-be sequence stays whole, any other group only loses its brace.
                position = call_start = closing + 1 if self._looks_like_sequence(opening + 1, closing) else opening + 1
                continue
            self.expanded = True
            pending.append(self.text[literal_start:opening])
            pending_quoted |= self._is_quoted(literal_start, opening)
            if group[0] == "lit":
                pending.append(group[1])
                pending_quoted |= group[2]
            else:
                nodes.append(("lit", "".join(pending), pending_quoted))
                nodes.append(group)
                pending, pending_quoted = [], False
            literal_start = position = call_start = closing + 1
        pending.append(self.text[literal_start:end])
        pending_quoted |= self._is_quoted(literal_start, end)
        nodes.append(("lit", "".join(pending), pending_quoted))
        return nodes

    def _tick(self) -> None:
        self.steps -= 1
        if self.steps < 0:
            raise _TooLarge

    def _syntax(self, index: int, end: int, char: str) -> bool:
        return index < end and self.text[index] == char and index not in self.protected

    def _marked(self, index: int) -> bool:
        """Whether a quote or an escape starts or ends right before ``text[index]``."""
        found = bisect_left(self.quotes, index)
        return found < len(self.quotes) and self.quotes[found] == index

    def _adjacent(self, index: int, end: int, char: str) -> bool:
        """Whether ``char`` is at ``index`` and written right after the character before it."""
        return self._syntax(index, end, char) and not self._marked(index)

    def _skip_group(self, index: int, end: int) -> int:
        """Return the index after the ``}`` of the ``${...}`` whose ``{`` is at ``index``."""
        depth = 0
        while index < end:
            self._tick()
            if index not in self.protected:
                if self.text[index] == "{":
                    depth += 1
                elif self.text[index] == "}":
                    depth -= 1
                    if not depth:
                        return index + 1
            index += 1
        return end

    def _parameter(self, index: int, end: int) -> bool:
        return self._syntax(index, end, "$") and self._syntax(index + 1, end, "{")

    def _find_open(self, index: int, end: int, call_start: int) -> int | None:
        """Find the next ``{`` outside quotes and ``${...}``, but for a ``{}`` that starts the text."""
        while index < end:
            self._tick()
            char = self.text[index]
            if char == "{" and index not in self.protected:
                if index == call_start and not self._marked(index) and self._adjacent(index + 1, end, "}"):
                    index += 1
                    continue
                return index
            if char == "$" and self._parameter(index, end):
                index = self._skip_group(index + 1, end)
                continue
            index += 1
        return None

    def _find_close(self, opening: int, end: int) -> int | None:
        """Find the ``}`` that closes the ``{`` at ``opening``: one after a ``,`` or ``..`` of its own level."""
        level = commas = 0
        index = opening + 1
        while index < end:
            self._tick()
            char = self.text[index]
            if char in SYNTAX_CHARS and index not in self.protected:
                if char == "$":
                    if self._syntax(index + 1, end, "{"):
                        index = self._skip_group(index + 1, end)
                        continue
                elif char == "}":
                    if not level and commas:
                        return index
                    level -= level > 0
                elif char == "{":
                    level += 1
                elif not level and (
                    char == ","
                    or (char == "." and self._adjacent(index + 1, end, ".") and not self._adjacent(index + 2, end, "}"))
                ):
                    commas += 1
            index += 1
        return None

    def _looks_like_sequence(self, start: int, end: int) -> bool:
        """Whether the text of a group that is no valid sequence is still meant as one.

        Bash keeps such a group as it is, with what is inside; any other group
        without a comma only has its opening brace kept, and the text after it
        is still expanded.
        """
        dots = self.text.find("..", start, end)
        if dots < 0:
            return False
        after = dots + 2
        if self._number_start(start, end) and self._number_start(after, end):
            return True
        return (
            dots == start + 1
            and self._letter(start, end)
            and self._letter(after, end)
            and (after + 1 >= end or self.text[after + 1] == ".")
        )

    def _number_start(self, index: int, end: int) -> bool:
        if index < end and self.text[index] in "+-" and not self._marked(index + 1):
            index += 1
        return index < end and "0" <= self.text[index] <= "9" and not self._marked(index)

    def _letter(self, index: int, end: int) -> bool:
        char = self.text[index] if index < end else ""
        return char.isascii() and char.isalpha() and not self._marked(index)

    def _split(self, start: int, end: int) -> list[tuple[int, int]]:
        """Split the text of a group at the commas of its own level."""
        parts: list[tuple[int, int]] = []
        level = 0
        first = index = start
        while index < end:
            self._tick()
            char = self.text[index]
            if char in SYNTAX_CHARS and index not in self.protected:
                if char == "$" and self._syntax(index + 1, end, "{"):
                    index = self._skip_group(index + 1, end)
                    continue
                if char == "," and not level:
                    parts.append((first, index))
                    first = index + 1
                elif char == "{":
                    level += 1
                elif char == "}" and level:
                    level -= 1
            index += 1
        parts.append((first, end))
        return parts

    def _is_quoted(self, start: int, end: int) -> bool:
        """Whether a quote or an escape starts or ends in ``text[start:end]`` (ends included)."""
        found = bisect_left(self.quotes, start)
        return found < len(self.quotes) and self.quotes[found] <= end

    def _sequence(self, start: int, end: int) -> _Node | None:
        """Read the text of a group as ``a..b`` or ``a..b..step``; ``None`` if it is not one."""
        if self._is_quoted(start, end):
            return None
        parts = self.text[start:end].split("..")
        if len(parts) not in {2, 3}:
            return None
        first, last = parts[0], parts[1]
        values = _integer(first), _integer(last)
        is_integer = None not in values
        if not is_integer and not all(len(part) == 1 and part.isascii() and part.isalpha() for part in parts[:2]):
            return None
        step = 1
        if len(parts) == 3:
            increment = _integer(parts[2])
            if increment is None:
                return None
            step = abs(increment) or 1
        if is_integer:
            begin, finish = values
            width = _zero_width(first, last)
        else:
            begin, finish = ord(first), ord(last)
            width = 0
        count = abs(finish - begin) // step + 1
        sign = 1 if finish >= begin else -1
        if count == 1:
            return ("lit", *_format(begin, width, is_integer))
        if count > self.budget.words:
            self.truncated = True
            ends = (begin, begin + (count - 1) * step * sign)
            return ("alt", [[("lit", *_format(value, width, is_integer))] for value in ends])
        return ("rng", begin, step * sign, count, width, is_integer)

    # -- size and expansion --

    def measure_sequence(self, nodes: list[_Node]) -> tuple[int, int]:
        """Return how many words and characters ``nodes`` expand to, each at most one over its budget."""
        limit_words, limit_chars = self.limit_words + 1, self.limit_chars + 1
        words, chars = 1, 0
        for node in nodes:
            node_words, node_chars = self._measure(node)
            chars = min(chars * node_words + node_chars * words, limit_chars)
            words = min(words * node_words, limit_words)
        return words, chars

    def _measure(self, node: _Node) -> tuple[int, int]:
        if node[0] == "lit":
            return 1, len(node[1])
        if node[0] == "rng":
            _kind, begin, step, count, width, is_integer = node
            longest = max(width, len(str(abs(begin))) + 1, len(str(abs(begin + step * (count - 1)))) + 1)
            return count, count * longest
        words = chars = 0
        for alternative in node[1]:
            alternative_words, alternative_chars = self.measure_sequence(alternative)
            words += alternative_words
            chars += alternative_chars
        return min(words, self.limit_words + 1), min(chars, self.limit_chars + 1)

    def build(self, nodes: list[_Node]) -> list[tuple[str, bool]]:
        """Return the words of ``nodes`` and whether each has a quote; adjacent groups multiply."""
        results = [("", False)]
        for node in nodes:
            if node[0] == "lit":
                suffix, suffix_quoted = node[1], node[2]
                if suffix or suffix_quoted:
                    results = [(text + suffix, quoted or suffix_quoted) for text, quoted in results]
                continue
            options = self._options(node)
            results = [
                (text + option, quoted or option_quoted)
                for text, quoted in results
                for option, option_quoted in options
            ]
        return results

    def _options(self, node: _Node) -> list[tuple[str, bool]]:
        if node[0] == "alt":
            return [option for alternative in node[1] for option in self.build(alternative)]
        _kind, begin, step, count, width, is_integer = node
        return [_format(begin + step * index, width, is_integer) for index in range(count)]


def _integer(text: str) -> int | None:
    """Read a decimal integer as Bash's ``legal_number`` does: a sign and digits, within 64 bits."""
    if _INTEGER_RE.fullmatch(text) is None or len(text.lstrip("+-").lstrip("0")) > 19:
        return None
    value = int(text)
    return value if -_INT64 <= value < _INT64 else None


def _zero_width(first: str, last: str) -> int:
    """Return the width an integer sequence is zero-padded to, or 0 when it is not."""
    width = 0
    padded = [False, False]
    for position, text in enumerate((first, last)):
        if (len(text) > 1 and text[0] == "0") or (len(text) > 2 and text[:2] == "-0"):
            padded[position] = True
            width = max(width, len(text))
    return width if any(padded) else 0


def _format(value: int, width: int, is_integer: bool) -> tuple[str, bool]:
    """Return a value of a sequence as text, and whether it counts as quoted: a ``\\`` is removed, not kept."""
    if not is_integer:
        return ("", True) if chr(value) == "\\" else (chr(value), False)
    return (f"{value:0{width}d}" if width else str(value)), False
