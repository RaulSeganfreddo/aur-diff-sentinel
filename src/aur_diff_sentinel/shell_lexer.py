"""Read the quotes, operators and substitutions of one logical line of shell text.

Nothing is expanded or run: the readers say where things are, and
:mod:`aur_diff_sentinel.shell_analysis` says what they mean. Arrays that span
lines are read by :mod:`aur_diff_sentinel.pkgbuild_syntax`.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import NamedTuple


class QuoteReader:
    """Iterate over the ``(index, char)`` of ``content`` that are neither escaped nor quote marks.

    ``quote`` is the kind of the open quote (see :func:`opening_quote`) or
    ``None``. A caller that has read further by itself sets ``index`` to where
    the reading goes on; the open quote stays as it was.
    """

    def __init__(self, content: str) -> None:
        self.content = content
        self.index = 0
        self.quote: str | None = None

    def __iter__(self) -> Iterator[tuple[int, str]]:
        content = self.content
        while self.index < len(content):
            index = self.index
            char = content[index]
            self.index += 1
            if char == "\\" and self.quote != "'":
                self.index += 1
            elif self.quote is not None and char == self.quote[-1]:
                self.quote = None
            elif self.quote is None and char in {"'", '"'}:
                self.quote = opening_quote(content, index)
            else:
                yield index, char


def opening_quote(content: str, index: int) -> str:
    """Return the kind of quote that the unquoted quote character at ``index`` opens: ``"``, ``'`` or ``$'``.

    A backslash is an ordinary character in ``'...'`` and escapes in the other
    two, so ``'a\\'`` is closed and ``$'a\\'`` is not. Of a run of ``$`` only the
    last of an odd number starts ``$'`` (``$$`` is the process id), and an
    escaped ``$`` does not count. Whatever the kind, its last character closes it.
    """
    if content[index] != "'":
        return content[index]
    dollars = index
    while dollars and content[dollars - 1] == "$":
        dollars -= 1
    backslashes = dollars
    while backslashes and content[backslashes - 1] == "\\":
        backslashes -= 1
    escaped = (dollars - backslashes) % 2
    return "$'" if index > dollars and (index - dollars - escaped) % 2 else "'"


# A '#' starts a comment only at the start of a word. ')' is deliberately not
# listed: in bash it commonly closes a command or process substitution without
# ending the word (``v=$(true)#`` keeps the '#' literal), so treating it as a
# boundary would truncate real code and hide findings. Not stripping a real
# comment is the safe direction; stripping code is not.
_COMMENT_WORD_BOUNDARY_CHARS = {";", "&", "|", "("}


def strip_unquoted_comment(content: str) -> str:
    reader = QuoteReader(content)
    boundary = 0  # where a word can start: the line start, or after an unquoted break
    for index, char in reader:
        if reader.quote is not None:
            continue
        if char == "#" and index == boundary:
            return content[:index].rstrip()
        if char.isspace() or char in _COMMENT_WORD_BOUNDARY_CHARS:
            boundary = index + 1
    return content


# Unquoted words after which Bash still reads a reserved word. ``for`` and ``select``
# are followed by a name instead, and ``[[`` by a test up to its ``]]``. Before ``)``
# or ``|``, a word that would start one of them is a ``case`` pattern.
_COMMAND_WORD_RE = re.compile(
    r"(?:(?:(?P<open>if|while|until|(?P<name>for|select))|(?P<test>\[\[))(?!\s*[)|])|(?P<close>fi|done)"
    r"|then|elif|else|do|esac|coproc|function\s+[^\s;&|()<>]+|time(?:\s+-p)?|!)(?=[\s;&|()<>]|$)"
)
_FUNCTION_PARENS_RE = re.compile(r"[^=$<>@?*+!(]\(\)")  # not ``a=()``, ``$()`` or a pattern


class ShellPart(NamedTuple):
    segment: str
    operator: str | None
    # Unquoted group markers in order: "G" group ``(``, "O" other ``(`` (``$(``,
    # ``<(``, arrays), ")" a closing paren, "{" and "}" standalone braces, "[" a
    # word that starts an ``if`` or a loop and "]" the ``fi`` or ``done`` that ends it.
    events: str


def shell_parts(content: str) -> list[ShellPart]:
    """Split ``content`` at its unquoted ``;``, ``&``, ``&&``, ``||``, ``|`` and ``|&``.

    Quotes are followed flat: an operator inside ``$(...)`` splits too, except a lone ``&``.
    """
    parts: list[ShellPart] = []
    events: list[str] = []
    start = 0
    # Where a reserved word would be read as one. A place taken for one by mistake can hide the end
    # of a loop (``echo { if x``), a place missed cannot: ``done`` then ends all that comes before it.
    command_start = 0
    in_test = False  # between ``[[`` and ``]]``, which hold no reserved words
    last_paren = (-2, "O")  # (index, kind) of the previous unquoted "("
    open_parens: list[str] = []
    background = background_operators(content) if "&" in content else frozenset()

    def end_part(end: int, operator: str | None) -> None:
        if segment := content[start:end].strip():
            parts.append(ShellPart(segment, operator, "".join(events)))
        events.clear()

    reader = QuoteReader(content)
    for index, char in reader:
        if reader.quote is not None:
            continue
        operator = content[index : index + 2]
        if operator not in {"&&", "||", "|&"}:
            operator = char if char in {";", "|"} or index in background else ""
        if operator:
            end_part(index, operator)
            start = command_start = reader.index = index + len(operator)
            if operator == "|" and content[index - 1 : index] == ">":
                command_start = -1  # ``>|`` is followed by a file name
            continue
        if in_test:
            if (
                content.startswith("]]", index)
                and (content[index - 1].isspace() or content[index - 1] == ")")
                and (index + 2 == len(content) or content[index + 2].isspace() or content[index + 2] in ";&|)<>")
            ):
                in_test = False
                command_start = index + 2
        at_command = index == command_start and not in_test
        if at_command:
            if char.isspace():
                command_start = index + 1
            elif word := _COMMAND_WORD_RE.match(content, index):
                if word["open"]:
                    events.append("[")
                elif word["close"]:
                    events.append("]")
                in_test = word["test"] is not None
                if not word["name"]:
                    command_start = word.end()  # the reader does not jump: a name can hold a quote
                continue
        previous = content[index - 1] if index else ""
        following = content[index + 1] if index + 1 < len(content) else ""
        if char == "(":
            if previous == "" or previous.isspace() or previous in ";&|{":
                kind = "O" if _next_non_space(content, index + 1) == ")" else "G"
            elif previous == "(" and last_paren[0] == index - 1:
                kind = last_paren[1]
            else:
                kind = "O"
            last_paren = (index, kind)
            open_parens.append("G" if at_command else kind)  # ``do(a)done``
            events.append(kind)
            if at_command:
                command_start = index + 1
        elif char == ")":
            events.append(")")
            if not open_parens or open_parens.pop() == "G" or _FUNCTION_PARENS_RE.match(content, index - 2):
                command_start = index + 1  # after a ``case`` pattern, a group or ``name()``
        elif char == "{" and (previous == "" or previous.isspace() or previous in ";&|(") and (
            following == "" or following.isspace()
        ):
            events.append("{")
            if at_command:
                command_start = index + 1
        elif char == "}" and (previous == "" or previous.isspace() or previous in ";&|)") and (
            following == "" or following.isspace() or following in ";&|)"
        ):
            events.append("}")
            if at_command:
                command_start = index + 1
    end_part(len(content), None)
    return parts


def background_operators(content: str) -> frozenset[int]:
    """Return where a lone ``&`` ends a command, so not in ``&&``, ``|&`` or a redirection (``2>&1``, ``&>f``).

    One inside a quote, a substitution or ``${...}`` is not returned: it does
    not end the command that holds them (``curl "$(echo "u?a&b")" | sh``), and
    the text of a substitution is read as commands of its own.
    """
    found: set[int] = set()
    index = 0
    while index < len(content):
        char = content[index]
        following = content[index + 1 : index + 2]
        if char == "\\" or (char == "$" and following == "$"):
            index += 2
        elif char in {"'", '"', "`"} or (char in "$<>" and following == "(") or (char == "$" and following == "{"):
            end = nested_end(content, index)
            if end is None:
                break
            index = end + 1
        elif (char == "|" and following in {"|", "&"}) or (char in "<>" and following == "&"):
            index += 2
        elif char == "&" and following in {"&", ">"}:
            index += 2
        else:
            if char == "&":
                found.add(index)
            index += 1
    return frozenset(found)


def _next_non_space(content: str, index: int) -> str:
    while index < len(content) and content[index].isspace():
        index += 1
    return content[index] if index < len(content) else ""


def command_substitutions(content: str) -> list[str]:
    """Extract the inner command text of ``$(...)``, ```` `...` ````, ``<(...)``, and ``>(...)``.

    Arithmetic expansion (``$((...))``) is excluded, and text inside single quotes is
    not scanned, since single quotes suppress shell expansion.
    """
    return [inner for _marker_start, _end, inner in command_substitution_spans(content)]


def command_substitution_spans(content: str) -> list[tuple[int, int, str]]:
    """Like ``command_substitutions``, but also return each match's raw text span.

    Each item is ``(marker_start, end, inner)``: ``marker_start`` is the index of
    the substitution's opening delimiter (``$``, `` ` ``, ``<``, or ``>``) in
    ``content``, and ``end`` is the index just past its closing delimiter, or the
    end of ``content`` for one that is not closed there. This
    lets a caller inspect the raw, quote-preserved text immediately before a
    substitution (e.g. to tell whether it is an executed operand rather than an
    arbitrary argument value).
    """
    spans: list[tuple[int, int, str]] = []
    plain_angles = False  # a ``<(`` or ``>(`` in double quotes was not closed
    reader = QuoteReader(content)
    for index, char in reader:
        if reader.quote in {"'", "$'"} or (plain_angles and reader.quote == '"' and char in "<>"):
            continue
        if char != "`" and not content.startswith(("$(", "<(", ">("), index):
            continue
        inner_start = index + (1 if char == "`" else 2)
        end = nested_end(content, index)
        if end is not None:
            if not content.startswith("$((", index):
                spans.append((index, end + 1, content[inner_start:end]))
            reader.index = end + 1
        elif reader.quote == '"' and char in "<>":
            # Plain text: Bash substitutes no process inside double quotes. The next ones are not
            # looked at, since each could read the line to its end.
            plain_angles = True
            reader.index = inner_start
        else:
            # Left open, on this line or as read here: what follows is still text that runs.
            spans.append((index, len(content), content[inner_start:]))
            break
    return spans


def nested_end(content: str, start: int) -> int | None:
    """Return the index of the character that closes the quote, substitution or ``${`` at ``start``.

    Each nested one is followed to its own end, so a ``)`` in a string does not
    close the ``$(`` around it, and a ``"`` inside ``"$(...)"`` opens a new
    string. A ``'`` is an ordinary character in ``"..."`` and in a ``${...}``
    directly in it (``"${x:-it's}"``), and ``$$`` is the process id, so ``$${``
    opens nothing. The nesting is an explicit stack, so depth costs no
    recursion. ``None`` means that it is not closed in ``content``.
    """
    length = len(content)
    if content[start] == "'":
        return _single_quote_end(content, start)
    if content[start] in {'"', "`"}:
        closers = [content[start]]
        index = start + 1
    else:
        closers = ["}" if content[start + 1] == "{" else ")"]
        index = start + 2
    while index < length:
        char = content[index]
        if char == "\\" or content.startswith("$$", index):
            index += 2
            continue
        if char == closers[-1]:
            closers.pop()
            if not closers:
                return index
        elif char in {'"', "`"}:
            closers.append(char)
        elif content.startswith(("$(", "${"), index):
            index += 1
            closers.append(")" if content[index] == "(" else "}")
        elif char == "(" and closers[-1] == ")":
            closers.append(")")
        elif char == "'" and closers[-1] != '"' and closers[-2:] != ['"', "}"]:
            end = _single_quote_end(content, index)
            if end is None:
                return None
            index = end
        index += 1
    return None


def without_nested_strings(content: str) -> str:
    """Return ``content`` with no string inside another: ``"$(a "it's; b")"`` becomes ``"$(a it_s__b)"``.

    A reader that follows quotes flat takes the second ``"`` for the end of the first, and can then
    take what follows the outer string for text. The nesting is read as in :func:`nested_end`, but a
    ``'`` quotes in every ``${...}``, as in Bash outside its POSIX mode (``"${x//'"'/}"``). The
    nested strings lose their quotes and the characters that split, quote or comment; the
    commands in and around them stay. A string that is not closed is left as it is.
    """
    if content.count('"') < 3:
        return content
    kept: list[str] = []
    closers: list[str] = []
    strings = 0  # how many double quotes are open
    resume = (0, 0)  # the end of the last text outside strings, in ``kept`` and in ``content``
    index = 0
    while index < len(content):
        written = char = content[index]
        pair = content[index : index + 2]
        nested_text = strings > 1 and (closers[-1] == '"' or closers[-2:] == ['"', "}"])
        if char == "\\" or pair == "$$":
            written = "_" if nested_text else pair
            index += 1
        elif [char] == closers[-1:]:
            closers.pop()
            if char == '"':
                strings -= 1
                written = "" if strings else char
        elif char == '"':
            closers.append(char)
            strings += 1
            written = "" if strings > 1 else char
        elif char == "`" or (char == "(" and closers[-1:] == [")"]):
            closers.append(")" if char == "(" else char)
        elif pair in {"$(", "${"}:
            closers.append(")" if pair == "$(" else "}")
            written = pair
            index += 1
        elif char == "'" and closers[-1:] != ['"']:
            end = _single_quote_end(content, index)
            if end is None:
                break
            quoted = content[index + 1 : end]
            # Outside a string, it can be a ``-c`` payload with strings of its own.
            written = f"'{re.sub(r"[\\'\"`$]", "_", quoted) if strings else without_nested_strings(quoted)}'"
            index = end
        elif nested_text and (char.isspace() or char in ";&|<>(){}#'"):
            written = "_"
        kept.append(written)
        index += 1
        if not strings:
            resume = (len(kept), index)
    return "".join(kept[: resume[0]]) + content[resume[1] :]


def _single_quote_end(content: str, start: int) -> int | None:
    """Return the index of the ``'`` that closes the ``'...'`` or ``$'...'`` whose quote is at ``start``."""
    if opening_quote(content, start) == "'":
        end = content.find("'", start + 1)
        return None if end < 0 else end
    index = start + 1
    while index < len(content):
        if content[index] == "'":
            return index
        index += 2 if content[index] == "\\" else 1
    return None
