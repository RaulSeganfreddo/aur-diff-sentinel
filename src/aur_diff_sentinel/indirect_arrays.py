from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from functools import lru_cache
from typing import NamedTuple

from aur_diff_sentinel.bash_expansion import ExpansionBudget, expand_braces, unquote_word
from aur_diff_sentinel.pkgbuild_syntax import command_words, is_array_target, parameter_assignments

# What the words of one command may expand to (see ``expand_braces``). A word beyond it is read as written and
# counts as a name that cannot be read, so that padding a line with expansions hides nothing.
_BRACE_BUDGET = (256, 8192)
# ``builtin`` and ``command`` run the command in their arguments, also when braces or ``$'...'`` spell them.
_WRAPPERS = frozenset({"builtin", "command"})
_DECLARATIONS = frozenset({"declare", "typeset", "local"})
_EXPORTS = frozenset({"export", "readonly"})
# Commands a variable can be set to, to run them by ``$name``.
_NAMED_COMMANDS = frozenset({"read", "mapfile", "readarray", "printf", "declare", "typeset", "local", "export", "readonly", "builtin", "command"})
# The options of ``read`` and ``mapfile`` that take a value, and of ``read`` and ``printf`` the one that names a variable.
_READ_VALUES = "dinNptu"
_MAPFILE_VALUES = "dnOsuCc"
# What follows ``$`` to make an expansion (``$'`` and ``$"`` quote), and ``name[subscript]``, which is a pattern
# only when one of the characters in the brackets makes a tracked name of ``name``. Only plain characters are
# allowed there: a brace sequence or a range would make others, and a word of other characters is a pattern.
_EXPANSION_STARTS = frozenset("{([@*#?!$-_")
_SUBSCRIPTED_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\[([A-Za-z0-9_+]+)\]")


class _Word(NamedTuple):
    """A word of a command: the text it expands to, the word as written and whether a limit cut its expansion short."""

    text: str
    raw: str
    oversized: bool = False

    def is_array(self) -> bool:
        """Whether the word names a tracked array, or is not known: it expands at run time or past a limit."""
        return is_array_target(self.text) or self.oversized or _is_unresolved(self.raw)


class _Words:
    """The words of a command with their quotes removed and braces expanded, as Bash passes them on, read as needed."""

    def __init__(self, raw_words: Iterable[str]) -> None:
        self._pending: Iterator[str] = iter(raw_words)
        self._budget = ExpansionBudget(*_BRACE_BUDGET)
        self._words: list[_Word] = []

    def get(self, index: int) -> _Word | None:
        while len(self._words) <= index:
            raw = next(self._pending, None)
            if raw is None:
                return None
            unquoted = unquote_word(raw)
            expansion = expand_braces(unquoted, self._budget)
            if expansion is None:
                self._words.append(_Word(unquoted.text, raw))
            else:
                self._words.extend(_Word(text, raw, expansion.oversized) for text in expansion.words)
        return self._words[index]

    def rest(self, index: int) -> list[_Word]:
        while self.get(len(self._words)) is not None:
            pass
        return self._words[index:]


def array_assigned_indirectly(content: str) -> bool:
    """Whether ``content`` assigns an array the readers track through something they do not read.

    That is ``read``, ``printf -v``, ``mapfile``, ``readarray``, a name
    reference made with ``declare -n`` and its kin, ``for`` and ``select``
    naming the array, or ``${name=...}`` and ``${name:=...}`` anywhere in the
    line; and ``unset`` of such an array or of one of its elements. For all
    but the last three, a name that only running the script makes known
    (``read -a "$name"``) is reported too. Any suffix matches, as
    for the readers, so ``read -r source_file`` is reported as well.
    """
    content = content.replace("\x00", "")  # Bash drops it from the script
    if "=" in content and "${" in content and any(is_array_target(target) for target in parameter_assignments(content)):
        return True
    values: list[str] = []
    commands = list(command_words(content, values))
    # ``r=read; $r -a "$n"``: the command itself is only known when the script runs.
    return any(unquote_word(value).text in _NAMED_COMMANDS for value in values) or any(
        _assigns_array(raw_words) for raw_words in commands
    )


def _assigns_array(raw_words: list[str]) -> bool:
    if raw_words[0] in {"for", "select"}:
        # Only a plain name is a variable of the loop: Bash rejects a quoted one.
        return len(raw_words) > 1 and is_array_target(raw_words[1])
    words = _Words(raw_words)
    position = 0
    while True:
        word = words.get(position)
        if word is None:
            return False
        if word.oversized:
            return True
        if word.text not in _WRAPPERS:
            break
        position += 1
        while (option := words.get(position)) is not None and not option.oversized and option.text.startswith("-"):
            position += 1
    arguments = words.rest(position + 1)
    command = word.text
    if _is_unresolved(word.raw):
        # ``$r -a source`` runs ``read`` when ``r`` is: a command only the running script knows, with a tracked name.
        # A dynamic command with no such name is left alone, as it would report most scripts.
        return any(is_array_target(re.split(r"\+?=", argument.text, maxsplit=1)[0]) for argument in arguments)
    if command == "read":
        values, _flags, operands = _options(arguments, _READ_VALUES + "a")
        return _dynamic_option(arguments) or any(word.is_array() for letter, word in values if letter == "a") or any(
            word.is_array() for word in operands
        )
    if command in {"mapfile", "readarray"}:
        _values, _flags, operands = _options(arguments, _MAPFILE_VALUES)
        return _dynamic_option(arguments) or any(word.is_array() for word in operands)
    if command == "printf":
        values, _flags, operands = _options(arguments, "v")
        # ``printf -$x source``, ``printf $o $n``: a first word only the running script knows may be ``-v``.
        dynamic = _leading_dynamic(arguments)
        return any(word.is_array() for letter, word in values if letter == "v") or (
            dynamic >= 0
            and any(is_array_target(word.text) or _is_unresolved(word.raw, patterns=False) for word in arguments[dynamic + 1 :])
        )
    if command in _DECLARATIONS | _EXPORTS:
        _values, flags, operands = _options(arguments, "", "-+")
        # A name reference can be pointed at a tracked array later (``declare -n r=x; for r in source``), by
        # ``r=source`` or by a loop, so every one is reported; so is a name only the running script knows.
        return (
            (command in _DECLARATIONS and "n" in flags and bool(operands))
            or any(_has_unresolved_name(word) for word in operands)
            # ``declare -$x r``: an option that only the running script knows may be ``-n``.
            or _dynamic_option(arguments)
            or (_leading_dynamic(arguments) >= 0 and bool(operands))
            # ``local r=read``: the variable names a command.
            or any(_names_command(word) for word in operands)
        )
    if command == "unset":
        # A name that only the running script knows is left alone, as for ``unset "$name"`` in any script.
        _values, flags, operands = _options(arguments, "")
        # An option word with an expansion (``-$f``) may not be ``-f``, whatever letters it spells.
        return ("f" not in flags or _dynamic_option(arguments)) and any(
            word.oversized or is_array_target(word.text.partition("[")[0]) for word in operands
        )
    return False


def _options(
    arguments: list[_Word], with_value: str, prefixes: str = "-"
) -> tuple[list[tuple[str, _Word]], set[str], list[_Word]]:
    """Split the leading options of ``arguments`` as Bash's builtins read them.

    Returns the value of each option of ``with_value`` (glued to it, or the
    word after), the letters of all options, and the words left. Options end
    at ``--``, at ``-`` and at the first word that is no option.
    """
    values: list[tuple[str, _Word]] = []
    flags: set[str] = set()
    index = 0
    while index < len(arguments):
        word = arguments[index]
        if word.oversized or word.text in {"-", "+"} or not word.text.startswith(tuple(prefixes)):
            break
        index += 1
        if word.text == "--":
            break
        for position, letter in enumerate(word.text[1:], start=2):
            if word.text[0] == "-":
                flags.add(letter)
            if letter in with_value:
                if glued := word.text[position:]:
                    values.append((letter, _Word(glued, word.raw)))
                elif index < len(arguments):
                    values.append((letter, arguments[index]))
                    index += 1
                break
    return values, flags, arguments[index:]


def _leading_dynamic(arguments: list[_Word]) -> int:
    """Return the index of the first word among the options that has an expansion before its ``=``, else -1.

    Words go on being options while they start with ``-`` or ``+``; the first other word whose name is known
    ends them. A dynamic word there (``-$x``, ``$o``) may spell an option such as ``-n`` or ``-v``.
    """
    for index, word in enumerate(arguments):
        if _is_unresolved(word.raw.partition("=")[0], patterns=False):
            return index
        if not word.text.startswith(("-", "+")):
            break
    return -1


def _dynamic_option(arguments: list[_Word]) -> bool:
    """Whether an option word (``-$x``) has an expansion: it may spell ``-a``, ``-n`` or ``-t`` and more."""
    for word in arguments:
        if not word.text.startswith(("-", "+")):
            return False
        if _is_unresolved(word.raw, patterns=False):
            return True
    return False


def _names_command(word: _Word) -> bool:
    """Whether ``name=value`` sets a variable to the name of a command that assigns arrays."""
    _name, equals, value = word.raw.partition("=")
    return bool(equals) and unquote_word(value).text in _NAMED_COMMANDS


def _has_unresolved_name(word: _Word) -> bool:
    """Whether the name of ``name=value``, as written, is not known until the script runs.

    A name that braces expand past a limit is not counted: the readers report it as ``array-expansion-too-large``.
    """
    return _is_unresolved(word.raw.partition("=")[0], patterns=False)


@lru_cache(maxsize=64)
def _is_unresolved(raw: str, patterns: bool = True) -> bool:
    """Whether a word as written has an expansion that only runs make known, or a pattern that names files.

    A ``$`` expansion or a backquote outside single quotes, and so one in
    double quotes, counts; ``$'...'`` and an escaped ``$`` do not. With
    ``patterns``, an unquoted ``*``, ``?`` or ``[`` (but for ``name[subscript]``)
    is a pattern too.
    """
    quote = ""
    subscripted: bool | None = None
    index, length = 0, len(raw)
    while index < length:
        char = raw[index]
        if quote == "'":
            quote = "" if char == "'" else quote
        elif char == "\\":
            index += 1
        elif char == "'" and not quote:
            quote = "'"
        elif char == '"':
            quote = "" if quote else '"'
        elif char == "`":
            return True
        elif char == "$":
            following = raw[index + 1 : index + 2]
            if following == "'" and not quote:
                index += 2
                while index < length and raw[index] != "'":
                    index += 2 if raw[index] == "\\" else 1
            elif following.isalnum() or following in _EXPANSION_STARTS:
                return True
        elif patterns and not quote and char in "*?[":
            if subscripted is None:
                subscripted = _is_subscript(raw)
            if char != "[" or not subscripted:
                return True
        index += 1
    return False


def _is_subscript(raw: str) -> bool:
    """Whether ``raw`` is ``name[subscript]`` and no file name pattern that can match a tracked array name.

    ``sourc[e]`` matches a file ``source``, so the name that each character in
    the brackets makes is looked at, not just the shape of the word.
    """
    match = _SUBSCRIPTED_RE.fullmatch(raw)
    return match is not None and not any(is_array_target(match.group(1) + char) for char in set(match.group(2)))
