from __future__ import annotations

import os
import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from typing import NamedTuple


ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
EXEC_VALUE_RE = re.compile(r"^\s*Exec\s*=\s*(.*)$", re.IGNORECASE)
SHELL_INTERPRETERS = {"sh", "bash", "dash", "zsh"}

# Words after which a shell command still sits in command position.
RESERVED_PREFIX_WORDS = ("if", "then", "elif", "else", "do", "while", "until", "time", "!")
_CLOSER_WORDS = {"}", ")", "fi", "done", "esac"}
_FUNCTION_NAME = r"[A-Za-z_][\w.:+@-]*"
_FUNCTION_NAME_RE = re.compile(_FUNCTION_NAME)
_FUNCTION_HEADER_WORD_RE = re.compile(rf"{_FUNCTION_NAME}\(\)(\{{)?")

_RESERVED_ALTERNATION = "|".join(
    r"time(?:\s+-p)?" if word == "time" else re.escape(word) for word in RESERVED_PREFIX_WORDS
)

# Regex fragment for rules that still match raw text: a command start (line
# start or ``;``/``&``/``|``), then optionally a one-line function header and any
# chain of reserved words, ``(`` and ``{`` that keep the next word in command
# position. Everything after the first anchor counts only because it follows a
# command start, so ``depends=(sudo git)`` and ``then sudo`` inside a quoted
# description stay silent.
COMMAND_START = (
    r"(?:^\s*|[;&|]\s*)"
    rf"(?:(?:function\s+{_FUNCTION_NAME}(?:\s*\(\s*\))?|{_FUNCTION_NAME}\s*\(\s*\))\s*\{{\s+)?"
    r"(?:(?:" + _RESERVED_ALTERNATION + r")\s+|\(\s*|\{\s+)*"
)


def shell_commands(content: str, *, depth: int = 0) -> list[list[str]]:
    if depth > 2:
        return []

    content = strip_unquoted_comment(_exec_value(content))
    commands: list[list[str]] = []
    for segment, _operator in _split_shell_parts(content):
        tokens = tokens_from_shell_segment(segment)
        tokens = _strip_command_prefix(tokens)
        if not tokens:
            continue
        shell_payload = _shell_c_payload(tokens)
        if shell_payload is not None:
            commands.extend(shell_commands(shell_payload, depth=depth + 1))
            continue
        commands.append(tokens)
    for substitution in command_substitutions(content):
        commands.extend(shell_commands(substitution, depth=depth + 1))
    return commands


def shell_segments(content: str) -> list[tuple[list[str], str]]:
    """Split ``content`` into top-level shell segments (``;``, ``&``, ``&&``, ``||``, ``|``, ``|&``).

    Each segment's prefix-stripped tokens are paired with its raw source text, so a
    caller can correlate a segment's leading command with substitutions embedded in
    that same segment.
    """
    content = strip_unquoted_comment(_exec_value(content))
    segments: list[tuple[list[str], str]] = []
    for segment, _operator in _split_shell_parts(content):
        tokens = _strip_command_prefix(tokens_from_shell_segment(segment))
        if tokens:
            segments.append((tokens, segment))
    return segments


CommandPredicate = Callable[[list[str]], bool]


@dataclass
class _GroupFrame:
    kind: str  # "group" for ( ... ), "brace" for { ...; }, "other" for $( ), <( ), arrays
    saved_pending: bool
    has_producer: bool = False


def pipeline_feeds(
    content: str,
    producer: CommandPredicate,
    consumer: CommandPredicate,
    *,
    depth: int = 0,
) -> bool:
    """Return whether a ``producer`` command feeds a later ``consumer`` through a pipe.

    A pipeline is a chain of stages joined by ``|`` or ``|&``. A stage is one
    command or a whole group, ``{ a; b; }`` or ``( a && b )``: every command of
    a group counts as a producer of that stage. A producer in an earlier stage
    matches a consumer in any later stage. ``-c`` payloads and ``$( )`` / ``<( )``
    payloads are also searched as pipelines of their own, with the same depth
    limit as :func:`shell_commands`. Groups are tracked with an explicit stack,
    so nesting depth costs memory, never recursion, and the work stays linear.
    Only groups change the reading of a stage: a substitution or a stray paren
    never hides the words that follow it, and a group that is never closed
    simply leaves the flat, part-by-part reading.
    """
    if depth > 2:
        return False
    content = strip_unquoted_comment(_exec_value(content))
    pending = False  # an earlier stage of the current pipeline contains a producer
    frames: list[_GroupFrame] = []
    for part in _scan_shell_parts(content):
        events = part.events
        # Openers sit before the command they enclose; substitutions and closers after it.
        for event in events:
            if event in "G{":
                frames.append(_GroupFrame("group" if event == "G" else "brace", pending))
        after = events.translate({ord("G"): None, ord("{"): None})
        tokens = _strip_command_prefix(tokens_from_shell_segment(part.segment))
        is_producer = False
        if tokens and ")" in after and frames and frames[-1].kind == "group":
            # ``(curl x | bash)``, ``(echo x | base64 -d) | sh``: the ``)`` that closes
            # the group is glued to the last word of the part.
            tokens[0] = _without_closing_parens(tokens[0])
            tokens[-1] = _without_closing_parens(tokens[-1])
            tokens = [token for token in tokens if token]
        if tokens:
            if pending and consumer(tokens):
                return True
            is_producer = producer(tokens)
            payload = _shell_c_payload(tokens)
            if payload is not None and pipeline_feeds(
                payload, producer, consumer, depth=depth + 1
            ):
                return True
            if is_producer and frames:
                frames[-1].has_producer = True
        piped = part.operator in _PIPE_OPERATORS
        pending = (pending or is_producer) if piped else False
        closed: _GroupFrame | None = None  # the last group that this part closed
        for event in after:
            if event == "O":
                frames.append(_GroupFrame("other", pending))
            elif (event == ")" and frames and frames[-1].kind != "brace") or (
                event == "}" and frames and frames[-1].kind == "brace"
            ):
                frame = frames.pop()
                if frame.kind == "other":
                    continue
                if frames:
                    frames[-1].has_producer = frames[-1].has_producer or frame.has_producer
                closed = frame
        if closed is not None and piped:
            # The group is one stage of the pipeline that this part's pipe continues.
            pending = closed.saved_pending or closed.has_producer
    for substitution in command_substitutions(content):
        if pipeline_feeds(substitution, producer, consumer, depth=depth + 1):
            return True
    return False


# A '#' starts a comment only at the start of a word. ')' is deliberately not
# listed: in bash it commonly closes a command or process substitution without
# ending the word (``v=$(true)#`` keeps the '#' literal), so treating it as a
# boundary would truncate real code and hide findings. Not stripping a real
# comment is the safe direction; stripping code is not.
_COMMENT_WORD_BOUNDARY_CHARS = {";", "&", "|", "("}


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


def strip_unquoted_comment(content: str) -> str:
    quote: str | None = None
    escape = False
    at_word_boundary = True
    for index, char in enumerate(content):
        if escape:
            escape = False
            at_word_boundary = False
            continue
        if char == "\\" and quote != "'":
            escape = True
            at_word_boundary = False
            continue
        if quote is not None:
            if char == quote[-1]:
                quote = None
            at_word_boundary = False
            continue
        if char in {"'", '"'}:
            quote = opening_quote(content, index)
            at_word_boundary = False
            continue
        if char == "#" and at_word_boundary:
            return content[:index].rstrip()
        at_word_boundary = char.isspace() or char in _COMMENT_WORD_BOUNDARY_CHARS
    return content


def command_name(token: str) -> str:
    return os.path.basename(token).lower()


def tokens_from_shell_segment(line: str) -> list[str]:
    try:
        return shlex.split(line, comments=False, posix=True)
    except ValueError:
        return line.split()


def _exec_value(content: str) -> str:
    return match.group(1) if (match := EXEC_VALUE_RE.match(content)) else content


_PIPE_OPERATORS = {"|", "|&"}


class _ShellPart(NamedTuple):
    segment: str
    operator: str | None
    # Unquoted group markers in order: "G" group ``(``, "O" other ``(`` (``$(``,
    # ``<(``, arrays), ")" a closing paren, "{" and "}" standalone braces.
    events: str


def _split_shell_parts(content: str) -> list[tuple[str, str | None]]:
    return [(part.segment, part.operator) for part in _scan_shell_parts(content)]


def _scan_shell_parts(content: str) -> list[_ShellPart]:
    parts: list[_ShellPart] = []
    current: list[str] = []
    events: list[str] = []
    quote: str | None = None
    escape = False
    index = 0
    last_paren = (-2, "O")  # (index, kind) of the previous unquoted "("
    background = _background_operators(content) if "&" in content else frozenset()

    while index < len(content):
        char = content[index]
        if escape:
            current.append(char)
            escape = False
            index += 1
            continue
        if char == "\\" and quote != "'":
            current.append(char)
            escape = True
            index += 1
            continue
        if quote is not None:
            current.append(char)
            if char == quote[-1]:
                quote = None
            index += 1
            continue
        if char in {"'", '"'}:
            current.append(char)
            quote = opening_quote(content, index)
            index += 1
            continue
        if content.startswith("&&", index) or content.startswith("||", index):
            _append_part(parts, current, events, content[index : index + 2])
            current, events = [], []
            index += 2
            continue
        if content.startswith("|&", index):
            _append_part(parts, current, events, "|&")
            current, events = [], []
            index += 2
            continue
        if char in {";", "|"} or index in background:
            _append_part(parts, current, events, char)
            current, events = [], []
            index += 1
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
            events.append(kind)
        elif char == ")":
            events.append(")")
        elif char == "{" and (previous == "" or previous.isspace() or previous in ";&|(") and (
            following == "" or following.isspace()
        ):
            events.append("{")
        elif char == "}" and (previous == "" or previous.isspace() or previous in ";&|)") and (
            following == "" or following.isspace() or following in ";&|)"
        ):
            events.append("}")
        current.append(char)
        index += 1

    _append_part(parts, current, events, None)
    return parts


def _background_operators(content: str) -> frozenset[int]:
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
            end = _nested_end(content, index)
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


def _without_closing_parens(token: str) -> str:
    return token if "(" in token else token.rstrip(")")


def _next_non_space(content: str, index: int) -> str:
    while index < len(content) and content[index].isspace():
        index += 1
    return content[index] if index < len(content) else ""


def _append_part(
    parts: list[_ShellPart],
    chars: list[str],
    events: list[str],
    operator: str | None,
) -> None:
    segment = "".join(chars).strip()
    if segment:
        parts.append(_ShellPart(segment, operator, "".join(events)))


def command_prefix_length(tokens: list[str]) -> int:
    """Return how many leading ``tokens`` make up a shell/privilege prefix.

    Mirrors :func:`_strip_command_prefix`'s notion of a prefix (reserved words,
    group openers, a function header, variable assignments, ``env``,
    ``command``, ``sudo``/``doas``, ``exec``/``nohup``/``nice``/``timeout``/
    ``setsid`` and their options), letting a caller locate
    where that prefix ends in the raw source text ``tokens`` was derived from.
    Only whole words count: a ``(`` glued to the first word is rewritten in
    place and leaves the length unchanged.
    """
    return len(tokens) - len(_strip_command_prefix(tokens))


def _strip_command_prefix(tokens: list[str]) -> list[str]:
    tokens = _strip_control_prefix(tokens)
    if all(token in _CLOSER_WORDS for token in tokens):
        return []
    index = 0
    while index < len(tokens) and ASSIGNMENT_RE.match(tokens[index]):
        index += 1
    while index < len(tokens):
        command = command_name(tokens[index])
        if command == "env":
            index = _strip_env_prefix(tokens, index + 1)
            continue
        if command == "command":
            index = _strip_command_builtin_prefix(tokens, index + 1)
            continue
        if command in {"sudo", "doas"}:
            index = _strip_privilege_prefix(tokens, index + 1, command=command)
            continue
        if (wrapper := _WRAPPERS.get(command)) is not None:
            next_index = _skip_wrapper_options(tokens, index + 1, wrapper)
            if next_index is None:
                break
            index = min(next_index + wrapper.operands, len(tokens))
            continue
        break
    return tokens[index:]


def _strip_control_prefix(tokens: list[str]) -> list[str]:
    """Drop reserved words, group openers and a one-line function header.

    ``if``, ``then``, ``do``, ``!``, ``time [-p]``, a standalone ``{`` or ``(``,
    a ``(`` glued to the first word (the token is rewritten in place, so the
    token count only changes when a whole word is dropped) and a function header
    (``name() {``, ``name(){``, ``name () {``, ``function name [()] {``) leave
    the next word in command position. Only leading words count: ``make time``
    keeps ``make`` as the command.
    """
    tokens = list(tokens)  # one copy: a glued "(" is rewritten in place
    index = 0
    while index < len(tokens):
        head = tokens[index]
        if head in RESERVED_PREFIX_WORDS:
            index += 2 if head == "time" and tokens[index + 1 : index + 2] == ["-p"] else 1
        elif head in {"{", "("}:
            index += 1
        elif head.startswith("(") and not head.startswith("(("):
            # ``(curl)`` is a group of one word: drop the glued closer with the opener.
            tokens[index] = head[1:].rstrip(")") if "(" not in head[1:] else head[1:]
        elif length := _function_header_length(tokens[index : index + 4]):
            index += length
        else:
            break
    return tokens[index:]


def _function_header_length(tokens: list[str]) -> int:
    """Return how many leading ``tokens`` (at most four are read) form a function header."""
    start = 1 if tokens[0] == "function" else 0
    rest = tokens[start:]
    if not rest:
        return 0
    head = rest[0]
    if (match := _FUNCTION_HEADER_WORD_RE.fullmatch(head)) is not None:
        if match.group(1):
            return start + 1
        return start + 2 if rest[1:2] == ["{"] else 0
    if _FUNCTION_NAME_RE.fullmatch(head) is None:
        return 0
    if rest[1:3] == ["()", "{"]:
        return start + 3
    if rest[1:2] == ["(){"]:
        return start + 2
    if start and rest[1:2] == ["{"]:
        return start + 2
    return 0


def _strip_env_prefix(tokens: list[str], index: int) -> int:
    while index < len(tokens):
        token = tokens[index]
        if token == "--":
            return index + 1
        if token in {"-i", "--ignore-environment", "-0", "--null"}:
            index += 1
            continue
        if token in {"-u", "--unset"}:
            index += 2
            continue
        if (
            token.startswith("--unset=")
            or token.startswith("-u")
            or ASSIGNMENT_RE.match(token)
        ):
            index += 1
            continue
        break
    return index


def _strip_command_builtin_prefix(tokens: list[str], index: int) -> int:
    while index < len(tokens):
        token = tokens[index]
        if token == "--":
            return index + 1
        if token in {"-p"}:
            index += 1
            continue
        break
    return index


class _Wrapper(NamedTuple):
    """Options of a command that runs another command (``nice``, ``timeout`` …)."""

    flags: frozenset[str] = frozenset()
    values: frozenset[str] = frozenset()  # options whose value is the next word
    joined: re.Pattern[str] | None = None  # options carrying their value (``-n5``)
    operands: int = 0  # words between the options and the wrapped command


_WRAPPERS = {
    "exec": _Wrapper(flags=frozenset({"-c", "-l", "-cl", "-lc"}), values=frozenset({"-a"})),
    "nohup": _Wrapper(),
    "setsid": _Wrapper(flags=frozenset({"-c", "--ctty", "-f", "--fork", "-w", "--wait"})),
    "nice": _Wrapper(
        values=frozenset({"-n", "--adjustment"}),
        joined=re.compile(r"--adjustment=|-n.|--?[0-9]+$"),
    ),
    "timeout": _Wrapper(
        flags=frozenset({"-f", "--foreground", "-p", "--preserve-status", "-v", "--verbose"}),
        values=frozenset({"-k", "--kill-after", "-s", "--signal"}),
        joined=re.compile(r"--kill-after=|--signal=|-[ks]."),
        operands=1,  # DURATION
    ),
}


def _skip_wrapper_options(tokens: list[str], index: int, wrapper: _Wrapper) -> int | None:
    """Return where the wrapped command starts, or ``None`` for an option not listed.

    An option the table does not know leaves the wrapper in place, so the command
    after it is not read: the same silence as before, never a guessed command.
    """
    while index < len(tokens):
        token = tokens[index]
        if token == "--":
            return index + 1
        if not token.startswith("-") or token == "-":
            return index
        if token in wrapper.flags:
            index += 1
        elif token in wrapper.values:
            index += 2
        elif wrapper.joined is not None and wrapper.joined.match(token):
            index += 1
        else:
            return None
    return index


_SUDO_VALUE_OPTIONS = {"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U"}
_DOAS_VALUE_OPTIONS = {"-u"}


def _strip_privilege_prefix(tokens: list[str], index: int, *, command: str) -> int:
    value_options = _SUDO_VALUE_OPTIONS if command == "sudo" else _DOAS_VALUE_OPTIONS
    while index < len(tokens):
        token = tokens[index]
        if token == "--":
            return index + 1
        if token in value_options:
            index += 2
            continue
        if token.startswith("-"):
            index += 1
            continue
        break
    return index


# Interpreters that run a program read from standard input. Only the flags listed
# (they take no value and supply no program) may precede it: any other argument is
# a script, a ``-c``/``-e`` payload or an option not listed, so the pipe is data.
# The last field is the word that means "program on stdin" (``php -`` does not).
_STDIN_INTERPRETERS: tuple[tuple[re.Pattern[str], frozenset[str], str], ...] = (
    (
        re.compile(r"python(?:[23](?:\.[0-9]+t?)?)?"),
        frozenset({"-u", "-B", "-s", "-S", "-E", "-I", "-O", "-OO", "-q", "-v"}),
        "-",
    ),
    (re.compile(r"perl"), frozenset({"-w", "-W", "-X", "-T", "-t"}), "-"),
    (re.compile(r"ruby"), frozenset({"-w", "-W"}), "-"),
    (re.compile(r"node"), frozenset({"--no-warnings"}), "-"),
    (re.compile(r"php"), frozenset({"-n", "-q"}), "--"),
)
# A redirection word: operator, then its target; with no target (``>``, ``<<<``)
# the target is the next word.
_REDIRECTION_TOKEN_RE = re.compile(
    r"([0-9]*(?:&>>|&>|<<<|<<-|<<|<>|<&|>&|>>|>\||<|>))(.*)", re.DOTALL
)


def reads_program_from_stdin(tokens: list[str]) -> bool:
    """Return whether ``tokens`` is a non-shell interpreter running a program from stdin.

    ``python3``, ``perl``, ``ruby``, ``node`` and ``php`` with no program argument
    or with the word that selects stdin (``-``; ``--`` for php) read the program
    from standard input, so a pipe or here-string into them executes it.
    Redirections are skipped; any other argument (a script path, ``-c``/``-e``/
    ``-m``/``-r`` or an option the table does not list) makes the input data.
    A ``<<<`` here-string ends the reading: the words the shell split its
    ``$(…)`` into are not arguments. Shells are not handled here: they run what
    they are fed whatever their arguments are.
    """
    head, here_string, _target = tokens[0].partition("<<<")
    name = command_name(head)
    for pattern, flags, stdin_word in _STDIN_INTERPRETERS:
        if pattern.fullmatch(name):
            break
    else:
        return False
    if here_string:
        return True
    index = 1
    while index < len(tokens):
        token = tokens[index]
        if (redirection := _REDIRECTION_TOKEN_RE.fullmatch(token)) is not None:
            if redirection.group(1).endswith("<<<"):
                return True
            index += 1 if redirection.group(2) else 2
        elif token == stdin_word:
            return True
        elif token in flags:
            index += 1
        else:
            return False
    return True


def without_trailing_redirections(tokens: list[str], keep: Callable[[str], bool]) -> list[str]:
    """Return ``tokens`` without the redirection words and ``&`` at their end.

    ``2>/dev/null`` and ``&>f`` are one token; ``>`` followed by a word takes the
    word with it. ``shlex`` has already removed the quotes, so ``'>'`` is
    indistinguishable from ``>``: a word for which ``keep`` is true is therefore
    never dropped with its operator, which keeps a real destination visible.
    Only the end of the command is trimmed.
    """
    end = len(tokens)
    while end > 1:
        token = tokens[end - 1]
        if token == "&":
            end -= 1
            continue
        redirection = _REDIRECTION_TOKEN_RE.fullmatch(token)
        if redirection is not None and redirection.group(2):
            end -= 1
            continue
        before = _REDIRECTION_TOKEN_RE.fullmatch(tokens[end - 2]) if end > 2 else None
        if before is not None and not before.group(2) and not keep(token):
            end -= 2
            continue
        break
    return tokens[:end]


def _shell_c_payload(tokens: list[str]) -> str | None:
    if command_name(tokens[0]) not in SHELL_INTERPRETERS:
        return None
    index = 1
    while index < len(tokens):
        token = tokens[index]
        if token == "-c" or (token.startswith("-") and "c" in token[1:]):
            return tokens[index + 1] if index + 1 < len(tokens) else None
        index += 1
    return None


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
    index = 0
    length = len(content)
    quote: str | None = None
    plain_angles = False  # a ``<(`` or ``>(`` in double quotes was not closed

    while index < length:
        char = content[index]
        if char == "\\" and quote != "'":
            index += 2
            continue
        if quote is not None and char == quote[-1]:
            quote = None
            index += 1
            continue
        if quote is None and char in {"'", '"'}:
            quote = opening_quote(content, index)
            index += 1
            continue
        if quote in {"'", "$'"}:
            index += 1
            continue
        if plain_angles and quote == '"' and char in "<>":
            index += 1
            continue
        if char == "`" or content.startswith(("$(", "<(", ">("), index):
            inner_start = index + (1 if char == "`" else 2)
            end = _nested_end(content, index)
            if end is not None and content.startswith("$((", index):
                index = end + 1
                continue
            if end is None and quote == '"' and char in "<>":
                # Plain text: Bash substitutes no process inside double quotes. The next ones are not
                # looked at, since each could read the line to its end.
                plain_angles = True
                index += 2
                continue
            if end is None:
                # Left open, on this line or as read here: what follows is still text that runs.
                spans.append((index, length, content[inner_start:]))
                break
            spans.append((index, end + 1, content[inner_start:end]))
            index = end + 1
            continue
        index += 1

    return spans


def _nested_end(content: str, start: int) -> int | None:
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
