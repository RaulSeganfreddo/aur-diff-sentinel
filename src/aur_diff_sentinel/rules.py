from __future__ import annotations

import re

from aur_diff_sentinel.command_analysis import (
    is_direct_exec_package_manager,
    is_js_package_manager_command,
    uses_js_package_manager,
)
from aur_diff_sentinel.indirect_arrays import array_assigned_indirectly
from aur_diff_sentinel.models import Rule, Severity, SourceLine
from aur_diff_sentinel.shell_analysis import (
    COMMAND_START,
    SHELL_INTERPRETERS,
    command_name,
    command_prefix_length,
    pipeline_feeds,
    reads_program_from_stdin,
    shell_commands,
    shell_segments,
    tokens_from_shell_segment,
    without_trailing_redirections,
)
from aur_diff_sentinel.shell_lexer import command_substitution_spans, strip_unquoted_comment


SCRIPTLET_CONTEXTS = {"scriptlet", "hook"}
SENSITIVE_PATH_PREFIXES = ("/usr", "/etc", "/var", "/home", "/root")
HOME_PREFIXES = ("~", "$HOME", "${HOME}")
# Places in the builder's home that persist code or credentials.
SENSITIVE_HOME_TARGETS = (
    ".ssh",
    ".gnupg",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".zlogout",
    ".xprofile",
    ".xinitrc",
    ".config/fish",
    ".config/environment.d",
    ".config/autostart",
    ".config/systemd/user",
)
SUBSTITUTION_EXECUTORS = SHELL_INTERPRETERS | {"eval", "source", "."}

# ``eval`` where a command starts, also after ``command``, ``builtin`` and assignments. A simple
# ``$(…)`` or string is read as part of the value: ``v=$(yq eval .a f)`` runs no ``eval``.
EVAL_RE = re.compile(
    COMMAND_START
    + r"""(?:(?:command|builtin|\w+\+?=(?:\$\([^()]*\)|`[^`]*`|"[^"]*"|'[^']*'|[^\s;&|()`"'])*+)\s+)*+"""
    + r"eval(\s|$)",
    re.IGNORECASE,
)

HOOK_EXEC_RE = re.compile(r"^\s*Exec\s*=", re.IGNORECASE)

REDIRECT_TO_SENSITIVE_PATH_RE = re.compile(
    r"(>|>>)\s*['\"]?(/usr|/etc|/var|/home|/root)(/|\b)",
    re.IGNORECASE,
)
REDIRECT_TO_SENSITIVE_HOME_RE = re.compile(
    r">[>|&]?\s*['\"]?(?:" + "|".join(re.escape(prefix) for prefix in HOME_PREFIXES) + r")/"
    r"(?:" + "|".join(re.escape(target) for target in SENSITIVE_HOME_TARGETS) + r")"
    r"(?:[/'\"\s;&|)]|$)",
)
SYMBOLIC_CHMOD_CLAUSE_RE = re.compile(r"^[ugoa]*([+=-])([ugoxXrwst]+)$")


def _eval_used(line: SourceLine) -> bool:
    return "eval" in line.content.lower() and _runs_eval(line.content)


def _runs_eval(content: str, depth: int = 0) -> bool:
    content = strip_unquoted_comment(content)
    if EVAL_RE.search(content):
        return True
    # Backquotes after a space are more often prose: "add `eval "$(x init)"` to ~/.bashrc".
    return depth < 2 and any(
        _runs_eval(inner, depth + 1)
        for start, _end, inner in command_substitution_spans(content)
        if content[start] != "`" or (start > 0 and not content[start - 1].isspace())
    )


def _network_in_build(line: SourceLine) -> bool:
    return line.execution_context == "build" and any(
        _is_network_command(tokens) for tokens in shell_commands(line.content)
    )


def _is_network_command(tokens: list[str]) -> bool:
    command = command_name(tokens[0])
    args = [token.lower() for token in tokens[1:]]
    return (
        command in {"curl", "wget"}
        or (command == "git" and bool(args) and args[0] == "clone")
        or (re.fullmatch(r"pip[0-9.]*", command) is not None and bool(args) and args[0] == "install")
        or (command == "go" and bool(args) and args[0] == "get")
        or (command == "cargo" and bool(args) and args[0] == "install")
        or is_js_package_manager_command(tokens)
    )


def _is_download_command(tokens: list[str]) -> bool:
    return command_name(tokens[0]) in {"curl", "wget"}


def _curl_pipe_shell(line: SourceLine) -> bool:
    return _pipeline_match(line, _is_download_command) or _substitution_executes(
        line, _is_download_command
    )


def _decoded_pipe_shell(line: SourceLine) -> bool:
    return _pipeline_match(line, _is_decoder) or _substitution_executes(line, _is_decoder)


def _pipeline_match(line: SourceLine, producer) -> bool:
    return pipeline_feeds(line.content, producer, _is_shell_command)


def _is_shell_command(tokens: list[str]) -> bool:
    """A shell, or an interpreter that runs the program it reads from stdin."""
    return command_name(tokens[0]) in SHELL_INTERPRETERS or reads_program_from_stdin(tokens)


_SUBSTITUTION_TARGET_PREFIX_RE = re.compile(
    r"^\s*\S+(?:\s+-[oO]\s+\S+|\s+-\S+)*\s*['\"]?$"
)
_RAW_PREFIX_WORD_RE = re.compile(r"\s*(?:'[^']*'|\"(?:[^\"\\]|\\.)*\"|\S+)")


def _strip_raw_command_prefix(segment_prefix: str, *, word_count: int) -> str:
    """Drop ``word_count`` leading raw words (quote-aware) from ``segment_prefix``.

    ``segment_prefix`` is the raw, quote-preserved text of a shell segment up
    to (but not including) a substitution's opening delimiter. It may still
    contain a ``sudo``/``doas``/``env``/``command`` or wrapper (``nohup``, ``nice``, ``timeout`` …) prefix even though the
    tokens used to identify the interpreter have already had that prefix
    stripped (see :func:`command_prefix_length`); this drops the same number
    of words from the raw text so it lines up with the stripped tokens.
    """
    remainder = segment_prefix
    for _ in range(word_count):
        match = _RAW_PREFIX_WORD_RE.match(remainder)
        if match is None:
            break
        remainder = remainder[match.end():]
    return remainder


def _here_string_word_starts(segment: str) -> set[int]:
    """Return where the word of each unquoted ``<<<`` here-string starts in ``segment``.

    A double quote that opens the word is skipped, so ``bash <<< "$(curl ...)"``
    and ``bash <<< $(curl ...)`` both start at the substitution. A substitution
    that only begins part of the word (``"x $(curl ...)"``) or that sits in
    quoted text (``echo "<<< $(curl ...)"``) does not start a here-string word.
    The scan is linear and runs once per segment. It reads ``$'...'`` as a plain
    quote, unlike :class:`QuoteReader`: neither follows the strings inside a
    ``"$(...)"``, where a ``$'`` that is only text would hide the here-string.
    """
    starts: set[int] = set()
    quote: str | None = None
    escape = False
    index = 0
    while index < len(segment):
        char = segment[index]
        if escape:
            escape = False
        elif char == "\\" and quote != "'":
            escape = True
        elif quote is not None:
            if char == quote:
                quote = None
        elif char in {"'", '"'}:
            quote = char
        elif segment.startswith("<<<", index):
            index += 3
            while index < len(segment) and segment[index].isspace():
                index += 1
            starts.add(index + 1 if segment[index : index + 1] == '"' else index)
            continue
        index += 1
    return starts


def _substitution_executes(line: SourceLine, producer) -> bool:
    """Return whether a substitution's output is actually executed/interpreted.

    A substitution merely passed as an argument value (e.g. ``bash ./configure
    --v "$(curl ...)"``) is not itself executed: only the ``-c`` payload of
    sh/bash/dash/zsh, the first operand (script) of sh/bash/dash/zsh/source/.,
    or any operand of eval counts. The interpreter may itself be preceded by a
    ``sudo``/``doas``/``env``/``command`` or wrapper prefix (e.g. ``sudo bash -c
    "$(curl ...)"``), so the same prefix is dropped from the raw segment text
    before checking that the substitution sits in the interpreter's own
    ``-c``/script position rather than merely among its arguments.
    """
    for tokens, segment in shell_segments(line.content):
        command = command_name(tokens[0])
        # ``bash<<<"$(...)"`` glues the shell to its here-string in one word.
        here_string_shell = command_name(
            tokens[0].partition("<<<")[0]
        ) in SHELL_INTERPRETERS or reads_program_from_stdin(tokens)
        if command not in SUBSTITUTION_EXECUTORS and not here_string_shell:
            continue
        prefix_length = command_prefix_length(tokens_from_shell_segment(segment))
        here_string_starts = _here_string_word_starts(segment) if here_string_shell else set()
        for marker_start, _end, substitution in command_substitution_spans(segment):
            if marker_start in here_string_starts:
                if any(producer(inner) for inner in shell_commands(substitution)):
                    return True
            if command not in SUBSTITUTION_EXECUTORS:
                continue
            target_prefix = _strip_raw_command_prefix(
                segment[:marker_start], word_count=prefix_length
            )
            if command != "eval" and not _SUBSTITUTION_TARGET_PREFIX_RE.match(target_prefix):
                continue
            if any(producer(inner) for inner in shell_commands(substitution)):
                return True
    return False


def _is_decoder(tokens: list[str]) -> bool:
    command = command_name(tokens[0])
    args = [token.lower() for token in tokens[1:]]
    return (
        (command == "base64" and bool({"-d", "--decode"} & set(args)))
        or (command == "xxd" and "-r" in args)
        or (command == "openssl" and "enc" in args and "-d" in args)
    )


def _setuid_permission(line: SourceLine) -> bool:
    return any(_command_sets_id_bits(tokens) for tokens in shell_commands(line.content))


def _command_sets_id_bits(tokens: list[str]) -> bool:
    command = command_name(tokens[0])
    if command == "chmod":
        return any(_is_setid_mode(token) for token in tokens[1:] if not token.startswith("--"))
    if command != "install":
        return False
    for index, token in enumerate(tokens[1:], start=1):
        if token in {"-m", "--mode"} and index + 1 < len(tokens):
            return _is_setid_mode(tokens[index + 1])
        mode_match = re.fullmatch(r"-[A-Za-z]*m([0-7]+)", token)
        if mode_match and _is_setid_mode(mode_match.group(1)):
            return True
        if token.startswith("--mode=") and _is_setid_mode(token.split("=", 1)[1]):
            return True
    return False


def _is_setid_mode(mode: str) -> bool:
    if re.fullmatch(r"[0-7]{3,5}", mode):
        return bool(int(mode, 8) & 0o6000)
    return any(_is_setid_clause(clause) for clause in mode.split(","))


def _is_setid_clause(clause: str) -> bool:
    match = SYMBOLIC_CHMOD_CLAUSE_RE.fullmatch(clause)
    return match is not None and match.group(1) in {"+", "="} and "s" in match.group(2)


def _scriptlet_package_manager(line: SourceLine) -> bool:
    return line.execution_context in SCRIPTLET_CONTEXTS and uses_js_package_manager(line.content)


def _direct_exec_package_manager(line: SourceLine) -> bool:
    return any(is_direct_exec_package_manager(tokens) for tokens in shell_commands(line.content))


def _pacman_hook_exec(line: SourceLine) -> bool:
    return line.execution_context == "hook" and HOOK_EXEC_RE.match(line.content) is not None


def _is_sensitive_path(token: str) -> bool:
    return any(
        token == prefix or token.startswith(f"{prefix}/")
        for prefix in SENSITIVE_PATH_PREFIXES
    ) or _is_sensitive_home_path(token)


def _is_sensitive_home_path(token: str) -> bool:
    for prefix in HOME_PREFIXES:
        if token.startswith(f"{prefix}/"):
            rest = token[len(prefix) + 1:]
            return any(rest == target or rest.startswith(f"{target}/") for target in SENSITIVE_HOME_TARGETS)
    return False


def _writes_outside_pkgdir(line: SourceLine) -> bool:
    if line.execution_context != "build":
        return False

    if REDIRECT_TO_SENSITIVE_PATH_RE.search(line.content) or REDIRECT_TO_SENSITIVE_HOME_RE.search(line.content):
        return True

    return any(_command_writes_outside_pkgdir(tokens) for tokens in shell_commands(line.content))


def _command_writes_outside_pkgdir(tokens: list[str]) -> bool:
    command = command_name(tokens[0])
    if command not in {"install", "cp", "mv", "mkdir", "touch", "chmod", "chown"}:
        return False

    if command in {"install", "cp", "mv"}:
        tokens = without_trailing_redirections(tokens, _is_sensitive_path)
        return len(tokens) > 1 and _is_sensitive_path(tokens[-1])

    operands = [token for token in tokens[1:] if not token.startswith("-")]
    if command in {"chmod", "chown"} and len(operands) > 1:
        operands = operands[1:]

    return any(_is_sensitive_path(token) for token in operands)


def _source_command(line: SourceLine) -> bool:
    content = line.content.lstrip()
    if content.startswith("source"):
        rest = content[len("source"):]
        if not rest or not rest[0].isspace():
            return False
    elif content.startswith("."):
        rest = content[1:]
        if not rest or not rest[0].isspace():
            return False
    else:
        return False

    argument = rest.lstrip()
    return bool(argument) and not argument.startswith("#") and not argument.startswith("=")


def _array_assigned_indirectly(line: SourceLine) -> bool:
    return array_assigned_indirectly(line.content)


RULES: list[Rule] = [
    Rule.contextual(
        id="eval-used",
        severity=Severity.HIGH,
        matcher=_eval_used,
        message="Use of eval detected",
        hint="eval executes generated shell code and should be reviewed carefully.",
    ),
    Rule.contextual(
        id="curl-pipe-shell",
        severity=Severity.HIGH,
        matcher=_curl_pipe_shell,
        message="Remote download piped into a shell or interpreter",
        hint="Executing downloaded content directly bypasses normal source review.",
    ),
    Rule.contextual(
        id="setuid-permission",
        severity=Severity.HIGH,
        matcher=_setuid_permission,
        message="Setuid or setgid permission detected",
        hint="Setuid/setgid files may execute with elevated privileges.",
    ),
    Rule.regex(
        id="privilege-command",
        severity=Severity.HIGH,
        pattern=COMMAND_START + r"(sudo|doas|su\s+-|systemctl\s+(enable|start)|useradd|groupadd|passwd|crontab)(\s|$)",
        message="Command may modify users, services, or the live system",
        hint="PKGBUILDs should normally stage files under $pkgdir, not modify the live system.",
    ),
    Rule.regex(
        id="install-script",
        severity=Severity.MEDIUM,
        pattern=r"^\s*install\s*=\s*['\"]?[^'\"\s#]+['\"]?",
        message="Install script referenced",
        hint="Install scripts can run during install, upgrade, and removal on the live system.",
    ),
    Rule.contextual(
        id="pacman-hook-exec",
        severity=Severity.MEDIUM,
        matcher=_pacman_hook_exec,
        message="Pacman hook action detected",
        hint="Pacman hooks can run automatically during package transactions.",
    ),
    Rule.regex(
        id="shell-c",
        severity=Severity.MEDIUM,
        pattern=COMMAND_START + r"((/usr/bin/|/bin/)?(ba)?sh)\s+-c(\s|$)",
        message="Dynamic shell execution detected",
        hint="sh -c and bash -c can hide complex generated command execution.",
    ),
    Rule.contextual(
        id="source-command",
        severity=Severity.MEDIUM,
        matcher=_source_command,
        message="Shell source command detected",
        hint="Sourcing a file executes it in the current shell context.",
    ),
    Rule.contextual(
        id="decoded-pipe-shell",
        severity=Severity.HIGH,
        matcher=_decoded_pipe_shell,
        message="Decoded content piped into a shell or interpreter",
        hint="Decoding content and executing it through a shell can hide behavior from review.",
    ),
    Rule.regex(
        id="inline-interpreter-command",
        severity=Severity.MEDIUM,
        pattern=r"(\bpython[0-9.]*\s+-c\b|\bperl\s+-e\b|\bawk\b.*\bsystem\s*\()",
        message="Inline interpreter command detected",
        hint="Inline interpreter commands can hide meaningful behavior in compact code.",
    ),
    Rule.contextual(
        id="scriptlet-package-manager",
        severity=Severity.HIGH,
        matcher=_scriptlet_package_manager,
        message="Package manager command in install script or hook",
        hint="Package-manager commands in install scripts or pacman hooks run on the live system and can execute downloaded code.",
    ),
    Rule.contextual(
        id="direct-exec-package-manager",
        severity=Severity.HIGH,
        matcher=_direct_exec_package_manager,
        message="Package manager command may download and execute code",
        hint="Commands such as npx, bunx, and pnpm exec can fetch and execute code directly.",
    ),
    Rule.contextual(
        id="network-in-build",
        severity=Severity.HIGH,
        matcher=_network_in_build,
        message="Network activity inside build function",
        hint="PKGBUILDs should normally declare downloaded inputs in source=().",
    ),
    Rule.contextual(
        id="writes-outside-pkgdir",
        severity=Severity.HIGH,
        matcher=_writes_outside_pkgdir,
        message="Command may write outside $pkgdir",
        hint="Package files should normally be staged under $pkgdir.",
    ),
    Rule.contextual(
        id="array-assigned-indirectly",
        severity=Severity.MEDIUM,
        matcher=_array_assigned_indirectly,
        message="Array may be assigned or unset through a command the tool cannot follow",
        hint="The sources, checksums or dependencies it may hold cannot be read statically and must be checked by hand.",
    ),
]
