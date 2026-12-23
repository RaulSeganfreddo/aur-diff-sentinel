# Detailed limits

This page lists the limits of the readers and comparisons behind the short
[Limits](../README.md#limits) section of the README. It is a record of what the
tool cannot see or can misreport, not a promise of coverage.

No findings means only that no configured patterns were detected in the available
analysis. Manual review is still required.

- The scanner uses regexes and lightweight context, not a full Bash parser;
  it can produce false positives and miss subtle or obfuscated behavior.
- Source, checksum, and dependency comparisons support limited metadata syntax.
- Some shell constructs can be missed: a diff that changes only one line of a
  multi-line (`\`) command and here-documents.
- Commands are looked for line by line. One is missed after a redirection or `coproc` that comes first, with
  a redirection right against its name or subcommand (`curl>file URL`, `git clone>file URL`),
  after `time --`, in a function body without braces (`f() (curl …)`), right against a reserved word
  (`do(curl …)`), and on the line that closes a string opened on an earlier one. On the line of its
  `case` label (`x) curl …`) one is found if the label has at most 1,000 characters, no quotes or
  parentheses in each other and, outside quotes, no `;`, `&`, `<`, `>` or space inside a word
  (`${x:-a b}`), nor `\'` in `$'…'`, nor `}`, `fi` or `done` right after a parenthesis; inside
  `"$(case …)"` it is missed, and so can be one that itself holds text that looks like a label
  (`x) curl $(case … esac) URL | sh`). `source` and `.` are looked for only at the start of a line.
  A `}` that is only an argument (`echo }`) is read as the end of the function, so the rules that
  need to know the function miss what follows; so is one in a string inside the `$(…)` or `${…}` of another
  string (`"$(echo " } ")"`), and a `#` there can hide the `\` that continues the line. What follows
  `"$(case … esac)"` can be missed when strings inside it hold a quote, a `#` or a `;`; so can what follows
  such a string in a `-c` payload that is in double quotes or in pieces (`'… it'\''s …'`).
  An `&` inside `$[…]` or a `[…]` pattern is read as the end of the command, a ` #` in an unquoted `${…}`
  (`${x# #}`) as a comment, and a `'` left open between backquotes, or a `"` when the backquotes are inside
  `$(…)`, can hide the rest of the line. Lines of a here-document or of a string that spans
  several lines are read as commands, so prose with `;` or `&` before a command name can be reported.
  Where Bash needs no `;` (`if (a) then b; fi`) the line is also read with one written there, wherever it
  stands, so quoted prose such as `"(optional) then sudo …"` can be reported too. So can text
  that looks like a `case` label (`1) sudo …`): at the start of a line, after `;;` or `;&`, or after an
  `in` that starts the line or follows the word `case`.
- `sudo` and the other privilege commands, and `sh -c`, are missed where they start a `$(…)` or
  backquotes (`x=$(sudo id)`) and after an assignment or a command that runs another (`x=1 sudo id`,
  `nohup sudo id`, `exec bash -c …`). `eval` is found at the start of a `$(…)` and after an assignment,
  but can be missed when the assignment is to an array or its value holds nested parentheses, an escaped
  character or a space in `${…}`; after `command -p` or `--`; more than two `$(…)` deep, in `$((…))`, in
  backquotes that are nested or come after a space, and in a quoted `-c` payload. These rules do not
  follow quotes, so `echo "x; eval y"` is reported.
- A command name held in a variable (`c=curl; $c …`) is not resolved, and some rules miss one that is
  quoted or escaped (`"sudo" …`, `s\udo …`).
- Network use is looked for in the `PKGBUILD` (`network-in-build`), in install scripts and in hooks
  (`network-in-scriptlet`, and `scriptlet-package-manager` for `npm` and the like). In the other files of a
  package, such as a start script, it is looked for only in functions named as those of a `PKGBUILD` or of an
  install script. In `--diff` mode an install script whose name does not end in `.install` is recognised only
  where the hunk shows the start of a function such as `post_install`. The commands are `curl`, `wget`,
  `git clone`, `pip install`, `go get`, `cargo install` and the JavaScript package managers. Missed are other
  tools (`aria2c`, `scp`, `rsync`), other forms of the same ones (`python -m pip install`, `pip -q install`,
  `git -C … clone`, `busybox wget`), commands run by another command (`xargs curl`, `find -exec curl`,
  `su -c 'curl …'`, `trap 'curl …' EXIT`) and code given to `node -e` or `ruby -e`.
- At the top level of a `PKGBUILD` and in its helper functions a line can also be a part of an array, so `curl`
  and `wget` count only with an option, a path, a URL, an IPv4 address or a word that starts with a variable
  and holds no `=`: one with only the name of a host (`wget example.org`, `wget "www.$_domain"`) or an IPv6
  address is missed, and so is `yarn` alone. A line that is a whole array, or the start of one, needs more than
  a variable (`depends=(gtk3 curl "$_electron")` is not reported), but `curl "$_electron"` on a further line of
  an array is reported. So are instructions for the user in a here-document or a string of several lines, where
  a line reads as one of these commands; in an install script, also prose such as `curl is required`.
- `remote-shell` looks for `/dev/tcp/` and `/dev/udp/` written out, `nc`, `ncat` and `netcat` with `-e`, `-c` or
  `--exec`, and `socat` with `EXEC:`, `SYSTEM:` or `SHELL:`, in every file. A test of a local port is reported
  too. A shell connected in another way is missed (`nc … | sh`, a named pipe, `telnet`, `busybox nc -e`, a
  script in Python).
- Pipes are followed through `|`, `|&`, one-line `{ …; }` and `( … )` groups, a one-line `if … fi` or
  `for`/`while`/`until`/`select` loop piped into a shell (`for …; do curl …; done | sh`),
  `$(…)` and `bash -c` payloads, and a `<<<` here-string given to a shell (missed after a
  `$'…'` that holds an escaped quote). `python`,
  `perl`, `ruby`, `node` and `php` count as shells only when they read their program
  from stdin: no argument, or `-` (`--` for `php`), after the few flags the tool
  lists (for example `python3 -u -`). A group
  that is not closed on the same line keeps the line-by-line reading, so `done | sh` on a line of its
  own is not reported, and a `|` at the end of a line is not followed to the next one. A pipe after
  `esac` is not followed back into the `case`, and in a pipe into a group or loop only its first
  command is checked (`curl … | while read x; do sh; done`). Payloads
  nested more than two levels deep are not followed, a here-string word that only
  contains a download (`"x $(curl …)"`) is not read as a script, an interpreter
  given a program (`-c`, `-e`, `-m`, a script path) or an option the tool does not list
  is read as taking data, and `python3 -c "$(curl …)"` or `python3 <(curl …)` are not
  followed.
- Writes into the home directory are reported only for `~/`, `$HOME/` and `${HOME}/` followed by
  `.ssh`, `.gnupg`, a shell or X startup file (`.bashrc`, `.profile`, `.zshrc`, `.xprofile`, …),
  `.config/fish`, `.config/environment.d`, `.config/autostart` or `.config/systemd/user`,
  through `install`, `cp`, `mv`, `mkdir`, `touch`, `chmod`, `chown` and `>`/`>>`. Paths are read
  as written: `HOME` reassigned earlier in the file, doubled slashes, `.` or `..` segments,
  `~user`, `$XDG_CONFIG_HOME`, and a `cd` into the directory first are not resolved, and a
  quoted `"~/…"` is reported even though Bash does not expand it. Other writers (`tee`, `ln`,
  `sed -i`, `dd`, `curl -o`) are not followed. For `install`, `cp` and `mv` the destination
  is the last word once the redirections at the end of the command (`2>/dev/null`,
  `> f`) are dropped. `-t DIR` and `--target-directory DIR` are not read (the last word stays the
  destination, so `cp -t "$pkgdir/etc" /etc/x` is reported).
- In `--diff` mode, function context comes only from the lines inside each hunk;
  `updates` uses the full candidate file.
- In `--diff` mode, a value inside a long multi-line array whose opening line is
  outside the hunk context is not compared; `updates` widens the context to whole
  changed arrays, as far as the parser can delimit them. An array whose opening
  line is inside the hunk but whose closing `)` is not is read up to the end of
  the hunk, without the source and checksum count check and without reporting
  dependencies removed from it; a quoted value the hunk cuts is read only when
  it starts with a URL whose host is complete.
- `array-syntax-unsupported` looks for the names of the watched arrays in the text, with quotes and
  backslashes removed, wherever a word can start (so not in `x='source=(…)'`), and reads the words of
  each array it finds opened with `name=(`. It reads only plain words, quotes, comments and `${name...}`
  with nothing nested in it; any other construct (a command or process substitution, `$((...))`, a
  parenthesis in a word, a `[` that starts a word and is no plain `[...]`, a `${...}` that holds a
  quote, brace or `$` or starts with a blank or `|` (Bash 5.3 `${ cmd; }`), `$[...]`, a `$` or `..` cut
  by a line continuation, text right after the closing `)`) is reported and the array is not read any
  further, as is a `name=(` found inside a quote or a word of another array. It reports more than Bash
  would assign: text such as `echo "source=x"` or a trailing comment that names an array is reported,
  and so is an array at the start of a line that follows a trailing backslash, since after a comment or
  a here-document delimiter (`E\`) Bash does not join the two. Names that brace expansion produces in
  `declare` arguments are left to the array readings below, or to `array-assigned-indirectly` for a name
  reference (`declare -n`), and `[i]=` words inside `name=(...)` to `array-subscript-unresolved`. In
  `--diff` mode a word added after the point where reading stopped is not reported by this rule
  (`updates` reports the line where it stopped). In `--diff` mode the words of an array that opens
  before the hunk are not read, so a brace expansion added deep inside a long array is reported only by
  `updates`; a diff without `+++` file headers is not read by this rule.
- Arrays are read twice, line by line with simple quoting and as a whole with
  Bash quoting, comments, line continuations and `[index]=` elements, and the
  findings of both readings are reported. When a `PKGBUILD` assigns an array
  other than at the start of a line (after `;`, `&&`, `then` or `{`, after
  `declare`, `local` or `export`, or after another array on the same line) or
  assigns a single element such as `source[0]=…`, a third reading also finds
  those assignments, one line at a time, and its findings are added. No reading
  sees an assignment inside `$(…)` or `${ …; }`, through `eval`, `alias`, `trap`
  or `bash -c`, or in text that spans several lines; `printf -v`, `read -a`,
  `mapfile`, `unset`, a `for` loop, `${name:=…}` (also inside quotes
  or a comment at the end of a line) and name references are reported as `array-assigned-indirectly` for
  manual review, also when the name is only known at runtime (but `unset`
  only for a name written out), but not when the command or its option is
  spelled at runtime (`$cmd -a "$name"`, `printf $opt …`). A
  single element is read only up to the end of its line. Bash
  computes a subscript that is not a decimal number, such as `[i]=`, when the
  `PKGBUILD` runs: such an array is read in file order and reported as
  `array-subscript-unresolved` for manual review. No reading sees shell state
  outside the arrays, such as an array opener inside a string or text glued to
  the closing parenthesis, and when the readings disagree the same entry can be
  reported under several rules.
- The two Bash readings expand braces (`{a,b}`, `{1..3}`) and decode `$'…'` and
  `$"…"` where Bash does: in the words of `name=(…)`, `name+=(…)` and
  `declare name=(…)`, and in the arguments of `declare`, `typeset`, `local`,
  `export` and `readonly`, but not in a plain `name=…` or `name[i]=…` assignment
  or a `[i]=…` word of an array. The line by line reading does neither, so for a
  word such as `{a,b}` it still counts one entry (and a source and checksum
  count can differ between the readings). The readings also expand braces in a
  quoted `declare 'name=(…)'` argument and in `readonly name=…`, where Bash does
  not, so they can report entries that Bash never assigns.
  The translation of `$"…"` is not modelled, and a carriage return ends a word
  in the readings, while Bash keeps it in the word. The expansions of one array
  (or of one command line) are limited to about 10,000 words and 1 MB, and those
  of a whole file to about the same in total; beyond either limit a word is read
  as written (a numeric sequence over the per-array limit as its first and last
  value) and reported as `array-expansion-too-large` for manual review. Words
  read as written only because the file's total was used up are reported once
  per file, on the first of them, with their count. In `--diff` and `updates`,
  an array read this way is also reported when a source or checksum array of
  its file changes, even if its own lines do not.
- Checksum entries are compared by position, so an entry inserted before an
  existing `SKIP` reports that `SKIP` as added. Each `SKIP` is also matched to
  the source it now covers, so the same change can be reported on two lines,
  and an unchanged `SKIP` is reported when its source is new or changed.
- When a change only adds lines to a source array, the URLs on its unchanged
  lines are reported as added too (in `--diff` mode, those in the hunk).
  An override elsewhere could have left them ineffective in the baseline, which
  the text alone cannot rule out. Changed URLs are paired by position, so
  removing one entry while another changes can report a domain change between
  unrelated entries, even to a host the array already used.
- makepkg cuts the `name::` alias of a source in its expanded value, so a `::`
  inside `${…}`, `$(…)` or backquotes (`${_n::1}`) is no separator. A source that
  may hold such a `::` is compared in several readings (cut at the first `::`, at
  the first one outside expansions, at the last, or not at all) and the findings
  are united. A `::` that only an expansion produces at run time, or one written
  inside an expansion's default (`${_y:-c::}https://…`), is not followed, nor
  is a `::` that is none of those cuts when expansions with quotes or `case`
  patterns stand on both sides of it. The check that matches a `SKIP` to its
  source needs every reading to agree, and a `SKIP` gets the lower severity of a
  VCS source only when every reading finds one.
- The same pairing by position applies to `.SRCINFO` source lines, so an entry
  inserted before an updated one can be reported as a domain change.
- A URL added to both files is reported once, unless its `PKGBUILD` value has a
  path segment made only of variables (`/${pkgname}/`, `/$pkgver/`), a variable
  in the host or a variable in a forge's owner: `.SRCINFO` then reports it too,
  because the `PKGBUILD` finding does not show where the URL points.
- A `.SRCINFO` domain or owner change is dropped when the `PKGBUILD` reports one
  between the same two hosts (on forges, the same two owners), even for another
  repository or file.
- `updates` also compares each array's effective value over the whole file (the
  last `=` plus the `+=` after it), so removing or reordering an override is
  reported even when the array lines are unchanged. Assignments count in file
  order, including those in functions that never run, and this comparison does
  not report dependency group changes or removals. In `--diff` mode, only the
  diff is available, so such a change can go unreported.
- `updates` can miss AUR metadata changes when `pkgver` and `pkgrel` are unchanged.
- Downloaded archives and upstream binaries are not inspected. A matching checksum
  does not establish that their contents are trustworthy.

## The `investigate` command

- It works on what `updates` cached last. It does not look for a newer version, and the diff starts
  from the review baseline, which can differ from the installed version. Without a baseline, as with most
  `-git` packages, there is no diff.
- It stops, and sends nothing, when the analysis is incomplete or when the text to send is over 100,000
  bytes. The text is never cut. A file that is not text and did not change is sent as a name only.
- Control characters are sent as visible escapes, and package lines cannot pass for the text around
  them, but a package can still try to mislead the model with what it says.
- Before and after sending, it stops if Claude Code reports a tool, an MCP server, a hook, an API key in
  place of its login, or a server other than Anthropic's. It relies on what Claude Code reports about
  itself, and was checked with version 2.1.357. Settings imposed by a system administrator still apply.
- In the comment, a space is added inside `![` and after the `<` of a tag, so that a Markdown viewer loads
  no image or HTML that the package made the model write.
- It ignores the API keys in the environment and runs Claude Code in an empty folder, without your
  settings, plugins, hooks and `CLAUDE.md`. File mentions (`@/path`) in the package text are not expanded.
- How long Anthropic keeps the text, and whether it is used for training, depends on your account:
  see [Data usage](https://code.claude.com/docs/en/data-usage).
