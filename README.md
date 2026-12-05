# aur-diff-sentinel

A small CLI for reviewing AUR `PKGBUILD` files, metadata diffs, and pending updates.

> [!IMPORTANT]
> aur-diff-sentinel is a triage aid, not a malware detector. It does **not**
> decide whether a package is safe or malicious. No findings means only that no
> configured patterns were detected in the available analysis. Manual review is
> still required.

## Why it exists

Anyone can publish a `PKGBUILD` to the AUR, and every update can change what
runs on your machine. AUR diffs can be long and easy to skim past.
aur-diff-sentinel highlights security-relevant patterns and changes so you can
focus your manual review: new or changed source URLs, weakened checksums,
dynamic execution, writes to the live system, and dependency changes.

It reads metadata only. It never installs, builds, updates, or executes packages.

This is a personal, local-first tool used from source. It requires Python 3.14+.

## Example

Reviewing a diff that moves a source to a different host over plain HTTP:

```text
$ aur-diff-sentinel --diff tests/samples/source-change.diff
HIGH
- PKGBUILD:3 https-to-http-downgrade    Source URL changed from HTTPS to HTTP
- PKGBUILD:3 source-domain-changed      Source domain changed from github.com to downloads.example.net
- PKGBUILD:5 checksum-skip-added        Checksum SKIP added

MEDIUM
- PKGBUILD:4 source-url-added           Source URL added

Summary: HIGH 3, MEDIUM 1, LOW 0
Verdict: manual review strongly recommended.
```

Findings identify specific lines and reasons to inspect them. With `--explain`,
each finding also says what was detected, why it matters, and what to inspect:

```text
- PKGBUILD:5 checksum-skip-added        Checksum SKIP added

  What:    A checksum SKIP was newly added where a real checksum existed before.
  Why:     Newly skipping checksums weakens source verification compared to the previous version.
  Inspect: Check whether the new SKIP corresponds to a VCS source or a newly added unverifiable download.
```

## Quick start

### Install from source

Use a Python 3.14+ interpreter for `python` below, and have Git installed.
The AUR workflow also requires `paru` or `yay` and `pacman` on Arch Linux.
Direct scans of local files do not need an AUR helper.

```bash
git clone https://github.com/RaulSeganfreddo/aur-diff-sentinel.git
cd aur-diff-sentinel
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
aur-diff-sentinel --version
```

There are no runtime Python dependencies. Installation may need network access
to obtain build tools. Keep the checkout in place for this editable install.
In each new shell, activate its virtualenv or invoke the executable by its full
path: `/absolute/path/to/aur-diff-sentinel/.venv/bin/aur-diff-sentinel`.

### Try it on the bundled samples

From the checkout, scan the synthetic samples. They need no AUR helper and no
network access:

```bash
aur-diff-sentinel tests/samples/clean.PKGBUILD
aur-diff-sentinel tests/samples/suspicious.PKGBUILD
aur-diff-sentinel --diff --explain tests/samples/checksum-change.diff
```

## Usage

### Review pending AUR updates

1. Discover updates and review their metadata:

   ```bash
   aur-diff-sentinel updates
   ```

2. After reviewing the report, use your normal helper to review its diffs and
   decide whether to install the updates. For example, with `paru`:

   ```bash
   paru -Syu
   ```

3. After a successful update, explicitly refresh the matching review baselines:

   ```bash
   aur-diff-sentinel baseline refresh
   aur-diff-sentinel baseline status
   ```

The sentinel only queries the helper for discovery and fetches AUR metadata.
It never installs, builds, updates, or executes packages. Use `--helper paru`
or `--helper yay` on `updates` and `baseline refresh` to select a helper explicitly.

### Scan local files and diffs

```bash
aur-diff-sentinel PKGBUILD
aur-diff-sentinel --diff update.diff
aur-diff-sentinel --verbose PKGBUILD
aur-diff-sentinel --diff --explain update.diff
```

Paths are relative to your current directory. Diff scans inspect added lines,
use target filenames and line numbers when available, and compare supported
metadata changes such as source URLs, checksums, and dependencies.
Use `aur-diff-sentinel --help` or a command's `--help` for available options.

### Report modes

| Option | Adds |
|---|---|
| `--explain` | What, Why, and Inspect guidance for each finding. |
| `--verbose` | Matched lines, rule hints, and available old/new values. |
| `--review-packet` | On `updates`: a Markdown review packet on stdout. |

```bash
aur-diff-sentinel updates --explain
aur-diff-sentinel updates --review-packet
```

The review packet is deterministic Markdown on stdout for all pending updates.
It includes versions, analysis status, findings, evidence, files identified by
findings, and a manual-review checklist. It cannot be combined with `--verbose`
or `--explain`. With no findings, it lists no rule-specific files or checklist;
manual inspection is still needed.

Control characters from package content are always shown as visible escapes
such as `\x1b`.

## What it looks for

Conservative regexes and lightweight context checks cover:

- **Sources:** new URLs, domain changes, owner changes on known forges such as
  GitHub, GitLab, or Codeberg (`github.com/alice/…` → `github.com/bob/…`), HTTPS
  downgrades to unencrypted transports, and VCS sources that stop naming a
  commit, tag, or revision, for
  any scheme with a host (`https://`, `git+https://`, `ftp://`, …), including
  changes visible only in `.SRCINFO` (for example, behind a `PKGBUILD` variable).
- **Checksums:** skipped verification, removed arrays, weaker algorithms (makepkg
  checks every algorithm, so the strongest non-empty checksum array counts), and
  source/checksum count mismatches, with source context for VCS cases.
- **Array syntax:** array subscripts that Bash computes when the `PKGBUILD` runs
  (`array-subscript-unresolved`), brace expansions larger than the tool
  reads, about 10,000 words or 1 MB for one array and about the same for a whole
  file (`array-expansion-too-large`), and arrays assigned or unset through
  `read`, `printf -v`, `mapfile`, `unset`, a `for` loop, `${name:=…}` or a name
  reference (`array-assigned-indirectly`). All are reported for manual review.
- **Execution:** `eval`, shell indirection, sourced files, inline interpreters,
  downloaded or decoded content piped into shells, and network use during builds.
- **System changes:** privilege commands, setuid/setgid permissions, writes
  outside `$pkgdir`, and package-manager commands in live-system contexts.
- **Package metadata:** install-script references, added install scripts, pacman
  hooks, and ELF files added directly to AUR metadata.
- **Dependencies:** additions, removals, and group changes in `PKGBUILD` and
  `.SRCINFO`, including likely AUR dependencies when detectable.

## What it is not

- **Not a malware detector.** Findings point to material for manual review; they
  never prove that a package is safe or malicious.
- **Not a safety verdict.** No findings means only that no configured patterns
  were detected in the available analysis. HIGH, MEDIUM, and LOW express review
  attention, never a safety verdict.
- **Not an inspector of upstream content.** Downloaded archives and upstream
  binaries are not inspected, and a matching checksum does not establish that
  their contents are trustworthy.
- **Not a package manager.** It never installs, builds, updates, or executes
  packages, and never runs code from the `PKGBUILD` files it reads.

## Limits

No findings means only that no configured patterns were detected in the available
analysis. Manual review is still required.

- The scanner uses regexes and lightweight context, not a full Bash parser;
  it can produce false positives and miss subtle or obfuscated behavior.
- Source, checksum, and dependency comparisons support limited metadata syntax.
- Some shell constructs can be missed: a diff that changes only one line of a
  multi-line (`\`) command, here-documents, and pipelines nested in a
  substitution such as `x=$(curl … | bash)`.
- In `--diff` mode, function context comes only from the lines inside each hunk;
  `updates` uses the full candidate file.
- In `--diff` mode, a value inside a long multi-line array whose opening line is
  outside the hunk context is not compared; `updates` widens the context to whole
  changed arrays, as far as the parser can delimit them. An array whose opening
  line is inside the hunk but whose closing `)` is not is read up to the end of
  the hunk, without the source and checksum count check and without reporting
  dependencies removed from it; a quoted value the hunk cuts is read only when
  it starts with a URL whose host is complete.
- Arrays are read twice, line by line with simple quoting and as a whole with
  Bash quoting, comments, line continuations and `[index]=` elements, and the
  findings of both readings are reported. When a `PKGBUILD` assigns an array
  other than at the start of a line (after `;`, `&&`, `then` or `{`, after
  `declare`, `local` or `export`, or after another array on the same line) or
  assigns a single element such as `source[0]=…`, a third reading also finds
  those assignments, one line at a time, and its findings are added. No reading
  sees an assignment inside `$(…)` or `${ …; }`, through `eval`, `alias`, `trap`
  or `bash -c`, or in text that spans several lines; `printf -v`, `read -a`,
  `mapfile`, `unset`, a `for` loop, `${name:=…}` (also inside a comment or
  quotes) and name references are reported as `array-assigned-indirectly` for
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
- Every source URL of a changed array is compared, so inserting one entry also
  reports the unchanged URLs of that array (in `--diff` mode, those in the hunk).
  An override elsewhere could have left them ineffective in the baseline, which
  the text alone cannot rule out. Changed URLs are paired by position, so
  removing one entry can report a domain change between unrelated entries, even
  to a host the array already used.
- `updates` also compares each array's effective value over the whole file (the
  last `=` plus the `+=` after it), so removing or reordering an override is
  reported even when the array lines are unchanged. Assignments count in file
  order, including those in functions that never run, and this comparison does
  not report dependency group changes or removals. In `--diff` mode, only the
  diff is available, so such a change can go unreported.
- `updates` can miss AUR metadata changes when `pkgver` and `pkgrel` are unchanged.
- Downloaded archives and upstream binaries are not inspected. A matching checksum
  does not establish that their contents are trustworthy.

## Reference

### Baselines and cache

`updates` compares candidate metadata with a cached baseline and leaves existing
baselines unchanged. On first use, it tries to reconstruct the installed version
from AUR history. If that is unavailable, it reports that only current metadata
was scanned and no update diff was reviewed. Once that reviewed version is
installed, `baseline refresh` can create the missing baseline under the usual
refresh rules. VCS packages such as `-git` usually stay scan-only, because their
installed version is computed at build time.

Unchanged files, including binaries such as icons, are skipped. Any other added
or changed file that is not UTF-8 text, exceeds 512 KiB, is a symbolic link, or
has control characters in its name marks analysis incomplete: content is never
skipped silently. An added ELF file is also reported as a finding.

An operational error while reconstructing history instead marks that package's
analysis incomplete; no partial baseline is saved. Other packages can still be
reviewed. During refresh, cached packages without readable versions are reported
as incomplete and left unchanged, even with `--force`.

`baseline status` reads the cache and queries installed versions; it does not
discover new AUR updates. The usual states are:

| State | Meaning |
|---|---|
| `pending` | Candidate metadata is cached; the baseline version is still installed. |
| `ready` | The candidate version is installed; its baseline can be checked for refresh. |
| `current` | Installed, baseline, and cached reviewed versions agree. |
| `uninitialized` | Reviewed metadata is cached, but no baseline exists yet. |

`Current` does not mean AUR has no newer release. Run `updates` to discover it.
If the candidate version cannot be determined, an installed package appears in
`Incomplete cache`, even when its installed version matches the baseline.

Refresh advances a baseline only when the installed version matches the reviewed
candidate and its analysis is complete. Findings block refresh unless explicitly
accepted with `--force`; incomplete analysis remains blocked even with that flag.
After a partial update, only matching packages advance. Refresh also works from
cached reviewed metadata when no AUR updates remain pending.

The cache lives at `$XDG_CACHE_HOME/aur-diff-sentinel`, falling back to
`~/.cache/aur-diff-sentinel` when the variable is unset or empty. To use another
location, pass `--cache-dir PATH` consistently on `updates` and baseline commands.
It stores baseline snapshots and latest candidates, not a complete review history.

For packages you have uninstalled, prune their sentinel cache entries:

```bash
aur-diff-sentinel baseline prune
```

Prune prompts for a selection and confirmation; `--all` directly removes all
eligible entries without prompting for confirmation. It only removes
sentinel cache for packages confirmed no longer installed, never system packages.

### Errors and recovery

If fetching metadata fails for one package, the others can still be reviewed.
Incomplete analysis returns `2` and blocks the affected refresh. External helper,
`pacman`, and Git calls have a fixed 60-second timeout.

Resolve the reported cause and rerun the command. Other eligible baselines may
already have refreshed, so check status first. `--force` cannot bypass incomplete
analysis or an installed-version mismatch.

For cache write or rollback errors, preserve the cache and inspect the reported
paths before attempting repair. Deleting it loses your baseline snapshots.
Prune removes entries for uninstalled packages; it does not repair active baselines.

### Exit codes

For local scans and `updates`:

| Code | Meaning |
|---|---|
| `0` | Complete analysis, no findings. |
| `1` | Findings detected. |
| `2` | Operational error or incomplete analysis, even if findings also exist. |

`baseline refresh` also returns `2` when findings block refresh. A successful
refresh with explicitly accepted findings (`--force`) can return `1`. A package
left pending because its installed version does not match is not itself an error.

`baseline status` returns `0` for a generated report, including unknown or incomplete
entries. Read the reported states; the exit code does not mean every baseline is current.

## Compatibility for 1.x

Starting with 1.0, the stable contract covers existing CLI commands and options,
documented exit-code meanings, and cache safety: scans do not advance existing
baselines, refresh requires matching installed versions and complete analysis,
and prune removes only sentinel cache for confirmed uninstalled packages.
Incompatible changes require a major release. Cache format changes must preserve
baseline snapshots or provide an explicit migration path.

Rule IDs retain their meaning. Detection coverage and severity assignments may
evolve through documented, tested corrections. HIGH, MEDIUM, and LOW express review
attention, never a safety verdict. Internal Python APIs and exact report prose,
whitespace, and Markdown layout are not stable interfaces; human-readable reports
are not a machine-readable protocol.

Detection corrections can add findings for input that previously produced none,
so the same package can move from exit code `0` to `1` after an upgrade.

## Development

With the virtualenv activated, install development extras and run checks from
the repository root:

```bash
python -m pip install -e ".[dev]"
python -m pytest
python -m pip check
```

Tests use synthetic fixtures, injected commands, and temporary local Git repositories.
They do not require live AUR queries or package updates.

Standard installation uses build isolation to provision build tools. If you choose
`--no-build-isolation`, you must supply those tools yourself, including setuptools.
`--version` reads installed distribution metadata: reinstall after a release-version
change. If the distribution is not installed, the source CLI reports `unknown`.
