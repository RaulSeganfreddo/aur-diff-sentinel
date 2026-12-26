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
Everything runs on your machine, except the optional `investigate` command, which
sends one package's metadata to Anthropic after you confirm.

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

### Ask Claude about one update (optional)

`investigate` asks Claude for a comment on one package that `updates` has already
cached: what the change does, a legitimate and a harmful reading of it, what to
check by hand, and what the text cannot show. It can connect lines that no single
rule reports, so it also works on packages without findings.

```bash
aur-diff-sentinel investigate PACKAGE
```

It needs [Claude Code](https://code.claude.com/docs/en/overview), installed and
logged in, and it uses your account and its usage limits. Before sending anything
it shows the package, the files, the size, and the destination, and asks for
confirmation. Without a terminal to ask on, the answer is no.

- **What is sent to Anthropic:** the scanner report, the metadata diff, and the
  package's text files. Claude Code adds your account email, the system version,
  the shell, and the date.
- **What Claude can do:** only write text. It gets no tools, so it cannot open
  pages, files, or downloads. This is checked before the package text is sent.
- **What the comment is worth:** it is advisory and not verified. It can be wrong,
  incomplete, or misled by the package text, and it is never a safety verdict.

The comment goes to stdout, so `> comment.md` saves it; the rest goes to stderr.
No other command sends package text to an AI.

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
- **Array syntax:** source, checksum, and dependency arrays written in unusual
  ways, such as brace expansions, `$'…'`, command substitutions, or assignments
  other than at the start of a line (`array-syntax-unsupported`), array subscripts
  that Bash computes when the `PKGBUILD` runs
  (`array-subscript-unresolved`), brace expansions larger than the tool
  reads, about 10,000 words or 1 MB for one array and about the same for a whole
  file (`array-expansion-too-large`), and arrays assigned or unset through
  `read`, `printf -v`, `mapfile`, `unset`, a `for` loop, `${name:=…}` or a name
  reference (`array-assigned-indirectly`). All are reported for manual review.
- **Execution:** `eval`, shell indirection, sourced files, inline interpreters,
  downloaded or decoded content piped into shells or interpreters, network use in
  the `PKGBUILD`, install scripts, and pacman hooks, and connections that can carry
  a remote shell (`/dev/tcp`, `nc -e`).
- **System changes:** privilege commands, setuid/setgid permissions, writes
  outside `$pkgdir`, and package-manager commands in live-system contexts.
- **Package metadata:** install-script references, and install scripts, pacman
  hooks, `sh` or `bash` scripts, and ELF files added directly to AUR metadata.
- **Dependencies:** additions, removals, and group changes in `PKGBUILD` and
  `.SRCINFO`, including likely AUR dependencies when detectable.
- **Combinations:** a new dependency next to other high-risk signals, and the
  signals that together suggest a package install on the live system.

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
- Some shell constructs can be missed, such as here-documents and a diff that changes
  only one line of a multi-line (`\`) command.
- Code that only exists when the script runs (`eval`, `$(…)`, names or commands
  built at runtime) is not read. Some assignments to source, checksum and
  dependency arrays made that way are reported for manual review instead.
- In `--diff` mode only the hunks are visible, so function context and long arrays
  can be partly out of view; `updates` uses the full candidate file.
- Arrays are read in more than one way and compared by position, so one change can
  be reported under several rules, or as a domain change between unrelated entries.
  Source, checksum, and dependency comparisons support limited metadata syntax.
- `updates` can miss AUR metadata changes when `pkgver` and `pkgrel` are unchanged.
- Downloaded archives and upstream binaries are not inspected. A matching checksum
  does not establish that their contents are trustworthy.

Details on how arrays, checksums and sources are read and compared:
[docs/limits.md](docs/limits.md).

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
discover new AUR updates. The usual states, as the report names them, are:

| State | Meaning |
|---|---|
| `Current` | Installed, baseline, and cached reviewed versions agree. |
| `Ready to refresh` | The candidate version is installed; its baseline can be checked for refresh. |
| `Pending reviewed metadata` | Candidate metadata is cached; the baseline version is still installed. |
| `Installed not reviewed` | The installed version is neither the baseline nor the cached candidate. |
| `Cached without a baseline` | Reviewed metadata is cached, but no baseline exists yet. |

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
location, pass `--cache-dir PATH` consistently on `updates`, `investigate` and
baseline commands.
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
`pacman`, and Git calls have a fixed 60-second timeout; `investigate` stops after
5 minutes.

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

`investigate` returns `0` when it shows a comment, when you answer no, and when
there is no update to investigate, and `2` when it could not finish. It never
returns `1`: the comment is not a finding.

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

## License

Copyright (C) 2026 Raul Seganfreddo

aur-diff-sentinel is free software, released under the GNU General Public License,
version 3 or (at your option) any later version. It comes with no warranty.
See [LICENSE](LICENSE) for the full text.
