from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from aur_diff_sentinel.models import Finding, Severity
from aur_diff_sentinel.pkgbuild_syntax import ArrayValue, ParsedArray


@dataclass(frozen=True)
class RuleInfo:
    """What the tool says about one rule.

    ``severity``, ``message`` and ``hint`` go into its findings; names in braces are filled for each finding.
    ``what``, ``why`` and ``inspect`` explain the rule in a report, ``summary`` names it in a list of reasons.
    """

    severity: Severity
    message: str
    hint: str
    what: str
    why: str
    inspect: str
    summary: str


def rule_finding(
    rule_id: str,
    *,
    severity: Severity | None = None,
    message: str | None = None,
    hint: str | None = None,
    fields: Mapping[str, object] | None = None,
    **location: Any,
) -> Finding:
    """Build a finding with the severity and texts of the catalog, ``fields`` filling the names in braces.

    ``severity``, ``message`` and ``hint`` replace those of the catalog, for the rules that have more than one.
    ``location`` holds the other fields of the finding.
    """
    info = CATALOG[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=severity or info.severity,
        message=message or info.message.format_map(fields or {}),
        hint=hint or info.hint.format_map(fields or {}),
        **location,
    )


def diff_finding(rule_id: str, location: ParsedArray | ArrayValue, **details: Any) -> Finding:
    """Build the finding of an array or value that a diff adds or removes; ``details`` as in ``rule_finding``."""
    if location.sign not in {"+", "-"}:
        raise ValueError("diff finding location must identify an added or removed value")
    return rule_finding(
        rule_id,
        line_number=location.line_number,
        line_content=location.line_content,
        filename=location.filename,
        source_type="diff",
        target_line_number=location.line_number,
        change_type="added" if location.sign == "+" else "removed",
        **details,
    )


CATALOG: dict[str, RuleInfo] = {
    # -- rules.py --
    "eval-used": RuleInfo(
        severity=Severity.HIGH,
        message="Use of eval detected",
        hint="eval executes generated shell code and should be reviewed carefully.",
        what="The PKGBUILD uses the eval command to execute dynamically generated shell code.",
        why="eval can execute code constructed from variables or downloaded content, making review harder.",
        inspect="Review what input feeds into eval and whether it can be controlled by external sources.",
        summary="eval used",
    ),
    "curl-pipe-shell": RuleInfo(
        severity=Severity.HIGH,
        message="Remote download piped into a shell or interpreter",
        hint="Executing downloaded content directly bypasses normal source review.",
        what="A remote download (curl or wget) is piped directly into a shell, or into an interpreter that runs the program it reads from stdin.",
        why="Executing downloaded content directly bypasses normal source review and verification.",
        inspect="Check what is being downloaded and whether it should be declared in source=() instead.",
        summary="remote download piped to shell or interpreter",
    ),
    "setuid-permission": RuleInfo(
        severity=Severity.HIGH,
        message="Setuid or setgid permission detected",
        hint="Setuid/setgid files may execute with elevated privileges.",
        what="A file is being installed with setuid or setgid permission bits.",
        why="Setuid files execute with elevated privileges and are a common target for exploitation.",
        inspect="Verify that the setuid binary is expected, necessary, and comes from a trusted source.",
        summary="setuid/setgid permission",
    ),
    "privilege-command": RuleInfo(
        severity=Severity.HIGH,
        message="Command may modify users, services, or the live system",
        hint="PKGBUILDs should normally stage files under $pkgdir, not modify the live system.",
        what="A command that modifies users, services, or the live system was detected.",
        why="PKGBUILDs should normally stage files under $pkgdir, not modify the live system directly.",
        inspect="Check why the command needs to modify the live system and whether it can be avoided.",
        summary="live-system command",
    ),
    "install-script": RuleInfo(
        severity=Severity.MEDIUM,
        message="Install script referenced",
        hint="Install scripts can run during install, upgrade, and removal on the live system.",
        what="The PKGBUILD references an install script file via the install= variable.",
        why="Install scripts can execute commands during package installation, upgrade, or removal on the live system.",
        inspect="Review the install script for commands that modify the live system or fetch external resources.",
        summary="install script referenced",
    ),
    "pacman-hook-exec": RuleInfo(
        severity=Severity.MEDIUM,
        message="Pacman hook action detected",
        hint="Pacman hooks can run automatically during package transactions.",
        what="A pacman hook contains an Exec= action that runs during package transactions.",
        why="Pacman hooks run automatically and can execute arbitrary commands on the live system.",
        inspect="Review the hook action for commands that fetch, install, or modify system state.",
        summary="pacman hook action",
    ),
    "shell-c": RuleInfo(
        severity=Severity.MEDIUM,
        message="Dynamic shell execution detected",
        hint="sh -c and bash -c can hide complex generated command execution.",
        what="sh -c or bash -c is used to execute a dynamically constructed command.",
        why="Dynamic shell execution can hide complex or generated command sequences from review.",
        inspect="Check what command string is being executed and whether it depends on external input.",
        summary="dynamic shell execution",
    ),
    "source-command": RuleInfo(
        severity=Severity.MEDIUM,
        message="Shell source command detected",
        hint="Sourcing a file executes it in the current shell context.",
        what="A file is being sourced into the current shell context.",
        why="Sourcing a file executes all its content in the current shell, which can change variables and behavior.",
        inspect="Review the sourced file to understand what it sets or executes.",
        summary="shell source command",
    ),
    "decoded-pipe-shell": RuleInfo(
        severity=Severity.HIGH,
        message="Decoded content piped into a shell or interpreter",
        hint="Decoding content and executing it through a shell can hide behavior from review.",
        what="Decoded content (base64, xxd, or openssl) is piped directly into a shell, or into an interpreter that runs the program it reads from stdin.",
        why="Decoding and executing content can hide malicious commands from casual inspection.",
        inspect="Examine what is being decoded and why it cannot be written as readable script code.",
        summary="decoded content piped into shell or interpreter",
    ),
    "inline-interpreter-command": RuleInfo(
        severity=Severity.MEDIUM,
        message="Inline interpreter command detected",
        hint="Inline interpreter commands can hide meaningful behavior in compact code.",
        what="An inline interpreter command (python -c, perl -e, awk system) was detected.",
        why="Inline interpreter commands can hide meaningful behavior in compact, hard-to-read code.",
        inspect="Expand the inline command to understand its full behavior and dependencies.",
        summary="inline interpreter command",
    ),
    "scriptlet-package-manager": RuleInfo(
        severity=Severity.HIGH,
        message="Package manager command in install script or hook",
        hint=(
            "Package-manager commands in install scripts or pacman hooks run on the live system and can execute "
            "downloaded code."
        ),
        what="A package manager command runs inside an install script or pacman hook.",
        why="Package-manager commands in install scripts run on the live system and can download and execute code.",
        inspect="Review what packages are being installed and whether they are expected dependencies.",
        summary="package manager in live script",
    ),
    "direct-exec-package-manager": RuleInfo(
        severity=Severity.HIGH,
        message="Package manager command may download and execute code",
        hint="Commands such as npx, bunx, and pnpm exec can fetch and execute code directly.",
        what="A command such as npx, bunx, or pnpm exec can fetch and execute code directly.",
        why="Direct-exec package managers download and run code without explicit installation, making review harder.",
        inspect="Check what packages or scripts are being executed and whether they should be declared as dependencies.",
        summary="package manager direct execution",
    ),
    "network-in-build": RuleInfo(
        severity=Severity.HIGH,
        message="Network activity in the PKGBUILD",
        hint="PKGBUILDs should normally declare downloaded inputs in source=().",
        what=(
            "A command that uses the network was detected in the PKGBUILD. Outside functions it runs as soon as "
            "the PKGBUILD is read."
        ),
        why="PKGBUILDs should normally declare downloaded inputs in source=() so makepkg can verify them.",
        inspect="Check whether the network access can be replaced with a source=() entry and checksum verification.",
        summary="network activity in PKGBUILD",
    ),
    "network-in-scriptlet": RuleInfo(
        severity=Severity.HIGH,
        message="Network activity in install script or hook",
        hint="Install scripts and pacman hooks run as root, and no checksum covers what they download.",
        what="A command that uses the network was detected in an install script or pacman hook.",
        why="Install scripts and hooks run as root on the live system, and makepkg does not verify what they download.",
        inspect="Check what is downloaded, where it is written, and whether a later line runs it.",
        summary="network activity in live script",
    ),
    "remote-shell": RuleInfo(
        severity=Severity.HIGH,
        message="Raw network connection that can carry a shell",
        hint="/dev/tcp, nc -e and socat EXEC: can give a remote host control of this system.",
        what="A Bash network path (/dev/tcp, /dev/udp), nc -e or socat EXEC: was detected.",
        why="These can connect a shell to a remote host, and package metadata rarely needs them.",
        inspect="Check which host is contacted and what is sent or run. Some scripts only test whether a port is open.",
        summary="possible remote shell",
    ),
    "writes-outside-pkgdir": RuleInfo(
        severity=Severity.HIGH,
        message="Command may write outside $pkgdir",
        hint="Package files should normally be staged under $pkgdir.",
        what="A command may write files outside the $pkgdir staging directory.",
        why="Package files should be staged under $pkgdir so makepkg can track and package them correctly.",
        inspect="Verify that all file writes target $pkgdir-based paths, not live-system paths like /usr or /etc, or the home directory (~/.ssh, ~/.bashrc).",
        summary="write outside pkgdir",
    ),
    # -- pkgbuild_analysis.py --
    "checksum-skip": RuleInfo(
        severity=Severity.HIGH,
        message="Checksum verification skipped",
        hint="SKIP skips source verification and should be reviewed carefully.",
        what="Checksum verification was skipped for one or more sources.",
        why="Skipping checksums removes verification that downloaded sources match what the author intended.",
        inspect="Check whether the skipped checksum corresponds to a VCS source or a downloaded archive.",
        summary="checksum verification skipped",
    ),
    "array-subscript-unresolved": RuleInfo(
        severity=Severity.MEDIUM,
        message="Array subscript could not be read",
        hint=(
            "Bash computes this subscript when the PKGBUILD runs, so the array was read in file order and may not "
            "hold the values makepkg uses."
        ),
        what="An array element uses a subscript that is not a plain number, such as a variable or arithmetic.",
        why=(
            "Bash computes the subscript when the PKGBUILD runs, so a static reading cannot tell which value "
            "ends up where, or which pieces are joined into one value."
        ),
        inspect="Work out by hand the values Bash assigns to the array and check every source among them.",
        summary="unreadable array subscript",
    ),
    "array-expansion-too-large": RuleInfo(
        severity=Severity.MEDIUM,
        message="Array brace expansion is too large to read in full",
        hint=(
            "Bash expands this word into more entries than are read here, so the array was read with the word as "
            "written (or a numeric sequence as its first and last value); review the array manually."
        ),
        what="An array word uses brace expansion that produces more entries than the tool reads.",
        why=(
            "Bash expands such a word into many entries, so the sources or checksums the array holds cannot be "
            "told from the text alone: the word was read as written, or a numeric range as its first and last value."
        ),
        inspect="Work out by hand the entries the word expands to and check every source among them.",
        summary="array brace expansion too large",
    ),
    "array-syntax-unsupported": RuleInfo(
        severity=Severity.MEDIUM,
        message="Array uses syntax the tool does not interpret",
        hint=(
            "{reason} Work out by hand what Bash assigns to the array and check every source, checksum and dependency "
            "it holds."
        ),
        what=(
            "A source, checksum or dependency array is written with syntax the tool does not interpret: a brace "
            "expansion, $'...' or $\"...\", a command substitution, an assignment inside a command line, after a line that "
            "ends in a backslash or by subscript, "
            "a source name cut by :: inside an expansion, or an architecture suffix that is not in lowercase."
        ),
        why=(
            "Bash gives such a spelling a meaning that is not in the text, so the sources, checksums or dependencies "
            "the array holds cannot be told from the PKGBUILD alone; an unusual spelling can also be used to hide one."
        ),
        inspect="Work out by hand what Bash assigns to the array and check every source and checksum it holds.",
        summary="array syntax not interpreted",
    ),
    "array-assigned-indirectly": RuleInfo(
        severity=Severity.MEDIUM,
        message="Array may be assigned or unset through a command the tool cannot follow",
        hint="The sources, checksums or dependencies it may hold cannot be read statically and must be checked by hand.",
        what=(
            "A line may assign or unset a source, checksum or dependency array through a command such as read, printf -v, "
            "mapfile, unset, a name reference, a for loop or ${name:=...}, or through a name or option only known at run time."
        ),
        why=(
            "Such a command is not read as an array: the entries it may add, replace or remove are not in the text, "
            "so the sources, checksums or dependencies the package uses cannot be told from the PKGBUILD alone."
        ),
        inspect="Work out by hand what the command assigns to the array and check every source and checksum it holds.",
        summary="array assigned indirectly",
    ),
    # -- source_checksum_diff.py --
    "source-url-added": RuleInfo(
        severity=Severity.MEDIUM,
        message="Source URL added",
        hint="New source URLs should be reviewed before updating.",
        what="A new source URL was added to the PKGBUILD.",
        why="New source URLs expand the package's supply chain and should be reviewed before updating.",
        inspect="Verify that the new source URL is expected, official, and consistent with upstream releases.",
        summary="source URL added",
    ),
    "https-to-http-downgrade": RuleInfo(
        severity=Severity.HIGH,
        message="Source URL changed from HTTPS to {scheme}",
        hint="A transport security downgrade should be reviewed carefully.",
        what="A source URL changed from HTTPS to HTTP or another unencrypted transport such as FTP or git://.",
        why="Downgrading transport security exposes downloads to interception and modification.",
        inspect="Verify that the HTTP URL is intentional and that the source can be verified through other means.",
        summary="HTTPS changed to HTTP",
    ),
    "source-domain-changed": RuleInfo(
        severity=Severity.HIGH,
        message="Source domain changed from {old} to {new}",
        hint="A changed source host can indicate a meaningful upstream or supply-chain change.",
        what="The package source moved from one domain to another.",
        why="A changed source host can indicate a meaningful upstream or supply-chain change.",
        inspect="Verify that the new domain is expected, official, and consistent with upstream release notes.",
        summary="source domain changed",
    ),
    "source-owner-changed": RuleInfo(
        severity=Severity.HIGH,
        message="Source owner on {host} changed from {old} to {new}",
        hint="Another account on the same forge can publish unrelated code and should be reviewed.",
        what="A source on a known code forge moved to another account or organization on the same forge.",
        why="Anyone can publish a fork under their own account, so the fetched code may no longer come from upstream.",
        inspect="Verify that the new owner is the official upstream, for example after a documented repository transfer.",
        summary="source owner changed",
    ),
    "vcs-ref-unpinned": RuleInfo(
        severity=Severity.MEDIUM,
        message="VCS source ref changed from {old} to {new}",
        hint="A branch ref can change the fetched code without a PKGBUILD update and should be reviewed.",
        what="A VCS source that named a commit, tag, or revision now names a branch or no ref.",
        why="A branch is resolved when the package is built, so the fetched code can change without a PKGBUILD update.",
        inspect="Check why the ref changed and whether the branch is expected and maintained by upstream.",
        summary="VCS ref unpinned",
    ),
    "checksum-array-removed": RuleInfo(
        severity=Severity.HIGH,
        message="Checksum array was removed",
        hint="Removing checksums weakens source verification and should be reviewed.",
        what="An entire checksum array was removed from the PKGBUILD.",
        why="Removing checksums eliminates source verification and should be reviewed carefully.",
        inspect="Check why checksums were removed and whether sources are still verifiable.",
        summary="checksum array removed",
    ),
    "checksum-algorithm-weakened": RuleInfo(
        severity=Severity.HIGH,
        message="Checksum algorithm changed from {old} to {new}",
        hint="Changing to a weaker checksum algorithm reduces review confidence.",
        what="The checksum algorithm was changed to a weaker alternative.",
        why="Weaker checksum algorithms reduce confidence in source integrity verification.",
        inspect="Check whether the algorithm change is intentional and whether stronger verification is possible.",
        summary="checksum algorithm weakened",
    ),
    "checksum-count-mismatch": RuleInfo(
        severity=Severity.MEDIUM,
        message="Source and checksum counts differ",
        hint="Each source entry should normally have a matching checksum entry.",
        what="The number of source entries and checksum entries does not match.",
        why="Each source should normally have a matching checksum. A mismatch may indicate an incomplete update.",
        inspect="Verify that every source entry has a corresponding checksum or that the mismatch is intentional.",
        summary="source/checksum count mismatch",
    ),
    "checksum-skip-added": RuleInfo(
        severity=Severity.HIGH,
        message="Checksum SKIP added",
        hint="A newly skipped checksum weakens source verification.",
        what="A checksum SKIP was newly added where a real checksum existed before.",
        why="Newly skipping checksums weakens source verification compared to the previous version.",
        inspect="Check whether the new SKIP corresponds to a VCS source or a newly added unverifiable download.",
        summary="checksum SKIP added",
    ),
    # -- metadata_diff.py --
    "install-script-added": RuleInfo(
        severity=Severity.MEDIUM,
        message="Install script file added",
        hint="Install scripts can run on the live system during install, upgrade, or removal.",
        what="A new install script file was added to the package metadata.",
        why="Install scripts run on the live system during install, upgrade, or removal.",
        inspect="Review the new install script for commands that modify the live system or fetch external resources.",
        summary="install script added",
    ),
    "pacman-hook-added": RuleInfo(
        severity=Severity.MEDIUM,
        message="Pacman hook file added",
        hint="Pacman hooks can run automatically during package transactions.",
        what="A new pacman hook file was added to the package metadata.",
        why="Pacman hooks run automatically during package transactions and can execute arbitrary commands.",
        inspect="Review the hook actions for commands that fetch, install, or modify system state.",
        summary="pacman hook added",
    ),
    "aur-metadata-executable-added": RuleInfo(
        severity=Severity.MEDIUM,
        message="Executable script file added",
        hint="New executable scripts in AUR metadata should be reviewed before updating.",
        what="A new executable script file was added to the AUR metadata.",
        why="Executable scripts committed to AUR metadata should be reviewed before updating.",
        inspect="Read the new script to understand its purpose and what commands it executes.",
        summary="executable metadata file added",
    ),
    "aur-metadata-elf-added": RuleInfo(
        severity=Severity.HIGH,
        message="ELF file added directly to AUR metadata",
        hint="Compiled binaries committed directly to AUR metadata should be reviewed carefully.",
        what="A compiled ELF binary was added directly to the AUR metadata.",
        why="Compiled binaries committed directly to AUR metadata are unusual and should be reviewed carefully.",
        inspect="Verify that the binary is expected, trusted, and cannot be replaced with a build-from-source approach.",
        summary="ELF metadata file added",
    ),
    # -- dependency_diff.py --
    "dependency-added": RuleInfo(
        severity=Severity.LOW,
        message="Dependency added to {group}: {name}",
        hint="New dependencies should be reviewed for packaging intent.",
        what="A new dependency was added to the package.",
        why="New dependencies expand the package's trust boundary and should be reviewed.",
        inspect="Check whether the new dependency is expected and whether it changes the package's dependency surface.",
        summary="new dependency added",
    ),
    "javascript-tooling-dependency-added": RuleInfo(
        severity=Severity.MEDIUM,
        message="JavaScript tooling dependency added to {group}: {name}",
        hint="New JavaScript tooling dependencies can be legitimate, but should be reviewed with install scripts and hooks.",
        what="A JavaScript tooling dependency (npm, nodejs, bun, etc.) was added.",
        why="JavaScript tooling can fetch and execute code from remote registries during builds.",
        inspect="Review whether the tooling dependency is necessary and whether it is combined with install scripts or hooks.",
        summary="JavaScript tooling dependency added",
    ),
    "build-tool-dependency-added": RuleInfo(
        severity=Severity.MEDIUM,
        message="Build-tool dependency added to {group}: {name}",
        hint="New build-tool dependencies can fetch or execute external code and should be reviewed.",
        what="A build-tool dependency that can fetch or execute external code was added.",
        why="Build tools such as cargo, pip, and go can download and execute code from remote registries.",
        inspect="Check whether the build tool is expected and whether its network activity is contained.",
        summary="build-tool dependency added",
    ),
    "aur-dependency-added": RuleInfo(
        severity=Severity.MEDIUM,
        message="AUR dependency added to {group}: {name}",
        hint="New AUR dependencies expand the package's trust boundary and should be reviewed.",
        what="A new dependency appears to be an AUR package rather than an official repository package.",
        why="AUR dependencies expand the trust boundary further than official repository dependencies.",
        inspect="Review the AUR dependency's own PKGBUILD and maintenance history before updating.",
        summary="AUR dependency added",
    ),
    "dependency-moved": RuleInfo(
        severity=Severity.LOW,
        message="Dependency moved to {group}",
        hint="Dependency group changes should be checked for packaging intent.",
        what="An existing dependency moved between dependency groups.",
        why="Moving a dependency from makedepends to depends, for example, changes when it is needed.",
        inspect="Check whether the group change matches the dependency's actual role in the package.",
        summary="dependency moved",
    ),
    "dependency-removed": RuleInfo(
        severity=Severity.LOW,
        message="Dependency removed: {name}",
        hint="Removed dependencies may be normal packaging churn, but can change review context.",
        what="A dependency was removed from the package.",
        why="Removed dependencies may be normal packaging churn, but can change review context.",
        inspect="Check whether the removed dependency is still expected or whether its removal is intentional.",
        summary="dependency removed",
    ),
    # -- correlation.py --
    "temporary-directory-package-install": RuleInfo(
        severity=Severity.HIGH,
        message="Package manager runs from a temporary directory",
        hint=(
            "Installing packages from /tmp or /var/tmp in an install script or pacman hook runs on the live system "
            "and needs review."
        ),
        what="A package manager runs from a temporary directory inside an install script or hook.",
        why="Installing packages from /tmp in an install script runs on the live system.",
        inspect="Review what packages are being installed and why the temporary directory is used.",
        summary="package install from temporary directory",
    ),
    "suspicious-live-install-sequence": RuleInfo(
        severity=Severity.HIGH,
        message="Combined live-system package install sequence",
        hint=(
            "A new JavaScript tooling dependency, install script or hook, temporary directory, and package-manager "
            "command appeared together."
        ),
        what="Multiple signals combine: new JS tooling dependency, install script or hook, temporary directory, and package-manager command.",
        why="This combination can indicate a supply-chain attack pattern seen in real AUR incidents.",
        inspect="Review the entire update diff. Check the install script, the new dependency, and the package-manager command together.",
        summary="combined live install sequence",
    ),
    "dependency-with-risk-signals": RuleInfo(
        severity=Severity.HIGH,
        message="New dependency combined with high-risk signals",
        hint="New dependencies appeared together with other high-risk signals. Combined review is strongly recommended.",
        what="New dependencies appeared together with other high-risk signals.",
        why="Combined changes increase review complexity and may indicate a coordinated update.",
        inspect="Review new dependencies together with the other detected changes as a combined set.",
        summary="dependency combined with high-risk signals",
    ),
}
