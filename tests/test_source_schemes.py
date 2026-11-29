from __future__ import annotations

import unittest
from urllib.parse import urlparse

from aur_diff_sentinel.models import Severity
from aur_diff_sentinel.pkgbuild_syntax import parse_url
from aur_diff_sentinel.scanner import scan_diff_text

from tests.test_srcinfo_sources import diff, findings_with


def source_change(old: str, new: str, *, filename: str = "PKGBUILD") -> str:
    if filename == ".SRCINFO":
        return diff(f"-source = {old}", f"+source = {new}", filename=filename)
    return diff(f'-source=("{old}")', f'+source=("{new}")', filename=filename)


def rule_ids(text: str) -> list[str]:
    return [finding.rule_id for finding in scan_diff_text(text)]


class NonHttpSourceSchemeTests(unittest.TestCase):
    def test_domain_change_is_reported_for_vcs_and_ftp_sources(self) -> None:
        cases = {
            "git+https": ("git+https://github.com/alice/tool.git#tag=v1", "git+https://evil.example/tool.git#tag=v1"),
            "ftp": ("ftp://ftp.gnu.org/gnu/tool-1.tar.gz", "ftp://evil.example/gnu/tool-1.tar.gz"),
            "git": ("git://git.example.org/tool.git", "git://evil.example/tool.git"),
            "https-to-vcs": ("https://github.com/alice/tool/archive/v1.tar.gz", "git+https://evil.example/tool.git"),
        }
        for name, (old, new) in cases.items():
            with self.subTest(name):
                findings = findings_with(scan_diff_text(source_change(old, new)), "source-domain-changed")
                self.assertEqual([(f.severity, f.new_value) for f in findings], [(Severity.HIGH, new)])
                self.assertIn("evil.example", findings[0].message)

    def test_added_vcs_source_is_reported(self) -> None:
        text = diff(
            ' source=("https://example.com/a-1.tar.gz"',
            '+        "git+https://evil.example/x.git"',
            " )",
        )
        added = findings_with(scan_diff_text(text), "source-url-added")
        self.assertIn("git+https://evil.example/x.git", [finding.new_value for finding in added])

    def test_https_to_unencrypted_transport_is_a_downgrade(self) -> None:
        cases = {
            "git+http": ("git+https://example.com/tool.git", "git+http://example.com/tool.git", "HTTP"),
            "git": ("git+https://example.com/tool.git", "git://example.com/tool.git", "GIT"),
            "ftp": ("https://example.com/tool-1.tar.gz", "ftp://example.com/tool-1.tar.gz", "FTP"),
        }
        for name, (old, new, label) in cases.items():
            with self.subTest(name):
                findings = findings_with(scan_diff_text(source_change(old, new)), "https-to-http-downgrade")
                self.assertEqual([f.severity for f in findings], [Severity.HIGH])
                self.assertEqual(findings[0].message, f"Source URL changed from HTTPS to {label}")

    def test_http_only_changes_keep_their_findings_once(self) -> None:
        text = source_change("https://old.example/a-1.tar.gz", "http://new.example/a-1.tar.gz")
        self.assertEqual(sorted(rule_ids(text)), ["https-to-http-downgrade", "source-domain-changed"])

    def test_unusual_userinfo_counts_as_part_of_the_host(self) -> None:
        old, new = "git+https://github.com/a/b.git", "git+https://evil.example\\@github.com/a/b.git"
        findings = findings_with(scan_diff_text(source_change(old, new)), "source-domain-changed")
        self.assertEqual([f.severity for f in findings], [Severity.HIGH])

    def test_transport_changes_that_keep_encryption_or_host_are_not_reported(self) -> None:
        cases = {
            "ssh-user-to-https": ("git+ssh://git@github.com/alice/tool.git", "git+https://github.com/alice/tool.git"),
            "https-to-ssh": ("git+https://github.com/alice/tool.git", "git+ssh://git@github.com/alice/tool.git"),
            "vcs-tag-bump": ("git+https://github.com/alice/tool.git#tag=v1", "git+https://github.com/alice/tool.git#tag=v2"),
            "ftp-version-bump": ("ftp://ftp.gnu.org/gnu/tool-1.tar.gz", "ftp://ftp.gnu.org/gnu/tool-2.tar.gz"),
        }
        for name, (old, new) in cases.items():
            with self.subTest(name):
                self.assertEqual(rule_ids(source_change(old, new)), [])

    def test_sources_without_a_host_are_not_compared(self) -> None:
        text = diff(
            ' source=("https://example.com/a-1.tar.gz"',
            '+        "local.patch"',
            '+        "$url/extra-$pkgver.tar.gz"',
            '+        "file:///tmp/x.tar.gz"',
            " )",
        )
        added = [finding.new_value for finding in findings_with(scan_diff_text(text), "source-url-added")]
        self.assertEqual(added, ["https://example.com/a-1.tar.gz"])


class VcsRefUnpinnedTests(unittest.TestCase):
    REPO = "git+https://github.com/alice/tool.git"

    def test_pinned_ref_replaced_by_branch_or_no_ref_is_reported(self) -> None:
        cases = {
            "commit-to-branch": (f"{self.REPO}#commit=abc123", f"{self.REPO}#branch=main", "branch=main"),
            "tag-to-default": (f"{self.REPO}#tag=v1", self.REPO, "the default branch"),
            "signed-tag-to-branch": (f"{self.REPO}#tag=v1?signed", f"{self.REPO}#branch=main?signed", "branch=main"),
            "svn-revision": ("svn+https://svn.example.org/tool#revision=42", "svn+https://svn.example.org/tool", "the default branch"),
            "aliased": (f"tool::{self.REPO}#commit=abc123", f"tool::{self.REPO}#branch=dev", "branch=dev"),
        }
        for name, (old, new, new_ref) in cases.items():
            with self.subTest(name):
                findings = findings_with(scan_diff_text(source_change(old, new)), "vcs-ref-unpinned")
                self.assertEqual(
                    [(f.severity, f.old_value, f.new_value) for f in findings],
                    [(Severity.MEDIUM, old, new)],
                )
                self.assertTrue(findings[0].message.endswith(f"to {new_ref}"))

    def test_pinned_or_unchanged_refs_are_not_reported(self) -> None:
        cases = {
            "commit-bump": (f"{self.REPO}#commit=abc123", f"{self.REPO}#commit=def456"),
            "branch-to-tag": (f"{self.REPO}#branch=main", f"{self.REPO}#tag=v2"),
            "branch-to-branch": (f"{self.REPO}#branch=main", f"{self.REPO}#branch=dev"),
            "tag-to-revision": (f"{self.REPO}#tag=v1", f"{self.REPO}#revision=7"),
            "no-ref-both": ("git+https://github.com/alice/tool.git", "git+https://github.com/alice/tool2.git"),
            "plain-tarball": ("https://example.com/a.tar.gz#tag=v1", "https://example.com/a.tar.gz"),
        }
        for name, (old, new) in cases.items():
            with self.subTest(name):
                self.assertNotIn("vcs-ref-unpinned", rule_ids(source_change(old, new)))

    def test_branch_source_kept_while_a_pinned_copy_is_dropped_is_not_reported(self) -> None:
        text = diff(
            f'-source=("{self.REPO}#commit=abc123"',
            f'-        "{self.REPO}#branch=dev")',
            f'+source=("{self.REPO}#branch=dev")',
        )
        self.assertNotIn("vcs-ref-unpinned", rule_ids(text))

    def test_unpinning_visible_only_in_srcinfo_is_reported(self) -> None:
        text = source_change(f"{self.REPO}#tag=v1", f"{self.REPO}#branch=main", filename=".SRCINFO")
        self.assertEqual(rule_ids(text), ["vcs-ref-unpinned"])

    def test_unpinning_with_the_repository_respelled_is_reported(self) -> None:
        old = "git+https://github.com/a/b.git#tag=v1"
        for new in (
            "git+https://github.com/a/b#branch=main",
            "git+https://github.com/a/b.git/#branch=main",
            "git+https://GitHub.com/a/b.git#branch=main",
            "git+https://x@github.com/a/b.git#branch=main",
            "git+https://github.com/a/b.git?signed#branch=main",
            "git+ssh://git@github.com/a/b.git",
        ):
            with self.subTest(new=new):
                self.assertIn("vcs-ref-unpinned", rule_ids(source_change(old, new)))

    def test_respelled_branch_source_that_already_existed_is_not_reported(self) -> None:
        text = diff(
            f'-source=("{self.REPO}#commit=abc123"',
            f'-        "{self.REPO}#branch=dev")',
            '+source=("git+https://github.com/alice/tool/#branch=dev")',
        )
        self.assertNotIn("vcs-ref-unpinned", rule_ids(text))

    def test_srcinfo_unpinning_of_another_repository_on_the_same_host_is_kept(self) -> None:
        text = (
            source_change(f"{self.REPO}#tag=v1", f"{self.REPO}#branch=main")
            + "\n"
            + source_change(
                "git+https://github.com/evil/c.git#tag=v1",
                "git+https://github.com/evil/c.git#branch=main",
                filename=".SRCINFO",
            )
        )
        findings = findings_with(scan_diff_text(text), "vcs-ref-unpinned")
        self.assertEqual(sorted(finding.filename for finding in findings), [".SRCINFO", "PKGBUILD"])

    def test_unpinning_in_pkgbuild_and_srcinfo_is_reported_once(self) -> None:
        old, new = f"{self.REPO}#tag=v1", f"{self.REPO}#branch=main"
        text = source_change(old, new) + "\n" + source_change(old, new, filename=".SRCINFO")
        findings = findings_with(scan_diff_text(text), "vcs-ref-unpinned")
        self.assertEqual([finding.filename for finding in findings], ["PKGBUILD"])


class SourceOwnerChangedTests(unittest.TestCase):
    def test_owner_change_on_a_known_forge_is_reported(self) -> None:
        cases = {
            "github-archive": ("https://github.com/alice/tool/archive/v1.tar.gz", "https://github.com/evil/tool/archive/v1.tar.gz", "github.com", "alice", "evil"),
            "gitlab-vcs": ("git+https://gitlab.com/alice/tool.git#tag=v1", "git+https://gitlab.com/evil/tool.git#tag=v1", "gitlab.com", "alice", "evil"),
            "sourcehut": ("git+https://git.sr.ht/~alice/tool#tag=v1", "git+https://git.sr.ht/~evil/tool#tag=v1", "git.sr.ht", "~alice", "~evil"),
            "raw": ("https://raw.githubusercontent.com/alice/tool/v1/x.patch", "https://raw.githubusercontent.com/evil/tool/v1/x.patch", "raw.githubusercontent.com", "alice", "evil"),
            "aliased": ("tool.tar.gz::https://codeberg.org/alice/tool/archive/v1.tar.gz", "tool.tar.gz::https://codeberg.org/evil/tool/archive/v1.tar.gz", "codeberg.org", "alice", "evil"),
        }
        for name, (old, new, host, old_owner, new_owner) in cases.items():
            with self.subTest(name):
                for filename in ("PKGBUILD", ".SRCINFO"):
                    findings = findings_with(scan_diff_text(source_change(old, new, filename=filename)), "source-owner-changed")
                    self.assertEqual([(f.severity, f.old_value, f.new_value) for f in findings], [(Severity.HIGH, old, new)])
                    self.assertEqual(findings[0].message, f"Source owner on {host} changed from {old_owner} to {new_owner}")

    def test_owner_hidden_behind_path_segments_is_reported(self) -> None:
        old = "https://github.com/alice/tool/archive/v1.tar.gz"
        for new in (
            "https://github.com/alice/../evil/tool/archive/v1.tar.gz",
            "https://github.com//evil/tool/archive/v1.tar.gz",
            "https://github.com/./evil/tool/archive/v1.tar.gz",
            "https://github.com/alice/%2e%2e/evil/tool/archive/v1.tar.gz",
            "https://github.com/evil/%2E%2E/alice/tool/archive/v1.tar.gz",
            "https://GitHub.com/evil/tool/archive/v1.tar.gz",
            "https://github.com/alice/..%2f..%2fevil/tool/archive/v1.tar.gz",
        ):
            with self.subTest(new=new):
                self.assertEqual(rule_ids(source_change(old, new)), ["source-owner-changed"])

    def test_owner_change_on_other_spellings_of_a_forge_host_is_reported(self) -> None:
        cases = {
            "www": ("https://www.github.com/alice/tool/archive/v1.tar.gz", "https://www.github.com/evil/tool/archive/v1.tar.gz"),
            "encoded-host": ("https://gith%75b.com/alice/tool/archive/v1.tar.gz", "https://gith%75b.com/evil/tool/archive/v1.tar.gz"),
            "odd-userinfo": ("https://u|v@github.com/alice/tool/archive/v1.tar.gz", "https://u|v@github.com/evil/tool/archive/v1.tar.gz"),
            "port": ("https://github.com:443/alice/tool/archive/v1.tar.gz", "https://github.com:443/evil/tool/archive/v1.tar.gz"),
            "api": ("https://api.github.com/repos/alice/tool/tarball/v1", "https://api.github.com/repos/evil/tool/tarball/v1"),
            "arch-gitlab": ("git+https://gitlab.archlinux.org/alice/tool.git", "git+https://gitlab.archlinux.org/evil/tool.git"),
            "gist": ("https://gist.githubusercontent.com/alice/abc/raw/x.patch", "https://gist.githubusercontent.com/evil/abc/raw/x.patch"),
        }
        for name, (old, new) in cases.items():
            with self.subTest(name):
                self.assertEqual(rule_ids(source_change(old, new)), ["source-owner-changed"])

    def test_moving_through_a_url_without_owner_is_reported_at_each_step(self) -> None:
        steps = {
            "owner-dropped": ("https://github.com/alice/tool/archive/v1.tar.gz", "https://github.com/", "alice", "no owner"),
            "owner-dotted-away": ("https://github.com/alice/tool", "https://github.com/alice/..", "alice", "no owner"),
            "owner-added": ("https://github.com", "https://github.com/evil/tool/archive/v1.tar.gz", "no owner", "evil"),
        }
        for name, (old, new, old_owner, new_owner) in steps.items():
            with self.subTest(name):
                findings = findings_with(scan_diff_text(source_change(old, new)), "source-owner-changed")
                self.assertEqual([f.message for f in findings], [f"Source owner on github.com changed from {old_owner} to {new_owner}"])

    def test_same_owner_or_unknown_host_is_not_reported(self) -> None:
        cases = {
            "version-bump": ("https://github.com/alice/tool/archive/v1.tar.gz", "https://github.com/alice/tool/archive/v2.tar.gz"),
            "repository-rename": ("https://github.com/alice/tool/archive/v1.tar.gz", "https://github.com/alice/tool2/archive/v1.tar.gz"),
            "owner-case": ("https://github.com/Alice/tool/archive/v1.tar.gz", "https://github.com/alice/tool/archive/v1.tar.gz"),
            "percent-encoded": ("https://github.com/alice/tool/archive/v1.tar.gz", "https://github.com/%61lice/tool/archive/v1.tar.gz"),
            "release-to-vcs": ("https://github.com/alice/tool/releases/download/v1/tool.tar.gz", "git+https://github.com/alice/tool.git#tag=v1"),
            "unknown-host": ("https://example.com/alice/tool-1.tar.gz", "https://example.com/bob/tool-1.tar.gz"),
            "api-version-bump": ("https://api.github.com/repos/alice/tool/tarball/v1", "https://api.github.com/repos/alice/tool/tarball/v2"),
            "no-owner-both": ("https://github.com", "https://github.com/"),
        }
        for name, (old, new) in cases.items():
            with self.subTest(name):
                self.assertEqual(rule_ids(source_change(old, new)), [])

    def test_host_change_is_reported_as_domain_change_only(self) -> None:
        text = source_change("https://github.com/alice/tool/archive/v1.tar.gz", "https://gitlab.com/evil/tool/-/archive/v1.tar.gz")
        self.assertEqual(rule_ids(text), ["source-domain-changed"])

    def test_owner_change_in_pkgbuild_and_srcinfo_is_reported_once(self) -> None:
        old, new = "https://github.com/alice/tool/archive/v1.tar.gz", "https://github.com/evil/tool/archive/v1.tar.gz"
        text = source_change(old, new) + "\n" + source_change(old, new, filename=".SRCINFO")
        findings = findings_with(scan_diff_text(text), "source-owner-changed")
        self.assertEqual([finding.filename for finding in findings], ["PKGBUILD"])

    def test_srcinfo_owner_change_to_another_account_is_kept(self) -> None:
        text = (
            source_change("https://github.com/alice/tool/archive/v1.tar.gz", "https://github.com/bob/tool/archive/v1.tar.gz")
            + "\n"
            + source_change(
                "https://github.com/alice/tool/archive/v1.tar.gz",
                "https://github.com/evil/tool/archive/v1.tar.gz",
                filename=".SRCINFO",
            )
        )
        findings = findings_with(scan_diff_text(text), "source-owner-changed")
        self.assertEqual(sorted(finding.filename for finding in findings), [".SRCINFO", "PKGBUILD"])

    def test_owner_change_with_a_new_dependency_is_a_risk_signal(self) -> None:
        text = diff(
            '-source=("https://github.com/alice/tool/archive/v1.tar.gz")',
            '+source=("https://github.com/evil/tool/archive/v1.tar.gz")',
            '+depends=("libfoo")',
        )
        self.assertIn("dependency-with-risk-signals", rule_ids(text))


class MalformedSourceUrlTests(unittest.TestCase):
    def test_url_rejected_by_urlparse_is_still_compared(self) -> None:
        for new in ("https://[evil.example/a.tar.gz", "https://evil.example＃.x/a.tar.gz"):
            with self.subTest(new=new):
                text = source_change("https://good.example/a.tar.gz", new)
                findings = findings_with(scan_diff_text(text), "source-domain-changed")
                self.assertEqual([f.severity for f in findings], [Severity.HIGH])

    def test_parse_url_matches_urlparse_where_urlparse_succeeds(self) -> None:
        for url in (
            "git+https://user@Example.com:8080/a/b.git;p?q=1#tag=v1",
            "https://example.com/a;p?q#f",
            "name::https://example.com/a",
            "local.patch",
            "$url/a-$pkgver.tar.gz",
        ):
            with self.subTest(url=url):
                self.assertEqual(parse_url(url), urlparse(url))

    def test_parse_url_fallback_splits_scheme_host_and_path(self) -> None:
        parsed = parse_url("HTTPS://[evil/a/b?x#y")
        self.assertEqual(
            (parsed.scheme, parsed.netloc, parsed.path, parsed.query, parsed.fragment),
            ("https", "[evil", "/a/b", "x", "y"),
        )
        self.assertEqual(parse_url("[bad").scheme, "")


if __name__ == "__main__":
    unittest.main()
