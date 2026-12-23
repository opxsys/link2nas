#!/usr/bin/env python3
"""
Unit tests: publication tags, metadata and release notes (scripts/ci/release_meta.py).

Run from project root:
    python3 scripts/tests/unit/test_release_meta.py
"""

import os
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.join(ROOT, "scripts", "ci"))

import release_meta

SHA = "0123456789abcdef0123456789abcdef01234567"
EXISTING = ["v3.6.1-beta.1", "v3.7.0-beta.2", "v3.7.0-beta.9", "v3.7.0-beta.10", "nightly"]


def plan(ref, tags=EXISTING):
    return release_meta.plan(ref, SHA, tags, "2026-01-02T03:04:05+00:00")


def names(result):
    return [tag.split(":")[1] for tag in result["tags"]]


class PlanTests(unittest.TestCase):
    def test_the_newest_beta_is_a_prerelease_that_moves_latest(self):
        result = plan("refs/tags/v3.7.0-beta.10")
        self.assertEqual(names(result), ["v3.7.0-beta.10", "sha-0123456", "latest"])
        self.assertEqual((result["release"], result["prerelease"]), ("true", "true"))

    def test_an_older_tag_run_again_does_not_move_latest_back(self):
        self.assertEqual(names(plan("refs/tags/v3.7.0-beta.9")), ["v3.7.0-beta.9", "sha-0123456"])

    def test_versions_are_ordered_as_versions(self):
        for newer in ("v3.7.0-rc.1", "v3.7.0", "v3.7.1-alpha.1", "v3.10.0", "v4.0.0"):
            with self.subTest(newer=newer):
                self.assertIn("latest", names(plan(f"refs/tags/{newer}", EXISTING + [newer])))
        self.assertNotIn("latest", names(plan("refs/tags/v3.7.0-rc.1", EXISTING + ["v3.7.0"])))
        self.assertEqual(plan("refs/tags/v3.7.0", EXISTING)["prerelease"], "false")

    def test_a_branch_publishes_its_name_and_commit_only(self):
        result = plan("refs/heads/release/3.7")
        self.assertEqual(names(result), ["release-3.7", "sha-0123456"])
        self.assertEqual((result["release"], result["prerelease"]), ("false", "false"))

    def test_other_refs_and_malformed_tags_are_refused(self):
        for ref in ("refs/pull/1/merge", "refs/tags/v3.7", "refs/tags/v3.7.0-beta", "refs/tags/vnext"):
            with self.subTest(ref=ref), self.assertRaises(SystemExit):
                plan(ref)

    def test_metadata_is_complete_on_labels_and_on_both_annotation_levels(self):
        result = plan("refs/tags/v3.7.0-beta.10")
        keys = {"title", "description", "source", "url", "version", "revision", "created", "licenses"}
        for field, prefix in (("labels", "org.opencontainers.image."),
                              ("annotations", "index,manifest:org.opencontainers.image.")):
            values = dict(line.removeprefix(prefix).split("=", 1) for line in result[field])
            self.assertEqual(set(values), keys)
            self.assertEqual(values["revision"], SHA)
            self.assertEqual(values["version"], "v3.7.0-beta.10")
            self.assertEqual(values["licenses"], "AGPL-3.0-or-later")
        self.assertNotIn("\n", "".join(result["labels"]))


class NotesTests(unittest.TestCase):
    TEXT = "# Notes\n\n## v2.0.0\n\nNew.\n\n### Detail\n\nMore.\n\n## v1.0.0\n\nOld.\n\n## v0.9.0\n\n## v0.8.0\nx\n"

    def test_a_version_gets_its_own_section_only(self):
        self.assertEqual(release_meta.notes("v2.0.0", self.TEXT), "New.\n\n### Detail\n\nMore.\n")
        self.assertEqual(release_meta.notes("v1.0.0", self.TEXT), "Old.\n")

    def test_a_missing_or_empty_section_stops_the_publication(self):
        for tag in ("v3.0.0", "v0.9.0", "v2.0", "v2.0.0-beta.1"):
            with self.subTest(tag=tag), self.assertRaises(SystemExit):
                release_meta.notes(tag, self.TEXT)

    def test_the_real_notes_are_readable(self):
        with open(release_meta.NOTES, encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("Magnet", release_meta.notes("v3.7.0-beta.9", text))


class ReleaseScriptTests(unittest.TestCase):
    """publish_release.sh against a gh that records its calls."""

    FAKE_GH = """#!/usr/bin/env bash
echo "$*" >>"$GH_LOG"
[[ "$1 $2" != "release view" ]] || exit "$GH_EXISTS"
while [[ $# -gt 0 ]]; do [[ "$1" != --notes-file ]] || cp "$2" "$GH_LOG.notes"; shift; done
"""

    def run_script(self, tag, exists=False, prerelease="true", tags="img:x\nimg:latest"):
        with tempfile.TemporaryDirectory() as folder:
            gh = os.path.join(folder, "gh")
            with open(gh, "w", encoding="utf-8") as handle:
                handle.write(self.FAKE_GH)
            os.chmod(gh, 0o755)
            log = os.path.join(folder, "log")
            env = {**os.environ, "PATH": f"{folder}:{os.environ['PATH']}", "GH_LOG": log,
                   "GH_EXISTS": "0" if exists else "1", "PRERELEASE": prerelease, "TAGS": tags}
            script = os.path.join(ROOT, "scripts", "ci", "publish_release.sh")
            done = subprocess.run(["bash", script, tag], env=env, capture_output=True, text=True)
            calls, text = "", ""
            if os.path.exists(log):
                with open(log, encoding="utf-8") as handle:
                    calls = handle.read()
            if os.path.exists(f"{log}.notes"):
                with open(f"{log}.notes", encoding="utf-8") as handle:
                    text = handle.read()
            return done.returncode, calls.splitlines(), text

    def test_creates_a_prerelease_from_the_notes(self):
        code, calls, text = self.run_script("v3.7.0-beta.9")
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 2)
        self.assertIn("release create v3.7.0-beta.9 --verify-tag", calls[1])
        self.assertIn("--prerelease --latest=false", calls[1])
        self.assertIn("Magnet", text)

    def test_only_the_newest_stable_release_is_marked_latest(self):
        _, calls, _ = self.run_script("v3.7.0-beta.9", prerelease="false")
        self.assertNotIn("--latest=false", calls[1])
        self.assertNotIn("--prerelease", calls[1])
        _, calls, _ = self.run_script("v3.7.0-beta.9", prerelease="false", tags="img:x")
        self.assertIn("--latest=false", calls[1])

    def test_running_again_changes_nothing(self):
        code, calls, _ = self.run_script("v3.7.0-beta.9", exists=True)
        self.assertEqual((code, calls), (0, ["release view v3.7.0-beta.9"]))

    def test_creates_nothing_without_notes(self):
        code, calls, _ = self.run_script("v9.9.9")
        self.assertNotEqual(code, 0)
        self.assertEqual(len(calls), 1)


class WorkflowTests(unittest.TestCase):
    """The order that protects a publication."""

    def read(self, name):
        with open(os.path.join(ROOT, ".github", "workflows", name), encoding="utf-8") as handle:
            return handle.read()

    def test_triggers(self):
        tests, docker = self.read("tests.yml"), self.read("docker.yml")
        self.assertIn("workflow_call:", tests)
        self.assertNotIn("tags:", tests.split("jobs:")[0])
        self.assertIn('tags: [ "v*" ]', docker)
        self.assertNotIn("pull_request", docker.split("jobs:")[0])

    def test_publication_follows_the_tests_and_tags_after_validation(self):
        docker = self.read("docker.yml")
        self.assertIn("uses: ./.github/workflows/tests.yml", docker)
        self.assertIn("needs: [preflight, tests]", docker)
        self.assertIn("needs: [preflight, candidate]", docker)
        self.assertIn("push-by-digest=true", docker)
        self.assertNotIn("always()", docker)
        self.assertNotIn("continue-on-error", docker + self.read("tests.yml"))
        self.assertLess(docker.index("smoke_image.sh"), docker.index("promote_image.sh"))

    def test_actions_are_pinned_and_write_access_is_local(self):
        for name in ("tests.yml", "docker.yml"):
            text = self.read(name)
            for used in re.findall(r"uses: (\S+)", text):
                if not used.startswith("./"):
                    self.assertRegex(used, r"@[0-9a-f]{40}$", used)
            self.assertIn("\npermissions:\n  contents: read\n", text)
        self.assertNotIn("write", self.read("tests.yml").split("jobs:")[1].replace("readwrite", ""))


if __name__ == "__main__":
    unittest.main()
