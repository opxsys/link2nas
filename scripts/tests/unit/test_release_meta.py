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


def run_ci(script, *args, env=None, fakes=None, stdin=""):
    """Runs a CI script with fake commands first on PATH. Returns (code, output, calls)."""
    with tempfile.TemporaryDirectory() as folder:
        for name, body in (fakes or {}).items():
            path = os.path.join(folder, name)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("#!/usr/bin/env bash\n" + body)
            os.chmod(path, 0o755)
        log = os.path.join(folder, "log")
        full = {**os.environ, "PATH": f"{folder}:{os.environ['PATH']}", "LOG": log, **(env or {})}
        done = subprocess.run(["bash", os.path.join(ROOT, "scripts", "ci", script), *args],
                              env=full, capture_output=True, text=True, cwd=ROOT, input=stdin)
        calls = ""
        if os.path.exists(log):
            with open(log, encoding="utf-8") as handle:
                calls = handle.read()
    return done.returncode, done.stdout, calls


GH = """echo "$*" >>"$LOG"
case "$1 $2" in
  "api "*) echo "$LISTED"; exit 0 ;;
  "release view") exit "$EXISTS" ;;
esac
while [[ $# -gt 0 ]]; do [[ "$1" != --notes-file ]] || cat "$2" >>"$LOG"; shift; done
"""


class ReleaseScriptTests(unittest.TestCase):
    def publish(self, tag="v3.7.0-beta.9", listed=None, exists=False, prerelease="true"):
        env = {"LISTED": listed or f"{tag} {SHA}", "EXISTS": "0" if exists else "1",
               "PRERELEASE": prerelease, "GITHUB_SHA": SHA, "GITHUB_REPOSITORY": "o/r"}
        code, _, calls = run_ci("publish_release.sh", tag, env=env, fakes={"gh": GH})
        created = [line for line in calls.splitlines() if line.startswith("release create")]
        return code, created, calls

    def test_creates_a_prerelease_of_the_tag_from_the_notes(self):
        code, created, calls = self.publish()
        self.assertEqual(code, 0)
        self.assertIn("release create v3.7.0-beta.9 --verify-tag", created[0])
        self.assertIn("--prerelease --latest=false", created[0])
        self.assertIn("Magnet", calls)

    def test_only_the_newest_stable_release_is_marked_latest(self):
        _, created, _ = self.publish(prerelease="false")
        self.assertNotIn("--latest=false", created[0])
        _, created, _ = self.publish(prerelease="false", listed=f"v3.7.0-beta.9 {SHA}\nv3.8.0 abc")
        self.assertIn("--latest=false", created[0])

    def test_running_again_changes_nothing(self):
        code, created, _ = self.publish(exists=True)
        self.assertEqual((code, created), (0, []))

    def test_a_moved_or_deleted_tag_gets_no_release(self):
        for listed in ("v3.7.0-beta.9 " + "f" * 40, "v1.0.0 " + SHA):
            code, created, _ = self.publish(listed=listed)
            self.assertNotEqual(code, 0)
            self.assertEqual(created, [])

    def test_creates_nothing_without_notes(self):
        code, created, _ = self.publish(tag="v9.9.9")
        self.assertNotEqual(code, 0)
        self.assertEqual(created, [])


class TaggingTests(unittest.TestCase):
    """What is decided when the validated image gets its tags."""

    DOCKER = """case "$*" in
  *.Image.Config*) [[ -z "$BROKEN" ]] || { echo "ERROR: unauthorized" >&2; exit 1; }
    [[ -n "$VERSION$REVISION" ]] || { echo "ERROR: img:x: not found" >&2; exit 1; }
    echo "{\\"Labels\\":{\\"org.opencontainers.image.version\\":\\"$VERSION\\",\\"org.opencontainers.image.revision\\":\\"$REVISION\\"}}" ;;
  *.Manifest.Digest*) echo sha256:abc ;;
esac
"""

    def tags(self, published, listed=None, ref="refs/tags/v3.7.0-beta.10", broken=""):
        env = {"GITHUB_REF": ref, "GITHUB_SHA": SHA, "GITHUB_REPOSITORY": "o/r", "IMAGE": "localhost:5999/link2nas",
               "LISTED": listed or f"v3.7.0-beta.10 {SHA}\nv3.7.0-beta.9 abc",
               "VERSION": published, "REVISION": "", "BROKEN": broken}
        code, out, _ = run_ci("final_tags.sh", env=env, fakes={"gh": GH, "docker": self.DOCKER})
        # Full references: a tag name alone hid tags aimed at another registry.
        self.assertTrue(all(line.startswith("localhost:5999/link2nas:") for line in out.split()), out)
        return code, [line.rsplit(":", 1)[1] for line in out.split()]

    def test_latest_is_last_and_follows_a_newer_version_only(self):
        for published in ("", "v3.7.0-beta.9", "v3.7.0-beta.10", "master"):
            with self.subTest(published=published):
                self.assertEqual(self.tags(published), (0, ["v3.7.0-beta.10", "sha-0123456", "latest"]))

    def test_an_older_publication_run_again_leaves_latest(self):
        # A newer git tag, or a newer image already served as latest.
        for published, listed in (("v3.7.0-beta.10", f"v3.7.0-beta.10 {SHA}\nv3.7.0 abc"),
                                  ("v3.7.0", None)):
            with self.subTest(published=published):
                self.assertNotIn("latest", self.tags(published, listed)[1])

    def test_nothing_is_tagged_on_a_moved_tag_or_an_unreadable_registry(self):
        for result in (self.tags("", listed="v3.7.0-beta.10 " + "f" * 40), self.tags("", broken="1")):
            self.assertNotEqual(result[0], 0)
            self.assertEqual(result[1], [])

    def test_no_tag_outside_the_repository_of_the_image_is_ever_pushed(self):
        docker = 'echo "$*" >>"$LOG"\n[[ "$*" != *Manifest.Digest* ]] || echo sha256:abc\n'
        source = "localhost:5999/link2nas@sha256:abc"
        for wanted in (["ghcr.io/opxsys/link2nas:latest"],
                       ["localhost:5999/link2nas:v1", "ghcr.io/opxsys/link2nas:latest"],
                       ["localhost:5999/other:v1"]):
            with self.subTest(wanted=wanted):
                code, _, calls = run_ci("promote_image.sh", source, fakes={"docker": docker},
                                        stdin="\n".join(wanted))
                self.assertNotEqual(code, 0)
                self.assertEqual(calls, "")
        code, _, calls = run_ci("promote_image.sh", source, fakes={"docker": docker},
                                stdin="localhost:5999/link2nas:v1")
        self.assertEqual(code, 0)
        self.assertIn("imagetools create -t localhost:5999/link2nas:v1", calls)

    def test_a_branch_cannot_take_a_release_tag_name(self):
        for branch in ("latest", "v3.7.0", "sha-0123456"):
            with self.subTest(branch=branch), self.assertRaises(SystemExit):
                plan(f"refs/heads/{branch}")

    def test_a_version_tag_is_reused_for_the_same_commit_only(self):
        def existing(revision, broken=""):
            env = {"VERSION": "", "REVISION": revision, "BROKEN": broken}
            code, out, _ = run_ci("existing_image.sh", "img:v1", SHA, env=env, fakes={"docker": self.DOCKER})
            return code, out.strip()

        self.assertEqual(existing(""), (0, ""))
        self.assertEqual(existing(SHA), (0, "digest=sha256:abc"))
        self.assertNotEqual(existing("f" * 40)[0], 0)
        self.assertNotEqual(existing(SHA, broken="1")[0], 0)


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
        self.assertIn("queue: max", docker)
        self.assertIn("final_tags.sh | scripts/ci/promote_image.sh", docker)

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
