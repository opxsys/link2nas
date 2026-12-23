#!/usr/bin/env python3
"""What a publication says and does: tags, OCI metadata, prerelease, release notes.

  release_meta.py plan --ref refs/tags/v1.2.3 --sha <commit>   # key=value for GITHUB_OUTPUT
  release_meta.py notes v1.2.3                                 # that version's section
"""

import argparse
import os
import re
import subprocess
import sys
from datetime import UTC, datetime

IMAGE = "ghcr.io/opxsys/link2nas"
SOURCE = "https://github.com/opxsys/link2nas"
OCI = {
    "title": "Link2NAS",
    "description": "Self-hosted download manager for magnet links, torrent files and direct links, "
                   "with debrid providers, NAS destinations and Prowlarr/qBittorrent compatibility.",
    "url": SOURCE,
    "source": SOURCE,
    "licenses": "AGPL-3.0-or-later",
}
NOTES = os.path.join(os.path.dirname(__file__), "..", "..", "docs", "RELEASE_NOTES.md")
VERSION = re.compile(r"^v(\d+)\.(\d+)\.(\d+)(?:-(alpha|beta|rc)\.(\d+))?$")


def version_key(tag: str) -> tuple | None:
    """Sort key of a release tag (a prerelease comes before its release), or None."""
    match = VERSION.match(tag)
    if not match:
        return None
    major, minor, patch, stage, number = match.groups()
    rank = {"alpha": 0, "beta": 1, "rc": 2, None: 3}[stage]
    return int(major), int(minor), int(patch), rank, int(number or 0)


def notes(tag: str, text: str) -> str:
    """The "## <tag>" section of the release notes."""
    match = re.search(rf"^## {re.escape(tag)}[ \t]*$\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    body = match.group(1).strip() if match else ""
    if not body:
        raise SystemExit(f"[KO] docs/RELEASE_NOTES.md has no section '## {tag}'")
    return body + "\n"


def plan(ref: str, sha: str, existing_tags: list[str], created: str) -> dict:
    kind, _, name = ref.removeprefix("refs/").partition("/")
    if kind not in ("tags", "heads") or not name:
        raise SystemExit(f"[KO] Nothing to publish from {ref!r}")
    release = kind == "tags"
    if release and version_key(name) is None:
        raise SystemExit(f"[KO] {name!r} is not vX.Y.Z or vX.Y.Z-(alpha|beta|rc).N")

    version = re.sub(r"[^A-Za-z0-9_.-]", "-", name)[:128]
    tags = [version, f"sha-{sha[:7]}"]
    # latest follows the highest version, betas included: running an older tag
    # again must not move it back.
    key = version_key(name) if release else None
    newest = release and all(key >= other for other in map(version_key, existing_tags) if other)
    if newest:
        tags.append("latest")

    metadata = {**OCI, "version": version, "revision": sha, "created": created}
    return {
        "version": version,
        "release": "true" if release else "false",
        "prerelease": "true" if release and "-" in name else "false",
        "tags": [f"{IMAGE}:{tag}" for tag in tags],
        "labels": [f"org.opencontainers.image.{k}={v}" for k, v in metadata.items()],
        # On the image and on the index: GHCR reads the description from the latter.
        "annotations": [f"index,manifest:org.opencontainers.image.{k}={v}" for k, v in metadata.items()],
    }


def as_output(values: dict) -> str:
    lines = []
    for key, value in values.items():
        if isinstance(value, list):
            lines += [f"{key}<<EOF", *value, "EOF"]
        else:
            lines.append(f"{key}={value}")
    return "\n".join(lines)


def main(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    planning = commands.add_parser("plan")
    planning.add_argument("--ref", required=True)
    planning.add_argument("--sha", required=True)
    commands.add_parser("notes").add_argument("tag")
    args = parser.parse_args(argv)

    if args.command == "notes":
        with open(NOTES, encoding="utf-8") as handle:
            sys.stdout.write(notes(args.tag, handle.read()))
        return
    tags = subprocess.run(["git", "tag", "--list", "v*"], check=True, capture_output=True, text=True)
    created = datetime.now(UTC).isoformat(timespec="seconds")
    print(as_output(plan(args.ref, args.sha, tags.stdout.split(), created)))


if __name__ == "__main__":
    main(sys.argv[1:])
