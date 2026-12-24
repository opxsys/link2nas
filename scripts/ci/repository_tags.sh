#!/usr/bin/env bash
# "<tag> <commit>" for every version tag the repository has on GitHub right now.
set -euo pipefail
gh api "repos/${GITHUB_REPOSITORY:?}/tags" --paginate --jq '.[] | select(.name | startswith("v")) | .name + " " + .commit.sha'
