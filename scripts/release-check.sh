#!/usr/bin/env bash
# Refuse a release the workflow should not publish.
# Usage: scripts/release-check.sh tag <branch>
#          the tag is `v<major>.<minor>.<patch>`, on a commit of <branch>
#        scripts/release-check.sh ci <branch> <workflow file>
#          <workflow> passed on <branch> for that very commit; a run still going is waited for,
#          CI_WAIT_MINUTES at most (60)
# Reads GITHUB_REF_NAME, GITHUB_SHA, GITHUB_REPOSITORY and GH_TOKEN (contents: read, and
# actions: read for `ci`), as a workflow sets them.
set -euo pipefail

fail() {
  echo "::error title=Release check::$1"
  exit 1
}

mode="${1:-}"
branch="${2:-}"
tag="$GITHUB_REF_NAME"
sha="$GITHUB_SHA"

case "$mode" in
  tag)
    [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "the tag is not v<major>.<minor>.<patch>"
    # `behind` or `identical`: the branch holds the commit.
    status=$(gh api "repos/$GITHUB_REPOSITORY/compare/$branch...$sha" --jq .status)
    [[ "$status" == behind || "$status" == identical ]] \
      || fail "$sha is not a commit of $branch ($status)"
    echo "$tag: $sha is on $branch"
    ;;
  ci)
    workflow="$3"
    runs="repos/$GITHUB_REPOSITORY/actions/workflows/$workflow/runs?head_sha=$sha&branch=$branch&event=push"
    deadline=$(( SECONDS + ${CI_WAIT_MINUTES:-60} * 60 ))
    while true; do
      conclusions=$(gh api "$runs" --jq '[.workflow_runs[] | .conclusion // "pending"] | join(" ")')
      case " $conclusions " in
        *" success "*) break ;;
        *" pending "*) ;;
        # A tag pushed with its commit: the run may not be listed yet.
        "  ") (( SECONDS < 120 )) || fail "$workflow never ran on $branch for $sha" ;;
        *) fail "$workflow did not pass on $branch for $sha ($conclusions)" ;;
      esac
      (( SECONDS < deadline )) || fail "$workflow has not ended for $sha"
      echo "$workflow has not passed yet for $sha: waiting"
      sleep "${CI_POLL_SECONDS:-30}"
    done
    echo "$tag: $workflow passed on $branch for $sha"
    ;;
  *)
    echo "usage: $0 tag <branch> | ci <branch> <workflow file>" >&2
    exit 1
    ;;
esac
