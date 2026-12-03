#!/usr/bin/env bash
# Reports the pins that a newer release has left behind (#485). Dependabot
# is off and pins are bumped by hand, so the scheduled Vulncheck workflow
# runs this to say which ones are due:
#
#   - SHA-pinned actions (uses: owner/repo@<sha> # <tag>) whose repository's
#     latest release is another commit;
#   - digest-pinned images (FROM image:tag@sha256:...) whose tag now names
#     another digest;
#   - GORELEASER_VERSION and the golangci-lint version in go.yml, against
#     each project's latest release.
#
# A stale pin is a warning annotation and a row in the job summary, never a
# failure: bumping stays a decision. The script fails only when it finds no
# pins at all, which means the files changed shape and it checks nothing.
# It needs gh (GH_TOKEN) for the release lookups and docker buildx for the
# image digests; without docker the images are listed as not checked.
set -euo pipefail
cd "$(dirname "$0")/../.."

stale=0
checked=0
unknown=0
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
{
  echo "### Pin freshness"
  echo
  echo "| Pin | Pinned | Latest |"
  echo "|---|---|---|"
} >> "$summary"

row() { # pin, pinned, latest
  echo "| \`$1\` | $2 | $3 |" >> "$summary"
}
warn() { # file, line, message
  echo "::warning file=$1,line=$2,title=Stale pin::$3"
}
note() { # file, line, message
  echo "::notice file=$1,line=$2,title=Pin not checked::$3"
}

# latest_release owner/repo: the highest version among the repository's
# recent published releases. Only plain version tags (v1.2.3) count, so a
# data release such as codeql-action's codeql-bundle-* is not taken for a
# new version, and the highest wins, not the newest: a patch to an older
# major (v5.1.0 after v6.0.0) is not "latest".
latest_release() {
  gh api "repos/$1/releases?per_page=50" --jq '
    [.[] | select((.draft or .prerelease) | not) | .tag_name | select(test("^v[0-9]+([.][0-9]+)*$"))]
    | max_by(ltrimstr("v") | split(".") | map(tonumber)) // empty' 2>/dev/null
}

# --- Actions -----------------------------------------------------------------
# One lookup per repository, however many workflows use it.
declare -A release_tag release_sha
while IFS= read -r hit; do
  file=${hit%%:*}
  rest=${hit#*:}
  line=${rest%%:*}
  text=${rest#*:}
  ref=$(sed -nE 's/.*uses:[[:space:]]*([^[:space:]@]+)@([0-9a-f]{40}).*/\1 \2/p' <<< "$text")
  [ -n "$ref" ] || continue
  action=${ref% *}
  sha=${ref#* }
  tag=$(sed -nE 's/.*#[[:space:]]*([^[:space:]]+).*/\1/p' <<< "$text")
  repo=$(cut -d/ -f1-2 <<< "$action")
  if [ -z "${release_tag[$repo]+x}" ]; then
    release_tag[$repo]=$(latest_release "$repo" || true)
    release_sha[$repo]=""
    if [ -n "${release_tag[$repo]}" ]; then
      release_sha[$repo]=$(gh api "repos/$repo/commits/${release_tag[$repo]}" --jq .sha 2>/dev/null || true)
    fi
  fi
  checked=$((checked + 1))
  if [ -z "${release_sha[$repo]}" ]; then
    unknown=$((unknown + 1))
    note "$file" "$line" "$action: no latest release found to compare with"
    continue
  fi
  if [ "${release_sha[$repo]}" != "$sha" ]; then
    stale=$((stale + 1))
    warn "$file" "$line" "$action is pinned to ${sha:0:7} (${tag:-no tag comment}); the latest release is ${release_tag[$repo]} (${release_sha[$repo]:0:7})"
    row "$action ($file:$line)" "${tag:-?} ${sha:0:7}" "${release_tag[$repo]} ${release_sha[$repo]:0:7}"
  fi
done < <(grep -nE 'uses:[[:space:]]*[^[:space:]]+@[0-9a-f]{40}' .github/workflows/*.yml action.yml || true)
actions=$checked

# --- Tool versions in go.yml -------------------------------------------------
tool() { # name, owner/repo, pinned version, line
  local latest
  checked=$((checked + 1))
  latest=$(latest_release "$2" || true)
  if [ -z "$latest" ]; then
    unknown=$((unknown + 1))
    note .github/workflows/go.yml "$4" "$1: no latest release found to compare with"
  elif [ "$latest" != "$3" ]; then
    stale=$((stale + 1))
    warn .github/workflows/go.yml "$4" "$1 is pinned to $3; the latest release is $latest"
    row "$1 (.github/workflows/go.yml:$4)" "$3" "$latest"
  fi
}
tools=0
if hit=$(grep -nE '^[[:space:]]*GORELEASER_VERSION:[[:space:]]*v[0-9.]+' .github/workflows/go.yml | head -n1) && [ -n "$hit" ]; then
  tool GoReleaser goreleaser/goreleaser "$(sed -E 's/.*GORELEASER_VERSION:[[:space:]]*//' <<< "$hit")" "${hit%%:*}"
  tools=$((tools + 1))
fi
# The version under the golangci-lint action's "with:".
if hit=$(grep -nA4 'uses: golangci/golangci-lint-action@' .github/workflows/go.yml | grep -E '^[0-9]+-[[:space:]]*version:[[:space:]]*v[0-9.]+' | head -n1) && [ -n "$hit" ]; then
  tool golangci-lint golangci/golangci-lint "$(sed -E 's/.*version:[[:space:]]*//' <<< "$hit")" "${hit%%-*}"
  tools=$((tools + 1))
fi

# --- Images ------------------------------------------------------------------
images=0
have_docker=false
if command -v docker > /dev/null 2>&1 && docker buildx version > /dev/null 2>&1; then
  have_docker=true
fi
declare -A image_digest
while IFS= read -r hit; do
  file=${hit%%:*}
  rest=${hit#*:}
  line=${rest%%:*}
  text=${rest#*:}
  ref=$(sed -nE 's/^FROM[[:space:]]+(--[^[:space:]]+[[:space:]]+)*([^[:space:]@]+)@(sha256:[0-9a-f]{64}).*/\2 \3/p' <<< "$text")
  [ -n "$ref" ] || continue
  image=${ref% *}
  digest=${ref#* }
  images=$((images + 1))
  checked=$((checked + 1))
  if ! $have_docker; then
    unknown=$((unknown + 1))
    note "$file" "$line" "$image: docker buildx is not available, so its digest was not checked"
    continue
  fi
  if [ -z "${image_digest[$image]+x}" ]; then
    image_digest[$image]=$(docker buildx imagetools inspect "$image" 2>/dev/null | awk '/^Digest:/ { print $2; exit }' || true)
  fi
  now=${image_digest[$image]}
  if [ -z "$now" ]; then
    unknown=$((unknown + 1))
    note "$file" "$line" "$image: the registry gave no digest to compare with"
  elif [ "$now" != "$digest" ]; then
    stale=$((stale + 1))
    warn "$file" "$line" "$image is pinned to ${digest:0:19}; the tag now names ${now:0:19}"
    row "$image ($file:$line)" "${digest:0:19}" "${now:0:19}"
  fi
done < <(grep -nE '^FROM[[:space:]].*@sha256:[0-9a-f]{64}' Dockerfile .devcontainer/Dockerfile .devcontainer/labs/Dockerfile || true)

if [ "$actions" -eq 0 ] || [ "$tools" -ne 2 ] || [ "$images" -eq 0 ]; then
  echo "::error::found $actions action pins, $tools of 2 tool versions and $images image pins: the files changed shape, update .github/scripts/pin-freshness.sh"
  exit 1
fi

if [ "$stale" -eq 0 ]; then
  row "(none stale)" "-" "-"
fi
{
  echo
  echo "$checked pins checked: $stale behind, $unknown not checked."
} >> "$summary"
echo "$checked pins checked: $stale behind, $unknown not checked."
