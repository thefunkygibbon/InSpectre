#!/usr/bin/env bash
#
# bump-version.sh — increment the canonical version in /VERSION and re-sync
# all derived files.
#
# Usage:
#   scripts/bump-version.sh [major|minor|patch|release] [previous] (default: patch)
#   scripts/bump-version.sh set 2.0[.0]                 (set an explicit version)
#
# Semantic versioning:
#   major — incompatible / breaking changes        (X.0.0)
#   minor — new, backwards-compatible functionality (x.Y.0)
#   patch — backwards-compatible fixes / tweaks     (x.y.Z)  ← the default
#   release — promote a main-branch release         (x.Y)
#             If "previous" is supplied, preserve a minor version already
#             promoted in the merged commit instead of incrementing twice.
#
set -Eeuo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

VERSION_FILE="VERSION"
PART="${1:-patch}"

current="$(tr -d ' \t\r\n' < "$VERSION_FILE")"

if [[ "$PART" == "set" ]]; then
  new="${2:-}"
  if [[ ! "$new" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]]; then
    echo "Usage: $0 set <MAJOR.MINOR[.PATCH]>" >&2
    exit 1
  fi
else
  # Split off any -prerelease/+build metadata before incrementing.
  core="${current%%[-+]*}"
  IFS='.' read -r major minor patch <<< "$core"
  patch="${patch:-0}"
  case "$PART" in
    major) major=$((major + 1)); minor=0; patch=0 ;;
    minor) minor=$((minor + 1)); patch=0 ;;
    patch) patch=$((patch + 1)) ;;
    release)
      previous="${2:-}"
      if [[ -n "$previous" && ! "$previous" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]]; then
        echo "Invalid previous version: $previous" >&2
        exit 1
      fi
      if [[ -n "$previous" ]]; then
        previous_core="${previous%%[-+]*}"
        previous_line="$(cut -d. -f1,2 <<< "$previous_core")"
        current_line="$major.$minor"
        if [[ "$current_line" != "$previous_line" ]] &&
           [[ "$(printf '%s\n' "$previous_line" "$current_line" | sort -V | tail -n1)" == "$current_line" ]]; then
          patch=0
        else
          minor=$((minor + 1)); patch=0
        fi
      else
        minor=$((minor + 1)); patch=0
      fi
      ;;
    *) echo "Usage: $0 [major|minor|patch|release] | set <version>" >&2; exit 1 ;;
  esac
  if [[ "$PART" == "release" ]]; then
    new="$major.$minor"
  else
    new="$major.$minor.$patch"
  fi
fi

printf '%s\n' "$new" > "$VERSION_FILE"
"$REPO_ROOT/scripts/sync-version.sh"
echo "[bump-version] $current → $new"
