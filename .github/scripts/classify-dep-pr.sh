#!/usr/bin/env bash
# Classify a pull request for the dependency-update hold.
# Inputs (env): REPO PR TITLE BODY LABELS HEAD_BRANCH FILES
# Output (stdout): not-dep | dep | dep-major | dep-hold (cannot rule out a major bump)
# .github/workflows/ and dependabot.yml count as dep manifests for bot PRs so unlabeled
# action bumps still hit the hold; fleet-sync/* rollout branches are exempt because the
# lab app ships workflow PRs that must not dependency-hold.
set -euo pipefail

dep_pr=0
if printf '%s\n' "$LABELS" | grep -qix 'dependencies'; then
  dep_pr=1
else
  if ! author_type=$(gh api "repos/$REPO/pulls/$PR" --jq '.user.type' 2>/dev/null); then
    author_type=unknown
  fi
  dep_manifest_re='(^|/)(package\.json|package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|pnpm-workspace\.yaml|yarn\.lock|bun\.lockb?|pyproject\.toml|uv\.lock|requirements[^/]*\.txt|requirements/[^/]*\.txt|setup\.(py|cfg)|Pipfile|Pipfile\.lock|poetry\.lock|go\.(mod|sum)|Cargo\.(toml|lock)|Gemfile|Gemfile\.lock|composer\.(json|lock)|pom\.xml|[^/]*\.gradle(\.kts)?|Podfile|Podfile\.lock|\.terraform\.lock\.hcl|\.github/dependabot\.ya?ml)$'
  bot_manifest_re='\.github/workflows/[^/]*\.ya?ml$'
  if [ "$author_type" != "User" ] && [ -n "$FILES" ] \
      && [[ "$HEAD_BRANCH" != fleet-sync/* ]] \
      && printf '%s\n' "$FILES" | grep -qE "$dep_manifest_re"; then
    dep_pr=1
  fi
  if [ "$dep_pr" = 0 ] && [ -n "$FILES" ] \
      && [[ "$HEAD_BRANCH" == renovate/* || "$HEAD_BRANCH" == dependabot/* ]] \
      && printf '%s\n' "$FILES" | grep -qE "$bot_manifest_re"; then
    dep_pr=1
  fi
fi

if [ "$dep_pr" = 0 ]; then
  echo not-dep
  exit 0
fi

if printf '%s\n' "$LABELS" | grep -qiE '(^|[^a-z])major([^a-z]|$)' \
    || printf '%s' "$BODY" | grep -qiE 'version-update:[[:space:]]*semver-major|update-type:[[:space:]]*major' \
    || printf '%s' "$TITLE" | grep -qiE '\bmajor\b'; then
  echo dep-major
  exit 0
fi
case "$HEAD_BRANCH" in renovate/major*) echo dep-major; exit 0 ;; esac

non_major=0
if printf '%s' "$BODY" | grep -qiE 'version-update:[[:space:]]*semver-(minor|patch)|update-type:[[:space:]]*(minor|patch)'; then
  non_major=1
fi
versions=$(printf '%s' "$TITLE" | grep -oE '\bv?[0-9]+(\.[0-9]+)*\b' | sed 's/^v//' | sort -u || true)
if [ -n "$versions" ]; then
  major_count=$(printf '%s\n' "$versions" | cut -d. -f1 | sort -u | grep -c .)
  version_count=$(printf '%s\n' "$versions" | grep -c .)
else
  major_count=0
  version_count=0
fi
if [ "$major_count" -ge 2 ]; then
  echo dep-major
  exit 0
fi
if [ "$version_count" -ge 2 ]; then
  non_major=1
fi

if [ "$non_major" = 0 ]; then
  echo dep-hold
  exit 0
fi
echo dep
