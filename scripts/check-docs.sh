#!/bin/bash
#
# Check the documentation for the two failure modes that actually bit this
# project: links pointing at files that no longer exist, and numbers that drift
# (selftest counts, source line counts, "N commits", `file.cpp:123` anchors).
#
# bash scripts/check-docs.sh
#
# Why bother: the handover notes used to live outside the repo, so nobody
# updated them when the code moved. By the time they were migrated, their
# `main.cpp:1040` anchors were 140 lines off and three files disagreed about
# the selftest count. Neither failure is visible to a reader, and both make the
# docs worse than no docs. Numbers are now measured on demand instead of
# written down, and this script is what keeps them out.
#
# Every *.md at the repo root and under docs/ is checked. Exit 1 on any finding.

set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

fail=0

report() {
  printf '%s\n' "$*"
  fail=1
}

# README and AGENTS.md plus every doc page. docs/ is intentionally flat: one
# level, so the relative links below are all of the form `docs/X.md` or `../README.md`.
shopt -s nullglob
DOCS=(README.md AGENTS.md docs/*.md)
shopt -u nullglob

for f in "${DOCS[@]}"; do
  [ -f "$f" ] || continue
  base=$(dirname "$f")

  # 1. Relative links must resolve. Anchors (#...) and URLs are not paths.
  while IFS= read -r target; do
    case "$target" in
      http* | mailto:* | '#'* | '') continue ;;
    esac
    path=${target%%#*}
    if [ ! -e "$base/$path" ]; then
      report " $f: broken link -> $target"
    fi
  done < <(grep -oE '\]\([^)]+\)' "$f" | sed -e 's/^](//' -e 's/)$//')

  # 2. Drift-prone numbers. These all used to be in the docs and all went stale.
  # Context-anchored on purpose: "760 行" as a historical fact is fine, a
  # "代码 N 行" summary is not.
  # A pipeline would run the loop in a subshell and swallow `fail=1`; process
  # substitution keeps it in this shell.
  while IFS= read -r hit; do
    report " $f: $hit"
  done < <({
    grep -nE '[A-Za-z0-9_./-]+\.(cpp|h|cc|sh|conf):[0-9]+' "$f" |
      sed 's/^/  line-number anchor: /'
    grep -nE 'selftest[^.|]*[0-9]{2,} *项' "$f" |
      sed 's/^/  selftest count: /'
    grep -nE '代码[总量]*[^*.|]*[0-9]{3,} *行' "$f" |
      sed 's/^/  source line count: /'
    grep -nE '[0-9]{2,} *个提交' "$f" |
      sed 's/^/  commit count: /'
  })
done

# 3. No orphan pages: every doc must be reachable from README.
for f in docs/*.md; do
  [ -f "$f" ] || continue
  if ! grep -qF "$f" README.md; then
    report " $f: not linked from README.md (orphan page)"
  fi
done

if [ "$fail" -ne 0 ]; then
  echo "check-docs: findings above; see docs/DESIGN.md 硬约束 for why these are banned" >&2
  exit 1
fi
echo "check-docs: ok (${#DOCS[@]} files)"
