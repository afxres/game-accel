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
# Every *.md at the repo root and under docs/ is checked, plus doc references in
# code/script comments: a referenced section title must exist and numbered
# anchors (PITFALLS 1.8, ISSUES 的 P4, §4.6) are rejected. Exit 1 on any finding.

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

# 4. Doc references in markdown prose and in code/script comments. A reference
# to a project doc must name a section title that actually exists (titles are
# searchable after docs move; numbered anchors drift: PITFALLS 3.8 became 3.9,
# §4.6 vanished). RFC section numbers are exempt. python3 is already required
# by the regression scripts, so the check reuses it for comment-block parsing.
if command -v python3 >/dev/null 2>&1; then
  if ! python3 - <<'PY'
import glob
import os
import re
import sys

DOC_PATHS = {
    "README.md": "README.md",
    "AGENTS.md": "AGENTS.md",
    "DESIGN.md": "docs/DESIGN.md",
    "PITFALLS.md": "docs/PITFALLS.md",
    "OPERATIONS.md": "docs/OPERATIONS.md",
    "ISSUES.md": "docs/ISSUES.md",
}

headings = {}
for name, path in DOC_PATHS.items():
    hs = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.startswith("#"):
                h = line.lstrip("#").strip()
                h = h.replace("`", "").replace("**", "")
                hs.append(re.sub(r"\s+", " ", h))
    headings[name] = hs

def comment_lines(path, text):
    lines = text.splitlines()
    if path.endswith((".cpp", ".h")):
        for i, line in enumerate(lines, 1):
            out = ""
            instr = False
            j = 0
            while j < len(line):
                c = line[j]
                if instr:
                    if c == "\\":
                        j += 2
                        continue
                    if c == '"':
                        instr = False
                    j += 1
                    continue
                if c == '"':
                    instr = True
                    j += 1
                    continue
                if c == "/" and j + 1 < len(line) and line[j + 1] == "/":
                    out = line[j:]
                    break
                j += 1
            if out:
                yield i, out
    else:
        for i, line in enumerate(lines, 1):
            s = line.strip()
            if s.startswith("#"):
                yield i, s

def blocks(path, text):
    cur = []
    start = last = None
    for ln, c in comment_lines(path, text):
        if cur and ln != last + 1:
            yield start, cur
            cur = []
        if not cur:
            start = ln
        cur.append((ln, c))
        last = ln
    if cur:
        yield start, cur

def clean(line):
    return re.sub(r"\s+", " ", re.sub(r"^\s*(//|#)\s?", "", line)).strip()

def norm(line):
    return re.sub(r"\s+", " ", line).strip()

def md_blocks(text):
    cur = []
    start = last = None
    infence = False
    for i, line in enumerate(text.splitlines(), 1):
        if line.strip().startswith("```"):
            infence = not infence
            if cur:
                yield start, cur
                cur = []
            continue
        if infence:
            continue
        if not line.strip():
            if cur:
                yield start, cur
                cur = []
            continue
        if cur and i != last + 1:
            yield start, cur
            cur = []
        if not cur:
            start = i
        cur.append((i, line.replace("`", "")))
        last = i
    if cur:
        yield start, cur

TITLE_RE = re.compile(
    r'(?P<doc>(?:(?:docs/)?(?:DESIGN|PITFALLS|OPERATIONS|ISSUES)|README|AGENTS)\.md)'
    r'\s*的\s*(?P<titles>(?:"[^"]+"\s*(?:与|和|及|、)?\s*)+)'
)
DOC_RE = re.compile(r"docs/[A-Za-z0-9_-]+\.md")
NUM_RE = re.compile(
    r"§\s*[0-9]"
    r"|\b(?:PITFALLS|ISSUES)\s*(?:的\s*)?(?:第\s*)?(?:[0-9]+(?:\.[0-9]+)?|P[0-9]+)\b"
    r"|\b(?:DESIGN|PITFALLS|OPERATIONS|ISSUES|README|AGENTS)\.md"
    r"\s*(?:的\s*)?(?:第\s*)?[0-9]+(?:\.[0-9]+)?\s*(?:节|条)?"
    r"|\b(?:DESIGN|OPERATIONS|README|AGENTS)\s+第\s*[0-9]+\s*节"
)
RFC_RE = re.compile(r"RFC\s*[0-9]+\s*$")

bad = 0

def emit(path, line, msg):
    global bad
    bad += 1
    print(f" {path}:{line}: {msg}")

def scan_block(p, start, blk, line_clean):
    joined = " ".join(line_clean(c) for _, c in blk)
    for ln, c in blk:
        cl = line_clean(c)
        for m in DOC_RE.finditer(cl):
            if not os.path.exists(m.group(0)):
                emit(p, ln, f"unknown doc reference: {m.group(0)}")
        for m in NUM_RE.finditer(cl):
            if m.group(0).startswith("§") and RFC_RE.search(cl[:m.start()]):
                continue
            ctx = cl[max(0, m.start() - 20):m.end() + 10]
            emit(p, ln, f"numbered doc reference: {ctx}")
    for m in TITLE_RE.finditer(joined):
        doc = os.path.basename(m.group("doc"))
        if doc not in headings:
            continue
        for title in re.findall(r'"([^"]+)"', m.group("titles")):
            t = re.sub(r"\s+", " ", title).strip()
            if not any(t in h for h in headings[doc]):
                emit(p, start, f'doc section title not found in {doc}: "{t}"')

for p in ["README.md", "AGENTS.md"] + sorted(glob.glob("docs/*.md")):
    text = open(p, encoding="utf-8").read()
    for start, blk in md_blocks(text):
        scan_block(p, start, blk, norm)

for root in ("src", "tests", "scripts", "deploy"):
    for dp, dirs, fs in os.walk(root):
        if "third_party" in dp:
            continue
        for f in sorted(fs):
            if not f.endswith((".cpp", ".h", ".sh", ".service", ".conf", ".example")):
                continue
            p = os.path.join(dp, f)
            if p == "scripts/check-docs.sh":
                continue  # this file's header quotes the bad patterns on purpose
            try:
                text = open(p, encoding="utf-8").read()
            except OSError:
                continue
            for start, blk in blocks(p, text):
                scan_block(p, start, blk, clean)

sys.exit(1 if bad else 0)
PY
  then
    fail=1
  fi
else
  report "  python3 missing: cannot check doc references in code comments"
fi

if [ "$fail" -ne 0 ]; then
  echo "check-docs: findings above; see docs/DESIGN.md 硬约束 for why these are banned" >&2
  exit 1
fi
echo "check-docs: ok (${#DOCS[@]} files)"
