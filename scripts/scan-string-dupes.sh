#!/bin/bash
#
# Advisory scan for repeated string literals that may deserve a shared constant.
# Findings are warnings only: this script always exits 0 unless the command line
# or python3 is unusable.
#
#   bash scripts/scan-string-dupes.sh [options] [paths...]
#
# Options:
#   --min-count N   occurrences within one file before warning (default 3)
#   --min-len N     minimum literal content length (default 8)
#   --min-files N   distinct files for a cross-file warning (default 3)
#   -h, --help
#
# Default paths: src. Supported suffixes: .cpp .h .cc .hpp .js. Comments,
# #include/#pragma lines, third_party/node_modules/build dirs and generated
# glossary-data.js are skipped. Double-quoted literals only; single-quoted and
# template literals are not counted.

set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

case "${1:-}" in
  -h | --help)
    sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed -e 's/^# \{0,1\}//'
    exit 0
    ;;
esac

if ! command -v python3 >/dev/null 2>&1; then
  echo "scan-string-dupes: python3 is required" >&2
  exit 2
fi

python3 - "$@" <<'PY'
import argparse
import collections
import os
import re
import sys

SKIP_DIRS = {"third_party", "node_modules", "build", "build-trixie", ".git"}
SKIP_FILES = {"glossary-data.js"}
CPP_SUFFIXES = {".cpp", ".h", ".cc", ".hpp"}
JS_SUFFIXES = {".js"}

parser = argparse.ArgumentParser(
    prog="scan-string-dupes.sh",
    description="Advisory scan for repeated string literals (warnings only).",
)
parser.add_argument("--min-count", type=int, default=3, help="occurrences in one file (default 3)")
parser.add_argument("--min-len", type=int, default=8, help="minimum literal content length (default 8)")
parser.add_argument("--min-files", type=int, default=3, help="distinct files for cross-file warning (default 3)")
parser.add_argument("paths", nargs="*", default=["src"])
args = parser.parse_args()
if args.min_count < 2 or args.min_len < 1 or args.min_files < 2:
    parser.error("--min-count and --min-files must be >= 2, --min-len must be >= 1")


def collect_files(paths):
    files = []
    for raw in paths:
        path = os.path.normpath(raw)
        if not os.path.exists(path):
            print("scan-string-dupes: path not found: " + raw, file=sys.stderr)
            sys.exit(2)
        if os.path.isfile(path):
            files.append(path)
            continue
        for dp, dirs, names in os.walk(path):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for name in sorted(names):
                if name in SKIP_FILES:
                    continue
                if os.path.splitext(name)[1] in CPP_SUFFIXES | JS_SUFFIXES:
                    files.append(os.path.join(dp, name))
    return files


def skip_line_literal(text, pos, suffix):
    line_start = text.rfind("\n", 0, pos) + 1
    if suffix in CPP_SUFFIXES:
        line_end = text.find("\n", pos)
        if line_end < 0:
            line_end = len(text)
        stripped = text[line_start:line_end].lstrip()
        if stripped.startswith("#include") or stripped.startswith("#pragma"):
            return True
    return False


def scan_literals(text, suffix):
    """Return [(raw_literal, line)] for double-quoted strings outside comments."""
    out = []
    i = 0
    n = len(text)
    line = 1
    is_cpp = suffix in CPP_SUFFIXES
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "\n":
            line += 1
            i += 1
            continue
        if c == "/" and nxt == "/":
            j = text.find("\n", i + 2)
            if j < 0:
                break
            i = j
            continue
        if c == "/" and nxt == "*":
            j = text.find("*/", i + 2)
            if j < 0:
                break
            line += text.count("\n", i, j + 2)
            i = j + 2
            continue
        if is_cpp and c == "R" and nxt == '"':
            # Raw string literal; skip it.
            paren = text.find("(", i + 2)
            if paren >= 0:
                delim = text[i + 2 : paren]
                end_mark = ")" + delim + '"'
                j = text.find(end_mark, paren + 1)
                if j >= 0:
                    line += text.count("\n", i, j + len(end_mark))
                    i = j + len(end_mark)
                    continue
        if c == "'" or (not is_cpp and c == "`"):
            quote = c
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == quote:
                    j += 1
                    break
                j += 1
            line += text.count("\n", i, j)
            i = j
            continue
        if c == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    j += 1
                    break
                if text[j] == "\n":
                    break
                j += 1
            raw = text[i:j]
            if raw.endswith('"') and len(raw) >= 2:
                if not skip_line_literal(text, i, suffix):
                    out.append((raw, line))
            line += raw.count("\n")
            i = j
            continue
        i += 1
    return out


def unescaped_len(raw):
    return len(re.sub(r"\\.", "X", raw[1:-1]))


def is_ignorable(raw):
    content = raw[1:-1]
    if content == "use strict":
        return True
    # Drop printf specs and escapes; if nothing but punctuation/whitespace is left, skip.
    stripped = re.sub(r"%[-+ #0-9.*hljztL]*[diuoxXfFeEgGaAcspn%]", "", content)
    stripped = re.sub(r"\\.", "", stripped)
    stripped = re.sub(r"[^A-Za-z0-9_]", "", stripped)
    return stripped == ""


files = collect_files(args.paths)
per_file = {}
all_locs = collections.defaultdict(list)
for path in files:
    suffix = os.path.splitext(path)[1]
    try:
        text = open(path, encoding="utf-8").read()
    except (OSError, UnicodeDecodeError) as exc:
        print("scan-string-dupes: skip %s: %s" % (path, exc), file=sys.stderr)
        continue
    counts = collections.defaultdict(list)
    for raw, line in scan_literals(text, suffix):
        if is_ignorable(raw):
            continue
        if unescaped_len(raw) < args.min_len:
            continue
        counts[raw].append(line)
        all_locs[raw].append((path, line))
    per_file[path] = counts

within = []
for path, counts in per_file.items():
    for raw, lines in counts.items():
        if len(lines) >= args.min_count:
            within.append((len(lines), path, raw, lines))

cross = []
for raw, locs in all_locs.items():
    distinct = sorted({path for path, _ in locs})
    if len(distinct) >= args.min_files:
        cross.append((len(locs), distinct, raw, locs))

warnings = 0
if within:
    print("== repeated within one file ==")
    for count, path, raw, lines in sorted(within, key=lambda r: (-r[0], r[1], r[2])):
        warnings += 1
        shown = ",".join(str(x) for x in lines[:8])
        if len(lines) > 8:
            shown += ",..."
        print("warn: %s: %dx %s (lines %s)" % (path, count, raw, shown))

if cross:
    print("== repeated across files ==")
    for count, distinct, raw, locs in sorted(cross, key=lambda r: (-len(r[1]), -r[0], r[2])):
        warnings += 1
        examples = ", ".join("%s:%d" % (p, next(ln for fp, ln in locs if fp == p)) for p in distinct[:4])
        if len(distinct) > 4:
            examples += ", ..."
        print("warn: %dx in %d files: %s (e.g. %s)" % (count, len(distinct), raw, examples))

if warnings:
    print("scan-string-dupes: %d warning(s); advisory only, not enforced" % warnings)
else:
    print("scan-string-dupes: no repeated string literals found (advisory only)")
sys.exit(0)
PY
