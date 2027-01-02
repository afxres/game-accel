#!/bin/bash
#
# Check the Chinese/English mixed text for the habits that keep coming back:
# full-width punctuation, a missing space between CJK and ASCII, and markdown
# lists that drift between tight and loose.
#
#   bash scripts/check-text.sh
#
# Why bother: this repo writes Chinese prose next to English identifiers. A
# comma that looks fine in an editor turns out to be a full-width one in the
# diff, a space goes missing at the CJK/ASCII seam, and the dash pair and the
# full-width brackets arrive the same way. None of it breaks a test, all of it
# makes the text look like it had two authors. The same goes for a blank line
# between two sibling list items, or a `-` list that turns into `*` halfway:
# both are valid markdown, both look like an accident in review.
#
# Exempt on purpose: fenced code blocks (ASCII tables keep their columns) and
# inline code spans (`code` is data, not prose). Everything else is checked.
# Web sources are structural: JSON is checked through decoded strings, JS/CSS
# through comments (plus CJK string literals), HTML through text/attributes.
# Exit 1 on any finding.

set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

fail=0

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 not found: cannot check web text" >&2
  exit 2
fi

report() {
  printf '%s\n' "$*"
  fail=1
}

# Escaped so this script does not trip over its own class.
BANNED='[\x{ff0c}\x{3002}\x{ff1a}\x{ff1b}\x{3001}\x{ff08}\x{ff09}\x{300c}\x{300d}\x{ff1f}\x{ff01}\x{201c}\x{201d}\x{2026}]'
DOUBLE_DASH='\x{2014}{2}'
SPACING='[\x{4e00}-\x{9fff}][A-Za-z0-9]|[A-Za-z0-9][\x{4e00}-\x{9fff}]'
CLOSE_PAREN='\)(?=[A-Za-z0-9])'
GLUED_PARENS='\)\('

RULES_PAT=("$BANNED" "$DOUBLE_DASH" "$SPACING" "$CLOSE_PAREN" "$GLUED_PARENS")
RULES_WHY=(
  "full-width punctuation"
  "double em dash"
  "missing space between CJK and ASCII"
  "missing space after )"
  "adjacent parenthesis groups"
)

# Print "line: text" for the prose part of a file:
#   *.md          drop fenced blocks and inline code spans
#   *.cpp *.h     keep only the // comment, strings and code dropped
#   web sources   JSON decoded strings, JS/CSS comments + CJK strings,
#                 HTML text/attributes/comments
#   everything else (shell, units, CMake, conf) is prose already
emit() {
  case "$1" in
    *.md)
      awk '
        /^[[:space:]]*```/ { fence = !fence; next }
        fence { next }
        { line = $0; gsub(/`[^`]*`/, "", line); printf "%d:%s\n", NR, line }
      ' "$1"
      ;;
    *.cpp | *.h)
      awk '
        {
          out = ""
          instr = 0
          for (i = 1; i <= length($0); i++) {
            c = substr($0, i, 1)
            if (instr) {
              if (c == "\\") { i++; continue }
              if (c == "\"") { instr = 0 }
              continue
            }
            if (c == "\"") { instr = 1; continue }
            if (c == "/" && substr($0, i + 1, 1) == "/") {
              out = substr($0, i)
              break
            }
          }
          printf "%d:%s\n", NR, out
        }
      ' "$1"
      ;;
    *.js | *.css | *.json | *.html)
      python3 - "$1" <<'PY'
import json
import re
import sys
from html.parser import HTMLParser

path = sys.argv[1]
with open(path, encoding="utf-8") as f:
    text = f.read()
CJK = re.compile(r"[\u4e00-\u9fff]")


def emit(parts, first_line):
    for off, part in enumerate(parts):
        if part.strip():
            print(f"{first_line + off}:{part}")


if path.endswith(".json"):
    for m in re.finditer(r'"(?:\\.|[^"\\])*"', text):
        try:
            value = json.loads(m.group(0))
        except Exception:
            continue
        if isinstance(value, str) and CJK.search(value):
            line = text.count("\n", 0, m.start()) + 1
            emit(value.split("\n"), line)
elif path.endswith(".html"):

    class TextParser(HTMLParser):
        def __init__(self):
            super().__init__()
            self.skip = 0

        def handle_starttag(self, tag, attrs):
            if tag in ("script", "style"):
                self.skip += 1
            for _, value in attrs:
                if value and CJK.search(value):
                    emit([value], self.getpos()[0])

        def handle_endtag(self, tag):
            if tag in ("script", "style") and self.skip > 0:
                self.skip -= 1

        def handle_data(self, data):
            if self.skip == 0 and data.strip():
                emit(data.split("\n"), self.getpos()[0])

        def handle_comment(self, data):
            if data.strip():
                emit(data.split("\n"), self.getpos()[0])

    TextParser().feed(text)
else:
    # JS/CSS: comments, plus JS strings that contain CJK prose.
    i = 0
    line = 1
    n = len(text)
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            end = text.find("\n", i)
            if end == -1:
                end = n
            emit([text[i + 2:end]], line)
            i = end
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                end = n
            body = text[i + 2:end]
            emit(body.split("\n"), line)
            line += body.count("\n")
            i = min(n, end + 2)
            continue
        if c in ('"', "'", "`"):
            quote = c
            j = i + 1
            while j < n:
                ch = text[j]
                if ch == "\\" and j + 1 < n:
                    j += 2
                    continue
                if ch == quote:
                    break
                j += 1
            raw = text[i + 1:j]
            if quote == "`" or CJK.search(raw):
                value = (
                    raw.replace("\\n", "\n")
                    .replace("\\t", "\t")
                    .replace('\\"', '"')
                    .replace("\\'", "'")
                )
                emit(value.split("\n"), line)
            line += text.count("\n", i, min(n, j + 1))
            i = min(n, j + 1)
            continue
        i += 1
PY
      ;;
    *.sh)
      awk '
        {
          out = ""
          q = 0
          for (i = 1; i <= length($0); i++) {
            c = substr($0, i, 1)
            if (c == "\047") { q = !q; continue }
            if (!q) { out = out c }
          }
          printf "%d:%s\n", NR, out
        }
      ' "$1"
      ;;
    *)
      awk '{ printf "%d:%s\n", NR, $0 }' "$1"
      ;;
  esac
}

# Markdown list layout. The input is already stripped of fenced blocks and
# inline code by emit(), so a `- ` here is a real list marker. Tight lists are
# the house style: no blank line between sibling items, and one marker per
# level. Both are valid markdown, which is exactly why review misses them.
# inlist/listind follow the current item across its continuation lines; marker
# and kind are kept per indent so a nested list does not inherit its parent's
# style. A switch between bullet and ordered is a new list, not a mismatch.
audit_md_lists() {
  local label=$1 file=$2
  while IFS= read -r hit; do
    report "  $label: $hit"
  done < <(awk '
    function indent(s,  i) {
      i = 0
      while (i < length(s) && (substr(s, i + 1, 1) == " " || substr(s, i + 1, 1) == "\t")) i++
      return i
    }
    {
      p = index($0, ":")
      num = substr($0, 1, p - 1)
      text = substr($0, p + 1)
      if (text ~ /^[ \t]*$/) { blank = 1; next }
      ind = indent(text)
      islist = (text ~ /^[ \t]*([-*+]|[0-9]+[.)])[ \t]+/) &&
               !(text ~ /^[ \t]*([-*_][ \t]*){3,}$/)
      if (islist) {
        rest = substr(text, ind + 1)
        c = substr(rest, 1, 1)
        mark = (c == "-" || c == "*" || c == "+") ? c : "."
        newkind = (mark == ".") ? "." : "u"
        if (blank && inlist && ind == listind && kind[ind] == newkind && marker[ind] == mark)
          printf "%s: blank line between sibling list items: %s\n", num, text
        if (!inlist) {
          for (i in marker) if (i + 0 >= ind) delete marker[i]
          for (i in kind) if (i + 0 >= ind) delete kind[i]
          marker[ind] = mark
          kind[ind] = newkind
        } else {
          for (i in marker) if (i + 0 > ind) delete marker[i]
          for (i in kind) if (i + 0 > ind) delete kind[i]
          if (ind in marker) {
            if (kind[ind] == newkind && marker[ind] != mark)
              printf "%s: list marker changed from %s to %s at indent %d: %s\n", num, marker[ind], mark, ind, text
            marker[ind] = mark
            kind[ind] = newkind
          } else {
            marker[ind] = mark
            kind[ind] = newkind
          }
        }
        inlist = 1
        listind = ind
        blank = 0
        next
      }
      if (!(inlist && ind > listind)) {
        inlist = 0
        for (i in marker) if (i + 0 >= ind) delete marker[i]
        for (i in kind) if (i + 0 >= ind) delete kind[i]
      }
      blank = 0
    }
  ' "$file")
}

audit_lines() {
  local label=$1 file=$2 i pat why hit
  for i in "${!RULES_PAT[@]}"; do
    pat=${RULES_PAT[i]}
    why=${RULES_WHY[i]}
    while IFS= read -r hit; do
      report "  $label: $why: $hit"
    done < <(grep -P -- "$pat" "$file" || true)
  done
}

shopt -s nullglob
FILES=(
  *.md
  docs/*.md
  CMakeLists.txt
  .clang-format .cmakefmt.yaml .editorconfig
  src/*.cpp src/*.h
  src/*/*.cpp src/*/*.h
  tests/*.cpp tests/*.h
  tests/support/*.h
  scripts/*.sh
  deploy/*.sh deploy/*.service deploy/*.conf deploy/*.example
  web/*.js web/*.html web/*.css web/*.json
  web/tests/*.js web/tools/*.js
)
shopt -u nullglob

TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT

for f in "${FILES[@]}"; do
  [ -f "$f" ] || continue
  emit "$f" >"$TMP"
  audit_lines "$f" "$TMP"
  case "$f" in
    *.md) audit_md_lists "$f" "$TMP" ;;
  esac
done

# The built-in help is text the user sees too, and it is assembled at run time
# from the option table, so the source scan above cannot see the seams.
bin=""
for cand in build/ga build-trixie/ga; do
  if [ -x "$cand" ]; then
    bin=$cand
    break
  fi
done
checked_help="help skipped (no built binary)"
if [ -n "$bin" ]; then
  "$bin" --help 2>&1 | awk '{ printf "%d:%s\n", NR, $0 }' >"$TMP" || true
  audit_lines "$bin --help" "$TMP"
  checked_help="help via $bin"
fi

if [ "$fail" -ne 0 ]; then
  echo "check-text: findings above; fix punctuation, CJK/ASCII spacing, or list layout" >&2
  exit 1
fi
echo "check-text: ok (${#FILES[@]} files, $checked_help)"
