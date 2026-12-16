#!/bin/bash
#
# 按仓库根目录的 .clang-format (Google style) 检查 src 下的 C++ 源码.
#
#   bash scripts/check-format.sh          # 只检查, 不改文件
#   bash scripts/check-format.sh --fix    # 就地格式化
#
# 默认只读: 有文件需要格式化就退出 1, 只有显式 --fix 才写回. clang-format 的
# 版本按 .clang-format 头部校准, 版本差太多会格式化出无关的 diff.

set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

FIX=0
case "${1:-}" in
  --fix) FIX=1 ;;
  -h | --help)
    sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed -e 's/^# \{0,1\}//'
    exit 0
    ;;
  "") ;;
  *)
    echo "usage: $0 [--fix]" >&2
    exit 2
    ;;
esac

CLANG_FORMAT=${CLANG_FORMAT:-clang-format}
if ! command -v "$CLANG_FORMAT" >/dev/null; then
  echo "clang-format not found (apt-get install clang-format)" >&2
  exit 2
fi

mapfile -d '' files < <(find src -type f \( -name '*.h' -o -name '*.cpp' \) -print0)
if [ "${#files[@]}" -eq 0 ]; then
  echo "no C++ sources under src/" >&2
  exit 1
fi

status=0
fixed=0
for f in "${files[@]}"; do
  if "$CLANG_FORMAT" --dry-run --Werror "$f" >/dev/null 2>&1; then
    continue
  fi
  if [ "$FIX" -eq 1 ]; then
    "$CLANG_FORMAT" -i "$f"
    echo "formatted: $f"
    fixed=$((fixed + 1))
  else
    echo "needs formatting: $f"
    status=1
  fi
done

if [ "$FIX" -eq 1 ]; then
  echo "check-format: fixed $fixed file(s) under src"
  exit 0
fi

if [ "$status" -ne 0 ]; then
  echo "check-format: run scripts/check-format.sh --fix" >&2
  exit 1
fi
echo "check-format: ok (${#files[@]} files)"
