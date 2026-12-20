#!/bin/bash
#
# 按仓库根目录的 .cmakefmt.yaml 检查 CMake 文件 (CMakeLists.txt 与 *.cmake).
#
#   bash scripts/check-cmake-format.sh          # 只检查, 不改文件
#   bash scripts/check-cmake-format.sh --fix    # 就地格式化
#
# 默认只读: 有文件需要重排就退出 1, 只有显式 --fix 才写回. 文件发现交给
# cmakefmt 自己递归做, .gitignore 里的 build/ 等目录会被跳过.
#
# 需要 cmakefmt: cargo install cmakefmt-rust, 或从
# https://github.com/cmakefmt/cmakefmt/releases 下载预编译二进制. 二进制不在
# PATH 里时可以用 CMAKEFMT 指定路径.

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

CMAKEFMT=${CMAKEFMT:-cmakefmt}
if ! command -v "$CMAKEFMT" >/dev/null 2>&1; then
  echo "cmakefmt not found (cargo install cmakefmt-rust)" >&2
  exit 2
fi

if [ "$FIX" -eq 1 ]; then
  "$CMAKEFMT" --in-place . || exit 1
  echo "check-cmake-format: formatted with $("$CMAKEFMT" --version)"
  exit 0
fi

if "$CMAKEFMT" --check .; then
  echo "check-cmake-format: ok"
  exit 0
fi

echo "check-cmake-format: run scripts/check-cmake-format.sh --fix" >&2
exit 1
