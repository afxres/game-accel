#!/bin/bash
#
# 检查 web/ 下的静态前端: Prettier 格式, JS 语法 (node --check) 与 node:test 单测.
#
#   bash scripts/check-web.sh        # 只检查, 不改文件
#   bash scripts/check-web.sh --fix  # 重新生成 glossary-data.js 并跑 Prettier 写回 web/
#
# Node 只用于 web/ 的开发期工具链; ga 与 ga-observer 的构建/运行/部署不需要 Node.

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

if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
  echo "check-web: node and npm are required (Node >= 20); see docs/OPERATIONS.md" >&2
  exit 2
fi

NODE_MAJOR=$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)
if [ "${NODE_MAJOR:-0}" -lt 20 ]; then
  echo "check-web: Node >= 20 required (found $(node --version 2>/dev/null || echo none))" >&2
  exit 2
fi

if [ ! -x web/node_modules/.bin/prettier ]; then
  echo "check-web: web/node_modules missing; run: (cd web && npm ci)" >&2
  exit 2
fi

if [ "$FIX" -eq 1 ]; then
  (cd web && npm run --silent glossary:generate && npm run --silent format) || exit 1
  exit 0
fi

(cd web && npm run --silent check)
