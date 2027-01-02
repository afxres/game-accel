#!/bin/bash
# 在 Debian 13 (trixie) 容器里构建, 产物与 node-a 的 glibc/libstdc++/OpenSSL 一致.
#
# 为什么不在开发机直接编: 开发机是新发行版 (glibc 2.43 + GCC 16), 跨发行版的
# 动态二进制可能引用目标机没有的符号 (GLIBC_2.4x / GLIBCXX_3.4.3x). 在容器里
# 编一次, 之后 scp 二进制即可, 不用再在 node-a 上慢慢编.
#
# 用法:
# scripts/build-trixie.sh [输出目录] # 默认 build-trixie/
# PODMAN="sudo podman" scripts/build-trixie.sh
#
# 产物: <输出目录>/ga, ga-observer 与 ga-tui (同一 build id; 容器内已跑过 selftest)
set -euo pipefail

SRC=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUT=${1:-$SRC/build-trixie}
IMAGE=${GA_BUILD_IMAGE:-localhost/ga-build-trixie:latest}
PODMAN=${PODMAN:-podman}

command -v "$PODMAN" >/dev/null || {
  echo "podman not found (apt-get install podman)" >&2
  exit 2
}

mkdir -p "$OUT"

if ! "$PODMAN" image exists "$IMAGE" >/dev/null 2>&1; then
  echo "building image $IMAGE ..."
  "$PODMAN" build -t "$IMAGE" -f "$SRC/scripts/Containerfile.trixie" "$SRC/scripts"
fi

GIT_REV=$(git -C "$SRC" describe --always --dirty 2>/dev/null || echo unknown)
GIT_SHORT=$(git -C "$SRC" rev-parse --short=7 HEAD 2>/dev/null || echo unknown)
BUILD_TIME=$(date -u +%Y-%m-%dT%H:%M:%SZ)
BUILD_ID="${GIT_SHORT}@${BUILD_TIME}"
echo "building ga in $IMAGE (rev $GIT_REV, built $BUILD_TIME) ..."
"$PODMAN" run --rm \
  -e GA_GIT_REV="$GIT_REV" \
  -e GA_BUILD_TIME="$BUILD_TIME" \
  -e GA_BUILD_ID="$BUILD_ID" \
  -v "$SRC":/src:ro \
  -v "$OUT":/out \
  "$IMAGE" bash -c '
    set -euo pipefail
    cmake -S /src -B /tmp/build -DCMAKE_BUILD_TYPE=Release >/dev/null
    cmake --build /tmp/build -j"$(nproc)"
    /tmp/build/ga selftest | tail -1
    cp /tmp/build/ga /out/ga
    cp /tmp/build/ga-observer /out/ga-observer
    cp /tmp/build/ga-tui /out/ga-tui
  '

echo "built: $OUT/ga $OUT/ga-observer $OUT/ga-tui"
sha256sum "$OUT/ga" "$OUT/ga-observer" "$OUT/ga-tui"
