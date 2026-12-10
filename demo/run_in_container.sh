#!/usr/bin/env bash
# Run the demo in a fresh python:3.12-slim container with no network, from a clean `git archive`
# of HEAD (so uncommitted files cannot leak in). Dependency wheels are fetched once on the host,
# into $WHEELS, then installed offline inside the container.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${IMAGE:-docker.io/library/python:3.12-slim}"
WHEELS="${WHEELS:-$HOME/.cache/deadstop-demo/wheels}"
SRC="$(mktemp -d)"; trap 'rm -rf "$SRC"' EXIT
mkdir -p "$WHEELS"
if ! ls "$WHEELS"/cryptography-*.whl >/dev/null 2>&1; then
  python3 -m pip download --quiet --only-binary=:all: --python-version 3.12 \
    --platform manylinux_2_34_x86_64 --platform manylinux_2_28_x86_64 --platform manylinux2014_x86_64 \
    -d "$WHEELS" "cryptography>=42" "setuptools>=68"
fi
git -C "$REPO" archive --format=tar HEAD | tar -x -C "$SRC"
echo "source: $(git -C "$REPO" rev-parse --short HEAD) (git archive), image: $IMAGE, network: none"
podman run --rm --network=none -v "$SRC:/src:ro,Z" -v "$WHEELS:/wheels:ro,Z" "$IMAGE" bash -c '
  set -e
  python -m venv /opt/ag >/dev/null && cp -r /src /tmp/deadstop
  /opt/ag/bin/pip install --quiet --no-index --find-links /wheels /tmp/deadstop
  PATH=/opt/ag/bin:$PATH PYTHON=/opt/ag/bin/python DEMO_WORKDIR=/tmp/demo bash /tmp/deadstop/demo/run_demo.sh'
