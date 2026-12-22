#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE_TAG="argstop-adversarial-e2e:local"

cd "$ROOT_DIR"
docker build -f examples/adversarial-sandbox/Dockerfile -t "$IMAGE_TAG" .
docker run --rm "$IMAGE_TAG"
