#!/bin/bash
# Docker build script for RedTeam Toolkit
# Usage: ./build-docker.sh [debug|release]

set -e

BUILD_TYPE="${1:-debug}"
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT_DIR="${PROJECT_DIR}/output"

echo "=== RedTeam Toolkit Docker Build ==="
echo "Build type: ${BUILD_TYPE}"
echo "Project dir: ${PROJECT_DIR}"

# Check Docker
command -v docker >/dev/null 2>&1 || { echo "Docker not found. Install Docker first."; exit 1; }

# Create output directory
mkdir -p "${OUTPUT_DIR}"

# Build Docker image
echo "Building Docker image..."
docker build \
  --build-arg BUILD_TYPE="${BUILD_TYPE}" \
  -t redteam-toolkit:latest \
  "${PROJECT_DIR}"

# Run container to extract APK
echo "Extracting APK..."
docker run --rm \
  -v "${OUTPUT_DIR}:/app/app/build/outputs" \
  redteam-toolkit:latest \
  cp -r /output/* /app/app/build/outputs/ 2>/dev/null || true

# Find APK
if [ "${BUILD_TYPE}" = "release" ]; then
  APK_PATH="${OUTPUT_DIR}/apk/release/app-release-unsigned.apk"
else
  APK_PATH="${OUTPUT_DIR}/apk/debug/app-debug.apk"
fi

if [ -f "${APK_PATH}" ]; then
  echo ""
  echo "=== Build Successful ==="
  echo "APK: ${APK_PATH}"
  echo "Size: $(du -h "${APK_PATH}" | cut -f1)"
  echo ""
  echo "To install on device:"
  echo "  adb install -r ${APK_PATH}"
else
  echo "Warning: APK not found at expected path. Checking output directory..."
  find "${OUTPUT_DIR}" -name "*.apk" -type f 2>/dev/null | while read apk; do
    echo "Found: ${apk} ($(du -h "${apk}" | cut -f1))"
  done
fi