#!/bin/bash
# Build script for RedTeam Toolkit Android APK
# Usage: ./build.sh [debug|release]

set -e

BUILD_TYPE="${1:-debug}"
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "=== RedTeam Toolkit Build ==="
echo "Build type: $BUILD_TYPE"
echo "Project dir: $PROJECT_DIR"

# Check for required tools
command -v java >/dev/null 2>&1 || { echo "Java not found. Install JDK 17+"; exit 1; }
command -v ./gradlew >/dev/null 2>&1 || { echo "Gradle wrapper not found"; exit 1; }

# Check Android SDK
if [ -z "$ANDROID_HOME" ] && [ -z "$ANDROID_SDK_ROOT" ]; then
    echo "Warning: ANDROID_HOME not set. Ensure Android SDK is in PATH or set ANDROID_HOME"
fi

# Check NDK
if [ -z "$ANDROID_NDK_HOME" ] && [ -z "$ANDROID_NDK_ROOT" ]; then
    echo "Warning: ANDROID_NDK_HOME not set. NDK required for native modules"
fi

# Make gradlew executable
chmod +x ./gradlew

# Build
echo "Building $BUILD_TYPE..."
if [ "$BUILD_TYPE" = "release" ]; then
    ./gradlew assembleRelease --no-daemon -x lint
else
    ./gradlew assembleDebug --no-daemon -x lint
fi

# Output APK location
if [ "$BUILD_TYPE" = "release" ]; then
    APK_PATH="app/build/outputs/apk/release/app-release-unsigned.apk"
else
    APK_PATH="app/build/outputs/apk/debug/app-debug.apk"
fi

if [ -f "$APK_PATH" ]; then
    echo ""
    echo "=== Build Successful ==="
    echo "APK: $PROJECT_DIR/$APK_PATH"
    echo "Size: $(du -h "$APK_PATH" | cut -f1)"
    echo ""
    echo "To install on device:"
    echo "  adb install -r $APK_PATH"
else
    echo "Error: APK not found at $APK_PATH"
    exit 1
fi