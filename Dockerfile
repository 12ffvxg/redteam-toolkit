# RedTeam Toolkit - Docker Build Environment
# Build: docker build -t redteam-toolkit .
# Run: docker run --rm -v ${PWD}/output:/app/app/build/outputs redteam-toolkit

FROM ubuntu:22.04 AS builder

# Avoid interactive prompts
ENV DEBIAN_FRONTEND=noninteractive
ENV ANDROID_HOME=/opt/android-sdk
ENV ANDROID_SDK_ROOT=/opt/android-sdk
ENV ANDROID_NDK_HOME=/opt/android-sdk/ndk/25.2.9519653
ENV PATH=${PATH}:${ANDROID_HOME}/cmdline-tools/latest/bin:${ANDROID_HOME}/platform-tools:${ANDROID_NDK_HOME}

# Install dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    openjdk-17-jdk-headless \
    wget \
    unzip \
    git \
    ca-certificates \
    libc6-dev \
    libstdc++6 \
    zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

# Verify Java
RUN java -version

# Install Android Command Line Tools
RUN mkdir -p ${ANDROID_HOME}/cmdline-tools && \
    cd ${ANDROID_HOME}/cmdline-tools && \
    wget -q https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip -O cmdline-tools.zip && \
    unzip -q cmdline-tools.zip && \
    mv cmdline-tools latest && \
    rm cmdline-tools.zip

# Accept licenses and install SDK components
RUN yes | ${ANDROID_HOME}/cmdline-tools/latest/bin/sdkmanager --licenses && \
    ${ANDROID_HOME}/cmdline-tools/latest/bin/sdkmanager \
    "platforms;android-34" \
    "build-tools;34.0.0" \
    "platform-tools" \
    "ndk;25.2.9519653" \
    "cmake;3.22.1"

# Verify installations
RUN ${ANDROID_HOME}/cmdline-tools/latest/bin/sdkmanager --list_installed | grep -E "(platforms|build-tools|ndk|cmake)"
RUN cmake --version
RUN ${ANDROID_NDK_HOME}/ndk-build --version

# Set working directory
WORKDIR /app

# Copy gradle wrapper first (for caching)
COPY gradle/ gradle/
COPY gradlew .
COPY gradlew.bat .
COPY build.gradle.kts .
COPY settings.gradle.kts .

# Download dependencies (cached layer)
RUN chmod +x gradlew && ./gradlew --version --no-daemon || true

# Copy source code
COPY . .

# Build arguments
ARG BUILD_TYPE=debug

# Build APK
RUN ./gradlew assemble${BUILD_TYPE^} --no-daemon -x lint --stacktrace

# Output stage
FROM scratch AS output
COPY --from=builder /app/app/build/outputs/apk/ /output/