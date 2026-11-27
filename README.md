# RedTeam Toolkit - Android APK

A comprehensive red team toolkit for Android (API 29+, arm64-v8a) with native C++ performance modules.

## Features

### Network Scanner (`core:network` + `native:scanner`)
- TCP connect scan, SYN scan (raw sockets), UDP scan
- Service detection with version fingerprinting
- Banner grabbing
- OS fingerprinting via TTL analysis
- CIDR target expansion, configurable concurrency, timeouts
- Kill date enforcement

### MITM / Traffic Interception (`native:mitm`)
- ARP spoofing (bidirectional)
- DNS spoofing with configurable domain mapping
- SSL stripping (HTTPS → HTTP downgrade)
- Certificate pinning bypass (TLS extension manipulation)
- TLS interception framework (dynamic cert generation)
- Packet forwarding between target and gateway

### Exploit Module (`core:exploit`)
- Brute force with service-specific credential lists
- CVE exploits: Log4Shell, EternalBlue, BlueKeep, Zerologon, PrintNightmare
- SSH key injection, SMB relay
- Web exploits: SQLi, CMDi, Path Traversal, XXE, SSRF, Deserialization, Template Injection
- Service-aware exploit selection

### Implant / C2 (`core:implant`)
- Encrypted beaconing with configurable interval + jitter
- Command framework: shell, file ops, screenshot, contacts, SMS, call logs, location, mic, camera, keylogger, clipboard
- Network recon: WiFi scan, Bluetooth scan, network scan, port scan
- Process enumeration, file system access
- APK install/uninstall, permission requests
- Self-destruct with secure wipe
- Kill date enforcement
- Boot persistence via `BootReceiver`

### Crypto (`core:crypto`)
- AES-256-GCM encryption/decryption
- X25519 key agreement, Ed25519 signatures
- HKDF key derivation, PBKDF2 password hashing
- Secure storage with Android Keystore-backed MasterKey
- Encrypted file I/O streaming

### Post-Exploitation (`core:postexploit`)
- Credential harvesting (browser, WiFi, keystore, SharedPrefs, databases)
- Network connection enumeration (`/proc/net/tcp*`, `/proc/net/udp*`)
- Process listing with CPU/memory
- Room database for loot storage with encryption
- Encrypted export/import with password

## Architecture

```
android-redteam/
├── app/                    # Main application module
├── core/
│   ├── network/           # Network scanner (Kotlin + JNI)
│   ├── exploit/           # Exploit framework
│   ├── implant/           # C2 implant
│   ├── postexploit/       # Post-exploitation & loot DB
│   └── crypto/            # Cryptography primitives
└── native/
    ├── scanner/           # C++ scanner (TCP/SYN/UDP, service detect, OS FP)
    └── mitm/              # C++ MITM (ARP/DNS/SSL/TLS)
```

## Build Requirements

- JDK 17+
- Android SDK (API 34)
- Android NDK r25+ (for C++ modules)
- CMake 3.22+
- Gradle 8.4+

## Build

```bash
# Debug build
./build.sh debug

# Release build (requires keystore env vars)
./build.sh release
```

### Release Signing

Set environment variables:
```bash
export KEYSTORE_PASSWORD="your_keystore_password"
export KEY_ALIAS="your_key_alias"
export KEY_PASSWORD="your_key_password"
```

Place keystore at `keystore/release.jks`.

## Output

- Debug: `app/build/outputs/apk/debug/app-debug.apk`
- Release: `app/build/outputs/apk/release/app-release-unsigned.apk` (sign manually or via env vars)

## Install

```bash
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

## Permissions Required

The app requests extensive permissions for red team operations:
- Network: `INTERNET`, `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE`, `CHANGE_WIFI_STATE`
- Location: `ACCESS_FINE_LOCATION`, `ACCESS_COARSE_LOCATION`
- Bluetooth: `BLUETOOTH`, `BLUETOOTH_SCAN`, `BLUETOOTH_CONNECT`
- Storage: `READ_EXTERNAL_STORAGE`, `WRITE_EXTERNAL_STORAGE`, `MANAGE_EXTERNAL_STORAGE`
- Device: `READ_PHONE_STATE`, `READ_CONTACTS`, `READ_SMS`, `READ_CALL_LOG`
- Media: `RECORD_AUDIO`, `CAMERA`
- System: `FOREGROUND_SERVICE`, `WAKE_LOCK`, `SYSTEM_ALERT_WINDOW`, `BIND_ACCESSIBILITY_SERVICE`
- Package: `REQUEST_INSTALL_PACKAGES`, `REQUEST_DELETE_PACKAGES`

## OPSEC Notes

- Kill date enforced in all native modules and implant
- Encrypted C2 communication (AES-256-GCM + TLS)
- Jittered callback intervals
- No logging in release builds
- ProGuard/R8 obfuscation enabled
- Secure storage uses Android Keystore
- Self-destruct wipes all local data

## FILL Values

- `keystore/release.jks` — Generate with `keytool -genkeypair -alias redteam -keyalg RSA -keysize 2048 -validity 10000 -keystore keystore/release.jks`
- C2 server implementation — Not included; implement `/beacon` and `/tasks/{implantId}` endpoints

## Legal

For authorized testing only. Unauthorized use is illegal. You are responsible for compliance with applicable laws.