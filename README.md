# PRITAM DEX DUMPER

Android APK + Termux companion project for authorized static APK/ZIP analysis.

## Features
- Android file picker for APK/ZIP input
- Finds standard DEX headers in archive entries, including entries with non-.dex names
- Extracts validated DEX payloads
- Detects standard multidex files
- Nested ZIP scan (bounded depth)
- SHA-256 hashes and text report
- Android PackageManager package/permission metadata where available
- Python companion CLI
- JADX workflow documented below

## Important limitations
- This is static analysis, not a universal unpacker.
- It does not decrypt protected/encrypted payloads, bypass DRM, defeat app protections, or dump runtime memory.
- DEX files may be obfuscated; JADX output is reconstructed/decompiled source, not the original source project.
- Compact DEX (CDex), ODEX/VDEX, native libraries, and runtime-loaded code need separate format-specific tooling.
- Only analyze apps you own or are authorized to inspect.

## Build on Termux

Install a JDK and Gradle:
```bash
pkg update -y
pkg install openjdk-21 gradle git python aapt -y
termux-setup-storage
```

Install Android command-line tools/SDK for your device from the official Android developer distribution, then set:
```bash
export ANDROID_HOME="$HOME/android-sdk"
export ANDROID_SDK_ROOT="$ANDROID_HOME"
export PATH="$PATH:$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools"
```

Install SDK platform and build tools (if sdkmanager is available):
```bash
yes | sdkmanager --licenses
sdkmanager "platform-tools" "platforms;android-35" "build-tools;35.0.0"
```

Build:
```bash
cd PRITAM_DEX_DUMPER
gradle --no-daemon assembleDebug
```

APK output:
```text
app/build/outputs/apk/debug/app-debug.apk
```

Install (USB debugging/ADB or move APK to device):
```bash
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

Termux does not always provide a compatible Android SDK/Gradle environment on every device. If Gradle fails due to SDK/AGP/JDK compatibility, build the same project with Android Studio on a desktop using JDK 17 and Android SDK 35.

## Run Python companion
```bash
python scanner/hidden_dex_scanner.py /path/to/authorized.apk -o DEX_OUTPUT
```

## JADX
Install JADX using a supported package/source for your environment, or use the official JADX release on a computer.
Then decompile each extracted DEX:
```bash
jadx -d DECOMPILED dex_files/classes_1.dex
```
For an APK directly:
```bash
jadx -d DECOMPILED /path/to/authorized.apk
```

## Android app output location
The app stores scan results under its app-specific external files directory:
`Android/data/com.pritam.dex/files/PritamDexOutput/`
Use the Android file picker/share flow to access results.
