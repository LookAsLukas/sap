#!/usr/bin/env bash
set -euo pipefail

# Build the SAP client, launch an emulator, and install the APK on it.
# Usage:
#   ./emulator.sh                       # build, launch default AVD (poco_sim), install
#   ./emulator.sh my_avd -no-snapshot-load
# Environment:
#   SAP_AVD          default AVD name when no argument is given
#   ANDROID_SDK_ROOT / ANDROID_HOME    SDK location override

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -n "${ANDROID_SDK_ROOT:-}" ]]; then
    SDK="$ANDROID_SDK_ROOT"
elif [[ -n "${ANDROID_HOME:-}" ]]; then
    SDK="$ANDROID_HOME"
elif [[ -f "$APP_DIR/local.properties" ]]; then
    SDK="$(sed -n 's/^sdk.dir=//p' "$APP_DIR/local.properties" | head -n 1)"
else
    SDK="/opt/android-sdk"
fi

EMULATOR="$SDK/emulator/emulator"
ADB="$SDK/platform-tools/adb"
APK="$APP_DIR/build/outputs/apk/debug/sap-client-debug.apk"

if [[ ! -x "$EMULATOR" ]]; then
    echo "error: emulator binary not found at $EMULATOR" >&2
    echo "Set ANDROID_SDK_ROOT or install the emulator package via sdkmanager." >&2
    exit 1
fi
if [[ ! -x "$ADB" ]]; then
    echo "error: adb not found at $ADB" >&2
    exit 1
fi

AVD="${1:-${SAP_AVD:-poco_sim}}"
if [[ $# -gt 0 ]]; then
    shift
fi

if ! "$EMULATOR" -list-avds | grep -Fxq "$AVD"; then
    echo "error: AVD '$AVD' does not exist." >&2
    echo "Available AVDs:" >&2
    "$EMULATOR" -list-avds >&2
    exit 1
fi

# --- 1. Build with the JDK pinned for this project -------------------------
export JAVA_HOME=/usr/lib/jvm/java-21-openjdk
export PATH="$JAVA_HOME/bin:$PATH"
echo "Building APK with $(java -version 2>&1 | head -n 1)..."
"$APP_DIR/gradlew" -p "$APP_DIR" assembleDebug

if [[ ! -f "$APK" ]]; then
    echo "error: build finished but $APK is missing" >&2
    exit 1
fi

# --- 2. Launch the emulator (or reuse an already running one) --------------
DEVICE="$("$ADB" devices | awk '$1 ~ /^emulator-/ { print $1; exit }')"
EMU_PID=""
if [[ -n "$DEVICE" ]]; then
    echo "Reusing running emulator $DEVICE"
else
    echo "Launching AVD '$AVD' from $SDK"
    echo "The app reaches a server on this machine at 10.0.2.2:<port>"
    "$EMULATOR" -avd "$AVD" "$@" &
    EMU_PID=$!

    "$ADB" wait-for-device
    DEVICE="$("$ADB" devices | awk '$1 ~ /^emulator-/ { print $1; exit }')"
fi

if [[ -z "$DEVICE" ]]; then
    echo "error: no emulator device detected" >&2
    [[ -n "$EMU_PID" ]] && kill "$EMU_PID" 2>/dev/null || true
    exit 1
fi

# --- 3. Wait for boot, then install ----------------------------------------
echo -n "Waiting for $DEVICE to finish booting"
BOOTED=""
for _ in $(seq 1 120); do
    BOOTED="$("$ADB" -s "$DEVICE" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')"
    [[ "$BOOTED" == "1" ]] && break
    echo -n "."
    sleep 2
done
echo

if [[ "$BOOTED" != "1" ]]; then
    echo "error: emulator did not finish booting in time" >&2
    [[ -n "$EMU_PID" ]] && kill "$EMU_PID" 2>/dev/null || true
    exit 1
fi

echo "Installing $APK on $DEVICE"
"$ADB" -s "$DEVICE" install -r "$APK"
echo "Done. Start the app with:"
echo "  $ADB -s $DEVICE shell am start -n com.example.sap/.MainActivity"

if [[ -n "$EMU_PID" ]]; then
    wait "$EMU_PID" || true
fi
