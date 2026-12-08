# Android client

The Android app opens the Broker management portal (`/ui`) in an Android
System WebView and uses the Broker's browser sign-in. Build the debug APK with
JDK 17+ (JDK 21 tested) and Android SDK Platform and Build Tools 36 installed.

```bash
cd apps/android
./gradlew :app:assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

On Android 10 or newer, open **Agent Access Broker** and enter the Broker's
origin, such as `https://broker.example.com`. The connection form works
offline. For a loopback development server, enter its HTTP origin (for example
`http://localhost:8787`). To change the Broker origin or SOCKS5 proxy later,
long-press the **Agent Access Broker** launcher icon and choose **Edit
connection**.

## SOCKS5 proxy

To route traffic through a SOCKS5 proxy, enter `host:port` in **SOCKS5 proxy**
and tap **Connect** (default port `1080`). The proxy must accept connections
without a username and password. WebView routes portal requests through the
proxy and asks the proxy to resolve destination hostnames. Leave the field
blank to use Android's network settings.

## Sign-in and OAuth notes

Local accounts and Microsoft Entra ID sign-in work inside the WebView. Back
navigation dismisses open portal overlays first and skips transient
`/v1/auth/*`, `/v1/oauth/*`, `/oauth/*`, and `/ui/authorize/*` entries.
The WebView discards pop-up windows (`window.open`) so they cannot overwrite
the active portal page, while external `target="_blank"` links open in the same
view under the **External site** indicator. Connect OAuth provider credentials
(such as Jira, GitLab, Confluence, or Gmail) in a standard browser.

## Verification

Run lint, JVM unit tests, and debug + instrumentation compilation:

```bash
cd apps/android
./gradlew :app:lintDebug :app:testDebugUnitTest :app:assembleDebugAndroidTest :app:assembleDebug
```

With a test device or emulator connected, run
`./gradlew :app:connectedDebugAndroidTest` to exercise WebView and SOCKS5
routing.
