# Google Play Store Release Guide — Tether Agent

This guide walks through signing **Tether Agent** (`com.rustedkeyboard.tether`), building the release `.aab` in GitHub Actions, and submitting to Google Play Console.

---

## 1. Generate Your Upload Keystore (One-Time)

Install any JDK 17+ (for `keytool`) and run once locally:

```powershell
keytool -genkeypair -v `
  -keystore tether-upload.jks `
  -keyalg RSA -keysize 2048 -validity 10000 `
  -alias tether-upload
```

> **IMPORTANT:** Back up `tether-upload.jks` and its passwords in a password manager. Never commit it to Git (`*.jks` is already in `.gitignore`).

### Add the 4 Signing Secrets to GitHub Actions

Base64-encode `tether-upload.jks` and upload all 4 secrets to `RustedKeyboard/Tether` using `gh`:

```powershell
$b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes("tether-upload.jks"))
$b64 | gh secret set ANDROID_KEYSTORE_B64 -R RustedKeyboard/Tether
gh secret set ANDROID_KEY_ALIAS -R RustedKeyboard/Tether --body "tether-upload"
gh secret set ANDROID_KEYSTORE_PASSWORD -R RustedKeyboard/Tether
gh secret set ANDROID_KEY_PASSWORD -R RustedKeyboard/Tether
```

Once those 4 secrets are set, every push or version tag (`v*`) automatically builds:
- **`tether-android-agent.aab`** (signed release Android App Bundle for Google Play, downloadable from the workflow's `android-play-store-aab` artifact)
- **`tether-android-agent.apk`** (signed release APK attached to GitHub Releases)

---

## 2. Play Console Store Listing Assets

| Asset | Ready-to-Upload File / Value |
| :--- | :--- |
| **Application ID** | `com.rustedkeyboard.tether` |
| **App Icon (512×512 PNG)** | `assets/tether-icon.png` |
| **Feature Graphic (1024×500 PNG)** | `assets/play-store-feature-graphic.png` |
| **Privacy Policy URL** | `https://github.com/RustedKeyboard/Tether/blob/main/PRIVACY.md` |
| **Category** | Tools |
| **Short Description (≤80 chars)** | `Zero-trust remote desktop, file transfer & fleet agent for self-hosted Tether.` |

---

## 3. Required Play Console Declarations

### A. AccessibilityService API Declaration
- **Prominent Disclosure:** Already implemented in `MainActivity.kt` before navigating to `Settings.ACTION_ACCESSIBILITY_SETTINGS`.
- **Core Functionality Justification:**
  > Tether Agent is a self-hosted remote desktop and remote technical support agent. When a device owner explicitly pairs their device with their own self-hosted Tether server (via an Ed25519-signed QR code or `.tethercfg` profile) and opts in via the in-app Accessibility Disclosure dialog, the AccessibilityService API is used exclusively to dispatch remote touch gestures, text entry, and system navigation (Back, Home, Recents) requested by the authenticated administrator during a remote session. No Accessibility data is logged, sold, or sent to any third party.
- **Required Video (YouTube unlisted link):** Record a ~30-second phone screen video showing:
  1. Opening Tether Agent and tapping **Enable Remote Touch & Keys (Accessibility)**.
  2. Reading the **Accessibility Service Disclosure** dialog and tapping **Continue to Settings**.
  3. Enabling **Tether Remote Control** in Android Accessibility Settings.
  4. Performing a remote tap/swipe from the Tether web dashboard.

### B. All Files Access (`MANAGE_EXTERNAL_STORAGE`) Declaration
- **Prominent Disclosure:** Implemented in `MainActivity.kt` before opening `ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION`.
- **Core Functionality Justification:**
  > Remote file management (browsing, uploading, and downloading files across device storage for remote IT support and device administration) is a core feature of Tether Agent. Android's scoped storage / Storage Access Framework does not permit an unattended or remotely initiated file browser session to navigate arbitrary directories across internal storage. Access is disabled by default, requires explicit user consent after the in-app disclosure, and communicates exclusively with the user's own paired self-hosted Tether server over mTLS 1.3.
- **Required Video:** Show tapping **Enable File Transfer (All Files Access)** → Disclosure dialog → granting access in Settings → browsing/downloading a file from the Tether web dashboard.

### C. Foreground Service Permissions Declaration
- **`mediaProjection`:** User taps **Enable Screen Sharing**, approves Android's system capture dialog, and sees the persistent `"Tether Agent — Screen sharing active"` notification while remote desktop frames stream to their self-hosted server.
- **`dataSync`:** Maintains the persistent outbound mTLS 1.3 control session to the user's enrolled Tether server with an ongoing status notification.

### D. Data Safety Form
- **Does your app collect or share any of the required user data types?**
  - **Shared with third parties:** **No** (zero developer servers, zero third-party SDKs).
  - **Collected (transmitted off-device to user's own server):** Device info (model, OS version, local IP, memory/disk usage) and optional user-initiated screen frames/files solely to the user's enrolled self-hosted server.
  - **Encrypted in transit:** **Yes** (mutual TLS 1.3 with pinned Ed25519 certificates).
  - **Data deletion:** **Yes** — tapping **Unpair Device** wipes all stored credentials and disconnects immediately.

### E. App Access (Reviewer Test Instructions)
In Play Console → **App content → App access**, choose **All or some functionality is restricted** and provide:
- Either a temporary demo `.tethercfg` / `tethercfg1:` pairing string pointing to a sandbox Tether server you run during review, **and/or** clear instructions showing that all pairing, QR/file import, and Prominent Disclosure flows work offline on launch and connect to any self-hosted `tether-server` (available at `https://github.com/RustedKeyboard/Tether/releases`).

---

## 4. Uploading Updates

Before each new Play Store release, bump `versionCode` (must strictly increase on every upload) and `versionName` in `tether-android/app/build.gradle.kts`, push a new `v*` tag, download `tether-android-agent.aab` from the `android-play-store-aab` workflow artifact, and upload it in Play Console.
