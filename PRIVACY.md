# Privacy Policy — Tether Agent

**Effective Date:** December 16, 2026  
**Project:** Tether (`com.rustedkeyboard.tether`)  
**Repository:** https://github.com/RustedKeyboard/Tether  
**Contact:** https://github.com/RustedKeyboard/Tether/issues

## 1. Overview & Zero Third-Party Data Collection

**Tether Agent** is an open-source, self-hosted remote desktop, file transfer, and device management companion app.

- **No developer servers:** Tether Agent never connects to any cloud service operated by the developer. It communicates **exclusively** with the self-hosted `tether-server` instance that you explicitly enroll using an Ed25519-signed `.tethercfg` profile or QR code.
- **No analytics, ads, or tracking:** The app contains zero advertising SDKs, zero third-party analytics, and zero crash-telemetry uploaders.
- **End-to-end mutual TLS 1.3:** All traffic between Tether Agent and your self-hosted server is encrypted and mutually authenticated with pinned Ed25519 X.509 certificates.

## 2. Permissions Used & Why

Every sensitive permission in Tether Agent is strictly opt-in and used solely to deliver the user-requested remote management feature to your own self-hosted server:

| Permission | Purpose | Data Handling |
| :--- | :--- | :--- |
| **AccessibilityService (`BIND_ACCESSIBILITY_SERVICE`)** | Performs remote touch gestures, text entry, and system navigation (Back, Home, Recents) requested by an authenticated administrator on your paired Tether server. | Disabled by default. Requires explicit in-app disclosure consent and manual enablement in Android Settings. Tether does **not** record keystrokes, log passwords, harvest screen content, or send Accessibility data to any third party. |
| **Screen Capture (`MediaProjection` & Foreground Service)** | Streams live screen frames to your paired Tether server during an active remote desktop session. | Requires Android's system consent prompt before capture starts and displays a persistent foreground notification while active. |
| **All Files Access (`MANAGE_EXTERNAL_STORAGE`)** | Allows remote file browsing, download, and upload across device storage when requested by an authenticated administrator on your paired Tether server. | Disabled by default. Files are never scanned, indexed, or transmitted automatically or to any third party. |
| **Camera (`CAMERA`)** | Scans the enrollment QR code (`tethercfg1:`) displayed by your Tether server. | Processed strictly on-device; camera images are never stored or transmitted. |
| **Notifications (`POST_NOTIFICATIONS`)** | Displays the persistent connection and screen-sharing status notification required by Android foreground services. | Local on-device notification only. |
| **Run at Startup (`RECEIVE_BOOT_COMPLETED`)** | Optionally reconnects an enrolled device to its paired Tether server after reboot when toggled on by the user. | Disabled unless enabled by the user in-app. |
| **Device Telemetry (Memory, Storage, Local IP, Model)** | Displays basic device health inside your self-hosted Tether dashboard. | Sent exclusively to your paired Tether server while connected. |

## 3. Data Storage & Deletion

- Your enrolled server profile and device client keypair are stored locally inside the app's private storage directory.
- Tapping **Unpair Device** inside the app immediately disconnects the agent and permanently wipes the stored credentials from the device. Uninstalling the app removes all local app data.

## 4. Children's Privacy

Tether Agent is an administrative and remote-support utility intended for device owners and IT administrators and is not directed toward children under 13.

## 5. Changes to This Policy

Updates to this Privacy Policy will be posted in this repository (`PRIVACY.md`) with an updated effective date.
