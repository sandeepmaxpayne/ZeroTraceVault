# Privacy Policy — Zero-Trace Vault

**Package Name:** `com.zerotrace.vault`  
**Effective Date:** December 29, 2026  
**Contact:** See the developer contact email listed on the Google Play Store page for Zero-Trace Vault.

## 1. Zero-Knowledge Local-First Architecture

Zero-Trace Vault is designed so that **your files, filenames, thumbnails, passwords, recovery phrases, and encryption keys never leave your device** to any developer-operated server.

- We do **not** operate a relay server, file-storage cloud, user-account database, or advertising network.
- All AES-256-GCM encryption, decryption, Argon2id key derivation, EXIF stripping, MP4 fast-start optimization, and media playback run **100% locally on your Android device**.
- We cannot view, reset, or recover your master password, Vault Master Key (VMK), 12-word recovery phrase, or encrypted `.encv` files.

## 2. Data Stored Locally on Your Device

- **Encrypted Containers (`.encv`):** Stored inside app-private storage (`primary_vault_store` / `decoy_vault_store`) using opaque filenames, or exported to a folder you explicitly select via the Android Storage Access Framework (SAF).
- **Key Metadata:** Only password-wrapped, recovery-phrase-wrapped, and optional Android Keystore biometric-wrapped copies of your VMK are stored locally in `vault_header.json`. Plaintext passwords and unwrapped keys are held only in volatile RAM while unlocked and zeroed on lock or timeout.
- **Preferences & Subscription Cache:** App settings (theme, speed mode, auto-lock) are stored in Jetpack DataStore. Subscription status for the 7-day offline grace window is encrypted using an Android Keystore AES-256-GCM key.
- **Backups:** Android Auto Backup is disabled (`android:allowBackup="false"`) so unexported vault keys and encrypted files are not automatically uploaded to cloud backup services.

## 3. Permissions Used

- **`INTERNET` / `ACCESS_NETWORK_STATE`:** Used only for Google Play Billing verification and optional user-initiated direct HTTPS Range requests to storage services you choose to connect (such as Google Drive, WebDAV, or S3). Zero-Trace Vault never contacts developer analytics or tracking servers.
- **`USE_BIOMETRIC` / `USE_FINGERPRINT`:** Used strictly on-device via AndroidX Biometric (`Class 3 CryptoObject`) and StrongBox/TEE hardware keystore to unlock your wrapped VMK. Biometric templates never leave your device's secure hardware.
- **`POST_NOTIFICATIONS` / `FOREGROUND_SERVICE` / `FOREGROUND_SERVICE_DATA_SYNC`:** Used only when you explicitly start a background encryption job (`WorkManager`) to show live encryption progress and prevent OS interruption.
- **File Access (No Broad Storage Permissions):** Files and folders are selected strictly through the Android Storage Access Framework (`OpenMultipleDocuments`, `OpenDocument`, `OpenDocumentTree`, `CreateDocument`). Zero-Trace Vault does **not** request `READ_MEDIA_IMAGES`, `READ_MEDIA_VIDEO`, or `MANAGE_EXTERNAL_STORAGE`.

## 4. Google Play Billing & Third-Party SDKs

- **Google Play Billing Library (`9.2.1`):** If you purchase or restore a **Zero-Trace Pro** subscription (`vault_pro_subscription`), payment processing, UPI AutoPay/cards, tax handling, and subscription lifecycle management are handled directly by Google Play under [Google's Privacy Policy](https://policies.google.com/privacy).
- Play Billing and its bundled Google transport library (`com.google.android.datatransport`) may transmit purchase tokens and diagnostic/app-interaction telemetry over encrypted HTTPS to Google Play services solely for billing, fraud prevention, and service reliability.
- Zero-Trace Vault contains **no ads**, **no ad-tracking SDKs**, and **no third-party AI/LLM APIs**.

## 5. Data Retention & Deletion

- Zero-Trace Vault has **no cloud user accounts** to delete.
- You can permanently delete any encrypted container inside the **Vault** tab at any time.
- Uninstalling the app (or clearing App Storage in Android Settings) permanently removes all local vault keys, app-private `.encv` files, preferences, and cached billing state from your device.
- **Self-Contained Exports:** Files you export with an `ECKEYF01` footer remain under your sole control wherever you save them; delete those exported files yourself when no longer needed.
- **Subscriptions:** Cancel or manage recurring subscriptions anytime in **Google Play → Payments & subscriptions → Subscriptions**. Canceling stops future renewals; you retain full read/decrypt/export access to existing `.encv` files.

## 6. Children's Privacy

Zero-Trace Vault is a general-audience privacy and file-encryption utility and is not directed to children under 13.

## 7. Changes to This Policy

Updates to this Privacy Policy will be published at this URL with an updated effective date.
