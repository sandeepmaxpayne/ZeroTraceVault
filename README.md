# Zero-Trace Vault

**Native Android Zero-Knowledge File & Folder Encryption App (Kotlin + Jetpack Compose + GPU-Accelerated AES-256-GCM)**

Built from **Zero-Knowledge Encrypted Vault Project Blueprint v4**, Zero-Trace Vault encrypts **any file format** locally on Android before local vault storage or cloud upload (Google Drive, WebDAV, or S3-compatible storage). It uses a **compact Light Daylight UI** (with a toggleable **Dark OLED** theme), supports **multi-file encryption one-by-one or combined into a single seekable encrypted folder**, and leverages **Android system GPU compute (Vulkan 1.1 → OpenGL ES 3.1)** as the primary processor for AES-256-GCM with **automatic transparent CPU fallback**.

---

## Encryption & Cryptography Used

Zero-Trace Vault uses **modern, authenticated, zero-knowledge cryptography** across every layer — no custom ciphers, no unauthenticated CBC/ECB modes, and no plaintext keys stored on disk:

| Layer | Algorithm & Standard | Parameters / Key Size | Purpose |
|---|---|---|---|
| **File & Chunk Encryption** | **AES-256-GCM** (NIST SP 800-38D AEAD) | 256-bit key, 96-bit unique IV/chunk, 128-bit GHASH authentication tag | Encrypts & authenticates every `256 KB` chunk independently (`262,144 B` plaintext + `16 B` tag = `262,160 B`). Detects tampering, corruption, bit-rot, and wrong keys before exposing plaintext. |
| **Header Metadata Encryption** | **AES-256-GCM** | Domain-separated 96-bit IV (nonce bytes `12..23`), AAD = bytes `0..75` | Encrypts original filename, MIME type, duration, folder mode, and ≤ 10 KB WebP thumbnail inside the fixed `16,384 B` header slot with CSPRNG padding. |
| **Chunk Tamper & Order Binding** | **GCM AAD (Additional Authenticated Data)** | `MAGIC (8 B) \|\| chunkIndex (8 B) \|\| plainLength (4 B)` | Prevents chunk reordering, swapping across files, or truncation attacks. |
| **Per-File Key Derivation** | **HMAC-SHA256 Domain-Separated KDF** | 256-bit VMK + 32-byte per-file random salt + `"ENC_FILE_KEY_V2"` label | Ensures every `.encv` file uses a unique 256-bit AES key derived from the Vault Master Key (VMK). |
| **Password & Recovery KDF** | **Argon2id** (RFC 9106, v`0x13`) | `64 MiB` RAM (`65,536 KiB`), `3` iterations (`t=3`), `1` lane (`p=1`), 32-byte salt, 256-bit output | Memory-hard derivation resisting GPU/ASIC brute-force and side-channel attacks. *(Host-JVM unit test fallback: `PBKDF2WithHmacSHA256`, 310,000 iterations.)* |
| **Hardware Biometric Key Wrap** | **Android Keystore AES-256-GCM** | StrongBox / TEE backed, `AUTH_BIOMETRIC_STRONG` (Class 3), `setInvalidatedByBiometricEnrollment(true)` | Wraps Copy B of the 256-bit VMK inside secure enclave hardware; automatically invalidated if a new fingerprint/face is enrolled. |
| **Container Acceleration Path** | **GPU Primary → CPU Fallback** | **Vulkan 1.1+ Compute** (`aes256_ctr.comp`) → **OpenGL ES 3.1 Compute** → **JCA `AES/GCM/NoPadding`** (ARMv8 AES/PMULL) | Runs identical NIST SP 800-38D AES-256-CTR + 128-bit GHASH on GPU to speed up large files. Any GPU output decrypts identically on CPU, and vice versa. |
| **Recovery Phrase Checksum** | **SHA-256** | 88-bit entropy (11 words) + 8-bit SHA-256 checksum (12th word) | Detects typos when recovering the wrapped VMK on a new device. |
| **Memory Hygiene** | **Zero-on-Dispose / Lock** | `Arrays.fill(0)` (Kotlin) & `volatile` wipe loop (C++) | Overwrites keys, round keys, nonces, and decrypted chunks in RAM on lock, background timeout, or panic gesture. |

> **Nonce Uniqueness Guarantee:** Each `.encv` file gets a CSPRNG 24-byte `baseNonce`:
> - Bytes `0..11` form the chunk base IV, XORed with the big-endian 64-bit `chunkIndex` at bytes `4..11` — every chunk in every file gets a unique 96-bit IV.
> - Bytes `12..23` are reserved exclusively for encrypting the 16 KB metadata header slot (never reused for payload chunks).

---

## Key Features

- **Any-Format Multi-File Selection**
  - Uses Android Storage Access Framework (`OpenMultipleDocuments("*/*")` and `OpenDocumentTree()`) — zero broad storage permissions (`READ_MEDIA_*` / `MANAGE_EXTERNAL_STORAGE` not required).
  - Supports videos, photos, PDFs, Office documents, ZIP/7z archives, APKs, audio, and arbitrary binaries.
- **Two Encryption Modes**
  1. **Encrypt One by One** — writes an independent `.encv` (`ENCV0002`) container for every selected file.
  2. **Combine into Folder & Encrypt** — packs multiple files (or an imported directory tree) into one deterministic, seekable `VBUN0001` manifest stream inside a single `.encv` container with zero plaintext temp archive on disk. You can later extract **any single file** by decrypting only its overlapping 256 KB chunks, or extract the entire folder.
- **GPU-Primary AES-256-GCM Acceleration + Guaranteed CPU Fallback**
  - **Tier 1 (Primary):** Dynamic-loaded **Vulkan 1.1+ Compute Shader** (`shaders/aes256_ctr.comp`, precompiled to SPIR-V in `aes256_ctr_spv.h`). Automatically skips CPU/software renderers (`SwiftShader` / `llvmpipe`).
  - **Tier 2 (Secondary GPU):** Headless EGL + **OpenGL ES 3.1 Compute Shader** (`gles_engine.cpp`).
  - **Tier 3 (Guaranteed CPU Fallback):** Multi-core JCA `AES/GCM/NoPadding` (ARMv8 AES/PMULL via Android BoringSSL/Conscrypt).
  - **NIST Parity Self-Test:** Every GPU backend must pass **NIST SP 800-38D Test Case 15** on startup before it is allowed to encrypt or decrypt user data. Any runtime error or GPU absence seamlessly falls back to CPU so operations never fail.
  - Built-in **Test / Benchmark** button reports live GPU vs. CPU MB/s and verifies byte-for-byte parity.
- **Compact Light Design (+ Blueprint Dark OLED Mode)**
  - Clean hairline-bordered Light Daylight palette (`#F8FAFC` canvas, `#FFFFFF` cards, `#E2E8F0` borders, `#059669` security emerald, `#0284C7` accent blue) with tabular monospace telemetry (`tnum`).
  - One-tap toggle to Blueprint Dark OLED mode (`#090B0E` obsidian canvas, `#12161F` cards, `#10B981` emerald, `#38BDF8` cyan).
- **Zero-Knowledge Key Hierarchy & Hardware Biometrics**
  - Random 256-bit **Vault Master Key (VMK)** held strictly in RAM (`VaultSessionManager`) and zeroed on background timeout / panic lock.
  - **Copy A:** Wrapped with **RFC 9106 Argon2id** (`64 MiB`, `t=3`, `p=1`) derived from the user's master password.
  - **Copy B:** Wrapped with a **StrongBox / Hardware TEE** AES-256-GCM key using **AndroidX Biometric Compose 1.4.0** (`Class3(CryptoObject)`, `setInvalidatedByBiometricEnrollment(true)`).
  - **Copy C:** Wrapped with a checksummed **12-word recovery phrase**.
- **Stealth, Privacy & Zero-Trace Media Playback**
  - **Media3 ExoPlayer** streams encrypted videos/audio directly from 256 KB `.encv` chunks through a **6 MiB RAM-only ring buffer** (`EncryptedChunkDataSource`, zero disk cache).
  - Gesture HUD: left vertical swipe = brightness, right vertical swipe = volume, double-tap left/right = ±10s seek, double-tap center = play/pause, speed selector (`0.5×–2.0×`), A-B loop, live RAM buffer telemetry.
  - **MP4 Fast-Start Optimization** relocates trailing `moov` atoms before `mdat` during encryption (with `stco`/`co64` patching).
  - **Lossless JPEG EXIF/GPS Stripper** removes `APP1..APP15` and `COM` segments on import.
  - **Embedded Encrypted WebP Thumbnails** (≤ 10 KB) inside the 16 KB `.encv` header, cached in a RAM-only `LruCache` with one-tap **Privacy Blur**.
  - **Decoy / Duress Vault PIN** opening a separate harmless vault directory.
  - **Disguised Calculator Mode** (`activity-alias` launcher icon + working Light calculator; entering secret formula `1337=` reveals the vault login).
  - **Panic Sensor Monitor** (face-down / sharp shake immediately wipes VMK from RAM), `FLAG_SECURE`, and `allowBackup="false"`.

---

## Latest Framework & Dependency Stack (December 2026)

| Component | Version | Purpose |
|---|---|---|
| Android Gradle Plugin | `9.5.3` | Built-in Kotlin enabled, `compileSdk` `37.2`, `targetSdk` `36` |
| Gradle Wrapper | `9.6.0` | Matches AGP 9.5.3 minimum/default |
| Kotlin (AGP built-in) | `2.2.10` | Compose Compiler plugin `2.2.10` |
| Jetpack Compose BOM | `2026.12.00` | Material 3 dual-mode Light/Dark UI |
| AndroidX Biometric Compose | `1.4.0` | `rememberAuthenticationLauncher` + `Class3(CryptoObject)` on `ComponentActivity` |
| AndroidX Media3 ExoPlayer | `1.11.2` | Custom RAM-only `BaseDataSource` streaming |
| AndroidX WorkManager | `2.12.0` | Foreground-safe `dataSync` background encryption |
| AndroidX DataStore Preferences | `1.3.0` | Theme, GPU preference, auto-lock, stealth settings |
| Android NDK / CMake | `28.2.13676358` / `3.31.6` | `libvault_gpu_crypto.so` (`arm64-v8a` & `x86_64`, **16 KB ELF aligned**) |

---

## `.encv` (`ENCV0002`) Container Specification

| Offset | Size | Field |
|---|---|---|
| `0..7` | `8 B` | ASCII Magic (`"ENCV0002"`) |
| `8..39` | `32 B` | Random per-file salt (HKDF-HMAC-SHA256 file key derivation) |
| `40..63` | `24 B` | Base nonce (`0..11` chunk IV base XORed with chunk index; `12..23` domain-separated header IV) |
| `64..67` | `4 B` | Plaintext chunk size (`UInt32 BE`, default `262,144` = 256 KB) |
| `68..75` | `8 B` | Original plaintext stream size (`UInt64 BE`) |
| `76..16,459` | `16,384 B` | AEAD-encrypted JSON metadata (filename, MIME, duration, mode, ≤ 10 KB WebP thumbnail) + CSPRNG padding |
| `16,460+` | variable | Independently authenticated `256 KB + 16 B` AES-256-GCM chunks |

```text
chunkIndex      = plainOffset / 262144
intraOffset     = plainOffset % 262144
encryptedOffset = 16460 + (chunkIndex * 262160)
```

> **Self-Contained Export Footer (`ECKEYF01`):** Exported `.encv` files (via **Save to Folder** or the **Export** icon in the **Vault** tab, outside Decoy mode) append `[portableKeyJson UTF-8][4 B UInt32 BE jsonLen][8 B "ECKEYF01"]` strictly after the final chunk (~500 bytes overhead). It embeds **only** the encrypted/wrapped VMK slots (`pwWrappedVmk`, `recWrappedVmk`) plus their salts, IVs, and KDF tag — never plaintext passwords, biometric keys, or decoy vault data — so exported `.encv` files remain decryptable after uninstalling and reinstalling the app using their original password or 12-word recovery phrase.

---

## Project Structure

```text
ZeroTraceVault/
├── app/src/main/
│   ├── cpp/
│   │   ├── CMakeLists.txt           # 16 KB ELF page-size alignment linker flags
│   │   ├── aes256_cpu.h             # FIPS 197 AES-256 & NIST SP 800-38D GHASH
│   │   ├── argon2id.{h,cpp}         # RFC 9106 Argon2id + BLAKE2b KDF
│   │   ├── vulkan_engine.{h,cpp}    # Dynamic-loaded Vulkan 1.1 compute engine
│   │   ├── gles_engine.{h,cpp}      # Headless EGL + OpenGL ES 3.1 compute fallback
│   │   ├── aes256_ctr_spv.h         # Precompiled SPIR-V bytecode (from NDK glslc)
│   │   ├── jni_bridge.cpp           # JNI bridge + NIST Test Case 15 self-test
│   │   └── shaders/
│   │       ├── aes256_ctr.comp      # Vulkan GLSL 450 compute shader
│   │       └── aes256_ctr_gles.comp # OpenGL ES 3.1 compute shader
│   └── java/com/zerotrace/vault/
│       ├── core/crypto/             # AesGcmGpuEngine, NativeGpuBridge, Argon2idKdf, ChunkCipher, VaultKeyManager, ExifStripper, Bip39Recovery
│       ├── core/keystore/           # BiometricKeystoreHelper (StrongBox/TEE Class 3)
│       ├── core/security/           # VaultSessionManager, RamZeroizer, FlagSecureEffect, PanicSensorMonitor
│       ├── data/container/          # EncvFormat, EncvHeaderParser, EncvBundleCodec, EncvChunkEncryptor, EncvExtractor, Mp4FastStartOptimizer, HeaderThumbnailGenerator
│       ├── data/drive/              # StorageProvider, LocalVaultStorageProvider, DriveRangeClient, WebDavS3RangeProvider
│       ├── data/player/             # EncryptedChunkDataSource, MemoryRingBuffer
│       ├── data/prefs/              # VaultPreferences (DataStore)
│       ├── data/worker/             # EncryptionWorker (WorkManager)
│       └── ui/
│           ├── theme/               # Blueprint v4 Light & Dark Material 3 tokens
│           ├── components/          # VaultCard, StatusPill, ComputeEnginePill, LauncherAliasHelper
│           ├── unlock/              # VaultUnlockScreen, CalculatorDisguiseScreen
│           ├── encrypt/             # CompactEncryptScreen (multi-file & folder modes)
│           ├── gallery/             # EncryptedCloudGalleryScreen, RamThumbnailLoader
│           ├── player/              # ZeroTracePlayerScreen, GestureOverlayHud
│           └── settings/            # VaultSettingsDialog
└── app/src/test/java/com/zerotrace/vault/
    └── EncvContainerTest.kt         # Unit tests for chunk math, NIST vectors, bundle offsets, EXIF, recovery phrase
```

---

## Setup & Build Instructions

### Prerequisites
- **Android Studio** (supporting AGP `9.5.3` / Gradle `9.6.0` / JDK `17` or `21`)
- **Android SDK Platform 36** (`android-36`) & **Build-Tools `36.0.0`**
- **Android NDK `28.2.13676358`** & **CMake `3.31.6`**

### 1. Clone the repository
```bash
git clone https://github.com/sandeepmaxpayne/ZeroTraceVault.git
cd ZeroTraceVault
```

### 2. Configure SDK path
Open the folder in Android Studio (it creates `local.properties` automatically), or create it manually:
```properties
# local.properties
sdk.dir=/path/to/your/Android/Sdk
```

### 3. Build & Run
- **In Android Studio:** Wait for Gradle Sync (AGP `9.5.3` uses built-in Kotlin `2.2.10`), select a physical Android device or emulator (`API 26+`), and click **Run**.
  - On physical devices with Vulkan 1.1+ or OpenGL ES 3.1 compute GPUs, the top telemetry pill displays `GPU • VK` or `GPU • GL`.
  - On emulators (software renderers) or devices without compute GPU support, the app automatically falls back to `CPU • AES` (multi-core BoringSSL AES-256-GCM).
- **Via command line (after Gradle Sync creates the wrapper or with Gradle 9.6.0 installed):**
```bash
./gradlew :app:testDebugUnitTest
./gradlew :app:assembleDebug
./gradlew :app:assembleRelease
```

### 4. Automated Signed APK Build with Codemagic (`codemagic.yaml`)
A ready-to-run [`codemagic.yaml`](codemagic.yaml) workflow (`android-release`) triggers on every push to `main`:
1. In **Codemagic**, click **Add application** → select `sandeepmaxpayne/ZeroTraceVault` (using `codemagic.yaml`).
2. Ensure your existing **`android_signing`** environment variable group is attached (supports `CM_KEYSTORE_BASE64` + `CM_KEYSTORE_PASSWORD` + `CM_KEY_ALIAS` + `CM_KEY_PASSWORD`, or `CM_KEYSTORE_PATH` from Codemagic **Code signing identities**).
3. The workflow installs `platforms;android-37.2`, `build-tools;36.0.0` / `37.0.0`, `ndk;28.2.13676358`, and `cmake;3.31.6`, runs `:app:testDebugUnitTest`, builds `:app:assembleRelease`, verifies APK signatures (`apksigner`) and **16 KB page alignment** (`zipalign -c -P 16 4` + `llvm-readelf`), and publishes the signed `.apk` and R8 `mapping.txt` artifacts.

> If no release keystore variable is configured yet, the workflow falls back to debug-signing the release APK so you still get an installable verification build.

### 5. Recompiling the Vulkan Compute Shader (Optional)
If you edit `app/src/main/cpp/shaders/aes256_ctr.comp`:
```bash
GLSLC=$ANDROID_HOME/ndk/28.2.13676358/shader-tools/linux-x86_64/glslc
$GLSLC -O -fshader-stage=compute --target-env=vulkan1.1 \
  app/src/main/cpp/shaders/aes256_ctr.comp -o /tmp/aes256_ctr.spv
```
Then regenerate `app/src/main/cpp/aes256_ctr_spv.h` as a `uint32_t` little-endian array.

---

## Using the App

1. **Create Your Vault** — Set a master password (min 6 chars). Save your **12-word recovery phrase** offline. Optionally bind **Class 3 Biometric Unlock** (Fingerprint / strong biometric).
2. **Encrypt Files** (default compact Light **Encrypt** tab)
   - Tap **Select Files (\*/\*)** to pick any number of files of **any format**, or **Add Folder** to import a directory tree.
   - Choose **One by One** (separate `.encv` per file) or **Combine Folder** (single seekable `.encv` container with editable folder name).
   - Optionally toggle **Strip EXIF**, **MP4 Fast-Start**, and **Thumbnails**.
   - Save to **Local Vault** (app-private opaque filenames) or **Export Folder** (SAF directory you choose).
   - Tap **Test** on the GPU strip to run a live 2 MiB GPU vs. CPU benchmark and byte-for-byte parity check.
3. **Browse, Stream & Decrypt** (**Vault** tab)
   - Tap encrypted videos/audio to play inside **ZeroTracePlayerScreen** directly from RAM (0 B written to disk).
   - Tap an encrypted folder bundle to inspect its contents and extract any single file (decrypts only its chunks) or tap **Extract All**.
   - Tap the download icon on any item to decrypt and save it back out via SAF.
   - Tap the upload/export icon on any item to export a **self-contained `.encv`** (with `ECKEYF01` key footer). After uninstalling/reinstalling the app, tap the folder-open icon to import that `.encv` and enter its original password or 12-word recovery phrase to decrypt it.
4. **Settings & Stealth** (gear icon)
   - Switch between **Light Daylight** and **Dark OLED** themes.
   - Change compute backend preference (`Auto GPU Primary → CPU`, `Prefer Vulkan GPU`, `Prefer OpenGL ES 3.1`, or `CPU Only`).
   - Configure **Auto-Lock Timeout**, **Face-Down & Shake Panic Lock**, **Decoy / Duress PIN**, and **Calculator Disguise Mode** (default secret formula: `1337=`).

---

## Free vs. Pro Subscriptions (Google Play Billing 9.2.1)

Zero-Trace Vault follows a **Trust-First Freemium** model — core **AES-256-GCM encryption, decryption, recovery phrase, and self-contained `.encv` export/unlock are always free** (users never lose access to existing files when a plan expires).

| Feature | Free Tier (`₹0`) | Pro (`monthly-plan` / `yearly-plan`) |
|---|---|---|
| **Encryption** | Full AES-256-GCM (GPU primary → ARM AES-NI CPU) | Same unthrottled AES-256-GCM |
| **Performance Mode** | **Battery Saver** (`64 KB`, 1 file) & **Hardware Fast** (`256 KB`, 1 file) | **Turbo Batch & Background** (`2 MB` I/O buffer, `3×` parallel files, `WorkManager` background service) |
| **File Size Limit** | Up to `500 MB` per file | Unlimited (multi-GB 4K videos) |
| **Video / Audio Playback** | Full decrypt & save locally | Instant on-the-fly chunked RAM streaming + playback speed (`0.5×–2.0×`) |
| **Thumbnails & Unlock** | Master password + 12-word recovery | Encrypted RAM thumbnails + Class 3 **Biometric Unlock** |
| **Stealth & Security** | Panic sensors & default `1m` auto-lock | **Decoy / Duress PIN**, **Calculator Disguise** icon, custom auto-lock |

### Play Console Setup
- **Library:** `com.android.billingclient:billing-ktx:9.2.1` (exceeds Play's Billing 8.0+ gate) with `enableAutoServiceReconnection()`, live localized pricing/trial checks, and `!purchase.isSuspended` renewal checks.
- **Offline Fallback Cache:** Hardware-backed **Android Keystore AES-256-GCM + Jetpack DataStore** (7-day offline grace window — replaces deprecated `androidx.security:security-crypto` / `EncryptedSharedPreferences`).
- **Parent Subscription ID:** `vault_pro_subscription`
  - **Base Plan 1:** `monthly-plan` (`P1M`, `₹119/month` India / `$2.49/month` US + global auto-convert, `trial-7d-monthly` 7-day free trial)
  - **Base Plan 2:** `yearly-plan` (`P1Y`, `₹799/year` India / `$19.99/year` US + global auto-convert, `trial-7d-yearly` 7-day free trial)
- **One-Time Product ID:** `vault_pro_lifetime` (`buy-lifetime`, `₹2,499` India / `$49.99` US + global auto-convert)

---

## Google Play Compliance Highlights

- `targetSdk = 36`, `compileSdk = 37.2`, `minSdk = 26`
- **Zero restricted permissions:** uses SAF + `MediaStore` instead of `READ_MEDIA_*` / `MANAGE_EXTERNAL_STORAGE`
- **16 KB ELF page-size alignment:** verified `0x4000` `PT_LOAD` alignment on both `arm64-v8a` and `x86_64` `libvault_gpu_crypto.so`
- **R8 shrinking & obfuscation enabled** for release builds (`isMinifyEnabled = true`, `isShrinkResources = true`)
- `android:allowBackup="false"`, `android:usesCleartextTraffic="false"`, no hardcoded credentials or secrets

### Background Encryption Demo (`FOREGROUND_SERVICE_DATA_SYNC`)

- **Video (GitHub viewer):** [play_store/assets/fgs_datasync_demo_walkthrough.mp4](https://github.com/sandeepmaxpayne/ZeroTraceVault/blob/main/play_store/assets/fgs_datasync_demo_walkthrough.mp4)
- **Direct MP4 download:** https://github.com/sandeepmaxpayne/ZeroTraceVault/raw/main/play_store/assets/fgs_datasync_demo_walkthrough.mp4
- Shows user-initiated local AES-256-GCM encryption via `EncryptionWorker` (`WorkManager`, channel **Encryption Jobs**, ongoing notification **Zero-Trace Vault Encryption**). *(Note: This is an animated UI walkthrough rendered from the app's assets and `EncryptionWorker` notification; replace with a live device recording before Production review if requested by Play.)*

> **Note:** Cloud adapters (`DriveRangeClient` and `WebDavS3RangeProvider`) are wired for direct client-side HTTPS Range requests with pluggable OAuth2 tokens/endpoints; no relay server or embedded API keys are included.

---

## Verification Notes

- Native C++ AES-256-GCM + GHASH verified against **NIST SP 800-38D Test Case 16** (tag `76fc6ece0f4e1768cddf8853bb2d551b`).
- Native `libvault_gpu_crypto.so` cross-compiled cleanly with NDK `28.2.13676358` for `arm64-v8a` and `x86_64`, with verified `0x4000` (16 KB) `PT_LOAD` segment alignment.
- Static Google Play policy check (`audit_android_app.py`) passed with **0 blockers**.
- In the build sandbox where this project was authored, Maven Central (`repo.maven.apache.org`) returned HTTP 429 rate limiting, so full Gradle APK compilation (`:app:assembleDebug`) should be run in Android Studio or a CI runner with unrestricted Maven Central access.
