# Google Play Console Store Listing, Declarations & Billing Alignment Kit

**App:** Zero-Trace Vault  
**Package Name:** `com.zerotrace.vault`  
**Target SDK / Compile SDK / Min SDK:** `36` / `37.2` / `26`  
**Play Billing Library:** `9.2.1` (`com.android.billingclient:billing-ktx:9.2.1`)  
**Privacy Policy URL:** `https://github.com/sandeepmaxpayne/ZeroTraceVault/blob/main/PRIVACY_POLICY.md`

---

## 1. Main Store Listing (Copy-Paste Ready)

- **App Name (16 / 30 chars):**
  ```
  Zero-Trace Vault
  ```
- **Short Description (78 / 80 chars):**
  ```
  Zero-knowledge AES-256-GCM file vault, portable .encv export & RAM streaming.
  ```
- **Category:** Tools *(or Productivity)*
- **Tags:** Security, File Manager, Privacy, Encryption
- **Email / Website:** Enter your verified developer contact email in Play Console.
- **Full Description (≤ 4,000 chars):**
  ```
  Zero-Trace Vault is a zero-knowledge, local-first file and folder encryption vault for Android built with authenticated AES-256-GCM cryptography.

  ENCRYPT ANY FILE FORMAT — NO BROAD STORAGE PERMISSIONS
  • Pick multiple files of any format (videos, photos, PDFs, Office docs, archives, APKs, audio) or entire folders using Android's Storage Access Framework.
  • Encrypt One by One (independent .encv container per file) or Combine into Folder (single deterministic, seekable VBUN0001 bundle with zero plaintext temp archive on disk).
  • Optional lossless JPEG EXIF/GPS metadata stripping and MP4 Fast-Start optimization.

  PORTABLE SELF-CONTAINED .ENCV EXPORT (ECKEYF01)
  • Export encrypted files or folders with an embedded encrypted key footer (~500 bytes overhead — only password- and recovery-wrapped key blobs, never plaintext passwords or biometric keys).
  • Uninstall, reinstall, or switch phones and decrypt exported .encv containers using just the file and its original password or 12-word recovery phrase.

  HARDWARE-ACCELERATED CRYPTO WITH AUTOMATIC FALLBACK
  • Uses Android GPU compute (Vulkan 1.1 → OpenGL ES 3.1) with NIST SP 800-38D self-testing and automatic fallback to multi-core ARMv8 AES-GCM CPU processing when GPU compute is unavailable.
  • Built-in throughput & parity benchmark verifies encrypted bytes match identically across engines.

  ZERO-TRACE SECURITY & STEALTH
  • Random 256-bit Vault Master Key (VMK) wrapped with RFC 9106 Argon2id (64 MiB, t=3, p=1) and checksummed 12-word recovery phrase.
  • Optional Class 3 StrongBox/TEE Biometric Unlock (invalidated automatically if new biometrics are enrolled).
  • FLAG_SECURE screenshot blocking, face-down/shake panic lock that zeros keys in RAM, Decoy/Duress Vault PIN, and optional Calculator Disguise mode.

  HONEST FREE VS. PRO PLANS
  Core security, AES-256-GCM encryption/decryption, 12-word recovery, and self-contained .encv export stay FREE forever — you never lose access to your files if a subscription expires or cancels.

  Free Tier:
  • Full AES-256-GCM encryption & decryption (≤ 500 MB per file)
  • Battery Saver (64 KB) & Hardware Fast (256 KB) sequential modes
  • Master password + 12-word recovery phrase
  • Full decrypt & save for videos/audio/files + self-contained .encv export

  Zero-Trace Pro (Monthly or Yearly via Google Play):
  • Instant on-the-fly chunked video & audio streaming in RAM (0 B plaintext on disk)
  • Turbo Batch & Background Mode (2 MB I/O buffer, 3× parallel files + background WorkManager queue)
  • Unlimited file & 4K video sizes
  • Class 3 Biometric Unlock, Decoy/Duress PIN & Calculator Disguise launcher icon
  • Encrypted RAM thumbnails, playback speed controls (0.5×–2.0×), and custom auto-lock timeout
  ```

---

## 2. Visual Assets (`play_store/assets/`)

All assets are **100% original** (generated directly from the app's own XML vector brand mark and theme tokens, zero stock imagery/watermarks, zero third-party fonts):

| Play Console Slot | File | Dimensions |
| --- | --- | --- |
| App icon | `play_store/assets/icon_512x512.png` | `512 × 512` PNG |
| Feature graphic | `play_store/assets/feature_graphic_1024x500.png` | `1024 × 500` PNG |
| Phone screenshot 1 | `play_store/assets/screenshot_1_encrypt.png` | `1080 × 1920` PNG |
| Phone screenshot 2 | `play_store/assets/screenshot_2_vault.png` | `1080 × 1920` PNG |
| Phone screenshot 3 | `play_store/assets/screenshot_3_player.png` | `1080 × 1920` PNG |
| Phone screenshot 4 | `play_store/assets/screenshot_4_unlock.png` | `1080 × 1920` PNG |
| Phone screenshot 5 | `play_store/assets/screenshot_5_pro.png` | `1080 × 1920` PNG |

> Tip: Replace screenshots with live captures from a physical Android device once Internal Testing is installed if you prefer real hardware screenshots.

---

## 3. Exact In-App Subscription Alignment (Must Match App Code!)

Open **Play Console → Monetize with Play → Products → Subscriptions → Create subscription**:

| Setting | Exact Value Required by App |
| --- | --- |
| **Product ID** | `vault_pro_subscription` |
| **Name** | `Zero-Trace Pro` |
| **Benefits** | Instant RAM streaming, Turbo Batch 3× + background, unlimited file sizes, Biometrics, Decoy Vault & Stealth Icon |

Inside `vault_pro_subscription`, create **two Base Plans** and **activate** both (structured JSON spec: [`play_store/subscriptions_config.json`](subscriptions_config.json)):

| Plan Tier / Base Plan ID | Billing Period | India (`INR`) | Global (`USD`) | Other Countries (Auto-Convert) | Annual Savings (Computed Live in App) | Optional Offer |
| --- | --- | --- | --- | --- | --- | --- |
| Free Starter *(no SKU)* | Forever | `₹0` | `$0.00` | Free | — | No payment method |
| **`monthly-plan`** | `1 month` (`P1M`) | **`₹119 / month`** | **`$2.49 / month`** | Convert from `$2.49 USD` *(or `€2.49 EUR`)* | — | `trial-7d-monthly` (`P7D` free trial, new subscribers) |
| **`yearly-plan`** | `1 year` (`P1Y`) | **`₹799 / year`** (`~₹67/mo`) | **`$19.99 / year`** (`~$1.67/mo`) | Convert from `$19.99 USD` *(or `€19.99 EUR`)* | **`SAVE 44%`** (`INR`) / **`SAVE 33%`** (`USD`) | `trial-7d-yearly` (`P7D` free trial, new subscribers) |
| *Optional:* `vault_pro_lifetime` *(one-time product, not wired in app yet)* | One-time | `₹2,499` | `$49.99` | Convert from `$49.99 USD` | Optional paywall anchor | Only create if you want us to wire `ProductType.INAPP` too |

- **How to Apply Global Pricing in Play Console UI:**
  1. Open `monthly-plan` → **Set prices** → select **All countries / regions** → enter **`$2.49 USD`** → click **Update** (Google Play auto-converts across 170+ local currencies with local tax/rounding rules).
  2. Override **India** (`IN`) manually to **`₹119.00 INR`** → **Apply** (keeps India PPP pricing exact).
  3. Repeat for `yearly-plan`: set **All countries / regions** to **`$19.99 USD`**, then override **India** (`IN`) to **`₹799.00 INR`**.
  4. On **each** base plan, add a **Free Trial** offer (`7 days`, eligibility: *New customer acquisition — never had this subscription*).
  5. Note on **GST / VAT & Payouts:** India prices in Play Console are tax-inclusive (GST); US prices are typically tax-exclusive. Play deducts its 15% subscription service fee (11% under India alternative billing if enabled) and pays out around the 15th of each month.
- **Recommended Grace Period:** `7 days` (keeps Pro active during payment retry).
- **Recommended Account Hold:** `30 days` (matches our `!purchase.isSuspended` check in `BillingManager.kt`).
- **Prepaid Plans / Pending Transactions:** Enabled (`PendingPurchasesParams` supports UPI AutoPay / pending states).
- **How the App Aligns Automatically:**
  - `BillingManager` queries `vault_pro_subscription` (`ProductType.SUBS`), picks live localized prices + currency from `ProductDetails`, prefers a free-trial offer only when Play marks the user eligible, and computes the exact `SAVE X%` badge dynamically from `priceAmountMicros` (so Indian users see **`SAVE 44%`** and USD users accurately see **`SAVE 33%`**).
  - Add your test Gmail account under **Play Console → Setup → License testing** to test free simulated purchases on the **Internal Testing** track.

---

## 4. App Content Declarations & Compliance Answers

1. **Privacy Policy URL:** `https://github.com/sandeepmaxpayne/ZeroTraceVault/blob/main/PRIVACY_POLICY.md`
2. **Ads:** **No, my app does not contain ads.**
3. **App Access:** *Some functionality is restricted* — provide reviewer instructions:
   > On first launch, create any master password (6+ characters) to initialize a local zero-knowledge vault and save/skip the 12-word recovery phrase. No server account or login is required. Optional Pro subscription screens can be tested using Google Play License Testing.
4. **Content Rating (IARC):** Complete questionnaire honestly (Utility / Tool; no violence, gambling, UGC, or location sharing).
5. **Target Audience:** `18 and over` (or `13+` — not directed at children under 13).
6. **News App / Government App / Health App / Financial Features:** **No** (in-app subscriptions use Play Billing only; not a loan/wallet/crypto trading app).
7. **Data Safety Form:**
   - Does the app collect or share user data? **Yes** (due to Google Play Billing `9.2.1` + bundled `com.google.android.datatransport` diagnostic/purchase telemetry — encrypted in transit, not collected by developer servers for ads).
   - **Data types to declare (Google Play Billing library):**
     - *Financial info → Purchase history* (App functionality, fraud prevention — collected via Play Billing, ephemeral/processed by Google Play).
     - *App info and performance → Diagnostics* (Optional/automatic by Play Billing transport SDK for billing reliability).
   - **Files, photos, videos, passwords, biometrics:** **NOT collected or shared** (processed strictly on-device).
   - **Encrypted in transit:** **Yes** (`usesCleartextTraffic="false"`).
   - **User account creation / deletion:** **No** app-created cloud accounts (vaults are local-only; uninstalling wipes all local data).
8. **Foreground Service Declaration (`FOREGROUND_SERVICE_DATA_SYNC`):**
   - Use case: **User-initiated local file encryption (`WorkManager` `dataSync`)** when a Pro user taps *Background* in the Encrypt tab.
   - Demo video (30–60s screen recording): Show selecting files → toggling **Background** → tapping **Encrypt** → pulling down notification shade showing live progress notification until completion.
   - Passes 5 FGS tests: user-initiated, visible ongoing notification, user can cancel/stop, finite duration, meaningful impact if interrupted mid-chunk.
9. **Account / Regional Gates:**
   - Verify **Package Registration** (`com.zerotrace.vault`) in Play Console Home.
   - Complete **Trader Status Declaration** (active Nov 2026).
   - Complete **Japan Payment Authorization** if distributing in Japan (active Dec 1, 2026).

---

## 5. Signing & Uploading to Internal Testing

1. **Create or attach a real Release Upload Keystore** (Play Console **rejects** debug-signed AABs):
   - In **Codemagic → ZeroTraceVault → Settings → Environment variables**, import your existing `android_signing` group (or add `CM_KEYSTORE_BASE64`, `CM_KEYSTORE_PASSWORD`, `CM_KEY_ALIAS`, `CM_KEY_PASSWORD`), **OR** upload a `.jks` under **Code signing identities**.
   - To create a brand-new upload keystore locally:
     ```bash
     keytool -genkeypair -v -keystore zerotrace-upload.jks \
       -alias zerotrace -keyalg RSA -keysize 2048 -validity 10000
     ```
     Encode to base64 (`base64 -w0 zerotrace-upload.jks`) and store safely offline (never commit to Git).
2. **Build the signed `.aab`:** Codemagic `android-release` now runs `:app:bundleRelease :app:assembleRelease` and publishes `app-release.aab` + `mapping.txt`.
3. **Upload to Internal Testing:**
   - Open **Play Console → Testing → Internal testing → Create new release**.
   - Upload `app-release.aab` (and `mapping.txt` under *App bundle explorer* if not auto-attached).
   - Add release name (e.g., `1.0.6 (6)`) and release notes, click **Next → Save and publish** to Internal Testing.
   - Under **Testers**, create an email list containing your Google account, copy the opt-in link, install from Play Store, and verify `vault_pro_subscription` checkout!
