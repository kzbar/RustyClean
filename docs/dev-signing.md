# Local Code Signing for Development (`RustyClean Local Dev`)

## Why a Local Self-Signed Certificate Is Needed

macOS tracks **Full Disk Access (FDA)** grants by an application's code-signing designated requirement:

- **Ad-hoc signed builds (`codesign -s -`)** bind their requirement to the exact binary's `cdhash`. Every rebuild produces a new `cdhash`, so macOS silently revokes FDA on every recompile.
- **Certificate-signed builds (`codesign -s "RustyClean Local Dev"`)** bind their requirement to the certificate's subject and public key. Because the certificate stays constant across rebuilds, your FDA grant persists.

This setup is for local development without a paid Apple Developer ID.

---

## 1. Create the Certificate in Keychain Access

1. Open **Keychain Access** (`/System/Applications/Utilities/Keychain Access.app`).
2. From the menu bar, choose **Keychain Access → Certificate Assistant → Create a Certificate…**.
3. Fill in:
   - **Name:** `RustyClean Local Dev`
   - **Identity Type:** `Self Signed Root`
   - **Certificate Type:** `Code Signing`
   - Check **Let me override defaults** if you want a longer validity period (e.g. `3650` days).
4. Click **Create** (or step through the defaults) and store it in the **login** keychain.

---

## 2. Trust the Certificate for Code Signing

`codesign --options runtime` (Hardened Runtime) and `codesign --verify --deep --strict` require the certificate to be trusted for Code Signing:

1. In **Keychain Access**, select the **login** keychain and the **My Certificates** category.
2. Double-click **RustyClean Local Dev**.
3. Expand the **Trust** disclosure triangle.
4. Set **Code Signing** to **Always Trust** (leave other categories at their default).
5. Close the window and authenticate with your macOS password or Touch ID to save the trust settings.

---

## 3. Verify from the Terminal

Run:

```bash
cargo xtask signing-check
```

Or directly:

```bash
security find-identity -v -p codesigning
```

You should see an entry similar to:

```text
  1) <40-hex-char SHA-1> "RustyClean Local Dev"
     1 valid identities found
```

If it says `0 valid identities found` or `(CSSMERR_TP_NOT_TRUSTED)`, re-check step 2 and confirm **Code Signing** is set to **Always Trust**.

---

## 4. Signing Commands (Used by `xtask` in Phase 9)

Always sign **inside-out** (nested bundles first, never `--deep` on `codesign`):

```bash
# 1. Nested menu bar login item
codesign --force --options runtime --timestamp=none \
  -s "RustyClean Local Dev" \
  "dist/RustyClean.app/Contents/Library/LoginItems/RustyClean Menu.app"

# 2. Main app bundle
codesign --force --options runtime --timestamp=none \
  --entitlements entitlements.plist \
  -s "RustyClean Local Dev" \
  "dist/RustyClean.app"

# 3. Verify
codesign --verify --deep --strict --verbose=2 "dist/RustyClean.app"
```

> **Note:** `--timestamp=none` avoids contacting Apple's timestamp server for self-signed dev certs, keeping builds 100% offline. For distributed builds signed with a paid **Developer ID Application** certificate (Phase 10), replace `--timestamp=none` with `--timestamp` and notarize via `xcrun notarytool`.
