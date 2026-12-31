import java.util.Properties
import java.io.FileInputStream
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Element

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
    id("com.google.devtools.ksp")
}

// Load signing properties from keystore.properties at project root.
// File is gitignored — see .gitignore. Never commit it.
val keystorePropertiesFile = rootProject.file("keystore.properties")
val keystoreProperties = Properties()
if (keystorePropertiesFile.exists()) {
    keystoreProperties.load(FileInputStream(keystorePropertiesFile))
}

// 4.8.0 RC8 (#114): the commit the build was made from, shown on Settings >
// About so a tester can tell which RC is installed. It is HEAD's full hash and
// nothing else: no dirty marker, no date, no branch name. Two clean clones of
// a tag (tools/verify_repro.sh) and F-Droid's checkout of the same tag resolve
// the same HEAD, so the APK stays reproducible. providers.exec keeps it
// configuration-cache safe. Only a 40 or 64 character lowercase hex string is
// accepted, so stray output never reaches the APK.
//
// A rebuilder can run as another user than the checkout's owner (a bind-mounted
// tree in a container), and git 2.35.2 and later then refuse the repository
// ("dubious ownership"). The command passes safe.directory=* for that, and when
// git still says nothing usable (an older git that ignores -c for this key, or
// no git at all), the hash is read from the files: .git/HEAD, or the gitdir:
// file of a worktree, then the loose ref and packed-refs. Only when both ways
// fail is the value empty, and About shows the version alone.
val gitHashPattern = Regex("[0-9a-f]{40}|[0-9a-f]{64}")

fun gitFileText(file: File): String? = runCatching {
    providers.fileContents(rootProject.layout.projectDirectory.file(file.absolutePath)).asText.orNull
}.getOrNull()

fun gitCommitFromFiles(): String {
    val dotGit = File(rootDir, ".git")
    val gitDir = when {
        dotGit.isDirectory -> dotGit
        dotGit.isFile -> gitFileText(dotGit)?.lineSequence()?.firstOrNull { it.startsWith("gitdir:") }
            ?.removePrefix("gitdir:")?.trim()?.let { path ->
                File(path).let { if (it.isAbsolute) it else File(rootDir, path) }
            } ?: return ""
        else -> return ""
    }
    // A worktree keeps branch refs in the main repository, named by commondir.
    val commonDir = gitFileText(File(gitDir, "commondir"))?.trim()?.takeIf { it.isNotEmpty() }
        ?.let { path -> File(path).let { if (it.isAbsolute) it else File(gitDir, path) } } ?: gitDir
    val head = gitFileText(File(gitDir, "HEAD"))?.trim() ?: return ""
    if (gitHashPattern.matches(head)) return head
    val ref = head.removePrefix("ref:").trim().takeIf { head.startsWith("ref:") && it.isNotEmpty() } ?: return ""
    for (dir in listOf(gitDir, commonDir)) {
        gitFileText(File(dir, ref))?.trim()?.let { if (gitHashPattern.matches(it)) return it }
    }
    return gitFileText(File(commonDir, "packed-refs"))?.lineSequence()
        ?.filter { !it.startsWith("#") && !it.startsWith("^") }
        ?.map { it.trim().split(' ', limit = 2) }
        ?.firstOrNull { it.size == 2 && it[1] == ref && gitHashPattern.matches(it[0]) }
        ?.get(0) ?: ""
}

val gitCommit: String = runCatching {
    providers.exec {
        commandLine("git", "-c", "safe.directory=*", "rev-parse", "--verify", "HEAD")
        workingDir(rootDir)
        isIgnoreExitValue = true
    }.standardOutput.asText.get().trim()
}.getOrDefault("").takeIf { gitHashPattern.matches(it) }
    ?: runCatching { gitCommitFromFiles() }.getOrDefault("").takeIf { gitHashPattern.matches(it) }
    ?: ""

android {
    namespace = "com.pgpony.android"
    compileSdk = 36
    // 4.1.0 Phase 12a — pinned. Unpinned, this floats with whatever the AGP
    // on the building machine defaults to, which is an uncontrolled input to
    // the F-Droid reproducible build (plan §3.1 / Phase 15): the dex output
    // was already the remaining unexplained delta on 4.0.1 and 4.0.3.
    //
    // 35.0.0 is what AGP 8.13.2 already resolves here, confirmed from the
    // build-tools paths in app/build, so pinning it changes nothing about the
    // current output. Bump this deliberately alongside an AGP upgrade rather
    // than letting it move on its own.
    buildToolsVersion = "35.0.0"
    defaultConfig {
        applicationId = "com.pgpony.android"
        minSdk = 26
        targetSdk = 36
        // A16 — Bump for v1.0 Play Store launch.
        //
        // versionCode jumps from 7 (last shipped: A1, v1.5.0) to 100. The
        // big jump leaves room to slot in future hotfix builds at 101/102/…
        // without colliding with anything historical, and matches the
        // parity plan's "Bump versionCode to 100" directive verbatim.
        //
        // versionName follows the iOS lineage: 1.15.0 corresponds to
        // iOS PGPony v4.1 plus the full v5.0 feature set (A2–A15 Android
        // ports). Subsequent Android-only fixes can use 1.15.1, 1.15.2,
        // etc., while the next major iOS-parity drop would bump to 1.16.0.
        // v2.0.0 — hardware security key release. Adds full OpenPGP
        // smartcard / NFC support (decrypt, sign, encrypt-and-sign,
        // expiration editing, signature verification) validated across
        // Token2 and YubiKey, plus card-key support in the decrypt picker
        // and Exchange, discoverable PIN change, and clear-tab actions.
        // v2.1.1 — onboarding key generation can now produce an RFC 9580
        // v6 key (Ed25519 v4 / v6 chooser on the first-key form), matching
        // the iOS onboarding v6 option.
        // v2.1.2 — Decrypt tab "Decrypt With" searchable key picker
        // (hardware keys pinned, most-used default, usage tracking via Room
        // migration 3->4) and a prominent "Paste from Clipboard" button on
        // the Import, Encrypt, and Decrypt tabs.
        // v3.0.0 — public store release. Folds in on-card key generation,
        // admin-PIN lifecycle, the decrypt integrity-verification security
        // fix, Password Store read-only support, the open-source crypto core,
        // and the Phase E polish (version display, More from NorseHorse,
        // Encrypt recipient dropdown). versionCode jumps to 200 to leave the
        // 1xx band for the 2.x dev line.
        // v3.1.0 — iOS 7.1.x parity release. PGP/MIME multipart both
        // directions (structured decrypt with attachments, Bundle compose
        // with .eml/.asc output), multi-file share-in, four-mode Encrypt
        // row with the Encrypt-with toggle in Text mode, card PIN cache
        // with live countdown, offline-primary hardware-key fixes
        // (link matching, subkey issuer signing, tolerant ring lookups),
        // GnuPG AEAD "tag 20" message acceptance, Send as Email with
        // format choice, sign-by-default, and hardened document reads.
        // versionCode moves to the 3xx band for the 3.1 line.
        //
        // v4.0.0 — "The OpenKeychain Succession". Post-quantum composite
        // encryption (ML-KEM-768 + X25519): IETF draft algorithm 35 (v6) and
        // LibrePGP / GnuPG 2.5.x algorithm 8 (v5) — keygen, encrypt, decrypt,
        // passphrase-protected keys, with gpg/Sequoia-interop-aligned wire
        // formats. Also the OpenPGP API provider service (PGPony as the crypto
        // engine for Thunderbird for Android / K-9 Mail / Password Store),
        // default-signer selection, Orbot/Tor SOCKS, and encrypted keyring
        // backup/restore. versionCode jumps to the 4xx band for the 4.0 line.
        //
        // v4.0.1 — localization + platform release. Complete de / es / fr / ja /
        // pt-BR translations (all 368 strings added since the last localization
        // pass, every 4.0.0 surface covered) and compile/target SDK 36
        // (Android 16). Crypto core unchanged from 4.0.0. F-Droid-targeted.
        //
        // v4.0.3 — security patch. All passphrase / PIN / recovery-code
        // fields now set KeyboardType.Password so IMEs (Gboard) do not
        // learn or suggest typed secrets. Masking alone did not set the
        // password input type; reported by a Play review. 26 fields fixed.
        //
        // v4.0.4 — seven fixes, four of them silent failures:
        //   • R8 was renaming the org.openintents.openpgp contract, which
        //     crashed every release-build API client on decrypt (K-9,
        //     Thunderbird, FairEmail). Keep rules added. [issue #5]
        //   • Encrypt and Decrypt round-tripped whole files through memory:
        //     input array in UI state, a ByteArrayOutputStream doubling its
        //     way to the output plus a copy on toByteArray(), then the
        //     result back in state. ~60 MB of largely contiguous allocation
        //     for a 13 MB file, which OOMs on a modest heap. Both now fork
        //     at INLINE_FILE_LIMIT and stream past it, via encryptStream /
        //     decryptStream into cacheDir/scratch. Covers the two tabs, the
        //     open/share intent entry points, and the Quick Action.
        //     [issue #6]
        //   • Decrypt ran the whole keyring load + the decryption itself on
        //     the main thread — an ANR on slower devices. This was the first
        //     half of #6: it explains the freeze, not the crash.
        //   • A multi-key file (gpg --export a b c) imported only its first
        //     key and reported success.
        //   • OpenPGP cards with kdf-setup enabled got a plain PIN and
        //     answered 0x6982.
        //   • The API passphrase prompt opened already flagged "wrong
        //     passphrase" on a cold start, before anything was typed.
        //   • That prompt returned a bare RESULT_OK, so the client had
        //     nothing to re-execute and needed a second Unlock press.
        //
        // The card KDF fix was verified on real hardware (YubiKey:
        // decrypt, sign, and PIN change with the retry counter intact),
        // which was the only thing the -rc1 suffix was waiting on.
        //
        // v4.0.5 — two reports that arrived the day 4.0.4 shipped:
        //   • `gpg -eaR` hidden-recipient messages failed to decrypt. A
        //     wildcard (all-zero) PKESK key ID matched no key, so the
        //     lookup reported "no matching decryption key" without having
        //     tried any. Wildcard packets are now trialled against every
        //     local software key, addressed packets first.
        //   • Yubico Authenticator launched itself after a card operation
        //     on the Encrypt/Decrypt tabs and the Quick Action. Those
        //     paths dropped NFC reader mode in the result callback, with
        //     the card still in the field, so the platform tag dispatcher
        //     picked it up. Reader mode is now held until the screen goes
        //     away, matching what the dedicated card screens always did.
        //
        // v4.1.0 — integration hardening. 4.0.x shipped PQC and then spent
        // four releases putting out fires; this one is about PGPony behaving
        // correctly as a component other apps depend on. The ML-KEM-1024+X448
        // composite that 4.1.0 was originally announced to carry moves to
        // 4.2.0 — it is deferred in schedule only, not dropped.
        //   • `gpg -R` hidden-recipient messages now decrypt on HARDWARE
        //     keys too. 4.0.5 fixed the software path; a card key has no
        //     local private material to trial with, so the card decrypt
        //     path needed its own wildcard pass, and the Decrypt tab and
        //     the OpenPGP API provider needed routing that tries software
        //     first and only then offers the card.
        //   • FairEmail could not decrypt at all. The incoming Intent's
        //     extras class loader was never set, so reading the client's
        //     AutocryptPeerUpdate threw inside PGPony and came back to the
        //     client as a generic client-side error (issue #9).
        //   • Yubico Authenticator still launched itself after a card
        //     operation driven from a mail app. 4.0.5's fixed 1.2 s delay
        //     was outlived by a key left resting on the phone; the reader
        //     now waits for the card to actually leave the field.
        //   • Passphrase fields are visible to password managers, so
        //     KeePassDX and Keepass2Android can offer a fill instead of
        //     the user going through Magikeyboard (issue #8).
        //   • The Decrypt tab ran a blocking keyring walk on the main
        //     thread on every input change (issue #10).
        // FINAL. Decided 30 July: no rc2. Phase 9 (multi-part QR) and
        // Phases 10/11 (USB/OTG smart cards) land first, then this ships as
        // the public release directly, so the five open reporters get the real
        // thing rather than another unlisted build. versionCode stays 410
        // across rc1 and the final, so anyone on rc1 upgrades in place with no
        // reinstall and no keyring loss.
        //
        // Consequence worth being deliberate about: with no rc, the device
        // checklist in RELEASE_4.1.0.md is the ONLY validation #7's NFC hold
        // and #8's autofill get before they reach the public. Neither is
        // covered by the unit suite. Do not publish on a green build alone.
        //
        // Added since rc1:
        //   • A bundle shared as .eml failed to decrypt OUTRIGHT when the
        //     sender's Autocrypt header was large. The envelope unwrap scanned
        //     a fixed 8 KB prefix for the multipart/encrypted marker, and
        //     keydata carries a whole certificate as base64, so a photo UID or
        //     a well-signed key pushed the marker out of range. Found by
        //     writing the test, not by a report (Phase 6).
        //   • That unwrap now lives in MimeEnvelope with no prefix window at
        //     all. It had been duplicated byte for byte across two ViewModels,
        //     so the fix above had to be applied twice by hand (Phase 7).
        //   • The Bundle attachment list collapses past 8 files, so Recipients
        //     and the Encrypt button stay reachable (issue #12).
        //   • Revocation certificates are pre-cached at key generation again.
        //     That code read a secret ring off a public-only import, so it had
        //     silently done nothing since 4.0.3 and the "revoke after losing
        //     your passphrase" fallback did not exist.
        //   • buildToolsVersion pinned, one less floating input to the F-Droid
        //     reproducible build.
        // 31 July: rc1, rc2 and rc3 went to the open reporters at unlisted
        // pgpony.app/rc URLs. rc2 collected the QR, USB and share-path work;
        // rc3 carried the streamed-bundle fix. Reporters confirmed, so the
        // suffix is dropped and this is the public build.
        //
        // versionCode stayed 410 across all three release candidates and the
        // final, so every hop upgraded in place with no reinstall and no
        // keyring loss.
        //
        // 4.1.1, 3 August: patch promised on issue #23. At a large display
        // and font scale the onboarding slides clipped with no scroll, so
        // the generate CTA on the creation slide could sit below the pager
        // viewport: impossible to create a key on a fresh install, with no
        // workaround. Same class as the 4.1.0 Samsung generate-sheet fix,
        // caught on three more surfaces by auditing every screen without a
        // scroll container: the onboarding slides, the bundle encryption
        // result sheet, and the biometric LockScreen. Scroll added to each;
        // zero visual change when content fits the viewport.
        //
        // 4.2.0, in progress: opens with the composite (PQC) file decrypt
        // fix for issue #33, folded in here rather than shipped as a
        // standalone 4.1.2 patch. The composite trial was only ever wired
        // into the buffered text decrypt path, so a file encrypted to an
        // ML-KEM key reached the streaming path instead, BC's PKESK parser
        // threw on the unknown algorithm, and the file would not open at
        // all, on both the v6 IETF and v5 LibrePGP composite formats. The
        // stream now sniffs the leading ESK packets before handing
        // anything to BC; only when a composite PKESK is actually present
        // does it fall back to buffering the whole message through the
        // validated decryptors the text path already used. Classical and
        // password-only files keep the true streaming path, untouched.
        //
        // Known limitation, confirmed on device: because a composite file
        // has to be fully buffered, a large one (a 164.5 MB .dmg.gpg
        // reproduced this) can exceed available memory and fail with "file
        // too large for the available memory" instead of decrypting. This
        // is the accepted cost noted in the fix itself, not a regression.
        // The real fix, streaming the ciphertext through via the
        // session-key handoff, is open work for this 4.2.0 line, not yet
        // done.
        // 4.3.0, in progress: opens with the WKD import fix for issue
        // #41. WkdService hand-rolled the ASCII-armor wrap for keys
        // fetched over WKD (binary on the wire), and that wrap mis-framed
        // some keys so they failed to import with "Couldn't parse key",
        // even though the same key imported fine from a file. The fetched
        // bytes now go through BC's ArmoredOutputStream (the export path),
        // with an already-armored passthrough. versionCode moves to 430.
        // 4.3.1 (#44): trust-sheet full expansion + Recently Deleted entry on
        // the Keyring. versionCode 431 so it installs over 4.3.0.
        // 4.4.0 RC1: keygen duplicate/freeze (#48), text-encrypt armor toggle
        // (#46), contact multi-identity keys (#47), provider decrypt hang on
        // background-kill ROMs fixed by moving the OpenPGP API service and its
        // provider activities to a dedicated :remote_api process (#2.1), plus
        // the offline switch. versionCode 433 so it installs over 4.3.2.
        // 4.5.1: nistp521 card decrypt fix (#62), delete User IDs, subkey
        // revoke-instead, Key Detail encrypt/decrypt shortcut (#63), Encrypt-in-
        // PGPony share, default-key picker, hide-destructive switch + onboarding
        // surface (#36 Araaf), contacts ANR fix, R8 keep-rule narrowing, privacy
        // link to pgpony.app, and a full translations pass for the six active
        // locales. versionCode 445 so it installs over 4.5.0.
        // 4.6.0: key notes, import from a link, ML-DSA-87 keygen, payload-aware
        // Quick Action, SSH authentication service (#68), key-server merge and
        // the security review remediation. versionCode 460 so it installs over
        // 4.5.3.
        // 4.7.0: 4.6.2 to 4.6.4 shipped from the 4.6.x branch (up to 464), so
        // main moves straight from 461 to 470. Unchanged across the RCs.
        // 4.7.1: the full-text dialog ANR, a Compose crash from Play, and ECDSA
        // card signing with the card key labels (#102). versionCode 471.
        // 4.7.2: the keyboard closes on a tap away from a text field (Encrypt, Decrypt), and the
        // recipient and signer lists drop a repeated fingerprint (Play crash). versionCode 472.
        // 4.7.3: encrypting to and decrypting with GnuPG's X448 encryption subkeys
        // (the Curve448 ECDH of LibrePGP v5 Ed448 keys). versionCode 473.
        // 4.8.0: signing with an ML-DSA signing subkey on an Ed25519 primary, messages with a short
        // first partial chunk (#110), Enter unlocks (#105), the email in export file names,
        // canonical text in inline text signatures. versionCode 480.
        // 4.8.1: key edits on ML-DSA keys (expiry, revoke, notations, User IDs), an import that
        // merges into the stored copy instead of replacing it, the armor comment on provider
        // signing (#121), YubiKey ECDSA certify (#117). versionCode 481.
        // 4.8.2: X25519 key agreement through the provider for StegPony, the Ed25519 subkey fix on
        // protected ML-DSA keys, text selection in the Decrypt output (#130), a LibrePGP key without
        // the X25519 subkey, and certifying your own key pair (#126). versionCode 482.
        // 4.8.3: decrypting with ML-DSA and v4 ML-KEM-768 keys through the OpenPGP API (#116), the
        // Last checked row in Key Details (#90), and secret keys exported from GnuPG 2.5 with a Kyber
        // subkey (GnuCompositeSecret). versionCode 483.
        // 4.8.4: the #116 fix as it should have been: the raw key a message names is found before
        // any ring counts as addressed, and v4 ML-KEM-768 recipients go on their own channel when
        // encrypting. versionCode 484.
        // 4.8.6: a message to a security key and to a key on the phone opens with the key on the
        // phone (the card stays selectable), and a security key is offered for a message that also
        // has an ML-KEM recipient. PR #146: subkeys on card-primary keys. versionCode 486.
        // RC2: ML-DSA keys with an offline primary, the fingerprint settings for linked apps, shared
        // passphrase-only files, pasted text with a detached signature (#148), Argon2id on new v6
        // keys (#149), second identities of ML-DSA keys in mail apps (#143).
        // RC3: the secret of an ML-DSA primary is bound to the Secret-Key packet type (RFC 9580
        // 5.5.3), so a key exported with a passphrase opens in other apps.
        // RC4: signed text copied from a page read in the wrong encoding verifies (#148), an SLH-DSA key
        // says why it doesn't import (#142), unknown enum names in the database read as unknown (#150).
        // 4.9.0: RC1: files of any size with a security key (#132), a second share into an open share
        // screen starts clean, the security key code checked for its origin and for hardware IDs in
        // output. versionCode 490.
        versionCode = 490
        versionName = "4.9.0"
        // 4.8.0 RC8 (#114): see gitCommit above.
        buildConfigField("String", "GIT_COMMIT", "\"$gitCommit\"")
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    signingConfigs {
        create("release") {
            if (keystorePropertiesFile.exists()) {
                storeFile = file(keystoreProperties.getProperty("storeFile"))
                storePassword = keystoreProperties.getProperty("storePassword")
                keyAlias = keystoreProperties.getProperty("keyAlias")
                keyPassword = keystoreProperties.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            // Apply signing config only if keystore.properties exists.
            // For local debug release builds without keys, fall back to debug signing.
            signingConfig = if (keystorePropertiesFile.exists()) {
                signingConfigs.getByName("release")
            } else {
                signingConfigs.getByName("debug")
            }
            isMinifyEnabled = true
            // Play Android vitals (Sep 2026): resource shrinking was off, so the
            // "Shrinking" optimization metric sat low. minifyEnabled is required for
            // this and is already on. R8 only removes resources it can prove are
            // unreferenced; anything looked up dynamically by name must stay reachable
            // via a keep rule (none in this app today). Verify on a release build.
            isShrinkResources = true
            // Disable AGP VCS info embedding so the release APK is byte-identical
            // regardless of which working tree it is built from. Without this, the
            // APK contains META-INF/version-control-info.textproto with a git commit
            // reference, which breaks F-Droid reproducible builds when the developer
            // build tree and the F-Droid clone resolve VCS state differently.
            vcsInfo.include = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    // ── Distribution flavors ────────────────────────────────────────────
    // play  → Google Play. Keeps the Play In-App Review dependency and the
    //         play-flavor RateAppHelper. Build / upload with playRelease.
    // foss  → F-Droid / IzzyOnDroid / direct APK. No Google Play deps. Uses
    //         the foss-flavor RateAppHelper. Build with fossRelease.
    flavorDimensions += "distribution"
    productFlavors {
        create("play") {
            dimension = "distribution"
        }
        create("foss") {
            dimension = "distribution"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
        buildConfig = true
        // 4.0.0 Succession Phase 1 — AIDL codegen for the vendored
        // OpenPGP API contract (IOpenPgpService2.aidl under
        // src/main/aidl/org/openintents/openpgp/). AGP 8 defaults
        // aidl to false; without this the generated Stub class never
        // exists and the provider service cannot compile.
        aidl = true
    }

    // FD3: drop the Google-signed dependency-metadata blob from build
    // outputs. It is opaque (only Google can read it), so F-Droid and
    // IzzyOnDroid prefer it gone. Removing it keeps the FOSS APK fully
    // transparent and has no effect on app behavior.
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }
    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
            excludes += "META-INF/versions/9/OSGI-INF/MANIFEST.MF"
            // 4.0.0 Phase 0: BC 1.85 jars each ship META-INF/LICENSE.md (and
            // NOTICE.md), so bcprov + bcpg + transitive bcutil collide at
            // mergeJavaResource. Exclude them — BC attribution ships in-app
            // via the Phase 9b LicensesScreen (full MIT permission text), so
            // dropping the duplicate jar copies loses nothing legally.
            excludes += "META-INF/LICENSE.md"
            excludes += "META-INF/NOTICE.md"
        }
    }
}
dependencies {
    // ── Bouncy Castle — OpenPGP ──────────────────────────────────────────
    //
    // V6-0 (RFC 9580 plan): bumped 1.78.1 → 1.84.
    //   - The v6 signature scheme and Argon2 PBE/S2K both landed in 1.79;
    //     1.78.1 predates them, so the crypto layer's existing comments
    //     claiming SEIPDv2 + Argon2id were unbacked on the old jar.
    //   - The native v6 key-pair generator API (Ed25519/X25519/Ed448/X448)
    //     matured by 1.84 — needed for v6 key generation in V6-3.
    //   - 1.84 closes CVE-2026-3505 (unbounded PGP AEAD chunk size →
    //     pre-auth resource exhaustion), which sits on the AEAD path this
    //     v6 work expands.
    // bcprov and bcpg are version-locked together. ProGuard already keeps
    // org.bouncycastle.** wholesale, so no keep-rule change is required.
    //
    // 4.0.0 Phase 0 (dependency housekeeping): bumped 1.84 → 1.85.
    //   - Lands before any 4.0.0 crypto work so every later phase is built
    //     and regression-tested against the final dependency set.
    //   - 1.85 (Maven Central, July 12 2026) OpenPGP-relevant fixes: SKESK
    //     encoding for direct-S2K-encrypted messages; custom signature
    //     creation time no longer ignored on message signatures; continued
    //     AEAD chunk-size hardening on the path CVE-2026-3505 opened.
    //   - PQC survey (plan §6 Q10, answered): bcpg 1.85 has NO OpenPGP PQC
    //     composite support — PublicKeyAlgorithmTags still ends at Ed448
    //     (28); neither LibrePGP algorithm 8 (GnuPG "ECC and Kyber") nor
    //     RFC 9980 algorithm 35 exists in the packet layer. Phase 2b
    //     therefore takes the own-composite-layer path: composite key/PKESK
    //     parsing built on bcprov's ML-KEM (FIPS 203, in bcprov since 1.79)
    //     + X25519 primitives, with iOS 8.0.0 Phase F as the reference
    //     implementation for both wire formats.
    //   - Regression focus: CardPublicKeyDataDecryptorFactory 3-arg
    //     recoverSessionData routing (the 1.84 APDU-level quirk), Argon2/
    //     AEAD v6 import, S2K paths, GnuPG interop suite. See
    //     PHASE_4.0.0-P0_NOTES.md.
    //
    // 4.8.5 RC4: bumped 1.85 → 1.87 (Maven Central, November 11 2026).
    //   - 1.86 OpenPGP fixes: CVE-2026-85515 (a truncated message is not
    //     reported, bypassing the SEIPDv1 integrity check), which is on a
    //     decrypt path PGPony uses; CVE-2026-71886 and CVE-2026-71887
    //     (certifications and data signatures accepted from a subkey without
    //     the authority or the cross-certification), both in the high-level
    //     OpenPGPCertificate API that PGPony uses to generate keys only.
    //   - 1.87 OpenPGP fixes: CVE-2026-103607 and CVE-2026-103608, both in
    //     Bouncy Castle's key merge, which PGPony does not call
    //     (CertificateMerge is its own).
    //   - Regression focus: the workarounds written against 1.85 (GnuPgX448,
    //     LibrePgpV5Sig, PonySigGen, the Argon2 policy read), the tests that
    //     skip themselves when 1.85 cannot parse a fixture, the error shown
    //     for a truncated message, and card decryption
    //     (CardPublicKeyDataDecryptorFactory). PGPony Desktop 3.1.1 took the
    //     same versions first.
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    implementation("org.bouncycastle:bcpg-jdk18on:1.87")
    // ── Jetpack Compose ─────────────────────────────────────────────────
    implementation(platform("androidx.compose:compose-bom:2024.12.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.navigation:navigation-compose:2.8.5")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    debugImplementation("androidx.compose.ui:ui-tooling")
    // ── Room (SwiftData equivalent) ─────────────────────────────────────
    implementation("androidx.room:room-runtime:2.6.1")
    implementation("androidx.room:room-ktx:2.6.1")
    ksp("androidx.room:room-compiler:2.6.1")
    // ── DataStore (Preferences) ─────────────────────────────────────────
    //
    // Backs the customizable PGP armor "Comment:" header setting (toggle
    // + custom string). First DataStore-backed pref in the app; the rest
    // of Settings still uses SharedPreferences. See ArmorCommentSettings.
    implementation("androidx.datastore:datastore-preferences:1.1.1")
    implementation("androidx.documentfile:documentfile:1.0.1")
    // ── WorkManager — 4.0.0 Phase 5 background keyserver refresh ─────────
    //     androidx, F-Droid-safe (no Google Play dependency). Drives the
    //     periodic KeyRefreshWorker with Doze-friendly network/battery
    //     constraints — no foreground service.
    implementation("androidx.work:work-runtime-ktx:2.9.1")
    // ── Ktor (HTTP client for key server) ───────────────────────────────
    implementation("io.ktor:ktor-client-android:2.3.12")
    implementation("io.ktor:ktor-client-content-negotiation:2.3.12")
    implementation("io.ktor:ktor-serialization-kotlinx-json:2.3.12")
    // Note: kotlinx-serialization-json comes in transitively via ktor-
    // serialization-kotlinx-json above. The serialization GRADLE plugin
    // is applied in the plugins{} block to enable @Serializable code
    // generation; no separate runtime dep is needed.
    // ── Google Play Billing — REMOVED for v1.0.0 (monetization restricted ─
    //     until Nov 2026). Re-add when ready:
    //     implementation("com.android.billingclient:billing-ktx:7.1.1")
    // ── ZXing (QR codes) ────────────────────────────────────────────────
    implementation("com.google.zxing:core:3.5.3")
    // ── CameraX (QR scanner) ────────────────────────────────────────────
    implementation("androidx.camera:camera-camera2:1.4.1")
    implementation("androidx.camera:camera-lifecycle:1.4.1")
    implementation("androidx.camera:camera-view:1.4.1")
    // ── Biometric ───────────────────────────────────────────────────────
    implementation("androidx.biometric:biometric:1.2.0-alpha05")
    // ── AndroidX Core ───────────────────────────────────────────────────
    implementation("androidx.core:core-ktx:1.15.0")
    // ── AndroidX AppCompat — per-app language preferences API ───────────
    //
    // Added in A14 Picker phase. AppCompat is the canonical owner of
    // per-app locale state on Android. On API 33+ it delegates to the
    // platform LocaleManager; on API 26–32 it persists via its own
    // AppLocalesMetadataHolderService (declared in AndroidManifest.xml).
    //
    // We don't actually use any AppCompat themes, AppCompatActivity-only
    // widgets, or the AppCompat resource overlay — we use only the
    // AppCompatDelegate.setApplicationLocales() static method. But
    // pulling in the library is necessary for the Activity recreation
    // on locale change to fire correctly on older API levels.
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.security:security-crypto:1.1.0-alpha06")
    // ── In-App Review (Play Store rating prompt) — PLAY FLAVOR ONLY ─────
    //     Scoped to the play source set so the foss flavor (F-Droid /
    //     IzzyOnDroid / direct APK) carries no Google Play dependency. The
    //     foss flavor supplies its own RateAppHelper in src/foss that opens
    //     the public listing instead of the Play in-app review sheet.
    "playImplementation"("com.google.android.play:review-ktx:2.0.2")
    // ── Chrome Custom Tabs (open web links cleanly) ─────────────────────
    implementation("androidx.browser:browser:1.8.0")
    // ── Drag-to-reorder for the keyring (manual sort mode) ──────────────
    implementation("sh.calvin.reorderable:reorderable:2.4.0")
    // ── Testing ─────────────────────────────────────────────────────────
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test.espresso:espresso-core:3.6.1")
    // 4.0.0 Succession Phase 1 — ServiceTestRule for the provider
    // handshake instrumented test (binds PGPonyOpenPgpService in-process).
    androidTestImplementation("androidx.test:rules:1.6.1")
    androidTestImplementation(platform("androidx.compose:compose-bom:2024.12.01"))
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    // RC3 §K: registers ComponentActivity in the debug manifest so
    // createAndroidComposeRule<ComponentActivity> can launch it.
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}

// 4.6.2: fail the build when a translation's format arguments do not match English.
// For every values-<qualifier>/strings.xml under src/main/res, each <string> is
// compared with the same key in values/strings.xml:
//   - a <string> must use exactly the same set of format arguments (%1$s, %2$d...)
//     as English. A missing argument drops information, an extra one or a changed
//     type (s vs d) can crash String.format at runtime;
//   - each <plurals> item may use only arguments that appear in the English plural,
//     and "other" must keep all of them;
//   - a plural must provide every quantity its language needs (table below; "other"
//     for everything not listed);
//   - a key that does not exist in values/ is an error.
// A string missing from a translation is fine: Android falls back to English.
// Wired in front of preBuild, so it runs on every build, F-Droid's included. It only
// reads resources and never changes the APK. It lives here rather than in a separate
// script plugin because lint's Kotlin analysis crashes on a second .gradle.kts file.
val stringFormatResDir: File = file("src/main/res")
val stringFormatMarker = layout.buildDirectory.file("stringFormatCheck/ok")

val checkStringFormats = tasks.register("checkStringFormats") {
    group = "verification"
    description = "Compares the format arguments of every translated string with values/."
    val resDir = stringFormatResDir
    val marker = stringFormatMarker
    inputs.dir(resDir).withPropertyName("res")
    outputs.file(marker).withPropertyName("marker")
    doLast {
        val spec = Regex("""%(?:(\d+)\$)?[-#+ 0,(]*\d*(?:\.\d+)?([a-zA-Z%])""")
        val required = mapOf(
            "uk" to listOf("one", "few", "many", "other"),
            "ru" to listOf("one", "few", "many", "other"),
            "tr" to listOf("one", "other"),
        )

        fun specs(text: String): Set<String> = spec.findAll(text)
            .filter { it.groupValues[2] != "%" }
            .map { (it.groupValues[1].ifEmpty { "?" }) + "$" + it.groupValues[2].lowercase() }
            .toSet()

        fun elements(parent: org.w3c.dom.Node, tag: String): List<Element> {
            val list = parent.childNodes
            return (0 until list.length).map { list.item(it) }
                .filterIsInstance<Element>().filter { it.tagName == tag }
        }

        fun load(f: File): Map<String, Element> {
            val factory = DocumentBuilderFactory.newInstance()
            factory.isExpandEntityReferences = false
            val root = factory.newDocumentBuilder().parse(f).documentElement
            return (elements(root, "string") + elements(root, "plurals"))
                .associateBy { it.getAttribute("name") }
        }

        val base = load(File(resDir, "values/strings.xml"))
        val errors = mutableListOf<String>()
        val localeDirs = resDir.listFiles { d -> d.isDirectory && d.name.startsWith("values-") }
            ?.sortedBy { it.name }.orEmpty()
        for (dir in localeDirs) {
            val file = File(dir, "strings.xml")
            if (!file.exists()) continue
            val qualifier = dir.name.removePrefix("values-")
            for ((key, el) in load(file)) {
                val en = base[key]
                val where = "${dir.name}/strings.xml: $key"
                if (en == null) { errors += "$where is not in values/strings.xml"; continue }
                if (en.tagName != el.tagName) { errors += "$where is a ${el.tagName}, English is a ${en.tagName}"; continue }
                if (el.tagName == "string") {
                    val want = specs(en.textContent)
                    val got = specs(el.textContent)
                    if (got != want) errors += "$where uses ${got.sorted()}, English uses ${want.sorted()}"
                } else {
                    val allowed = elements(en, "item").flatMap { specs(it.textContent) }.toSet()
                    val items = elements(el, "item")
                    for (item in items) {
                        val q = item.getAttribute("quantity")
                        val got = specs(item.textContent)
                        if (!allowed.containsAll(got)) errors += "$where[$q] uses ${got.sorted()}, English allows ${allowed.sorted()}"
                        if (q == "other" && !got.containsAll(allowed)) errors += "$where[other] must keep ${allowed.sorted()}"
                    }
                    val have = items.map { it.getAttribute("quantity") }.toSet()
                    for (q in required[qualifier] ?: listOf("other")) {
                        if (q !in have) errors += "$where is missing the \"$q\" quantity"
                    }
                }
            }
        }
        if (errors.isNotEmpty()) {
            throw GradleException(
                "String format check failed (${errors.size}):\n" + errors.joinToString("\n") { "  $it" }
            )
        }
        marker.get().asFile.apply { parentFile.mkdirs(); writeText("ok\n") }
    }
}

tasks.matching { it.name == "preBuild" }.configureEach { dependsOn(checkStringFormats) }

// Forward selected -D properties to the forked unit-test JVM. Gradle does NOT
// propagate command-line system properties to the test JVM by default, so the
// gated interop harnesses (-DrunInterop=true) and their passphrases
// (-DiosSecPass=...) would otherwise never see them. Only these keys are
// forwarded; changing one invalidates the test task so it re-runs.
tasks.withType<Test>().configureEach {
    listOf("runInterop", "iosSecPass").forEach { k ->
        System.getProperty(k)?.let { systemProperty(k, it) }
    }
}
