// PGPonyOpenPgpService.kt
// PGPony Android — 4.0.0 Succession Phase 1 (OpenPGP API provider)
//
// The exported OpenPGP API provider service — the headline surface of
// the 4.0.0 release. Client apps (Thunderbird for Android, K-9 Mail,
// Password Store, Conversations) discover providers by resolving the
// "org.openintents.openpgp.IOpenPgpService2" intent action, bind, and
// drive everything through IOpenPgpService2.execute(Intent, PFD, pipeId).
//
// Phase 1 scope — handshake + identity only:
//   • API-version negotiation (versions 7–11, matching OpenKeychain)
//   • signature-pinned per-package authorization with a first-use
//     consent flow (RESULT_CODE_USER_INTERACTION_REQUIRED + a
//     PendingIntent to ApiConsentActivity — the API's standard pattern)
//   • ACTION_CHECK_PERMISSION (the client "am I connected?" probe)
//   • ACTION_GET_KEY_IDS (public-key lookup by email user id)
//   • every crypto action (ENCRYPT / SIGN_AND_ENCRYPT / DECRYPT_VERIFY /
//     DETACHED_SIGN / CLEARTEXT_SIGN / GET_KEY / GET_SIGN_KEY_ID / …)
//     returns a descriptive not-yet-implemented OpenPgpError — wired to
//     the real crypto layer in Phase 2.
//
// Security posture (plan §5 — largest new attack surface in the app):
//   • no default-allow: every package hits the consent flow once, and
//     the signature pin is re-checked on EVERY call
//   • unauthorized callers learn nothing: no key material, no key
//     counts, not even "wrong API version" before authorization runs
//     (version check is the one exception — it leaks only that PGPony
//     speaks versions 7–11, which the manifest already advertises)
//   • the binder identity (Binder.getCallingUid) is the source of truth
//     for WHO is calling — never an Intent extra
//
// Threading: execute() runs on a binder pool thread, never the main
// thread. The Room DAO calls are wrapped in runBlocking — acceptable
// because binder threads are made for exactly this kind of synchronous
// remote call, and every DB op here is a single-row lookup.

package com.pgpony.android.provider

import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.os.Binder
import android.os.IBinder
import android.os.ParcelFileDescriptor
import com.pgpony.android.PGPonyApp
import com.pgpony.android.crypto.PGPCryptoError
import com.pgpony.android.crypto.PGPCryptoService
import com.pgpony.android.crypto.SignerEvaluator
import com.pgpony.android.crypto.SignerStatus
import com.pgpony.android.crypto.pqc.CompositeSignerGate
import com.pgpony.android.data.KeyDeduplicationService
import com.pgpony.android.crypto.SigningError
import com.pgpony.android.crypto.SigningService
import com.pgpony.android.crypto.VerificationResult
import com.pgpony.android.crypto.VerifyService
import com.pgpony.android.autocrypt.AutocryptPeerStore
import com.pgpony.android.autocrypt.AutocryptRecommendation
import com.pgpony.android.data.repository.KeyRepository
import com.pgpony.android.i18n.ErrorText
import kotlinx.coroutines.runBlocking
import org.openintents.openpgp.AutocryptPeerUpdate
import org.openintents.openpgp.IOpenPgpService2
import org.openintents.openpgp.OpenPgpDecryptionResult
import org.openintents.openpgp.OpenPgpError
import org.openintents.openpgp.OpenPgpMetadata
import org.openintents.openpgp.OpenPgpSignatureResult
import org.openintents.openpgp.util.OpenPgpApi
import java.util.concurrent.ConcurrentHashMap

/** 4.6.0 (item 17.2): cacheDir subdirectory where held provider plaintext
 *  spills until its integrity check passes. Cleared at provider-process start. */
internal const val HOLD_DIR_NAME = "provider_hold"

class PGPonyOpenPgpService : Service() {

    /**
     * API versions this provider accepts. Clients send
     * EXTRA_API_VERSION on every call; anything outside this set gets
     * OpenPgpError.INCOMPATIBLE_API_VERSIONS.
     *
     * P1 Fix1: 7..11 → 7..12. The plan doc said "versions 7–11 as
     * implemented by OpenKeychain", but that described the 2024-frozen
     * 6.0.4 release; Thunderbird for Android's openpgp-api fork sends
     * API_VERSION = 12 (verified in thunderbird-android source), and
     * OpenKeychain master accepts Arrays.asList(7..12) with 12 =
     * API_VERSION_WITH_AUTOCRYPT. Version 12 adds the Autocrypt
     * actions — new actions, not changed semantics — and those are
     * honestly stubbed here until Phase P4, so accepting 12 is
     * correct. Without this, Thunderbird's compose screen shows
     * "Crypto provider uses incompatible version."
     */
    private val supportedApiVersions = 7..12

    /**
     * P2c Fix4: hard ceiling on payload size for HARDWARE-CARD operations
     * through the provider. The card is only tapped at the END of an
     * encrypt/sign (the signature is the last packet), so it sits
     * CONNECTED BUT IDLE for the whole time BC processes the payload —
     * and an NFC link with no traffic goes stale ("Tag is out of date")
     * on a large file. This is an architectural limit of the card flow
     * (the in-app card path has it too), not something streaming fixes:
     * the real answer is a two-phase hash-then-tap-to-sign flow, tracked
     * as a follow-up. Until then, above this size the provider returns a
     * clear "use a software key" error instead of hanging. Software keys
     * stream unbounded (P2d), so large attachments have a working path.
     */
    private val cardOpMaxBytes = 8L * 1024 * 1024

    private val repo: KeyRepository
        get() = (application as PGPonyApp).keyRepository

    private val crypto: PGPCryptoService
        get() = PGPCryptoService.shared

    private val autocryptStore: AutocryptPeerStore
        get() = (application as PGPonyApp).autocryptPeerStore

    // SigningService (not crypto.sign) for the sign-only actions:
    // its buildSignatureGenerator throws TYPED SigningErrors
    // (PassphraseRequired / InvalidPassphrase) which drive the
    // passphrase-prompt flow, whereas crypto.sign() wraps everything
    // into a generic SigningFailed.
    private val signing: SigningService
        get() = SigningService.shared

    private val verifier: VerifyService
        get() = VerifyService.shared

    private val authorizer: ApiClientAuthorizer by lazy {
        ApiClientAuthorizer(
            dao = (application as PGPonyApp).database.apiClientDao(),
            signatureSha256Of = ApiClientAuthorizer.platformSignatureLookup(packageManager)
        )
    }

    /**
     * Output pipes created by createOutputPipe, keyed by
     * "callingUid/pipeId" so concurrent clients can't collide or steal
     * each other's pipes. The WRITE end is held here for the matching
     * execute() call; the READ end is returned to the client.
     * Phase 1's implemented actions produce no stream output, but the
     * plumbing is contract-complete so Phase 2 only adds crypto.
     */
    private val outputPipes = ConcurrentHashMap<String, ParcelFileDescriptor>()

    /**
     * 4.6.0 (item 17.7): createOutputPipe is reachable by any app that binds,
     * before any consent check, and each call holds two file descriptors until
     * a matching execute() consumes it. Cap what one caller may hold, close a
     * write end that a reused pipe id replaces, and when the cap is hit close
     * that caller's stale write ends so its descriptors are reclaimed. A real
     * client creates one pipe per execute().
     */
    private val maxPipesPerUid = 32

    private val binder = object : IOpenPgpService2.Stub() {

        override fun createOutputPipe(pipeId: Int): ParcelFileDescriptor {
            val uid = Binder.getCallingUid()
            val prefix = "$uid/"
            if (outputPipes.keys.count { it.startsWith(prefix) } >= maxPipesPerUid) {
                outputPipes.keys.filter { it.startsWith(prefix) }.forEach { k ->
                    outputPipes.remove(k)?.let { runCatching { it.close() } }
                }
                throw IllegalStateException("Too many open output pipes for this client")
            }
            val pipe = ParcelFileDescriptor.createReliablePipe()
            outputPipes.put("$prefix$pipeId", pipe[1])?.let { runCatching { it.close() } }
            return pipe[0]
        }

        override fun execute(data: Intent, input: ParcelFileDescriptor?, pipeId: Int): Intent {
            // 4.1.0, issue #9 (yuyuchen2) — set the class loader BEFORE
            // anything reads an extra.
            //
            // An Intent that arrives over Binder carries its extras as an
            // unparsed blob and unparcels them lazily using the FRAMEWORK
            // class loader. Every framework type resolves; no app type does.
            // `org.openintents.openpgp.AutocryptPeerUpdate` is an app type on
            // both sides of this boundary, so reading it in
            // updateAutocryptPeer threw, ON OUR SIDE:
            //
            //   BadParcelableException: ClassNotFoundException when
            //   unmarshalling: org.openintents.openpgp.AutocryptPeerUpdate
            //
            // That crossed back as a Binder exception, the client's OpenPgpApi
            // wrapper caught it, and the user saw "OpenPgp error -1:
            // ClassNotFoundException when unmarshalling…". Error -1 is
            // CLIENT_SIDE_ERROR, so the report reads as the mail app's fault.
            // It is not.
            //
            // This is NOT the 4.0.4 R8 bug wearing the same exception text.
            // That one renamed our class names on the way OUT; keep rules
            // fixed it. Here the name is intact and nothing told the Bundle
            // where to look for it, so debug builds fail identically and no
            // amount of keep rules helps. FairEmail is the client that
            // surfaces it because it sends ACTION_UPDATE_AUTOCRYPT_PEER around
            // a decrypt; OpenKeychain works because it sets this exact loader
            // at the top of its own dispatcher.
            data.setExtrasClassLoader(this@PGPonyOpenPgpService.classLoader)

            val pipeKey = "${Binder.getCallingUid()}/$pipeId"
            val output = outputPipes.remove(pipeKey)
            try {
                return executeInternal(data, input, output, Binder.getCallingUid())
            } catch (t: Throwable) {
                // Nothing may cross the Binder as an exception. What escapes
                // here is reported by the client as CLIENT_SIDE_ERROR (-1),
                // which points the user at their mail app for a fault in
                // ours — exactly how issue #9 was misfiled for a week. Report
                // it as ours, with the text intact so a log still identifies
                // it. OutOfMemoryError included: a 45 MB attachment must fail
                // as an error, not as a dead binder call.
                return errorResult(
                    OpenPgpError.GENERIC_ERROR,
                    t.message ?: t.javaClass.simpleName
                )
            } finally {
                // Phase 1 actions never write stream output; close both
                // ends so the client's read sees EOF instead of a hang.
                try { input?.close() } catch (ignored: Exception) {}
                try { output?.close() } catch (ignored: Exception) {}
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder = binder

    // ── Dispatch ───────────────────────────────────────────────────────

    private fun executeInternal(
        data: Intent,
        input: ParcelFileDescriptor?,
        output: ParcelFileDescriptor?,
        callingUid: Int
    ): Intent {
        // 1) API version gate.
        val version = data.getIntExtra(OpenPgpApi.EXTRA_API_VERSION, -1)
        if (version !in supportedApiVersions) {
            return errorResult(
                OpenPgpError.INCOMPATIBLE_API_VERSIONS,
                "PGPony supports OpenPGP API versions " +
                    "${supportedApiVersions.first}–${supportedApiVersions.last}, " +
                    "client sent $version"
            )
        }

        // 2) Resolve the calling package from the binder uid — the only
        //    caller identity that can't be spoofed by an extra.
        val callingPackage = packageManager.getPackagesForUid(callingUid)?.firstOrNull()
            ?: return errorResult(
                OpenPgpError.GENERIC_ERROR,
                "Could not resolve calling package for uid $callingUid"
            )

        // 3) Authorization (signature-pinned, re-checked every call).
        when (runBlocking { authorizer.authorize(callingPackage, com.pgpony.android.data.ApiClientEntity.SCOPE_OPENPGP) }) {
            ApiClientAuthorizer.Decision.AUTHORIZED -> Unit // fall through

            ApiClientAuthorizer.Decision.UNKNOWN ->
                return consentRequiredResult(callingPackage)

            ApiClientAuthorizer.Decision.SIGNATURE_MISMATCH ->
                return errorResult(
                    OpenPgpError.GENERIC_ERROR,
                    "The signature of $callingPackage does not match the one " +
                        "authorized in PGPony. If you reinstalled or updated this " +
                        "app from a different source, remove it under PGPony " +
                        "Settings → Connected apps and connect again."
                )

            ApiClientAuthorizer.Decision.UNRESOLVABLE ->
                return errorResult(
                    OpenPgpError.GENERIC_ERROR,
                    "Could not read the signing certificate of $callingPackage"
                )
        }

        // #51: pick the signing key when the choice is real. Two of the
        // user's own signing keys can share one address (e.g. a modern Ed25519
        // key and a legacy RSA key on the same email); signing one of them
        // silently, locked to the client's cached key, was the reported bug.
        // When the address is ambiguous we ask once and remember the pick for
        // that address, so later sends from it are silent (RandomNam3). The
        // "ask which key to sign with" toggle forces the prompt every send,
        // which is also how the user changes a remembered pick. Skipped once
        // the picker has resumed the op (EXTRA_SIGN_CHOICE_MADE) — that resume
        // is where the pick is persisted.
        val signActions = setOf(
            OpenPgpApi.ACTION_SIGN_AND_ENCRYPT,
            OpenPgpApi.ACTION_CLEARTEXT_SIGN,
            OpenPgpApi.ACTION_SIGN,
            OpenPgpApi.ACTION_DETACHED_SIGN
        )
        if (data.action in signActions) {
            // 4.8.5 (#133): a mail app that sends a fresh request after the
            // per-send pick drops the picker's marker, and PGPony asked again,
            // every time. The pick kept for this app (PerSendSignChoice) now
            // stands in for the marker, once.
            if (data.getBooleanExtra(ProviderKeyPickerActivity.EXTRA_SIGN_CHOICE_MADE, false)) {
                PerSendSignChoice.clear(callingPackage, data.action)
            } else {
                PerSendSignChoice.take(callingPackage, data.action)?.let { keyId ->
                    data.putExtra(OpenPgpApi.EXTRA_SIGN_KEY_ID, keyId)
                    data.putExtra(ProviderKeyPickerActivity.EXTRA_SIGN_CHOICE_MADE, true)
                }
            }
            if (data.getBooleanExtra(ProviderKeyPickerActivity.EXTRA_SIGN_CHOICE_MADE, false)) {
                // Resumed after a pick. In auto-ask mode (the toggle off) the pick
                // becomes this address's pinned key, so later sends are silent. In
                // "ask every time" mode the pick is for this one send only and is
                // NOT pinned — otherwise the first pick would end the asking.
                if (!askSignKeyEachSend()) {
                    val chosen = data.getLongExtra(OpenPgpApi.EXTRA_SIGN_KEY_ID, 0L)
                    val email = sendIdentityEmail(data)
                    if (chosen != 0L && !email.isNullOrBlank()) rememberSignKeyFor(email, chosen)
                }
            } else {
                val email = sendIdentityEmail(data)
                // An explicit per-address key — pinned in Connected apps, or
                // remembered from an earlier auto-ask — wins, even over the "ask
                // which key to sign with" toggle. So that toggle only prompts for
                // addresses the user has not pinned.
                val pinned = email?.let { validatedRememberedKey(it) }
                when {
                    pinned != null -> data.putExtra(OpenPgpApi.EXTRA_SIGN_KEY_ID, pinned)
                    askSignKeyEachSend() && signingCandidateCount() > 1 ->
                        // Always-ask: show ALL signing keys, unscoped, so a
                        // single identity with several addresses (catch-all) can
                        // still reach every key (RandomNam3, #51).
                        return perSendSignKeyInteraction(data, callingPackage, scopeToAddress = false)
                    email != null && countSigningKeysForEmail(email) > 1 ->
                        return perSendSignKeyInteraction(data, callingPackage)
                }
            }
        }

        // 4.8.1 (#121): the user's armor comment setting, read fresh for every
        // operation. This process skips ArmorCommentStore.startCaching, so
        // ArmorCommentHeader.current holds the seeded default until it is read
        // from disk. #57 refreshed it before encrypting only, so a signature
        // (clear-signed or detached, as K-9 sends) kept the default comment
        // with the setting off. The card activities run in this process too
        // and use the same value.
        refreshArmorComment()

        // 4) Action dispatch.
        return when (data.action) {
            OpenPgpApi.ACTION_CHECK_PERMISSION -> successResult()

            OpenPgpApi.ACTION_GET_KEY_IDS -> getKeyIds(data, callingPackage)

            // P2a-1 — signing-key selection (Thunderbird's "Configure
            // end-to-end key").
            OpenPgpApi.ACTION_GET_SIGN_KEY_ID -> getSignKeyId(data, callingPackage)

            // P2a-2 — the send path.
            OpenPgpApi.ACTION_ENCRYPT -> encryptOp(data, input, output, withSignature = false, callingPackage = callingPackage)
            OpenPgpApi.ACTION_SIGN_AND_ENCRYPT -> encryptOp(data, input, output, withSignature = true, callingPackage = callingPackage)
            OpenPgpApi.ACTION_CLEARTEXT_SIGN -> cleartextSign(data, input, output, callingPackage)
            // ACTION_SIGN is the deprecated alias for cleartext sign
            // (see OpenPgpApi.java) — same handler.
            OpenPgpApi.ACTION_SIGN -> cleartextSign(data, input, output, callingPackage)
            OpenPgpApi.ACTION_DETACHED_SIGN -> detachedSign(data, input, callingPackage)

            // P2a-2 Fix1 — recipient crypto-capability probe. Without
            // this, Thunderbird's compose lock says "recipients don't
            // support this feature" for EVERY recipient and encryption
            // can never be enabled.
            OpenPgpApi.ACTION_QUERY_AUTOCRYPT_STATUS -> queryAutocryptStatus(data)

            // P2b-1 — the receive path.
            OpenPgpApi.ACTION_DECRYPT_VERIFY ->
                withSignerLookup(decryptVerify(data, input, output, metadataOnly = false, callingPackage = callingPackage), data)
            OpenPgpApi.ACTION_DECRYPT_METADATA ->
                withSignerLookup(decryptVerify(data, input, output, metadataOnly = true, callingPackage = callingPackage), data)

            // P2b-2 — public-key export (clients' "show/fetch signer key").
            OpenPgpApi.ACTION_GET_KEY -> getKey(data, output)

            // ── Remaining Phase 2 actions — contract-visible, stubbed ──
            OpenPgpApi.ACTION_UPDATE_AUTOCRYPT_PEER -> updateAutocryptPeer(data)

            // 4.8.2 (item 1): PGPony's own actions (PGPonyActions), for StegPony.
            PGPonyActions.ACTION_GET_CAPABILITIES -> capabilitiesResult()
            PGPonyActions.ACTION_X25519_KEYS -> x25519Keys()
            PGPonyActions.ACTION_X25519_AGREE -> x25519Agree(data, callingPackage)

            OpenPgpApi.ACTION_GET_SIGN_KEY_ID_LEGACY,
            OpenPgpApi.ACTION_BACKUP ->
                errorResult(
                    OpenPgpError.GENERIC_ERROR,
                    "PGPony does not implement ${data.action} yet — crypto " +
                        "operations arrive in the next release phase."
                )

            else -> errorResult(
                OpenPgpError.GENERIC_ERROR,
                "Unknown OpenPGP API action: ${data.action}"
            )
        }
    }

    // ── Actions ────────────────────────────────────────────────────────

    /**
     * ACTION_GET_KEY_IDS — map email user ids (EXTRA_USER_IDS) to the
     * 64-bit key ids of held public keys. Key-id derivation is
     * version-aware via PGPKeyEntity.longKeyId (v4 trailing 16 hex
     * chars, v6 leading 16 — never slice the fingerprint here).
     *
     * Phase 1 returns exact userEmail matches only. The Phase 2 pass
     * adds the OpenKeychain "download missing key / select ambiguous
     * key" PendingIntent flows on top (plan Phase 2 + §6 Q7 route the
     * lookups through the Phase 5a multi-server directory).
     */
    /**
     * 4.6.0 (item 17.4): the keys an address resolves to for encryption.
     * P2c Fix2 still holds for the user's own keys: every non-revoked,
     * user-managed key for the address is used (software and card copies of
     * the same identity). A key that arrived only through Autocrypt (an email
     * header, gossip, or this API) never joins them: when any user-managed
     * key exists, Autocrypt-origin keys are left out entirely; when none
     * does, only the key Autocrypt designates for the peer is used, never
     * every key that happens to carry the address.
     */
    private suspend fun recipientCandidates(email: String): List<com.pgpony.android.data.PGPKeyEntity> {
        // 4.7.0 (item 10): a key marked Don't use is never picked for an address.
        val all = repo.getByAnyUserEmail(email).filter { !it.isRevoked && it.trustLevel != com.pgpony.android.data.TrustLevel.DONT_USE }
        val userManaged = all.filter { it.autocryptImportedAt == null }
        if (userManaged.isNotEmpty()) return userManaged
        if (all.isEmpty()) return all
        val designated = runCatching {
            autocryptStore.designatedKeyFingerprint(email)
        }.getOrNull()
        val pick = all.firstOrNull { designated != null && it.fingerprint.equals(designated, ignoreCase = true) }
            ?: all.maxByOrNull { it.autocryptImportedAt ?: 0L }
        return listOfNotNull(pick)
    }

    private fun getKeyIds(data: Intent, callingPackage: String): Intent {
        val userIds = data.getStringArrayExtra(OpenPgpApi.EXTRA_USER_IDS) ?: emptyArray()
        // 4.7.0 (item 41, #25): FairEmail decides "no key found" from this
        // answer and never reaches encrypt, so the recipient review is offered
        // here too, as OpenKeychain's getKeyIdsImpl does. An address with no
        // usable key (none held, or only one marked Don't use) opens the
        // review; the re-run carries EXTRA_KEY_IDS_SELECTED.
        val missing = mutableListOf<String>()
        val dontUse = mutableListOf<String>()
        // 4.7.0 RC6 (item 67): fingerprint -> the address that includes it.
        val included = LinkedHashMap<String, String>()
        val resolvedIds: List<Long> = runBlocking {
            val ids = mutableListOf<Long>()
            userIds.forEach { raw ->
                val email = raw.substringAfterLast('<').substringBefore('>').trim()
                    .ifEmpty { raw.trim() }
                // 4.2.1 (#27): match ANY user id, not just the primary,
                // so a secondary identity (4.2.0 #29) resolves here and
                // the client is offered encryption to it.
                // 4.7.0 (item 41): a key marked Don't use is no longer handed
                // over when it is the only one for the address (the item 10
                // fallback); the review shows that address as Don't use and
                // offers the other keys instead. encryptOp still refuses a
                // Don't use key id a client sends it directly.
                val pick = recipientCandidates(email).firstOrNull()
                val pickId = pick?.let { RecipientReview.keyIdOf(it) }
                if (pickId != null) {
                    ids += pickId
                    pick?.let { included.putIfAbsent(it.fingerprint, email) }
                } else {
                    when (RecipientReview.reasonForAddress(false, repo.getByAnyUserEmail(email))) {
                        RecipientReview.Reason.DONT_USE -> dontUse += email
                        RecipientReview.Reason.MISSING -> missing += raw
                    }
                }
            }
            ids
        }
        // Opportunistic callers ("encrypt if possible") get the partial answer
        // without a prompt, the same as encryptOp keeps them silent.
        val opportunistic = data.getBooleanExtra(OpenPgpApi.EXTRA_OPPORTUNISTIC_ENCRYPTION, false)
        // 4.7.0 (item 56, #25): a later request for the same addresses reuses
        // the picks from this app's last review.
        val reviewed = missing + dontUse
        // 4.8.1: a request with no addresses never reuses a recalled pick, so
        // it always reaches the picker.
        val selectedKeyIds: LongArray? =
            if (opportunistic) null
            else data.getLongArrayExtra(OpenPgpApi.EXTRA_KEY_IDS_SELECTED)
                ?: if (RecipientReview.mayRecall(userIds.size, opportunistic)) recalledPicks(callingPackage, reviewed) else null
        when (
            RecipientReview.keyIdsStep(
                userIds.size, opportunistic, selectedKeyIds != null, missing.size + dontUse.size
            )
        ) {
            RecipientReview.KeyIdsStep.ANSWER_SELECTION -> {
                // The re-run after the review or the picker: the same rules
                // as encryptOp. Every picked id must be usable, or the answer
                // is the same refusal.
                val picked: LongArray = selectedKeyIds
                    ?: return successResult().putExtra(OpenPgpApi.RESULT_KEY_IDS, resolvedIds.toLongArray())
                val selection = runBlocking {
                    RecipientReview.resolveSelected(picked, repo.getAllKeys(), allowExpiredKeys())
                }
                if (selection.refused.isNotEmpty()) {
                    return reviewKeyUnusableResult(selection.refused.map { RecipientReview.formatKeyId(it) })
                }
                // Nothing is remembered for a pick with no addresses
                // (RecipientReviewMemory ignores an empty address list).
                RecipientReviewMemory.shared.remember(callingPackage, reviewed, picked)
                return successResult().putExtra(
                    OpenPgpApi.RESULT_KEY_IDS,
                    RecipientReview.mergeKeyIds(resolvedIds, selection.accepted)
                )
            }
            // 4.8.1: no addresses at all, so the person picks public keys
            // (a client's "pick from a key app" button). The re-run carries
            // EXTRA_KEY_IDS_SELECTED and is answered above.
            RecipientReview.KeyIdsStep.PICK -> return publicKeyPickInteraction(data, callingPackage)
            RecipientReview.KeyIdsStep.REVIEW -> if (storageFailureMessage() == null) {
                return recipientReviewInteraction(data, callingPackage, missing, dontUse, included, forKeyIds = true)
            }
            RecipientReview.KeyIdsStep.ANSWER -> Unit
        }
        return successResult().putExtra(OpenPgpApi.RESULT_KEY_IDS, resolvedIds.toLongArray())
    }

    /**
     * 4.8.1: the public key picker for a GET_KEY_IDS with no user ids. It is
     * the recipient review in pick mode: the same keys (RecipientReview
     * .offeredKeys, so the re-run never refuses what it showed), nothing
     * ticked when it opens, and the same answer (the request plus
     * EXTRA_KEY_IDS_SELECTED, or RESULT_CANCELED).
     */
    private fun publicKeyPickInteraction(data: Intent, callingPackage: String): Intent {
        val pickIntent = Intent(this, ProviderRecipientReviewActivity::class.java).apply {
            putExtra(ProviderRecipientReviewActivity.EXTRA_API_DATA, data)
            putExtra(ProviderRecipientReviewActivity.EXTRA_PICK_KEYS, true)
            putExtra(ProviderRecipientReviewActivity.EXTRA_CLIENT_PACKAGE, callingPackage)
            // Its own scheme and request code, so it never replaces the
            // extras of a review's PendingIntent.
            setData(android.net.Uri.parse("pgpony-api-pickkeys://$callingPackage/${data.action}"))
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            6,
            pickIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return Intent().apply {
            putExtra(OpenPgpApi.RESULT_CODE, OpenPgpApi.RESULT_CODE_USER_INTERACTION_REQUIRED)
            putExtra(OpenPgpApi.RESULT_INTENT, pendingIntent)
        }
    }

    /**
     * ACTION_GET_SIGN_KEY_ID — P2a-1. Semantics ported from
     * OpenKeychain's getSignKeyIdImpl (verified against master source),
     * because OpenPgpKeyPreference-based clients depend on the exact
     * shape:
     *
     *   • a key-picker PendingIntent is attached to EVERY response
     *     (success included) — it's how the client's widget re-opens
     *     the picker to CHANGE an existing selection;
     *   • request carrying RESULT_SIGN_KEY_ID ("sign_key_id" — the
     *     re-execution after our picker returned) → SUCCESS echoing it;
     *   • otherwise → USER_INTERACTION_REQUIRED, with
     *     EXTRA_PRESELECT_KEY_ID as the currently-displayed key;
     *   • a non-zero key id additionally returns RESULT_PRIMARY_USER_ID
     *     and RESULT_KEY_CREATION_TIME (epoch ms; createdAt already is);
     *   • a non-zero key id that is NOT in the keyring is a hard error
     *     ("Signing key not found"), matching the reference.
     */
    private fun getSignKeyId(data: Intent, callingPackage: String): Intent {
        val result = Intent()

        val pickerIntent = Intent(this, ProviderKeyPickerActivity::class.java).apply {
            putExtra(ProviderKeyPickerActivity.EXTRA_API_DATA, data)
            putExtra(
                ProviderKeyPickerActivity.EXTRA_PRESELECT_USER_ID,
                data.getStringExtra(OpenPgpApi.EXTRA_USER_ID)
            )
            setData(android.net.Uri.parse("pgpony-api-signkey://$callingPackage"))
        }
        val pickerPendingIntent = PendingIntent.getActivity(
            this,
            1,
            pickerIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        result.putExtra(OpenPgpApi.RESULT_INTENT, pickerPendingIntent)

        val signKeyId: Long
        if (data.hasExtra(OpenPgpApi.RESULT_SIGN_KEY_ID)) {
            signKeyId = data.getLongExtra(
                OpenPgpApi.RESULT_SIGN_KEY_ID, ProviderKeyPickerActivity.KEY_ID_NONE
            )
            result.putExtra(OpenPgpApi.RESULT_CODE, OpenPgpApi.RESULT_CODE_SUCCESS)
        } else {
            signKeyId = data.getLongExtra(
                OpenPgpApi.EXTRA_PRESELECT_KEY_ID, ProviderKeyPickerActivity.KEY_ID_NONE
            )
            result.putExtra(
                OpenPgpApi.RESULT_CODE, OpenPgpApi.RESULT_CODE_USER_INTERACTION_REQUIRED
            )
        }
        result.putExtra(OpenPgpApi.RESULT_SIGN_KEY_ID, signKeyId)

        if (signKeyId != ProviderKeyPickerActivity.KEY_ID_NONE) {
            val entity = runBlocking { findEntityByKeyId(signKeyId) }
                ?: return errorResult(
                    OpenPgpError.GENERIC_ERROR,
                    "Signing key not found in the PGPony keyring"
                )
            // 4.8.5 RC3 (#143): the identity on this key that matches the
            // account (EXTRA_USER_ID), when it has one. Naming the primary
            // user ID made a client report a key on a secondary identity
            // as not matching the sender.
            val accountUserId = data.getStringExtra(OpenPgpApi.EXTRA_USER_ID)
            val shownUserId = accountUserId?.takeIf { it.isNotBlank() }
                ?.let { repo.userIdForEmail(entity.fingerprint, it) }
                ?: entity.userID
            result.putExtra(OpenPgpApi.RESULT_PRIMARY_USER_ID, shownUserId)
            result.putExtra(OpenPgpApi.RESULT_KEY_CREATION_TIME, entity.createdAt)
        }
        return result
    }

    /**
     * 4.8.0 RC5 (4q): true when [raw] (a secret key, a Bouncy Castle ring's
     * encoding or a raw composite key since 4.8.3) is protected and
     * [passphrase] does not unlock it. False when the check itself cannot run (an Argon2 S2K outside
     * the policy), so the original error is reported instead.
     */
    private fun wrongPassphraseFor(raw: ByteArray, passphrase: String): Boolean =
        runCatching {
            com.pgpony.android.crypto.SecretKeyCheck.exportNeedsPassphrase(raw) &&
                !com.pgpony.android.crypto.SecretKeyCheck.passphraseUnlocks(raw, passphrase.toCharArray())
        }.getOrDefault(false)

    private suspend fun findEntityByKeyId(keyId: Long) =
        repo.getAllKeys().firstOrNull { entity ->
            runCatching {
                java.lang.Long.parseUnsignedLong(entity.longKeyId, 16)
            }.getOrNull() == keyId
        }

    // ── P2a-2: the send path ───────────────────────────────────────────
    //
    // Buffered, not yet streamed: input is read fully, crypto runs on
    // byte arrays (the shape PGPCryptoService exposes today), output is
    // written in one pass. Fine for mail bodies and normal attachments;
    // the large-attachment streaming refactor (plan §5, "the main
    // unknown") converts these to stream-through when PGPCryptoService
    // grows streaming entry points — the provider signatures already
    // take PFDs, so only the middle changes.
    //
    // Signing-key unlock errors map to the API's interaction pattern:
    // PassphraseRequired / InvalidPassphrase → USER_INTERACTION_REQUIRED
    // + a PendingIntent to ProviderPassphraseActivity, which stores the
    // passphrase in the in-process ProviderPassphraseCache; the client
    // retries and the operation finds it. Wrong passphrase clears the
    // cached entry first so a stale value can't loop.

    // #57: expired keys are blocked from producing output
    // unless the user opts in. This runs in the :remote_api process, so read the
    // pref cross-process (MODE_MULTI_PROCESS re-reads the backing file) the way
    // ApiClientsScreen already does, to pick up a change made in main-process
    // Settings.
    private fun allowExpiredKeys(): Boolean =
        applicationContext
            .getSharedPreferences("pgpony_prefs", android.content.Context.MODE_MULTI_PROCESS)
            .getBoolean("allow_expired_keys", false)

    /** 4.8.1 (#121): re-read the armor comment setting from disk (see the dispatch). */
    private fun refreshArmorComment() {
        runBlocking {
            runCatching {
                com.pgpony.android.data.ArmorCommentStore.get(applicationContext).refreshFromDisk()
            }
        }
    }

    /** ACTION_ENCRYPT / ACTION_SIGN_AND_ENCRYPT. */
    private fun encryptOp(
        data: Intent,
        input: ParcelFileDescriptor?,
        output: ParcelFileDescriptor?,
        withSignature: Boolean,
        callingPackage: String
    ): Intent {
        // P2d: input is no longer read up front — the software path
        // streams it straight into the encryptor; only the card path
        // buffers (its request is parked for the NFC tap).
        if (input == null) {
            return errorResult(OpenPgpError.GENERIC_ERROR, "No input data provided")
        }
        val armor = data.getBooleanExtra(OpenPgpApi.EXTRA_REQUEST_ASCII_ARMOR, false)
        val filename = data.getStringExtra(OpenPgpApi.EXTRA_ORIGINAL_FILENAME)

        // Recipients: EXTRA_KEY_IDS (already-resolved ids) and/or
        // EXTRA_USER_IDS (email addresses), deduped by fingerprint.
        val requestedKeyIds = data.getLongArrayExtra(OpenPgpApi.EXTRA_KEY_IDS)
        val requestedUserIds = data.getStringArrayExtra(OpenPgpApi.EXTRA_USER_IDS)
        if ((requestedKeyIds == null || requestedKeyIds.isEmpty()) &&
            (requestedUserIds == null || requestedUserIds.isEmpty())
        ) {
            return errorResult(OpenPgpError.NO_USER_IDS, "No recipients provided")
        }

        val rings = LinkedHashMap<String, org.bouncycastle.openpgp.PGPPublicKeyRing>()
        // 4.7.0 RC6 (item 67): fingerprint -> the address or key id that includes it.
        val includedFor = LinkedHashMap<String, String>()
        val missing = mutableListOf<String>()
        // 4.7.0 (item 10): recipients the user marked Don't use. The mail app
        // cannot ask for the in-app confirmation, so such a key is never used.
        // 4.7.0 (item 41): an address whose only key is Don't use now opens the
        // recipient review; the refusal below remains for a storage failure.
        val dontUse = mutableListOf<String>()
        // 4.7.0 (item 41): a Don't use key the client names by key id. That is
        // an explicit choice of that key, so it keeps the item 10 refusal; only
        // an address whose sole key is Don't use goes to the review.
        val dontUseKeyIds = mutableListOf<String>()
        // 4.7.0 (item 41, #25): the re-run after the recipient review carries
        // the keys the user picked there. Opportunistic sends never open the
        // review, so a selection on one is ignored and that path stays as it was.
        val opportunistic = data.getBooleanExtra(OpenPgpApi.EXTRA_OPPORTUNISTIC_ENCRYPTION, false)
        val explicitSelected: LongArray? =
            if (opportunistic) null else data.getLongArrayExtra(OpenPgpApi.EXTRA_KEY_IDS_SELECTED)
        runBlocking {
            requestedKeyIds?.forEach { id ->
                val entity = findEntityByKeyId(id)?.takeIf { !it.isRevoked }
                if (entity?.trustLevel == com.pgpony.android.data.TrustLevel.DONT_USE) {
                    dontUseKeyIds += entity.userName.ifBlank { entity.userEmail.ifBlank { entity.shortFingerprint } }
                    return@forEach
                }
                val ring = entity?.let { repo.loadEncryptionRecipientRing(it.fingerprint) }
                if (ring != null) {
                    rings[entity.fingerprint] = ring
                    includedFor.putIfAbsent(entity.fingerprint, RecipientReview.formatKeyId(id))
                } else missing += String.format("0x%016X", id)
            }
            requestedUserIds?.forEach { raw ->
                val email = raw.substringAfterLast('<').substringBefore('>').trim()
                    .ifEmpty { raw.trim() }
                // P2c Fix2: encrypt to ALL non-revoked keys held for the
                // address, not firstOrNull(). With both a software and a
                // card-backed key for the same address (the developer's own setup),
                // taking the first key silently encrypted to whichever row
                // happened to sort first — a phone-to-phone mail signed by
                // the card ended up readable only by the software key.
                // Encrypting to every held key makes the message openable
                // by whichever is convenient (receive prefers software —
                // no NFC tap — but the card can always open it too).
                // 4.2.1 (#27): resolve across all user ids so encrypt to a
                // secondary identity actually finds the key — without this,
                // the getKeyIds fix above would offer encryption that then
                // failed here at send time.
                val matches = recipientCandidates(email)
                var added = false
                matches.forEach { entity ->
                    repo.loadEncryptionRecipientRing(entity.fingerprint)?.let { ring ->
                        rings[entity.fingerprint] = ring
                        includedFor.putIfAbsent(entity.fingerprint, email)
                        added = true
                    }
                }
                if (!added) {
                    val keysForAddress: List<com.pgpony.android.data.PGPKeyEntity> =
                        if (matches.isEmpty()) repo.getByAnyUserEmail(email) else emptyList()
                    when (RecipientReview.reasonForAddress(matches.isNotEmpty(), keysForAddress)) {
                        RecipientReview.Reason.DONT_USE -> dontUse += email
                        RecipientReview.Reason.MISSING -> missing += raw
                    }
                }
            }
        }
        if (dontUseKeyIds.isNotEmpty()) {
            if (!opportunistic) {
                return errorResult(
                    OpenPgpError.GENERIC_ERROR,
                    "Recipient key is marked Don't use in PGPony: ${dontUseKeyIds.joinToString(", ")}. " +
                        "Change its trust level in PGPony to encrypt to it."
                )
            }
            // Opportunistic: reported as missing below, as before.
            dontUse += dontUseKeyIds
        }
        // 4.7.0 (item 56, #25): the addresses this send would review, and the
        // picks from this app's last review of exactly those addresses.
        val reviewed = missing + dontUse
        val selectedKeyIds: LongArray? =
            if (opportunistic) null else explicitSelected ?: recalledPicks(callingPackage, reviewed)
        if (selectedKeyIds != null) {
            // 4.7.0 (item 41, #25): the user reviewed this send. Every picked id
            // must still be a key in the keyring that is not revoked, not
            // Don't use, and not expired unless expired keys are allowed;
            // anything else is refused rather than dropped. The picks join the
            // recipients already resolved (deduped by fingerprint), and the
            // addresses without a usable key are no longer an error for this send.
            val selection = runBlocking {
                RecipientReview.resolveSelected(selectedKeyIds, repo.getAllKeys(), allowExpiredKeys())
            }
            val unusable = selection.refused.map { RecipientReview.formatKeyId(it) }.toMutableList()
            RecipientReview.notYetResolved(rings.keys, selection.accepted).forEach { key ->
                val ring = repo.loadEncryptionRecipientRing(key.fingerprint)
                if (ring != null) {
                    rings[key.fingerprint] = ring
                } else {
                    unusable += RecipientReview.keyIdOf(key)?.let { RecipientReview.formatKeyId(it) } ?: key.shortFingerprint
                }
            }
            if (unusable.isNotEmpty()) {
                storageFailureMessage()?.let { return errorResult(OpenPgpError.GENERIC_ERROR, it) }
                return reviewKeyUnusableResult(unusable)
            }
            if (rings.isEmpty()) {
                return errorResult(OpenPgpError.NO_USER_IDS, "No recipients provided")
            }
            RecipientReviewMemory.shared.remember(callingPackage, reviewed, selectedKeyIds)
            missing.clear()
            dontUse.clear()
        }
        // 4.7.0 (item 41, #25): an address with no usable key (missing, or only
        // a Don't use key) opens the recipient review instead of failing the
        // send, as OpenKeychain does. A storage failure keeps its own error:
        // there every key looks missing and picking keys would not help.
        if (RecipientReview.needsReview(missing.size + dontUse.size, opportunistic, selectedKeyIds != null) &&
            storageFailureMessage() == null
        ) {
            return recipientReviewInteraction(data, callingPackage, missing, dontUse, includedFor)
        }
        if (dontUse.isNotEmpty() &&
            !data.getBooleanExtra(OpenPgpApi.EXTRA_OPPORTUNISTIC_ENCRYPTION, false)
        ) {
            return errorResult(
                OpenPgpError.GENERIC_ERROR,
                "Recipient key is marked Don't use in PGPony: ${dontUse.joinToString(", ")}. " +
                    "Change its trust level in PGPony to encrypt to it."
            )
        }
        missing += dontUse
        if (missing.isNotEmpty()) {
            // Opportunistic mode (Autocrypt-style "encrypt if possible")
            // gets its dedicated error id so clients silently fall back
            // to plaintext; the normal path gets a readable list. The
            // OpenKeychain download-missing-key PendingIntent flow lands
            // with the Phase 5a multi-server directory (plan §6 Q7).
            return if (data.getBooleanExtra(OpenPgpApi.EXTRA_OPPORTUNISTIC_ENCRYPTION, false)) {
                errorResult(
                    OpenPgpError.OPPORTUNISTIC_MISSING_KEYS,
                    "Missing keys for: ${missing.joinToString()}"
                )
            } else if (storageFailureMessage() != null) {
                errorResult(OpenPgpError.GENERIC_ERROR, storageFailureMessage()!!)
            } else {
                errorResult(
                    OpenPgpError.GENERIC_ERROR,
                    "No PGPony key found for: ${missing.joinToString()}. " +
                        "Import the recipient's public key in PGPony first."
                )
            }
        }

        // #57: refuse expired recipients unless the user opted in.
        if (!allowExpiredKeys()) {
            val expiredRecipients = runBlocking {
                val all = repo.getAllKeys()
                rings.keys.mapNotNull { fp ->
                    all.firstOrNull { it.fingerprint.equals(fp, ignoreCase = true) && it.isExpired }
                        ?.let { it.userName.ifBlank { it.userEmail.ifBlank { fp } } }
                }
            }
            if (expiredRecipients.isNotEmpty()) {
                return errorResult(
                    OpenPgpError.GENERIC_ERROR,
                    "Recipient key has expired: ${expiredRecipients.joinToString(", ")}. " +
                        "Enable \"Allow expired keys\" in PGPony settings to encrypt to it."
                )
            }
        }

        // Signing leg (SIGN_AND_ENCRYPT only).
        var signingRing: org.bouncycastle.openpgp.PGPSecretKeyRing? = null
        var signPassphrase: String? = null
        var signerFingerprint: String? = null
        var signKeyId = 0L
        var signKeyLabel = ""
        var compositeSign: SignResolve.Composite? = null
        if (withSignature) {
            when (val resolved = resolveSigningMaterial(data, callingPackage, rings.values)) {
                is SignResolve.Fail -> return resolved.response
                is SignResolve.Composite -> {
                    if (!allowExpiredKeys() && resolved.entity.isExpired) {
                        return errorResult(
                            OpenPgpError.GENERIC_ERROR,
                            "Signing key has expired. Enable \"Allow expired keys\" in PGPony settings to sign with it."
                        )
                    }
                    compositeSign = resolved
                    signKeyId = resolved.keyId
                    signKeyLabel = resolved.label
                }
                is SignResolve.Card -> {
                    if (!allowExpiredKeys() && resolved.entity.isExpired) {
                        return errorResult(
                            OpenPgpError.GENERIC_ERROR,
                            "Signing key has expired. Enable \"Allow expired keys\" in PGPony settings to sign with it."
                        )
                    }
                    // P2c: the entire sign+encrypt runs during the NFC
                    // tap (the card must be present while BC signs), so
                    // park the request and round-trip via the card
                    // activity; a completed op is served on retry.
                    // (Card path buffers by design — P2d streaming is
                    // for the software leg only.)
                    val plaintext = readAll(input)
                        ?: return errorResult(OpenPgpError.GENERIC_ERROR, "No input data provided")
                    if (plaintext.size > cardOpMaxBytes) return cardTooLargeError()
                    val opKey = ProviderCardOpStore.opKey(
                        OpenPgpApi.ACTION_SIGN_AND_ENCRYPT, resolved.keyId, armor,
                        filename, rings.keys.toList(), plaintext
                    )
                    ProviderCardOpStore.consumeCompleted(opKey)?.let { done ->
                        streamCardResult(done, output)
                        return successResult()
                    }
                    ProviderCardOpStore.putPending(
                        ProviderCardOpStore.PendingOp(
                            opKey = opKey,
                            action = OpenPgpApi.ACTION_SIGN_AND_ENCRYPT,
                            input = plaintext,
                            cardEntityFingerprint = resolved.entity.fingerprint,
                            armor = armor,
                            filename = filename,
                            recipientFingerprints = rings.keys.toList(),
                            senderAddress = null,
                            // Card ops: compress only if the client asked
                            // AND it's not a big attachment (keeps the NFC
                            // tag from going stale mid-ZLIB).
                            enableCompression = data.getBooleanExtra(
                                OpenPgpApi.EXTRA_ENABLE_COMPRESSION, false
                            ) && plaintext.size < 1 shl 20
                        )
                    )
                    return cardInteractionResult(opKey, data)
                }
                is SignResolve.Ok -> {
                    if (!allowExpiredKeys() && resolved.entity.isExpired) {
                        return errorResult(
                            OpenPgpError.GENERIC_ERROR,
                            "Signing key has expired. Enable \"Allow expired keys\" in PGPony settings to sign with it."
                        )
                    }
                    signingRing = resolved.ring
                    signPassphrase = resolved.passphrase
                    signerFingerprint = resolved.entity.fingerprint
                    signKeyId = resolved.keyId
                    signKeyLabel = resolved.label
                    // RC5 P1 (#34, EmanuelLoos — his diagnosis): the
                    // client sends ONE sign+encrypt covering outbound AND
                    // encrypt-to-self, so the client's configured key
                    // rides along as a recipient. If the signing default
                    // just substituted that key away (e.g. v6 → v4 for a
                    // classical recipient), leaving its ring in the
                    // recipient set embeds a composite PKESK that pre-v6
                    // clients cannot parse past — the recipient loses the
                    // WHOLE message even though their own packet is fine.
                    // So encrypt-to-self follows the substitution,
                    // unconditionally: the self-copy becomes readable by
                    // the substitute key instead. No toggle — a
                    // backwards-compatible message carrying a v6 PKESK
                    // defeats the slot's entire purpose.
                    if (resolved.entity.fingerprint != resolved.clientEntity.fingerprint &&
                        rings.containsKey(resolved.clientEntity.fingerprint)
                    ) {
                        repo.loadPublicKeyRing(resolved.entity.fingerprint)?.let { subRing ->
                            rings.remove(resolved.clientEntity.fingerprint)
                            rings[resolved.entity.fingerprint] = subRing
                        }
                    }
                }
            }
        }

        // 4.8.4 (#116): a v4 key with an ML-KEM-768 subkey goes on the v4
        // channel, as the Encrypt tab sends it. Bouncy Castle loads such a key
        // without that subkey, so the API encrypted to its classical subkey,
        // or failed when it had none.
        val channels = ProviderRecipients.channels(repo, rings)

        // P2d: software path streams end to end. encryptStream unlocks
        // the signing key BEFORE writing any output byte, so the
        // passphrase-interaction catches below always fire with a clean
        // output pipe.
        if (output == null) {
            return errorResult(OpenPgpError.GENERIC_ERROR, "No output pipe provided")
        }
        val compSigner = compositeSign
        if (compSigner != null) {
            // #55: sign+encrypt with a composite ML-DSA signer. BouncyCastle
            // cannot sign algo-30/31, so build the inline composite signature
            // through crypto.encrypt (buffered) rather than the streaming path.
            return try {
                val info = runBlocking {
                    repo.loadCompositeKeyInfo(
                        compSigner.entity.fingerprint,
                        compSigner.passphrase?.takeIf { it.isNotEmpty() }?.toCharArray()
                    )
                }
                val secret = info?.signingSecret
                    ?: return passphraseRequiredResult(data, compSigner.keyId, compSigner.label, wasWrong = false)
                val plaintext = ParcelFileDescriptor.AutoCloseInputStream(input).use { readBounded(it) }
                val encrypted = crypto.encrypt(
                    data = plaintext,
                    recipientPublicKeys = channels.rings,
                    v4Algo35Recipients = channels.v4Algo35,
                    filename = filename,
                    armor = armor,
                    compositeSignSuite = info.signingSuite,
                    compositeSignSecret = secret,
                    compositeSignerFingerprint = info.signingFingerprint
                )
                ParcelFileDescriptor.AutoCloseOutputStream(output).use { it.write(encrypted) }
                rememberProviderUnlock(compSigner.entity.fingerprint, compSigner.passphrase)
                successResult()
            } catch (e: Exception) {
                errorResult(OpenPgpError.GENERIC_ERROR, e.message ?: "Encryption failed")
            }
        }
        return try {
            ParcelFileDescriptor.AutoCloseInputStream(input).use { ins ->
                ParcelFileDescriptor.AutoCloseOutputStream(output).use { outs ->
                    crypto.encryptStream(
                        input = ins,
                        output = outs,
                        recipientPublicKeys = channels.rings,
                        v4Algo35Recipients = channels.v4Algo35,
                        signingSecretKey = signingRing,
                        passphrase = signPassphrase,
                        filename = filename,
                        armor = armor
                    )
                }
            }
            rememberProviderUnlock(signerFingerprint ?: "", signPassphrase)
            successResult()
        } catch (e: SigningError.PassphraseRequired) {
            passphraseRequiredResult(data, signKeyId, signKeyLabel, wasWrong = false)
        } catch (e: SigningError.InvalidPassphrase) {
            ProviderPassphraseCache.clear(signKeyId)
            passphraseRequiredResult(data, signKeyId, signKeyLabel, wasWrong = true)
        } catch (e: Exception) {
            errorResult(OpenPgpError.GENERIC_ERROR, e.message ?: "Encryption failed")
        }
    }

    /** ACTION_CLEARTEXT_SIGN (and the deprecated ACTION_SIGN alias). */
    private fun cleartextSign(
        data: Intent,
        input: ParcelFileDescriptor?,
        output: ParcelFileDescriptor?,
        callingPackage: String
    ): Intent {
        val text = readAll(input)?.toString(Charsets.UTF_8)
            ?: return errorResult(OpenPgpError.GENERIC_ERROR, "No input data provided")
        val resolved = resolveSigningMaterial(data, callingPackage)
        if (resolved is SignResolve.Fail) return resolved.response
        run {
            val signerEntity = when (resolved) {
                is SignResolve.Card -> resolved.entity
                is SignResolve.Composite -> resolved.entity
                is SignResolve.Ok -> resolved.entity
                else -> null
            }
            if (!allowExpiredKeys() && signerEntity?.isExpired == true) {
                return errorResult(
                    OpenPgpError.GENERIC_ERROR,
                    "Signing key has expired. Enable \"Allow expired keys\" in PGPony settings to sign with it."
                )
            }
        }
        if (resolved is SignResolve.Card) {
            return cardOpRoundTrip(
                data = data,
                action = OpenPgpApi.ACTION_CLEARTEXT_SIGN,
                resolved = resolved,
                input = text.toByteArray(Charsets.UTF_8),
                armor = true,
                output = output
            )
        }
        if (resolved is SignResolve.Composite) {
            return try {
                val info = runBlocking {
                    repo.loadCompositeKeyInfo(
                        resolved.entity.fingerprint,
                        resolved.passphrase?.takeIf { it.isNotEmpty() }?.toCharArray()
                    )
                }
                val secret = info?.signingSecret
                    ?: return passphraseRequiredResult(data, resolved.keyId, resolved.label, wasWrong = false)
                val signed = com.pgpony.android.crypto.pqc.CompositeDocumentSigner.signCleartext(
                    info.signingSuite, secret, info.signingFingerprint, text
                )
                writeAll(output, signed.toByteArray(Charsets.UTF_8))
                successResult()
            } catch (e: Exception) {
                errorResult(OpenPgpError.GENERIC_ERROR, e.message ?: "Signing failed")
            }
        }
        val ok = resolved as SignResolve.Ok

        return try {
            val signed = signing.signClear(
                text = text,
                secretKeyRing = ok.ring,
                passphrase = ok.passphrase
            )
            writeAll(output, signed.toByteArray(Charsets.UTF_8))
            rememberProviderUnlock(ok.entity.fingerprint, ok.passphrase)
            successResult()
        } catch (e: SigningError.PassphraseRequired) {
            passphraseRequiredResult(data, ok.keyId, ok.label, wasWrong = false)
        } catch (e: SigningError.InvalidPassphrase) {
            ProviderPassphraseCache.clear(ok.keyId)
            passphraseRequiredResult(data, ok.keyId, ok.label, wasWrong = true)
        } catch (e: Exception) {
            errorResult(OpenPgpError.GENERIC_ERROR, e.message ?: "Signing failed")
        }
    }

    /**
     * ACTION_DETACHED_SIGN. The signature travels back as the
     * RESULT_DETACHED_SIGNATURE byte-array extra (NOT the output pipe —
     * that's the API contract; K-9/Thunderbird build multipart/signed
     * from the extra). RESULT_SIGNATURE_MICALG carries the OpenPGP
     * micalg token for the multipart/signed content-type header, read
     * from the hash the signature used (4.7.0, item 44, #84; it was a
     * fixed "pgp-sha256").
     */
    private fun detachedSign(data: Intent, input: ParcelFileDescriptor?, callingPackage: String): Intent {
        if (input == null) {
            return errorResult(OpenPgpError.GENERIC_ERROR, "No input data provided")
        }
        val armor = data.getBooleanExtra(OpenPgpApi.EXTRA_REQUEST_ASCII_ARMOR, false)
        val resolved = resolveSigningMaterial(data, callingPackage)
        if (resolved is SignResolve.Fail) return resolved.response
        run {
            val signerEntity = when (resolved) {
                is SignResolve.Card -> resolved.entity
                is SignResolve.Composite -> resolved.entity
                is SignResolve.Ok -> resolved.entity
                else -> null
            }
            if (!allowExpiredKeys() && signerEntity?.isExpired == true) {
                return errorResult(
                    OpenPgpError.GENERIC_ERROR,
                    "Signing key has expired. Enable \"Allow expired keys\" in PGPony settings to sign with it."
                )
            }
        }
        if (resolved is SignResolve.Card) {
            // Card path buffers by design (P2c op store).
            val payload = readAll(input)
                ?: return errorResult(OpenPgpError.GENERIC_ERROR, "No input data provided")
            if (payload.size > cardOpMaxBytes) return cardTooLargeError()
            val opKey = ProviderCardOpStore.opKey(
                OpenPgpApi.ACTION_DETACHED_SIGN, resolved.keyId, armor, null,
                emptyList(), payload
            )
            ProviderCardOpStore.consumeCompleted(opKey)?.let { done ->
                val detached = done as ProviderCardOpStore.CompletedOp.Detached
                return successResult().apply {
                    putExtra(OpenPgpApi.RESULT_DETACHED_SIGNATURE, detached.signature)
                    putExtra(OpenPgpApi.RESULT_SIGNATURE_MICALG, detached.micalg)
                }
            }
            ProviderCardOpStore.putPending(
                ProviderCardOpStore.PendingOp(
                    opKey = opKey,
                    action = OpenPgpApi.ACTION_DETACHED_SIGN,
                    input = payload,
                    cardEntityFingerprint = resolved.entity.fingerprint,
                    armor = armor,
                    filename = null,
                    recipientFingerprints = emptyList(),
                    senderAddress = null
                )
            )
            return cardInteractionResult(opKey, data)
        }
        if (resolved is SignResolve.Composite) {
            val payload = readAll(input)
                ?: return errorResult(OpenPgpError.GENERIC_ERROR, "No input data provided")
            return try {
                val info = runBlocking {
                    repo.loadCompositeKeyInfo(
                        resolved.entity.fingerprint,
                        resolved.passphrase?.takeIf { it.isNotEmpty() }?.toCharArray()
                    )
                }
                val secret = info?.signingSecret
                    ?: return passphraseRequiredResult(data, resolved.keyId, resolved.label, wasWrong = false)
                val signature: ByteArray = if (armor) {
                    com.pgpony.android.crypto.pqc.CompositeDocumentSigner
                        .signDetachedArmored(info.signingSuite, secret, info.signingFingerprint, payload)
                        .toByteArray(Charsets.UTF_8)
                } else {
                    com.pgpony.android.crypto.pqc.CompositeDocumentSigner
                        .signDetached(info.signingSuite, secret, info.signingFingerprint, payload)
                }
                successResult().apply {
                    putExtra(OpenPgpApi.RESULT_DETACHED_SIGNATURE, signature)
                    putExtra(OpenPgpApi.RESULT_SIGNATURE_MICALG, Micalg.of(signature))
                }
            } catch (e: Exception) {
                errorResult(OpenPgpError.GENERIC_ERROR, e.message ?: "Signing failed")
            }
        }
        val ok = resolved as SignResolve.Ok

        // P2d: software path streams the payload into the hash — a
        // multipart/signed message with a large attachment never lands
        // in memory whole.
        return try {
            val signature = ParcelFileDescriptor.AutoCloseInputStream(input).use { ins ->
                signing.signDetachedStream(
                    input = ins,
                    secretKeyRing = ok.ring,
                    passphrase = ok.passphrase,
                    armor = armor
                )
            }
            rememberProviderUnlock(ok.entity.fingerprint, ok.passphrase)
            successResult().apply {
                putExtra(OpenPgpApi.RESULT_DETACHED_SIGNATURE, signature)
                putExtra(OpenPgpApi.RESULT_SIGNATURE_MICALG, Micalg.of(signature))
            }
        } catch (e: SigningError.PassphraseRequired) {
            passphraseRequiredResult(data, ok.keyId, ok.label, wasWrong = false)
        } catch (e: SigningError.InvalidPassphrase) {
            ProviderPassphraseCache.clear(ok.keyId)
            passphraseRequiredResult(data, ok.keyId, ok.label, wasWrong = true)
        } catch (e: Exception) {
            errorResult(OpenPgpError.GENERIC_ERROR, e.message ?: "Signing failed")
        }
    }

    /**
     * ACTION_QUERY_AUTOCRYPT_STATUS — P2a-2 Fix1. The compose screen's
     * per-recipient "can I encrypt to these people?" probe (API 12).
     * Response contract mirrored from OpenKeychain's autocryptQueryImpl
     * (verified in master source):
     *
     *   • any recipient without a usable key → AUTOCRYPT_STATUS_UNAVAILABLE
     *     (client shows "recipient doesn't support this feature")
     *   • keys held for everyone, but no Autocrypt peer state →
     *     AUTOCRYPT_STATUS_DISCOURAGE — the reference returns exactly
     *     this for manually-imported keys (its "case OK"), and clients
     *     treat anything except UNAVAILABLE as encryptable. A fresh
     *     OpenKeychain behaves identically, so this is full parity.
     *   • RESULT_KEYS_CONFIRMED = every resolved key is user-verified
     *     (PGPony trust level VERIFIED / ULTIMATE).
     *
     * AVAILABLE / MUTUAL become reachable when Phase P4 adds the
     * autocrypt_peers store fed by UPDATE_AUTOCRYPT_PEER.
     */
    /**
     * ACTION_UPDATE_AUTOCRYPT_PEER — 4.0.0 Phase 4. The email client parsed
     * an incoming message's Autocrypt (+ Autocrypt-Gossip) headers and hands
     * us the per-peer update. Persist the peer state (timestamps +
     * prefer-encrypt) and import the key so encrypt-by-email finds it;
     * QUERY_AUTOCRYPT_STATUS reads it back as a recommendation.
     */
    private fun updateAutocryptPeer(data: Intent): Intent {
        val peerId = data.getStringExtra(OpenPgpApi.EXTRA_AUTOCRYPT_PEER_ID)
            ?: return errorResult(OpenPgpError.GENERIC_ERROR, "Missing Autocrypt peer id")
        // Best-effort, matching the gossip loop below. The class loader is
        // set at the Binder boundary now, so this should not fail — but an
        // Autocrypt peer hint is an optimisation for a later encrypt, and a
        // malformed one must never be able to fail the decrypt the client is
        // actually in the middle of.
        val update: AutocryptPeerUpdate? = runCatching {
            @Suppress("DEPRECATION")
            data.getParcelableExtra<AutocryptPeerUpdate>(
                OpenPgpApi.EXTRA_AUTOCRYPT_PEER_UPDATE
            )
        }.getOrNull()
        val now = System.currentTimeMillis()
        runBlocking {
            if (update != null) {
                val effective = update.effectiveDate?.time ?: now
                if (update.hasKeyData()) {
                    autocryptStore.updateKey(
                        peerId, effective, update.keyData,
                        update.preferEncrypt == AutocryptPeerUpdate.PreferEncrypt.MUTUAL
                    )
                } else {
                    autocryptStore.updateLastSeen(peerId, effective)
                }
            }
            // Autocrypt-Gossip (address -> AutocryptPeerUpdate), passed as a
            // Bundle. Best-effort: skip anything malformed.
            val gossip = data.getBundleExtra(OpenPgpApi.EXTRA_AUTOCRYPT_PEER_GOSSIP_UPDATES)
            if (gossip != null) {
                // A nested Bundle carries its own class-loader reference, so
                // the one set on the Intent at the Binder boundary does not
                // necessarily reach in here. Say it again where it is read.
                gossip.classLoader = AutocryptPeerUpdate::class.java.classLoader
                for (addr in gossip.keySet()) {
                    val gu = runCatching {
                        @Suppress("DEPRECATION")
                        gossip.getParcelable<AutocryptPeerUpdate>(addr)
                    }.getOrNull() ?: continue
                    if (gu.hasKeyData()) {
                        autocryptStore.updateGossipKey(addr, gu.effectiveDate?.time ?: now, gu.keyData)
                    }
                }
            }
        }
        return successResult()
    }

    private fun queryAutocryptStatus(data: Intent): Intent {
        val userIds = data.getStringArrayExtra(OpenPgpApi.EXTRA_USER_IDS) ?: emptyArray()
        var anyMissing = false
        var allConfirmed = true
        // Overall recommendation = the WEAKEST across recipients (any
        // discourage -> discourage; mutual only if every peer is mutual).
        var overall: AutocryptRecommendation? = null
        runBlocking {
            userIds.forEach { raw ->
                val email = raw.substringAfterLast('<').substringBefore('>').trim()
                    .ifEmpty { raw.trim() }
                // 4.2.1 (#27): secondary identities count for the
                // Autocrypt recommendation too.
                val matches = repo.getByAnyUserEmail(email).filter { !it.isRevoked && it.trustLevel != com.pgpony.android.data.TrustLevel.DONT_USE }
                if (matches.isEmpty()) {
                    anyMissing = true
                    allConfirmed = false
                } else {
                    // 4.8.0 RC8 (#115): a key your own Ultimate key certified is
                    // confirmed for this address only through a certified User ID
                    // carrying it. Checked now for just these keys.
                    repo.ensureCertifiedTrust(matches.map { it.fingerprint })
                    if (!matches.all { com.pgpony.android.data.CertifiedTrust.isConfirmedFor(it, email) }) {
                        allConfirmed = false
                    }
                    val rec = autocryptStore.recommendation(email)
                    overall = if (overall == null) rec else minOf(overall!!, rec)
                }
            }
        }
        val status = when {
            anyMissing -> OpenPgpApi.AUTOCRYPT_STATUS_UNAVAILABLE
            overall == AutocryptRecommendation.MUTUAL -> OpenPgpApi.AUTOCRYPT_STATUS_MUTUAL
            overall == AutocryptRecommendation.AVAILABLE -> OpenPgpApi.AUTOCRYPT_STATUS_AVAILABLE
            else -> OpenPgpApi.AUTOCRYPT_STATUS_DISCOURAGE
        }
        return successResult().apply {
            putExtra(OpenPgpApi.RESULT_AUTOCRYPT_STATUS, status)
            putExtra(OpenPgpApi.RESULT_KEYS_CONFIRMED, allConfirmed)
        }
    }

    // ── P2b-1: the receive path ────────────────────────────────────────

    /**
     * ACTION_DECRYPT_VERIFY / ACTION_DECRYPT_METADATA. Three input
     * shapes, matching what mail clients actually send:
     *
     *   1. EXTRA_DETACHED_SIGNATURE present → multipart/signed verify:
     *      input = the signed MIME part, no decryption. Output (when a
     *      pipe exists) echoes the input through.
     *   2. Clear-signed text ("BEGIN PGP SIGNED MESSAGE") → verify via
     *      VerifyService, output = the inner text.
     *   3. Encrypted message (armored or binary) → decrypt via
     *      PGPCryptoService with ALL held public rings as verification
     *      keys — processDecryptedContent already recurses into
     *      Compressed Data before looking for signatures (the R5
     *      decompress-first gotcha) and now reports signature presence
     *      + raw key id even for unheld signers.
     *
     * R5 message-targeted unlock: the PKESK recipient key ids are
     * parsed FIRST and only matching secret rings are offered to the
     * decryptor; when no held key matches, the caller gets a readable
     * error — never a passphrase prompt for a message we can't open.
     *
     * OpenPgpSignatureResult population (§6 Q12): NO_SIGNATURE /
     * KEY_MISSING (with key id) / VALID_KEY_CONFIRMED (trust Verified
     * or Ultimate) / VALID_KEY_UNCONFIRMED / INVALID_KEY_REVOKED /
     * INVALID_KEY_EXPIRED / INVALID_SIGNATURE.
     */
    private fun decryptVerify(
        data: Intent,
        input: ParcelFileDescriptor?,
        output: ParcelFileDescriptor?,
        metadataOnly: Boolean,
        callingPackage: String
    ): Intent {
        val inputBytes = readAll(input)
            ?: return errorResult(OpenPgpError.GENERIC_ERROR, "No input data provided")

        val allEntities = runBlocking { repo.getAllKeys() }
        val publicRings = allEntities.mapNotNull { repo.loadPublicKeyRing(it.fingerprint) }

        // P2b-2: the sender address rides on every client decrypt call
        // and drives the SenderStatusResult (Thunderbird's full
        // "verified" display + its sender-mismatch warning).
        val senderAddress = data.getStringExtra(OpenPgpApi.EXTRA_SENDER_ADDRESS)

        // ── Shape 1: detached-signature verify (multipart/signed) ──────
        val detachedSignature = data.getByteArrayExtra(OpenPgpApi.EXTRA_DETACHED_SIGNATURE)
        // 4.8.0: an ML-DSA composite detached signature is graded by
        // CompositeSignerGate, as the in-app Verify does. Bouncy Castle can't
        // parse it and reported it as an invalid signature.
        if (detachedSignature != null && isCompositeDetached(detachedSignature)) {
            if (!metadataOnly) writeAll(output, inputBytes)
            return successResult().apply {
                putExtra(OpenPgpApi.RESULT_SIGNATURE, compositeDetachedSignatureResult(detachedSignature, inputBytes, senderAddress))
                putExtra(
                    OpenPgpApi.RESULT_DECRYPTION,
                    OpenPgpDecryptionResult(OpenPgpDecryptionResult.RESULT_NOT_ENCRYPTED)
                )
            }
        }
        if (detachedSignature != null) {
            val verification = verifier.verifyDetached(
                signatureBytes = detachedSignature,
                signedBytes = inputBytes,
                publicKeyRings = publicRings
            )
            if (!metadataOnly) writeAll(output, inputBytes)
            return successResult().apply {
                putExtra(
                    OpenPgpApi.RESULT_SIGNATURE,
                    mapVerification(verification, allEntities, senderAddress)
                )
                putExtra(
                    OpenPgpApi.RESULT_DECRYPTION,
                    OpenPgpDecryptionResult(
                        OpenPgpDecryptionResult.RESULT_NOT_ENCRYPTED
                    )
                )
            }
        }

        // ── Shape 2: clear-signed text ──────────────────────────────────
        val asText = inputBytes.toString(Charsets.UTF_8)
        // A1 (ENGINE-1): routed by the first armor line, not by a substring
        // anywhere in the input (an armor header value could carry it).
        // 4.8.0: an ML-DSA composite clear-signed message goes to the gate too.
        if (com.pgpony.android.intent.ClearSignedInput.isClearSigned(asText) &&
            runCatching { com.pgpony.android.crypto.pqc.CompositeDocumentVerifier.isCompositeCleartext(asText) }.getOrDefault(false)
        ) {
            val certs = runBlocking { repo.loadCompositeSignerCerts() }
            val graded = runCatching { CompositeSignerGate.verifyCleartext(certs.map { it.second }, asText) }.getOrNull()
            val content = graded?.content?.let { String(it, Charsets.UTF_8) }
                ?: com.pgpony.android.crypto.pqc.CompositeDocumentVerifier.cleartextContent(asText)
                ?: ""
            if (!metadataOnly) writeAll(output, content.toByteArray(Charsets.UTF_8))
            return successResult().apply {
                putExtra(
                    OpenPgpApi.RESULT_SIGNATURE,
                    if (graded == null) OpenPgpSignatureResult.createWithInvalidSignature()
                    else compositeGradedResult(graded, certs, senderAddress)
                )
                putExtra(
                    OpenPgpApi.RESULT_DECRYPTION,
                    OpenPgpDecryptionResult(OpenPgpDecryptionResult.RESULT_NOT_ENCRYPTED)
                )
            }
        }
        if (com.pgpony.android.intent.ClearSignedInput.isClearSigned(asText)) {
            val verification = verifier.verifyClearSigned(asText, publicRings)
            val content = when (verification) {
                is VerificationResult.Verified -> verification.signedContent
                is VerificationResult.Invalid -> verification.signedContent
                is VerificationResult.UnknownSigner -> verification.signedContent
                is VerificationResult.Unsigned -> verification.content
            } ?: ""
            if (!metadataOnly) writeAll(output, content.toByteArray(Charsets.UTF_8))
            return successResult().apply {
                putExtra(
                    OpenPgpApi.RESULT_SIGNATURE,
                    mapVerification(verification, allEntities, senderAddress)
                )
                putExtra(
                    OpenPgpApi.RESULT_DECRYPTION,
                    OpenPgpDecryptionResult(
                        OpenPgpDecryptionResult.RESULT_NOT_ENCRYPTED
                    )
                )
            }
        }

        // ── Shape 3: encrypted message ──────────────────────────────────
        // Message-targeted key selection (R5): PKESK recipient ids first.
        val allRecipientIds = try {
            crypto.recipientKeyIDs(inputBytes)
        } catch (e: Exception) {
            emptyList()
        }
        // 4.1.0 - hidden recipients (`gpg -R`). A wildcard PKESK carries the
        // all-zero key ID, which matches nothing on any ring. Narrowing by it
        // left `targeted` empty and the card lookup below empty-handed too, so
        // Thunderbird and FairEmail were told "None of your PGPony keys can
        // decrypt this message" about a message PGPony could in fact open.
        //
        // Treated the same way the in-app path treats it: match on the
        // ADDRESSED ids only, and when a wildcard is present offer every
        // candidate rather than none - the crypto layer's resolvePkesk trials
        // the software keys itself, and the card is the fallback after that.
        val hiddenRecipient = allRecipientIds.contains(0L)
        val recipientIds = allRecipientIds.filter { it != 0L }
        val softwarePairs = allEntities.filter { it.isKeyPair && !it.isCardBacked }
        // 4.8.3 (#116): the same rings the in-app decrypt uses. An ML-DSA key
        // is not a Bouncy Castle ring, so its classical encryption subkeys come
        // from their carrier ring, and its ML-KEM subkey (and a v4 key's
        // ML-KEM-768 subkey) is opened from the raw key below.
        val ringsByEntity = softwarePairs.mapNotNull { entity ->
            (repo.loadSecretKeyRing(entity.fingerprint)
                ?: if (entity.algorithm.isCompositeSign) repo.loadCompositeClassicalDecryptionRing(entity.fingerprint) else null)
                ?.let { entity to it }
        }
        // 4.8.3 (#116): a message to an ML-DSA key's ML-KEM subkey, or to a v4
        // key's ML-KEM-768 subkey, names a key no Bouncy Castle ring holds. The
        // in-app decrypt opens it from the raw key; the API offered only the
        // rings. 4.8.4: Bouncy Castle can't read these session-key packets, so
        // the message gives no recipient key IDs, and with none every ring
        // counted as addressed: 4.8.3 only looked for the raw key when no ring
        // was, which on a phone with any other key pair was never. The raw key
        // the message names is now found first, from the packets themselves.
        val compositeTarget: Pair<com.pgpony.android.data.PGPKeyEntity, ByteArray>? = run {
            val raw = softwarePairs.mapNotNull { e -> repo.loadCompositePrivateRing(e.fingerprint)?.let { e to it } }
            com.pgpony.android.crypto.pqc.CompositeDecryptor.addressedRawRings(inputBytes, raw.map { it.second })
                .firstOrNull()?.let { raw[it] }
        }
        val addressed = if (compositeTarget != null) {
            // Only the named key's own classical rings ride along; another key's
            // ring would be tried with this key's passphrase.
            ringsByEntity.filter { it.first.fingerprint == compositeTarget.first.fingerprint }
        } else if (recipientIds.isNotEmpty()) {
            ringsByEntity.filter { (_, ring) ->
                recipientIds.any { ring.getSecretKey(it) != null }
            }
        } else {
            ringsByEntity
        }
        // A hidden-recipient message with no addressed match: trial the
        // software keys HERE, before the client's output pipe is committed to
        // decryptStream. Doing it inside decryptStream would work too, but the
        // pipe is single-use, so a failure there could not fall through to the
        // card - and the card is exactly what a `gpg -R` message addressed to
        // a hardware key needs. See PGPCryptoService.canOpenWithSecretKeys.
        // 4.8.6 RC2: "Require for Decryption" covers linked apps too. Asked
        // before a key on the phone is used at all, the hidden-recipient trial
        // below included. A message only a security key can open never gets
        // here with a match, and goes to the card path (PIN and tap).
        if (compositeTarget != null || addressed.isNotEmpty() || (hiddenRecipient && ringsByEntity.isNotEmpty())) {
            biometricRequiredResult(data, callingPackage, ProviderBiometricGrant.Purpose.DECRYPT)?.let { return it }
        }
        val targeted = if (addressed.isEmpty() && hiddenRecipient && compositeTarget == null) {
            ringsByEntity.filter { (entity, ring) ->
                val kid = runCatching {
                    java.lang.Long.parseUnsignedLong(entity.longKeyId, 16)
                }.getOrDefault(0L)
                val pp = data.getStringExtra(OpenPgpApi.EXTRA_PASSPHRASE)
                    ?: ProviderPassphraseCache.get(kid)
                crypto.canOpenWithSecretKeys(inputBytes, listOf(ring), pp)
            }
        } else {
            addressed
        }
        if (targeted.isEmpty() && compositeTarget == null) {
            // P2c: a card-backed match routes through the NFC card flow —
            // the whole decrypt runs during the tap, result served on the
            // client's retry.
            // 4.1.0 - a hidden-recipient message names no card either, so
            // fall back to the first paired card with an encryption-capable
            // key. The tap is justified by then: control only reaches here
            // when the software keys have already been trialled and lost, and
            // a card key cannot be trialled without one (no local private
            // material, which is the point of it).
            // Addressed first, hidden second - a message can carry both an
            // addressed PKESK we cannot match and a wildcard we can.
            val addressedCard = if (recipientIds.isEmpty()) null else allEntities.firstOrNull { entity ->
                entity.isCardBacked && runCatching {
                    repo.loadPublicKeyRing(entity.fingerprint)
                        ?.let { ring -> recipientIds.any { ring.getPublicKey(it) != null } }
                }.getOrNull() == true
            }
            val hiddenCard = if (!hiddenRecipient) null else allEntities.firstOrNull { entity ->
                entity.isCardBacked && runCatching {
                    repo.loadPublicKeyRing(entity.fingerprint)
                        ?.let { ring -> ring.publicKeys.asSequence().any { com.pgpony.android.crypto.BcPqcCompat.isEncryptionKey(it) } }
                }.getOrNull() == true
            }
            val cardEntity = addressedCard ?: hiddenCard
            if (cardEntity != null) {
                if (inputBytes.size > cardOpMaxBytes) return cardTooLargeError()
                val action = if (metadataOnly) OpenPgpApi.ACTION_DECRYPT_METADATA
                else OpenPgpApi.ACTION_DECRYPT_VERIFY
                val opKey = ProviderCardOpStore.opKey(
                    action, 0L, false, null, emptyList(), inputBytes
                )
                ProviderCardOpStore.consumeCompleted(opKey)?.let { done ->
                    val dec = done as ProviderCardOpStore.CompletedOp.Decrypted
                    runBlocking { repo.incrementDecryptUseCount(cardEntity.fingerprint) }
                    if (!metadataOnly) writeAll(output, dec.data)
                    return successResult().apply {
                        putExtra(
                            OpenPgpApi.RESULT_SIGNATURE,
                            signatureResultFromCardDecrypt(dec, allEntities, senderAddress)
                        )
                        putExtra(
                            OpenPgpApi.RESULT_DECRYPTION,
                            OpenPgpDecryptionResult(OpenPgpDecryptionResult.RESULT_ENCRYPTED)
                        )
                        putExtra(
                            OpenPgpApi.RESULT_METADATA,
                            OpenPgpMetadata(dec.filename, null, 0L, dec.data.size.toLong())
                        )
                    }
                }
                ProviderCardOpStore.putPending(
                    ProviderCardOpStore.PendingOp(
                        opKey = opKey,
                        action = action,
                        input = inputBytes,
                        cardEntityFingerprint = cardEntity.fingerprint,
                        armor = false,
                        filename = null,
                        recipientFingerprints = emptyList(),
                        senderAddress = senderAddress
                    )
                )
                return cardInteractionResult(opKey, data)
            }
            return errorResult(
                OpenPgpError.GENERIC_ERROR,
                "None of your PGPony keys can decrypt this message."
            )
        }

        val matchedEntity = compositeTarget?.first ?: targeted.first().first
        val matchedKeyId = runCatching {
            java.lang.Long.parseUnsignedLong(matchedEntity.longKeyId, 16)
        }.getOrDefault(0L)
        val passphrase = data.getStringExtra(OpenPgpApi.EXTRA_PASSPHRASE)
            ?: ProviderPassphraseCache.get(matchedKeyId)

        // P2d: stream the plaintext straight to the output pipe (or a
        // counting sink for metadata-only) so a large encrypted
        // attachment's plaintext never lands in memory whole. The
        // ciphertext is still buffered (needed above for shape sniffing
        // and PKESK-target selection), but that halves peak memory
        // versus buffering plaintext too — and the integrity gate inside
        // decryptStream still runs before we report success.
        val sink: java.io.OutputStream = if (metadataOnly) {
            object : java.io.OutputStream() {
                override fun write(b: Int) {}
                override fun write(b: ByteArray, off: Int, len: Int) {}
            }
        } else {
            output?.let { ParcelFileDescriptor.AutoCloseOutputStream(it) }
                ?: return errorResult(OpenPgpError.GENERIC_ERROR, "No output pipe provided")
        }

        val streamResult = try {
            sink.use { outs ->
                crypto.decryptStream(
                    input = java.io.ByteArrayInputStream(inputBytes),
                    output = outs,
                    secretKeyRings = targeted.map { it.second },
                    passphrase = passphrase,
                    verificationKeys = publicRings,
                    compositePrimaryRings = listOfNotNull(compositeTarget?.second),
                    // 4.6.0 (item 17.2): the pipe belongs to another app, so a
                    // non-AEAD message's plaintext is released only after its
                    // integrity check has passed.
                    releaseOnlyWhenVerified = !metadataOnly,
                    holdDir = java.io.File(cacheDir, HOLD_DIR_NAME)
                )
            }
        } catch (e: PGPCryptoError.PassphraseRequired) {
            return passphraseRequiredResult(data, matchedKeyId, matchedEntity.userID, wasWrong = false)
        } catch (e: PGPCryptoError.InvalidPassphrase) {
            ProviderPassphraseCache.clear(matchedKeyId)
            return passphraseRequiredResult(data, matchedKeyId, matchedEntity.userID, wasWrong = true)
        } catch (e: Exception) {
            // 4.8.0 RC5 (4q): a wrong passphrase on a composite (ML-KEM) key
            // fails inside the ML-KEM unlock, not as InvalidPassphrase, so the
            // mail app showed "Error decrypting" instead of asking again. When
            // the passphrase does not unlock the matched key, ask again.
            // 4.8.3 (#116): a raw composite key unlocks inside the ML-KEM step
            // too, so with no passphrase yet a protected one asks for it.
            val raw = compositeTarget?.second ?: targeted.first().second.encoded
            if (passphrase.isNullOrEmpty() && runCatching { com.pgpony.android.crypto.SecretKeyCheck.exportNeedsPassphrase(raw) }.getOrDefault(false)) {
                return passphraseRequiredResult(data, matchedKeyId, matchedEntity.userID, wasWrong = false)
            }
            if (!passphrase.isNullOrEmpty() && wrongPassphraseFor(raw, passphrase)) {
                ProviderPassphraseCache.clear(matchedKeyId)
                return passphraseRequiredResult(data, matchedKeyId, matchedEntity.userID, wasWrong = true)
            }
            return errorResult(OpenPgpError.GENERIC_ERROR, e.message ?: "Decryption failed")
        }

        runBlocking { repo.incrementDecryptUseCount(matchedEntity.fingerprint) }
        rememberProviderUnlock(matchedEntity.fingerprint, passphrase)

        return successResult().apply {
            putExtra(
                OpenPgpApi.RESULT_SIGNATURE,
                signatureResultFromDecryptStream(streamResult, allEntities, senderAddress)
            )
            putExtra(
                OpenPgpApi.RESULT_DECRYPTION,
                OpenPgpDecryptionResult(
                    OpenPgpDecryptionResult.RESULT_ENCRYPTED
                )
            )
            putExtra(
                OpenPgpApi.RESULT_METADATA,
                OpenPgpMetadata(
                    streamResult.filename,
                    null,
                    0L,
                    streamResult.bytesWritten
                )
            )
        }
    }

    /**
     * P2d: signature mapping for a streamed decrypt. Same rules as
     * signatureResultFromDecrypt but reads DecryptStreamResult's fields.
     */
    private fun signatureResultFromDecryptStream(
        result: com.pgpony.android.crypto.DecryptStreamResult,
        allEntities: List<com.pgpony.android.data.PGPKeyEntity>,
        senderAddress: String?
    ): OpenPgpSignatureResult {
        // #30/#31: an inline COMPOSITE (ML-DSA + EdDSA) signature that
        // BouncyCastle cannot parse. decryptStream extracted the payload;
        // A2 (ENGINE-4) grades it with CompositeSignerGate against the stored
        // composite certificates, as EncryptDecryptViewModel does.
        // 4.7.0 (item 23): a composite inline message read as it streamed.
        result.compositeStreamed?.let { streamed ->
            return compositeInlineSignatureResult(null, result.compositeClaimedSignerFp, senderAddress, streamed)
        }
        val inline = result.compositeInlineBytes
        if (result.compositeInline && inline != null) {
            return compositeInlineSignatureResult(inline, result.compositeClaimedSignerFp, senderAddress)
        }
        if (!result.hasSignature && result.signerStatus == SignerStatus.NONE) {
            return OpenPgpSignatureResult.createWithNoSignature()
        }
        return gradedSignatureResult(
            status = result.signerStatus,
            verifierKeyId = parseKeyId(result.signerKeyID),
            rawKeyId = result.signatureKeyIDRaw,
            owner = ownerByFingerprint(result.signerPrimaryFingerprint, result.signingKeyFingerprint, allEntities),
            senderAddress = senderAddress
        )
    }

    /** A 16 hex digit key ID as a Long, or null. */
    private fun parseKeyId(hex: String?): Long? =
        hex?.let { runCatching { java.lang.Long.parseUnsignedLong(it, 16) }.getOrNull() }

    /**
     * A2 (GAP-3, LOCAL-IPC-1): the keyring row that owns a verified
     * signature, found by the primary fingerprint the engine reports for the
     * certificate that validly carries the verifying key, or (when only the
     * signing key's fingerprint is known) by the ring that validly binds
     * exactly that key. Never by the 64-bit key ID, which another certificate
     * can share.
     */
    private fun ownerByFingerprint(
        signerPrimaryFingerprint: String?,
        signingKeyFingerprint: String?,
        allEntities: List<com.pgpony.android.data.PGPKeyEntity>
    ): com.pgpony.android.data.PGPKeyEntity? {
        val primary = signerPrimaryFingerprint ?: signingKeyFingerprint?.let { fp ->
            val rings = allEntities.mapNotNull { e ->
                runCatching { repo.loadPublicKeyRing(e.fingerprint) }.getOrNull()
            }
            val key = rings.firstNotNullOfOrNull { ring ->
                ring.publicKeys.asSequence().firstOrNull { k ->
                    org.bouncycastle.util.encoders.Hex.toHexString(k.fingerprint).equals(fp, ignoreCase = true)
                }
            }
            key?.let { SignerEvaluator.signerRing(it, rings) }
                ?.let { org.bouncycastle.util.encoders.Hex.toHexString(it.publicKey.fingerprint) }
        } ?: return null
        val target = KeyDeduplicationService.normalize(primary)
        return allEntities.firstOrNull { KeyDeduplicationService.normalize(it.fingerprint) == target }
    }

    /**
     * The OpenPGP API result for a graded signature (software, streamed,
     * card or composite). Every SignerStatus is handled: VERIFIED is valid
     * (confirmed or not by the owner's trust); a revoked or expired signer
     * key is reported as such when its owner is known; a signature with no
     * held signer is KEY_MISSING; everything else (a failed check, an
     * expired signature, a key not allowed to sign, an unbound subkey, a
     * refused digest or date, a weak key in strict mode, a signature older
     * than its key or made while the key was not valid) is an invalid
     * signature. The caller handles "no signature at all" first.
     */
    private fun gradedSignatureResult(
        status: SignerStatus,
        verifierKeyId: Long?,
        rawKeyId: Long?,
        owner: com.pgpony.android.data.PGPKeyEntity?,
        senderAddress: String?
    ): OpenPgpSignatureResult {
        val keyId = verifierKeyId ?: rawKeyId ?: 0L
        return when (status) {
            SignerStatus.NONE,
            SignerStatus.UNKNOWN_SIGNER ->
                OpenPgpSignatureResult.createWithKeyMissing(rawKeyId ?: keyId, null)
            SignerStatus.VERIFIED ->
                buildValidSignatureResult(owner, keyId, senderAddress)
            SignerStatus.REVOKED_KEY ->
                if (owner != null) {
                    buildValidSignatureResult(owner, keyId, senderAddress, OpenPgpSignatureResult.RESULT_INVALID_KEY_REVOKED)
                } else OpenPgpSignatureResult.createWithInvalidSignature()
            SignerStatus.EXPIRED_KEY ->
                if (owner != null) {
                    buildValidSignatureResult(owner, keyId, senderAddress, OpenPgpSignatureResult.RESULT_INVALID_KEY_EXPIRED)
                } else OpenPgpSignatureResult.createWithInvalidSignature()
            SignerStatus.INVALID,
            SignerStatus.EXPIRED_SIGNATURE,
            SignerStatus.NOT_SIGNING_KEY,
            SignerStatus.UNBOUND_SIGNER,
            SignerStatus.WEAK_SIGNATURE,
            SignerStatus.WEAK_KEY,
            SignerStatus.PREDATES_KEY,
            SignerStatus.NOT_VALID_AT_TIME ->
                OpenPgpSignatureResult.createWithInvalidSignature()
        }
    }

    /**
     * A2 (ENGINE-4): an inline composite signature recovered by a decrypt,
     * graded by CompositeSignerGate against every stored composite signing
     * certificate. The owner is the certificate the gate reports
     * (certIndex), never a match on the claimed issuer fingerprint.
     */
    private fun compositeInlineSignatureResult(
        inline: ByteArray?,
        claimedFp: String?,
        senderAddress: String?,
        streamed: com.pgpony.android.crypto.pqc.CompositeInlineStreamReader.Result? = null
    ): OpenPgpSignatureResult {
        val certs = runBlocking { repo.loadCompositeSignerCerts() }
        val graded = runCatching {
            if (streamed != null) CompositeSignerGate.verifyStreamed(certs.map { it.second }, streamed)
            else CompositeSignerGate.verifyInline(certs.map { it.second }, inline!!)
        }.getOrNull() ?: return OpenPgpSignatureResult.createWithInvalidSignature()
        return compositeGradedResult(graded, certs, senderAddress, claimedFp)
    }

    /** 4.8.0: true when [signature] (armored or binary) is an ML-DSA composite signature. */
    private fun isCompositeDetached(signature: ByteArray): Boolean = runCatching {
        com.pgpony.android.crypto.pqc.CompositeDocumentVerifier.isCompositeSignature(
            com.pgpony.android.crypto.pqc.CompositeDocumentVerifier.rawSignaturePacket(signature)
        )
    }.getOrDefault(false)

    /** 4.8.0: a composite detached signature over [signed], graded like [compositeInlineSignatureResult]. */
    private fun compositeDetachedSignatureResult(
        signature: ByteArray,
        signed: ByteArray,
        senderAddress: String?
    ): OpenPgpSignatureResult {
        val certs = runBlocking { repo.loadCompositeSignerCerts() }
        val graded = runCatching { CompositeSignerGate.verifyDetached(certs.map { it.second }, signature, signed) }
            .getOrNull() ?: return OpenPgpSignatureResult.createWithInvalidSignature()
        return compositeGradedResult(graded, certs, senderAddress)
    }

    /** A graded composite signature as the API's result; the owner is the certificate the gate names. */
    private fun compositeGradedResult(
        graded: CompositeSignerGate.Graded,
        certs: List<Pair<com.pgpony.android.data.PGPKeyEntity, ByteArray>>,
        senderAddress: String?,
        claimedFp: String? = null
    ): OpenPgpSignatureResult {
        val keyId = parseKeyId(graded.signingKeyFingerprint?.take(16))
            ?: parseKeyId((graded.claimedFingerprint ?: claimedFp)?.take(16))
        return gradedSignatureResult(
            status = graded.status,
            verifierKeyId = keyId,
            rawKeyId = keyId,
            owner = certs.getOrNull(graded.certIndex)?.first,
            senderAddress = senderAddress
        )
    }

    /** Map a VerifyService result to the API's OpenPgpSignatureResult. */
    private fun mapVerification(
        verification: VerificationResult,
        allEntities: List<com.pgpony.android.data.PGPKeyEntity>,
        senderAddress: String?
    ): OpenPgpSignatureResult {
        return when (verification) {
            is VerificationResult.Unsigned ->
                OpenPgpSignatureResult.createWithNoSignature()

            is VerificationResult.UnknownSigner ->
                OpenPgpSignatureResult.createWithKeyMissing(
                    parseKeyId(verification.signerKeyID) ?: 0L,
                    null
                )

            // A2: a signature that verified from a key that does not pass
            // carries its grade; revoked and expired keys are reported as such.
            is VerificationResult.Invalid -> {
                val graded = verification.signerStatus
                if (graded == null) {
                    OpenPgpSignatureResult.createWithInvalidSignature()
                } else {
                    gradedSignatureResult(
                        status = graded,
                        verifierKeyId = parseKeyId(verification.signerKeyID),
                        rawKeyId = null,
                        owner = ownerByFingerprint(
                            verification.signerFingerprint, verification.signingKeyFingerprint, allEntities
                        ),
                        senderAddress = senderAddress
                    )
                }
            }

            // The engine guarantees signerFingerprint is the primary of a
            // certificate that validly holds the verifying key; the owner is
            // found by it alone (no key ID fallback).
            is VerificationResult.Verified ->
                buildValidSignatureResult(
                    entity = ownerByFingerprint(
                        verification.signerFingerprint.ifBlank { null },
                        verification.signingKeyFingerprint,
                        allEntities
                    ),
                    keyIdRaw = parseKeyId(verification.signerKeyID) ?: 0L,
                    senderAddress = senderAddress
                )
        }
    }

    /** Map an (already decrypted) DecryptResult's signature state. */
    private fun signatureResultFromDecrypt(
        result: com.pgpony.android.crypto.DecryptResult,
        allEntities: List<com.pgpony.android.data.PGPKeyEntity>,
        senderAddress: String?
    ): OpenPgpSignatureResult {
        val inline = result.compositeInlineBytes
        if (result.compositeInline && inline != null) {
            return compositeInlineSignatureResult(inline, result.compositeClaimedSignerFp, senderAddress)
        }
        if (!result.hasSignature && result.signerStatus == SignerStatus.NONE) {
            return OpenPgpSignatureResult.createWithNoSignature()
        }
        return gradedSignatureResult(
            status = result.signerStatus,
            verifierKeyId = parseKeyId(result.signerKeyID),
            rawKeyId = result.signatureKeyIDRaw,
            owner = ownerByFingerprint(result.signerPrimaryFingerprint, result.signingKeyFingerprint, allEntities),
            senderAddress = senderAddress
        )
    }

    private fun buildValidSignatureResult(
        entity: com.pgpony.android.data.PGPKeyEntity?,
        keyIdRaw: Long,
        senderAddress: String?,
        /** A2: a status the signer's grade forces (revoked, expired), or null. */
        forcedStatus: Int? = null
    ): OpenPgpSignatureResult {
        if (entity == null) {
            return OpenPgpSignatureResult.createWithKeyMissing(
                keyIdRaw, null
            )
        }
        // 4.8.0 RC8 (#115): a key your own Ultimate key certified counts as
        // confirmed only through a certified User ID with the sender's
        // address (or, with no sender address, the User ID shown for it).
        // Checked now for this key: this process may not have refreshed yet.
        if (com.pgpony.android.crypto.TrustFromCertification.canRaise(entity.trustLevel)) {
            runBlocking { repo.ensureCertifiedTrust(listOf(entity.fingerprint)) }
        }
        val ringUserIds: List<String> =
            runCatching {
                repo.loadPublicKeyRing(entity.fingerprint)
                    ?.publicKey?.userIDs?.asSequence()?.toList()
            }.getOrNull() ?: listOf(entity.userID)
        // 4.8.0 RC8 (#115): which User IDs the result may call confirmed. For
        // a level the user set to Verified or Ultimate, all of them as before;
        // through a certification, only the certified ones, with the one for
        // the sender's address as primary. Null means not confirmed, so the
        // status and the User IDs reported can never disagree.
        val confirmation = com.pgpony.android.data.CertifiedTrust.confirmationFor(entity, ringUserIds, senderAddress)
        // Revocation / expiry override validity, matching the reference
        // provider's semantics (and PGPony's own banner rules).
        val status = forcedStatus ?: when {
            entity.isRevoked ->
                OpenPgpSignatureResult.RESULT_INVALID_KEY_REVOKED
            entity.isExpired ->
                OpenPgpSignatureResult.RESULT_INVALID_KEY_EXPIRED
            confirmation != null ->
                OpenPgpSignatureResult.RESULT_VALID_KEY_CONFIRMED
            else ->
                OpenPgpSignatureResult.RESULT_VALID_KEY_UNCONFIRMED
        }
        val confirmed = status ==
            OpenPgpSignatureResult.RESULT_VALID_KEY_CONFIRMED

        // P2b-2 — sender-status matching. All user ids on the signer's
        // RING (not just the entity's primary) are candidates: a key
        // with alice@work + alice@home must match mail from either.
        // Mapping mirrors OpenKeychain's builder semantics, and drives
        // Thunderbird's display: match+confirmed → the full "verified"
        // state; match+unconfirmed → unverified; NO match → the
        // sender-mismatch warning (the "signed by someone other than
        // the sender" spoof signal); no sender supplied → UNKNOWN
        // (treated as unverified). ringUserIds is read above.
        val senderEmail = senderAddress
            ?.substringAfterLast('<')?.substringBefore('>')?.trim()
            ?.ifEmpty { senderAddress.trim() }
        val senderMatches = !senderEmail.isNullOrEmpty() && ringUserIds.any { uid ->
            val uidEmail = uid.substringAfterLast('<').substringBefore('>').trim()
                .ifEmpty { uid.trim() }
            uidEmail.equals(senderEmail, ignoreCase = true)
        }
        val senderStatus = when {
            senderEmail.isNullOrEmpty() ->
                OpenPgpSignatureResult.SenderStatusResult.UNKNOWN
            senderMatches && confirmed ->
                OpenPgpSignatureResult.SenderStatusResult.USER_ID_CONFIRMED
            senderMatches ->
                OpenPgpSignatureResult.SenderStatusResult.USER_ID_UNCONFIRMED
            else ->
                OpenPgpSignatureResult.SenderStatusResult.USER_ID_MISSING
        }

        return OpenPgpSignatureResult.createWithValidSignature(
            status,
            // 4.8.0 RC8 (#115): see confirmation above.
            if (confirmed && confirmation != null) confirmation.primaryUserId else entity.userID,
            keyIdRaw,
            ringUserIds,
            if (confirmed && confirmation != null) confirmation.confirmedUserIds else emptyList(),
            senderStatus,
            null
        )
    }

    // ── 4.8.2 (item 1): X25519 key agreement for StegPony ─────────────

    private fun capabilitiesResult(): Intent = successResult().apply {
        putExtra(PGPonyActions.EXTRA_CAPABILITIES, PGPonyActions.CAPABILITIES)
        putExtra(PGPonyActions.EXTRA_API_LEVEL, PGPonyActions.API_LEVEL)
        putExtra(PGPonyActions.EXTRA_X25519_MAX_POINTS, com.pgpony.android.crypto.X25519Agreement.MAX_POINTS)
    }

    /** One of the user's Curve25519 encryption subkeys the X25519 actions accept. */
    private class OwnX25519(
        val entity: com.pgpony.android.data.PGPKeyEntity,
        val subkey: com.pgpony.android.crypto.X25519Subkeys.Subkey,
        val onCard: Boolean
    )

    /**
     * The user's own keys' usable Curve25519 encryption subkeys: those whose
     * secret is on this device (not a stub), and on a card-backed key those in
     * its decryption or authentication slot (all of them while the slots are
     * unknown; the card itself is checked on the tap).
     */
    private fun ownX25519Subkeys(): List<OwnX25519> = runBlocking {
        val now = System.currentTimeMillis()
        repo.getAllKeysPlain()
            .filter { it.isOwnKey && !it.isRevoked && it.deletedAt == null }
            .flatMap { entity ->
                runCatching<List<OwnX25519>> {
                    val cert = repo.sshAuthCertificate(entity.fingerprint) ?: return@runCatching emptyList()
                    val subs = com.pgpony.android.crypto.X25519Subkeys.usable(cert, now)
                    if (subs.isEmpty()) return@runCatching emptyList()
                    // A key pair's own secret first (a key pair can keep some subkeys
                    // on a card and others here), then the card's slots.
                    val ring = if (entity.isKeyPair) X25519SecretKeys.ring(repo, entity.fingerprint) else null
                    val slots = listOfNotNull(entity.cardDecFingerprint, entity.cardAuthFingerprint)
                        .map { it.filterNot(Char::isWhitespace) }
                    subs.mapNotNull { s ->
                        when {
                            ring != null && X25519SecretKeys.key(ring, s.fingerprintHex) != null ->
                                OwnX25519(entity, s, onCard = false)
                            entity.isCardBacked && (slots.isEmpty() || slots.any { it.equals(s.fingerprintHex, ignoreCase = true) }) ->
                                OwnX25519(entity, s, onCard = true)
                            else -> null
                        }
                    }
                }.getOrDefault(emptyList())
            }
    }

    /** ACTION_X25519_KEYS: public data only, so the allow-list is the gate. */
    private fun x25519Keys(): Intent {
        val keys = ownX25519Subkeys()
        val points = java.io.ByteArrayOutputStream().apply { keys.forEach { write(it.subkey.point) } }.toByteArray()
        return successResult().apply {
            putExtra(PGPonyActions.EXTRA_X25519_SUBKEY_FINGERPRINTS, keys.map { it.subkey.fingerprintHex }.toTypedArray())
            putExtra(PGPonyActions.EXTRA_X25519_PRIMARY_FINGERPRINTS, keys.map { it.entity.fingerprint.uppercase() }.toTypedArray())
            putExtra(PGPonyActions.EXTRA_X25519_PUBLIC_POINTS, points)
            putExtra(PGPonyActions.EXTRA_X25519_LABELS, keys.map { it.entity.userID }.toTypedArray())
            putExtra(PGPonyActions.EXTRA_X25519_ON_CARD, keys.map { it.onCard }.toBooleanArray())
        }
    }

    /**
     * ACTION_X25519_AGREE: one shared secret per point, never without the
     * user's yes for this call. The first call parks the request and returns
     * USER_INTERACTION_REQUIRED; the activity (ProviderX25519Activity for a
     * key on the device, ProviderCardOpActivity for a security key) names
     * the app and the key, does the work on Allow and returns the request,
     * and the client's identical re-call collects the result once.
     */
    private fun x25519Agree(data: Intent, callingPackage: String): Intent {
        val agreement = com.pgpony.android.crypto.X25519Agreement
        val fp = agreement.normalizeFingerprint(data.getStringExtra(PGPonyActions.EXTRA_X25519_SUBKEY_FINGERPRINT))
            ?: return x25519Refused(
                com.pgpony.android.crypto.X25519Agreement.Refusal.INVALID_REQUEST,
                "EXTRA_X25519_SUBKEY_FINGERPRINT must be a 40 or 64 digit hex fingerprint"
            )
        val rawPoints = data.getByteArrayExtra(PGPonyActions.EXTRA_X25519_POINTS)
        try {
            agreement.splitPoints(rawPoints)
        } catch (e: com.pgpony.android.crypto.X25519Agreement.RefusedException) {
            return x25519Refused(e.refusal, e.message ?: e.refusal.code)
        }
        val points = rawPoints!!
        val opKey = agreement.opKey(PGPonyActions.ACTION_X25519_AGREE, callingPackage, fp, points)
        ProviderCardOpStore.consumeCompleted(opKey)?.let { done ->
            return when (done) {
                is ProviderCardOpStore.CompletedOp.Agreed -> {
                    val secrets = done.secrets.copyOf()
                    done.secrets.fill(0)
                    successResult().apply { putExtra(PGPonyActions.EXTRA_X25519_SECRETS, secrets) }
                }
                is ProviderCardOpStore.CompletedOp.AgreeFailed -> errorResult(OpenPgpError.GENERIC_ERROR, done.message).apply {
                    putExtra(PGPonyActions.EXTRA_ERROR_REASON, done.reason)
                }
                else -> x25519Refused(com.pgpony.android.crypto.X25519Agreement.Refusal.AGREEMENT_FAILED, "Unexpected result")
            }
        }

        val own = ownX25519Subkeys().firstOrNull { it.subkey.fingerprintHex.equals(fp, ignoreCase = true) }
        if (own == null) {
            val why = x25519WhyNot(fp)
            return x25519Refused(why, x25519WhyNotMessage(why))
        }

        ProviderCardOpStore.putPending(
            ProviderCardOpStore.PendingOp(
                opKey = opKey,
                action = PGPonyActions.ACTION_X25519_AGREE,
                input = points.copyOf(),
                cardEntityFingerprint = own.entity.fingerprint,
                armor = false,
                filename = null,
                recipientFingerprints = emptyList(),
                senderAddress = null,
                clientPackage = callingPackage,
                x25519SubkeyFingerprint = own.subkey.fingerprintHex,
                clientPassphrase = data.getStringExtra(OpenPgpApi.EXTRA_PASSPHRASE)
            )
        )
        if (own.onCard) return cardInteractionResult(opKey, data)
        val confirm = Intent(this, ProviderX25519Activity::class.java).apply {
            putExtra(ProviderX25519Activity.EXTRA_OP_KEY, opKey)
            putExtra(ProviderX25519Activity.EXTRA_API_DATA, data)
            setData(android.net.Uri.parse("pgpony-api-x25519://$opKey"))
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            7,
            confirm,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return Intent().apply {
            putExtra(OpenPgpApi.RESULT_CODE, OpenPgpApi.RESULT_CODE_USER_INTERACTION_REQUIRED)
            putExtra(OpenPgpApi.RESULT_INTENT, pendingIntent)
        }
    }

    /** Why [fp] is not one of [ownX25519Subkeys]: another kind of key of the
     *  user's, a Curve25519 key that is not usable now, or no key of theirs. */
    private fun x25519WhyNot(fp: String): com.pgpony.android.crypto.X25519Agreement.Refusal = runBlocking {
        val now = System.currentTimeMillis()
        val lookups = repo.getAllKeysPlain().filter { it.isOwnKey && it.deletedAt == null }.mapNotNull { entity ->
            runCatching {
                repo.sshAuthCertificate(entity.fingerprint)?.let { com.pgpony.android.crypto.X25519Subkeys.classify(it, fp, now) }
            }.getOrNull()
        }
        when {
            lookups.any { it is com.pgpony.android.crypto.X25519Subkeys.Lookup.NotCurve25519 } ->
                com.pgpony.android.crypto.X25519Agreement.Refusal.UNSUPPORTED_KEY
            lookups.any { it !is com.pgpony.android.crypto.X25519Subkeys.Lookup.Absent } ->
                com.pgpony.android.crypto.X25519Agreement.Refusal.KEY_UNAVAILABLE
            else -> com.pgpony.android.crypto.X25519Agreement.Refusal.UNKNOWN_KEY
        }
    }

    private fun x25519WhyNotMessage(r: com.pgpony.android.crypto.X25519Agreement.Refusal): String = when (r) {
        com.pgpony.android.crypto.X25519Agreement.Refusal.UNSUPPORTED_KEY ->
            "This key is not a Curve25519 encryption subkey. X25519 key agreement works only with X25519 and Curve25519 ECDH encryption subkeys."
        com.pgpony.android.crypto.X25519Agreement.Refusal.KEY_UNAVAILABLE ->
            "This key can't be used now: it is revoked, expired, not bound for encryption, or its secret is not on this device."
        else -> "None of your PGPony keys has this subkey."
    }

    private fun x25519Refused(r: com.pgpony.android.crypto.X25519Agreement.Refusal, message: String): Intent =
        errorResult(OpenPgpError.GENERIC_ERROR, message).apply {
            putExtra(PGPonyActions.EXTRA_ERROR_REASON, r.code)
        }

    // ── P2c: card-flow helpers ─────────────────────────────────────────

    /** Shared card round-trip for the simple sign-only stream ops. */
    private fun cardOpRoundTrip(
        data: Intent,
        action: String,
        resolved: SignResolve.Card,
        input: ByteArray,
        armor: Boolean,
        output: ParcelFileDescriptor?
    ): Intent {
        if (input.size > cardOpMaxBytes) return cardTooLargeError()
        val opKey = ProviderCardOpStore.opKey(action, resolved.keyId, armor, null, emptyList(), input)
        ProviderCardOpStore.consumeCompleted(opKey)?.let { done ->
            streamCardResult(done, output)
            return successResult()
        }
        ProviderCardOpStore.putPending(
            ProviderCardOpStore.PendingOp(
                opKey = opKey,
                action = action,
                input = input,
                cardEntityFingerprint = resolved.entity.fingerprint,
                armor = armor,
                filename = null,
                recipientFingerprints = emptyList(),
                senderAddress = null
            )
        )
        return cardInteractionResult(opKey, data)
    }

    private fun cardTooLargeError(): Intent = errorResult(
        OpenPgpError.GENERIC_ERROR,
        "This attachment is too large to process with a hardware key over " +
            "NFC. Choose a software key for large attachments, or encrypt it " +
            "in the PGPony app."
    )

    /**
     * Write a completed card result to the client's output pipe. A
     * StreamFile (large sign+encrypt / decrypt output) is streamed and
     * its temp file deleted; a Stream is written directly.
     */
    private fun streamCardResult(done: ProviderCardOpStore.CompletedOp, output: ParcelFileDescriptor?) {
        when (done) {
            is ProviderCardOpStore.CompletedOp.StreamFile -> {
                try {
                    output?.let { pfd ->
                        ParcelFileDescriptor.AutoCloseOutputStream(pfd).use { outs ->
                            java.io.FileInputStream(done.file).use { it.copyTo(outs) }
                        }
                    }
                } finally {
                    runCatching { done.file.delete() }
                }
            }
            is ProviderCardOpStore.CompletedOp.Stream -> writeAll(output, done.bytes)
            else -> {}
        }
    }

    private fun cardInteractionResult(opKey: String, apiData: Intent): Intent {
        val cardIntent = Intent(this, ProviderCardOpActivity::class.java).apply {
            putExtra(ProviderCardOpActivity.EXTRA_OP_KEY, opKey)
            // #61 (DorianRudolph): echo the client's original API request so the
            // activity hands it back on RESULT_OK and the client re-calls the
            // service to collect the completed card op (same as the passphrase and
            // key-picker paths). Without it FairEmail gets a bare RESULT_OK, never
            // re-calls, and the signed message never sends.
            putExtra(ProviderCardOpActivity.EXTRA_API_DATA, apiData)
            setData(android.net.Uri.parse("pgpony-api-cardop://$opKey"))
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            3,
            cardIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return Intent().apply {
            putExtra(OpenPgpApi.RESULT_CODE, OpenPgpApi.RESULT_CODE_USER_INTERACTION_REQUIRED)
            putExtra(OpenPgpApi.RESULT_INTENT, pendingIntent)
        }
    }

    /**
     * Map a card decrypt's signature state. The card walker grades the
     * signer exactly like the software path (CardDecryptResult.signerStatus),
     * so the same graded mapping applies, with the owner found by
     * fingerprint.
     */
    private fun signatureResultFromCardDecrypt(
        dec: ProviderCardOpStore.CompletedOp.Decrypted,
        allEntities: List<com.pgpony.android.data.PGPKeyEntity>,
        senderAddress: String?
    ): OpenPgpSignatureResult {
        if (!dec.hadSignature && dec.signerStatus == SignerStatus.NONE) {
            return OpenPgpSignatureResult.createWithNoSignature()
        }
        return gradedSignatureResult(
            status = dec.signerStatus,
            verifierKeyId = if (dec.signerKnown) dec.signerKeyIdRaw else null,
            rawKeyId = dec.signatureKeyIDRaw ?: dec.signerKeyIdRaw,
            owner = ownerByFingerprint(dec.signerPrimaryFingerprint, dec.signingKeyFingerprint, allEntities),
            senderAddress = senderAddress
        )
    }

    // ── P2b-2: GET_KEY — public-key export ─────────────────────────────

    /**
     * ACTION_GET_KEY: hand the client a held public key, addressed by
     * EXTRA_KEY_ID or EXTRA_USER_ID (email), written to the output pipe
     * — armored when EXTRA_REQUEST_ASCII_ARMOR, binary otherwise.
     * Matches OpenKeychain's getKeyImpl shape. Two deliberate interim
     * gaps, both noted for later phases: EXTRA_MINIMIZE (minimal export
     * for Autocrypt keydata) lands with Phase P4's minimal-export path;
     * the missing-key "download from keyserver" PendingIntent lands
     * with the Phase 5a multi-server directory — until then a missing
     * key is a readable error.
     */
    // 4.5.3 (#57): a stored key that the SecureKeyStore can no longer decrypt
    // (Android Keystore master key invalidated on some OEM/OS builds) looks
    // exactly like a normal export miss to the old code. Distinguish the two so
    // the user is told to re-import rather than left with a dead-end error.
    // 4.5.3 (#57): after a provider unlock is proven good (a decrypt/sign that
    // succeeded with the passphrase), ensure the key has a passphrase recovery
    // wrap so it survives a future hardware-keystore wipe. Fire-and-forget off
    // the binder thread.
    private fun rememberProviderUnlock(fingerprint: String, passphrase: String?) {
        if (passphrase.isNullOrEmpty()) return
        Thread {
            try { repo.ensureKeyRecoverable(fingerprint, passphrase) } catch (_: Exception) {}
        }.start()
    }

    private val storageRecoverableMessage =
        "PGPony's secure key storage on this device was invalidated by the OS. " +
            "Open PGPony and unlock this key with its passphrase once to restore " +
            "access, then try again."

    private val storageUnreadableMessage =
        "PGPony's secure key storage on this device was invalidated by the OS and " +
            "this key has no passphrase to recover it from, so the stored material " +
            "is gone. Open PGPony and re-import the key."

    private fun storageFailureMessage(): String? = when {
        repo.keyMaterialRecoverable() -> storageRecoverableMessage
        repo.keyMaterialUnreadable() -> storageUnreadableMessage
        else -> null
    }

    private fun exportFailureMessage(email: String): String =
        storageFailureMessage() ?: "Could not export key material for $email"

    private fun getKey(data: Intent, output: ParcelFileDescriptor?): Intent {
        val entity = runBlocking {
            when {
                data.hasExtra(OpenPgpApi.EXTRA_KEY_ID) ->
                    findEntityByKeyId(data.getLongExtra(OpenPgpApi.EXTRA_KEY_ID, 0L))
                data.hasExtra(OpenPgpApi.EXTRA_USER_ID) -> {
                    val raw = data.getStringExtra(OpenPgpApi.EXTRA_USER_ID) ?: ""
                    val email = raw.substringAfterLast('<').substringBefore('>').trim()
                        .ifEmpty { raw.trim() }
                    // 4.2.1 (#27): a client asking for a key by a secondary
                    // identity address should get it, same as the resolve
                    // sites above.
                    repo.getByAnyUserEmail(email).firstOrNull { !it.isRevoked }
                }
                else -> null
            }
        }
        if (!data.hasExtra(OpenPgpApi.EXTRA_KEY_ID) && !data.hasExtra(OpenPgpApi.EXTRA_USER_ID)) {
            return errorResult(OpenPgpError.GENERIC_ERROR, "Missing argument key_id or user_id")
        }
        if (entity == null) {
            // 4.8.4: say what is missing. FairEmail asks for the signing key it
            // saved for the identity before every signed send; when that key is
            // no longer in PGPony (deleted or replaced), it clears the saved key
            // on this error and asks PGPony to pick one on the next try.
            return errorResult(
                OpenPgpError.GENERIC_ERROR,
                if (data.hasExtra(OpenPgpApi.EXTRA_KEY_ID)) {
                    "Key " + RecipientReview.formatKeyId(data.getLongExtra(OpenPgpApi.EXTRA_KEY_ID, 0L)) +
                        " is not in PGPony. If your mail app saved it as the signing key, " +
                        "send again and pick the key to sign with."
                } else {
                    "No key for this address in PGPony. Import the key in PGPony, then try again."
                }
            )
        }

        val keyBytes: ByteArray = if (
            data.getBooleanExtra(OpenPgpApi.EXTRA_REQUEST_ASCII_ARMOR, false)
        ) {
            repo.exportArmoredPublicKey(entity.fingerprint)
                ?.toByteArray(Charsets.UTF_8)
                ?: return errorResult(
                    OpenPgpError.GENERIC_ERROR,
                    exportFailureMessage(entity.userEmail)
                )
        } else {
            // #55: composite ML-DSA primaries are not BouncyCastle rings, so use
            // the raw-bytes export (the armored branch above already does).
            repo.exportPublicKeyBytes(entity.fingerprint)
                ?: return errorResult(
                    OpenPgpError.GENERIC_ERROR,
                    exportFailureMessage(entity.userEmail)
                )
        }
        writeAll(output, keyBytes)
        return successResult()
    }

    // ── Signing-material resolution ────────────────────────────────────

    private sealed class SignResolve {
        class Ok(
            val ring: org.bouncycastle.openpgp.PGPSecretKeyRing,
            val passphrase: String?,
            val keyId: Long,
            val label: String,
            // RC5 P1 (#34): encryptOp needs both to swap the
            // encrypt-to-self recipient when a substitution happened.
            val entity: com.pgpony.android.data.PGPKeyEntity,
            val clientEntity: com.pgpony.android.data.PGPKeyEntity
        ) : SignResolve()

        /** P2c: the signing key lives on a hardware card. */
        class Card(
            val entity: com.pgpony.android.data.PGPKeyEntity,
            val keyId: Long
        ) : SignResolve()

        /** #55: a composite ML-DSA primary, signed via CompositeDocumentSigner. */
        class Composite(
            val entity: com.pgpony.android.data.PGPKeyEntity,
            val keyId: Long,
            val label: String,
            val passphrase: String?
        ) : SignResolve()

        class Fail(val response: Intent) : SignResolve()
    }

    /**
     * RC4 O4 (#34): [recipientRings] carries the encrypt-side recipient
     * context so the per-key signing defaults (signing_defaults table)
     * apply on the provider path exactly as they do in-app: null =
     * sign-only action (the sign-without-encrypting picker); all
     * recipients composite = the PQC picker; any classical recipient =
     * the classical picker. The substitution runs BEFORE ring load and
     * REPLACES keyId/label, so the passphrase cache, the unlock prompt,
     * and the retry round-trip all coherently target the key that will
     * actually sign. Same guardrails as the in-app resolver: the
     * substitute must be an unrevoked software key pair, else the
     * client's chosen key stands.
     */
    private fun resolveSigningMaterial(
        data: Intent,
        callingPackage: String,
        recipientRings: Collection<org.bouncycastle.openpgp.PGPPublicKeyRing>? = null
    ): SignResolve {
        val keyId = data.getLongExtra(OpenPgpApi.EXTRA_SIGN_KEY_ID, 0L)
        if (keyId == 0L) {
            return SignResolve.Fail(
                errorResult(
                    OpenPgpError.GENERIC_ERROR,
                    "No signing key configured — set an end-to-end key in " +
                        "your mail app's encryption settings."
                )
            )
        }
        val clientEntity = runBlocking { findEntityByKeyId(keyId) }
            ?: return SignResolve.Fail(
                errorResult(
                    OpenPgpError.GENERIC_ERROR,
                    "Signing key not found in the PGPony keyring"
                )
            )
        // RC4 O4 (#34): apply the per-key signing defaults.
        val entity = resolveProviderSigner(clientEntity, recipientRings)
        // 4.7.0 (item 10): a signing key marked Don't use is refused here; the
        // in-app confirmation cannot be shown to a mail app.
        if (entity.trustLevel == com.pgpony.android.data.TrustLevel.DONT_USE) {
            return SignResolve.Fail(
                errorResult(
                    OpenPgpError.GENERIC_ERROR,
                    "Signing key is marked Don't use in PGPony. Pick another signing key in your mail app, " +
                        "or change its trust level in PGPony."
                )
            )
        }
        val effectiveKeyId = if (entity === clientEntity) keyId else {
            try {
                java.lang.Long.parseUnsignedLong(entity.longKeyId, 16)
            } catch (e: Exception) {
                keyId
            }
        }
        // 4.8.6 RC2: "Require fingerprint to sign" covers linked apps too. A
        // key on the phone asks first; a security key keeps its PIN and tap.
        if (entity.algorithm.isCompositeSign || !entity.isCardBacked) {
            biometricRequiredResult(data, callingPackage, ProviderBiometricGrant.Purpose.SIGN)
                ?.let { return SignResolve.Fail(it) }
        }
        if (entity.algorithm.isCompositeSign) {
            // #55: composite ML-DSA primaries are not BouncyCastle rings; the
            // caller signs them through CompositeDocumentSigner instead.
            val pass = data.getStringExtra(OpenPgpApi.EXTRA_PASSPHRASE)
                ?: ProviderPassphraseCache.get(effectiveKeyId)
            return SignResolve.Composite(entity, effectiveKeyId, entity.userID, pass)
        }
        if (entity.isCardBacked) {
            // P2c: card-backed signing goes through the NFC interaction
            // flow — the caller branches on this variant.
            return SignResolve.Card(entity, effectiveKeyId)
        }
        val ring = repo.loadSecretKeyRing(entity.fingerprint)
            ?: return SignResolve.Fail(
                errorResult(
                    OpenPgpError.GENERIC_ERROR,
                    "Private key material for ${entity.userEmail} is missing"
                )
            )
        // Client-supplied passphrase (EXTRA_PASSPHRASE) wins; otherwise
        // whatever our own prompt cached; otherwise null (correct for
        // PGPony's default passphrase-less keys).
        val passphrase = data.getStringExtra(OpenPgpApi.EXTRA_PASSPHRASE)
            ?: ProviderPassphraseCache.get(effectiveKeyId)
        return SignResolve.Ok(ring, passphrase, effectiveKeyId, entity.userID, entity, clientEntity)
    }

    /**
     * RC4 O4 (#34): the provider-side twin of
     * EncryptDecryptViewModel.resolveEffectiveSigner. Consults the
     * signing_defaults row of the key the client chose and substitutes
     * per context; falls back to the client's key when the row is
     * absent, the slot is null, or the pick is not an unrevoked
     * software key pair.
     */
    private fun resolveProviderSigner(
        base: com.pgpony.android.data.PGPKeyEntity,
        recipientRings: Collection<org.bouncycastle.openpgp.PGPPublicKeyRing>?
    ): com.pgpony.android.data.PGPKeyEntity {
        val row = runBlocking { repo.signingDefaultsFor(base.fingerprint) } ?: return base
        val allRecipientsComposite = recipientRings != null && recipientRings.isNotEmpty() &&
            recipientRings.all { ring ->
                ring.publicKeys.asSequence().any { it.algorithm == 35 || it.algorithm == 36 } ||
                    ring.publicKeys.asSequence().any {
                        it.algorithm == com.pgpony.android.crypto.pqc.CompositeLibrePGPKeyMaterial.ALGORITHM_ID
                    }
            }
        val pickedFp = when {
            recipientRings == null -> row.signOnlySignerFingerprint
            allRecipientsComposite -> row.pqcSignerFingerprint
            else -> row.classicalSignerFingerprint
        } ?: return base
        if (pickedFp == base.fingerprint) return base
        val picked = runBlocking { repo.getByFingerprint(pickedFp) }
        return if (picked != null && picked.isKeyPair && !picked.isCardBacked && !picked.isRevoked &&
            picked.trustLevel != com.pgpony.android.data.TrustLevel.DONT_USE
        ) {
            picked
        } else {
            base
        }
    }

    /**
     * 4.8.6 RC2: USER_INTERACTION_REQUIRED with a PendingIntent to
     * ProviderBiometricActivity when the setting for [purpose] is on, the
     * device can authenticate and [callingPackage] holds no current grant
     * (ProviderBiometricGrant). Null when the request may go ahead. As on
     * PGPony's own screens, a device with no fingerprint or screen lock set up
     * is not blocked.
     */
    private fun biometricRequiredResult(
        data: Intent,
        callingPackage: String,
        purpose: ProviderBiometricGrant.Purpose
    ): Intent? {
        val prefKey = when (purpose) {
            ProviderBiometricGrant.Purpose.SIGN -> "biometric_sign"
            ProviderBiometricGrant.Purpose.DECRYPT -> "biometric_decrypt"
        }
        // Read across processes, as allowExpiredKeys does: Settings writes it
        // in the main process.
        val required = applicationContext
            .getSharedPreferences("pgpony_prefs", android.content.Context.MODE_MULTI_PROCESS)
            .getBoolean(prefKey, false)
        if (!required) return null
        if (ProviderBiometricGrant.isGranted(callingPackage, purpose)) return null
        if (com.pgpony.android.ui.keyring.BiometricGate.canAuthenticate(applicationContext) !=
            com.pgpony.android.ui.keyring.BiometricAvailability.Available
        ) return null
        val promptIntent = Intent(this, ProviderBiometricActivity::class.java).apply {
            putExtra(ProviderBiometricActivity.EXTRA_API_DATA, data)
            putExtra(ProviderBiometricActivity.EXTRA_CALLING_PACKAGE, callingPackage)
            putExtra(ProviderBiometricActivity.EXTRA_PURPOSE, purpose.name)
            setData(android.net.Uri.parse("pgpony-api-biometric://${purpose.name}/${data.action}"))
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            9,
            promptIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return Intent().apply {
            putExtra(OpenPgpApi.RESULT_CODE, OpenPgpApi.RESULT_CODE_USER_INTERACTION_REQUIRED)
            putExtra(OpenPgpApi.RESULT_INTENT, pendingIntent)
        }
    }

    private fun passphraseRequiredResult(
        data: Intent,
        keyId: Long,
        keyLabel: String,
        wasWrong: Boolean
    ): Intent {
        val promptIntent = Intent(this, ProviderPassphraseActivity::class.java).apply {
            putExtra(ProviderPassphraseActivity.EXTRA_KEY_ID, keyId)
            putExtra(ProviderPassphraseActivity.EXTRA_KEY_LABEL, keyLabel)
            putExtra(ProviderPassphraseActivity.EXTRA_WRONG, wasWrong)
            // 4.0.4: the client re-executes the original request with the
            // intent this PendingIntent returns, exactly as it does for the
            // key picker. Returning a bare RESULT_OK left clients (FairEmail)
            // with nothing to retry, so the message only appeared after the
            // user pressed Unlock a second time. Echo the request back.
            putExtra(ProviderPassphraseActivity.EXTRA_API_DATA, data)
            setData(
                android.net.Uri.parse(
                    "pgpony-api-passphrase://$keyId/$wasWrong/${data.action}"
                )
            )
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            2,
            promptIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return Intent().apply {
            putExtra(OpenPgpApi.RESULT_CODE, OpenPgpApi.RESULT_CODE_USER_INTERACTION_REQUIRED)
            putExtra(OpenPgpApi.RESULT_INTENT, pendingIntent)
        }
    }

    /**
     * 4.7.0 (item 41, #25): USER_INTERACTION_REQUIRED with a PendingIntent to
     * the recipient review. The client launches it and, on RESULT_OK, re-runs
     * this operation with the returned intent: the original request plus
     * EXTRA_KEY_IDS_SELECTED. Cancel returns RESULT_CANCELED, so the mail app
     * keeps its draft.
     */
    /** 4.7.0 (item 56, #25): this app's picks for exactly [addresses], when
     *  every one still passes the review's checks; otherwise none, so the
     *  review opens. */
    private fun recalledPicks(callingPackage: String, addresses: List<String>): LongArray? {
        val ids = RecipientReviewMemory.shared.recall(callingPackage, addresses) ?: return null
        val ok = runBlocking { RecipientReview.resolveSelected(ids, repo.getAllKeys(), allowExpiredKeys()).refused.isEmpty() }
        return ids.takeIf { ok }
    }

    private fun recipientReviewInteraction(
        data: Intent,
        callingPackage: String,
        missing: List<String>,
        dontUse: List<String>,
        included: Map<String, String>,
        forKeyIds: Boolean = false
    ): Intent {
        val reviewIntent = Intent(this, ProviderRecipientReviewActivity::class.java).apply {
            putExtra(ProviderRecipientReviewActivity.EXTRA_API_DATA, data)
            putExtra(ProviderRecipientReviewActivity.EXTRA_MISSING, missing.toTypedArray())
            putExtra(ProviderRecipientReviewActivity.EXTRA_DONT_USE, dontUse.toTypedArray())
            // 4.7.0 RC6 (item 67, #25): what the request already includes.
            putExtra(ProviderRecipientReviewActivity.EXTRA_INCLUDED_FPS, included.keys.toTypedArray())
            putExtra(ProviderRecipientReviewActivity.EXTRA_INCLUDED_FOR, included.values.toTypedArray())
            putExtra(ProviderRecipientReviewActivity.EXTRA_SENDER_EMAIL, sendIdentityEmail(data))
            putExtra(
                ProviderRecipientReviewActivity.EXTRA_SIGN_KEY_ID,
                data.getLongExtra(OpenPgpApi.EXTRA_SIGN_KEY_ID, 0L)
            )
            // 4.7.0 (item 56, #25): the addresses changed since the last review;
            // start from the keys picked then.
            RecipientReviewMemory.shared.lastPicks(callingPackage)?.let {
                putExtra(ProviderRecipientReviewActivity.EXTRA_PREVIOUS_PICKS, it)
            }
            // GET_KEY_IDS and encrypt get their own scheme and request code,
            // so one review's PendingIntent never replaces the other's extras.
            val reviewScheme = if (forKeyIds) "pgpony-api-recipients-keyids" else "pgpony-api-recipients"
            setData(android.net.Uri.parse("$reviewScheme://$callingPackage/${data.action}"))
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            if (forKeyIds) 5 else 4,
            reviewIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return Intent().apply {
            putExtra(OpenPgpApi.RESULT_CODE, OpenPgpApi.RESULT_CODE_USER_INTERACTION_REQUIRED)
            putExtra(OpenPgpApi.RESULT_INTENT, pendingIntent)
        }
    }

    /** 4.7.0 (item 41, #25): a key picked in the recipient review that the re-run cannot use. */
    private fun reviewKeyUnusableResult(keys: List<String>): Intent = errorResult(
        OpenPgpError.GENERIC_ERROR,
        "A key chosen for this message cannot be used: ${keys.joinToString(", ")}. " +
            "Send the message again and choose the recipients in PGPony."
    )

    // ── #51: per-send signing-key selection ─────────────────────────────

    /** Whether the user asked to be prompted for the signing key on each send. */
    private fun askSignKeyEachSend(): Boolean =
        getSharedPreferences("pgpony_prefs", android.content.Context.MODE_MULTI_PROCESS)
            .getBoolean("provider_ask_sign_key_each_send", false)

    /** Count of keys that can sign (software pairs and card-backed, unrevoked). */
    private fun signingCandidateCount(): Int =
        runBlocking {
            repo.getAllKeys().count { (it.isKeyPair || it.isCardBacked) && !it.isRevoked }
        }

    /**
     * How many of the user's signing keys share an address. More than one means
     * that address is ambiguous (e.g. a modern and a legacy key on the same
     * email), so the user must choose rather than have one picked for them.
     */
    private fun countSigningKeysForEmail(email: String): Int = runBlocking {
        // 4.8.5 RC3 (#143): an address on any user ID of a key, not only the
        // primary one, as getKeyIds already matches.
        repo.getByAnyUserEmail(email).count {
            (it.isKeyPair || it.isCardBacked) && !it.isRevoked
        }
    }

    private fun signChoicePrefKey(email: String) = "sign_key_choice::" + email.lowercase()

    /** Persist the user's per-address signing-key pick (#51). */
    private fun rememberSignKeyFor(email: String, keyId: Long) {
        getSharedPreferences("pgpony_prefs", android.content.Context.MODE_MULTI_PROCESS)
            .edit().putLong(signChoicePrefKey(email), keyId).apply()
    }

    /**
     * The remembered per-address pick, but only if it still resolves to an
     * unrevoked signing key on that address; otherwise null so we ask again.
     */
    private fun validatedRememberedKey(email: String): Long? {
        val rid = getSharedPreferences("pgpony_prefs", android.content.Context.MODE_MULTI_PROCESS)
            .getLong(signChoicePrefKey(email), 0L)
        if (rid == 0L) return null
        val entity = runBlocking { findEntityByKeyId(rid) } ?: return null
        // 4.8.5 RC3 (#143): a pick for a key's secondary identity stays valid;
        // checking the primary address alone dropped it and asked every send.
        val onAddress = entity.userEmail.equals(email, ignoreCase = true) ||
            repo.userIdForEmail(entity.fingerprint, email) != null
        return if (!entity.isRevoked && (entity.isKeyPair || entity.isCardBacked) && onAddress) rid else null
    }

    /**
     * The send's from-address: the email of the client's chosen sign key
     * (EXTRA_SIGN_KEY_ID, always present on a sign op), falling back to
     * EXTRA_USER_ID. Null when neither yields an address.
     */
    private fun sendIdentityEmail(data: Intent): String? = runBlocking {
        val keyId = data.getLongExtra(OpenPgpApi.EXTRA_SIGN_KEY_ID, 0L)
        (if (keyId != 0L) findEntityByKeyId(keyId)?.userEmail else null)
            ?.takeIf { it.isNotBlank() }
            ?: data.getStringExtra(OpenPgpApi.EXTRA_USER_ID)
                ?.substringAfterLast('<')?.substringBefore('>')?.trim()
                ?.ifEmpty { null }
    }

    /**
     * Return a USER_INTERACTION_REQUIRED response that opens PGPony's key
     * picker in per-send mode. On pick the picker re-runs the same sign op
     * with the chosen EXTRA_SIGN_KEY_ID and the resume marker, so the client's
     * cached sign key is overridden for this one send.
     */
    private fun perSendSignKeyInteraction(
        data: Intent,
        callingPackage: String,
        scopeToAddress: Boolean = true
    ): Intent {
        val pickerIntent = Intent(this, ProviderKeyPickerActivity::class.java).apply {
            putExtra(ProviderKeyPickerActivity.EXTRA_API_DATA, data)
            putExtra(ProviderKeyPickerActivity.EXTRA_FOR_OP, true)
            val sendEmail = sendIdentityEmail(data)
            // Scope the list to the sending address only in the automatic
            // ambiguity case. Always-ask (and the passphrase-prompt switch) show
            // every key, so catch-all identities can reach keys on other
            // addresses.
            if (scopeToAddress) {
                putExtra(
                    ProviderKeyPickerActivity.EXTRA_PRESELECT_USER_ID,
                    data.getStringExtra(OpenPgpApi.EXTRA_USER_ID)
                )
                putExtra(ProviderKeyPickerActivity.EXTRA_PRESELECT_EMAIL, sendEmail)
            }
            // "In use" reflects what actually signs: the remembered pick if we
            // have one, otherwise the client's cached key.
            putExtra(
                ProviderKeyPickerActivity.EXTRA_CURRENT_KEY_ID,
                (sendEmail?.let { validatedRememberedKey(it) })
                    ?: data.getLongExtra(OpenPgpApi.EXTRA_SIGN_KEY_ID, 0L)
            )
            setData(android.net.Uri.parse("pgpony-api-signpick://$callingPackage/${data.action}"))
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            3,
            pickerIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return Intent().apply {
            putExtra(OpenPgpApi.RESULT_CODE, OpenPgpApi.RESULT_CODE_USER_INTERACTION_REQUIRED)
            putExtra(OpenPgpApi.RESULT_INTENT, pendingIntent)
        }
    }

    // ── Stream helpers ─────────────────────────────────────────────────

    private fun readAll(input: ParcelFileDescriptor?): ByteArray? =
        input?.let { pfd ->
            try {
                ParcelFileDescriptor.AutoCloseInputStream(pfd).use { readBounded(it) }
            } catch (e: com.pgpony.android.crypto.PGPCryptoError.ResourceLimitExceeded) {
                throw e
            } catch (e: Exception) {
                null
            }
        }

    /**
     * 4.6.0 (item 17.7): read a caller's input stream with a ceiling, so an API
     * client cannot make the :remote_api process buffer an unbounded amount.
     */
    private fun readBounded(ins: java.io.InputStream): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(1 shl 16)
        var total = 0L
        while (true) {
            val n = ins.read(buf)
            if (n < 0) break
            total += n
            if (total > com.pgpony.android.crypto.SecurityLimits.MAX_PROVIDER_INPUT_BYTES) {
                throw com.pgpony.android.crypto.PGPCryptoError.ResourceLimitExceeded(
                    "Input is larger than the OpenPGP API accepts"
                )
            }
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    private fun writeAll(output: ParcelFileDescriptor?, bytes: ByteArray) {
        output?.let { pfd ->
            ParcelFileDescriptor.AutoCloseOutputStream(pfd).use { it.write(bytes) }
        }
    }

    // ── Consent flow ───────────────────────────────────────────────────

    /**
     * The API's standard interaction pattern: RESULT_CODE_USER_INTERACTION_REQUIRED
     * plus a PendingIntent the client fires with startIntentSenderForResult.
     * The PendingIntent opens ApiConsentActivity; after the user allows,
     * the client retries its call and sails through.
     */
    private fun consentRequiredResult(callingPackage: String): Intent {
        val consentIntent = Intent(this, ApiConsentActivity::class.java).apply {
            putExtra(ApiConsentActivity.EXTRA_PACKAGE_NAME, callingPackage)
            // Distinct data URI so PendingIntents for different clients
            // never collapse into one another.
            data = android.net.Uri.parse("pgpony-api-consent://$callingPackage")
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            consentIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return Intent().apply {
            putExtra(OpenPgpApi.RESULT_CODE, OpenPgpApi.RESULT_CODE_USER_INTERACTION_REQUIRED)
            putExtra(OpenPgpApi.RESULT_INTENT, pendingIntent)
        }
    }

    // ── Result helpers ─────────────────────────────────────────────────

    /**
     * 4.8.5 (item 4): a decrypt or verify whose signer key PGPony doesn't hold
     * gets a PendingIntent that looks the key up (ProviderSignerLookupActivity),
     * as OpenKeychain's does; K-9 and Thunderbird start it when the sender is
     * tapped. A result that already carries an intent is left as it is.
     */
    private fun withSignerLookup(result: Intent, data: Intent): Intent {
        if (result.getIntExtra(OpenPgpApi.RESULT_CODE, OpenPgpApi.RESULT_CODE_ERROR) != OpenPgpApi.RESULT_CODE_SUCCESS) return result
        if (result.hasExtra(OpenPgpApi.RESULT_INTENT)) return result
        @Suppress("DEPRECATION")
        val signature = result.getParcelableExtra<OpenPgpSignatureResult>(OpenPgpApi.RESULT_SIGNATURE) ?: return result
        if (signature.result != OpenPgpSignatureResult.RESULT_KEY_MISSING || signature.keyId == 0L) return result
        val keyId = signature.keyId
        val lookup = Intent(this, ProviderSignerLookupActivity::class.java).apply {
            putExtra(ProviderSignerLookupActivity.EXTRA_KEY_ID, keyId)
            data.getStringExtra(OpenPgpApi.EXTRA_SENDER_ADDRESS)?.let { putExtra(ProviderSignerLookupActivity.EXTRA_SENDER, it) }
            setData(android.net.Uri.parse("pgpony-api-lookup://" + ProviderSignerLookupActivity.keyIdHex(keyId)))
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            8,
            lookup,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return result.apply { putExtra(OpenPgpApi.RESULT_INTENT, pendingIntent) }
    }

    private fun successResult(): Intent = Intent().apply {
        putExtra(OpenPgpApi.RESULT_CODE, OpenPgpApi.RESULT_CODE_SUCCESS)
    }

    // 4.6.2: the one place the text for the calling app is built, so every
    // error (including e.message passthroughs) reaches it in the user's language.
    private fun errorResult(errorId: Int, message: String): Intent = Intent().apply {
        putExtra(OpenPgpApi.RESULT_CODE, OpenPgpApi.RESULT_CODE_ERROR)
        putExtra(OpenPgpApi.RESULT_ERROR, OpenPgpError(errorId, ErrorText.localize(message) ?: message))
    }
}
