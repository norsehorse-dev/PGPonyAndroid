// KeyRepository.kt
// PGPony Android
//
// Central repository bridging PGPCryptoService (crypto), SecureKeyStore (key material),
// and PGPKeyDao (Room metadata). This is the single entry point for all key operations.
// ViewModels call this — never the crypto service or storage directly.
//
// Matches iOS pattern: KeychainService + SwiftData model context operations.

package com.pgpony.android.data.repository

import android.content.SharedPreferences
import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.crypto.KeyExpirationService
import com.pgpony.android.crypto.PGPCryptoService
import com.pgpony.android.crypto.CertificationService
import com.pgpony.android.crypto.ClassicalSubkeyGen
import com.pgpony.android.crypto.GranularSubkeySpec
import com.pgpony.android.crypto.V6SubkeyGen
import com.pgpony.android.crypto.RevocationError
import com.pgpony.android.crypto.RevocationService
import com.pgpony.android.crypto.SecretKeyCheck
import com.pgpony.android.crypto.SecretKeyUnlock
import com.pgpony.android.crypto.UserIdService
import com.pgpony.android.crypto.card.CardInfo
import com.pgpony.android.crypto.pqc.CompositePrimaryKeyGen
import com.pgpony.android.crypto.pqc.CompositeKeyFacade
import com.pgpony.android.crypto.pqc.CompositeSigPacket
import com.pgpony.android.crypto.pqc.CompositeSignSuite
import com.pgpony.android.data.*
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRing
import java.util.UUID

/** 4.7.0 (item 31): the two certification failures the UI can show. */
internal const val CERTIFY_CERTIFIER_MESSAGE = "This key cannot certify other keys"
internal const val CERTIFY_TARGET_MESSAGE = "This key cannot be certified here"

sealed class KeyRepoError(message: String) : Exception(message) {
    class AlreadyExists(fp: String) : KeyRepoError("Key $fp already exists in keyring")
    class NotFound(fp: String) : KeyRepoError("Key $fp not found")
    class StorageFailed(msg: String) : KeyRepoError("Storage failed: $msg")
    /** item 16 (#54): the fingerprint given for a subkey op is the primary, absent, or not a subkey. */
    class InvalidSubkey(msg: String) : KeyRepoError(msg)
    /** item 16 (#54): the op would leave the key with no usable encryption subkey; the UI confirms, then retries with allowLastEncryptionSubkey. */
    class LastEncryptionSubkey(fp: String) : KeyRepoError("Subkey $fp is the last usable encryption subkey on this key")
    /**
     * KEYSTORE-4: a private key arrived for a contact already in the keyring,
     * and SecretKeyCheck could not prove it is that contact's secret, so
     * nothing was imported. [match] says why; NEEDS_PASSPHRASE means the
     * caller may retry with the key's passphrase
     * (importArmoredKeyDetailed(text, fromAutocrypt, secretPassphrase)).
     */
    class SecretNotProven(val fingerprint: String, val match: SecretKeyCheck.SecretMatch) :
        KeyRepoError(secretNotProvenMessage(fingerprint, match))
    /**
     * 4.7.0 (item 47, #78): Use the secret keys from this file was chosen, and
     * the file's secret keys did not all unlock with the passphrase given, or
     * did not prove to be this key's. Nothing was imported.
     */
    class SecretsNotReplaced(val fingerprint: String, val match: SecretKeyCheck.SecretMatch) :
        KeyRepoError(secretsNotReplacedMessage(fingerprint, match))
}

/** English text for [KeyRepoError.SecretsNotReplaced]. */
private fun secretsNotReplacedMessage(fp: String, match: SecretKeyCheck.SecretMatch): String {
    val short = fp.takeLast(8).uppercase()
    return when (match) {
        SecretKeyCheck.SecretMatch.NEEDS_PASSPHRASE, SecretKeyCheck.SecretMatch.WRONG_PASSPHRASE ->
            "The passphrase did not unlock every secret key in this file for $short. The stored secret keys were kept and nothing was imported."
        else ->
            "The secret keys in this file could not be confirmed as the ones for $short. The stored secret keys were kept and nothing was imported."
    }
}

/** English text for [KeyRepoError.SecretNotProven], one sentence per reason. */
private fun secretNotProvenMessage(fp: String, match: SecretKeyCheck.SecretMatch): String {
    val short = fp.takeLast(8).uppercase()
    val why = when (match) {
        SecretKeyCheck.SecretMatch.NEEDS_PASSPHRASE ->
            "The private key for $short is protected by a passphrase, and PGPony has to unlock it to confirm it belongs to the contact you already have."
        SecretKeyCheck.SecretMatch.WRONG_PASSPHRASE ->
            "The passphrase did not unlock the private key for $short."
        SecretKeyCheck.SecretMatch.PUBLIC_MISMATCH ->
            "The private key does not belong to the contact $short you already have."
        SecretKeyCheck.SecretMatch.MATERIAL_MISMATCH ->
            "The private key material does not match the contact $short you already have."
        SecretKeyCheck.SecretMatch.NO_SECRET ->
            "The key for $short carries no usable private key material (only placeholders for an offline or hardware key)."
        SecretKeyCheck.SecretMatch.UNPROVEN ->
            "PGPony could not test that the private key belongs to the contact $short you already have."
        SecretKeyCheck.SecretMatch.UNREADABLE ->
            "The private key for $short could not be read."
        SecretKeyCheck.SecretMatch.OK -> "The private key for $short was confirmed."
    }
    return "$why The existing contact was left unchanged and nothing was imported."
}

data class StoredKey(
    val entity: PGPKeyEntity,
    val publicKeyRing: PGPPublicKeyRing?,
    val secretKeyRing: PGPSecretKeyRing?
)

/**
 * Phase A10a — metadata for the Import preview UI before commit.
 *
 * Populated by [KeyRepository.previewArmoredKey] (in-memory parse,
 * no persistence). The UI displays these fields so the user can
 * verify they're about to import what they intended, then taps
 * Import → [KeyRepository.importArmoredKey] is called with
 * [armoredText] to persist.
 *
 * Field map:
 *   • fingerprint, userId, userName, userEmail — same shape as
 *     PGPKeyEntity for direct UI reuse (KeyCard composable).
 *   • algorithmShortName — string like "Ed25519+Cv25519" / "RSA-4096"
 *     for the preview row. Avoids the UI needing to enum-resolve.
 *   • hasPrivateKey — drives the "Key Pair (Public + Private)" vs
 *     "Public Key Only" header on the preview card.
 *   • isDuplicate — true if a row with this fingerprint already
 *     exists in the keyring.
 *   • willUpgradeToKeyPair — true when isDuplicate AND the existing
 *     row is public-only AND the incoming material includes a
 *     private key. The commit will upgrade rather than fail.
 *   • armoredText — original armor, held so the commit re-parses
 *     the exact same input the user previewed.
 */
/** 4.6.0 (item 17.9): one further key shown in an [ImportPreview]. */
data class PreviewKey(val fingerprint: String, val userId: String, val hasPrivateKey: Boolean)

data class ImportPreview(
    val fingerprint: String,
    val userId: String,
    val userName: String,
    val userEmail: String,
    val algorithmShortName: String,
    val hasPrivateKey: Boolean,
    val isDuplicate: Boolean,
    val willUpgradeToKeyPair: Boolean,
    /** HW Phase 1.5 — true when the duplicate is an unpaired/paired
     *  card-backed record and this import carries the matching public
     *  key, so confirming will pair the key onto the card record (via
     *  importArmoredKey's card branch) rather than collide. Lets the UI
     *  keep the Import button enabled for the pairing case. */
    val willPairWithCard: Boolean = false,
    val armoredText: String,
    /** 4.7.0 (item 22): the primary's secret is not in the data (an offline
     *  primary, or a divert-to-card stub); null when it is. */
    val primaryStub: com.pgpony.android.crypto.OfflineStub.Kind? = null,
    /** 4.6.0 (item 17.9): every OTHER key the same text holds. The commit
     *  imports all of them, so the preview must show all of them; a noisy
     *  paste can no longer slip a second key in behind the one reviewed. */
    val additionalKeys: List<PreviewKey> = emptyList(),
    /** 4.7.0 (item 40, #82): subkeys of this key that the import leaves out
     *  or that cannot be used, each with why (SubkeyAdmission.Issue). */
    val leftOutSubkeys: List<com.pgpony.android.crypto.SubkeyAdmission.LeftOut> = emptyList(),
    /** 4.7.0 (item 47, #78): how many secret keys of your key pair this file
     *  holds under different protection than the stored ones (a changed
     *  passphrase, or the same one re-protected by gpg's export). The preview
     *  offers to use them; nothing changes unless that is chosen. */
    val replaceableSecrets: Int = 0
) {
    /** Last 8 hex chars, uppercased — same convention as PGPKeyEntity.shortFingerprint. */
    val shortFingerprint: String get() = fingerprint.takeLast(8).uppercase()
}

/**
 * 4.0.0 Phase 1 (iOS v7.1.1 F3) — how an import commit resolved.
 * Screens that care (Import sheet's duplicate alert, Contacts and
 * Exchange snackbar copy) read this off [ImportOutcome]; legacy call
 * sites keep using [KeyRepository.importArmoredKey] and just get the
 * entity.
 */
enum class ImportResolution {
    /** No row existed for this fingerprint; a fresh row was inserted. */
    INSERTED,
    /** Private material arrived for an existing public-only row; upgraded in place. */
    UPGRADED_TO_KEY_PAIR,
    /** Public key folded onto an existing card-backed record (HW 1.5 pairing). */
    PAIRED_WITH_CARD,
    /** Byte-identical to the stored material — nothing new. */
    ALREADY_IN_KEYRING,
    /** Same fingerprint, newer/different public material — merged into the existing row. */
    MERGED_NEW_MATERIAL
}

/** Entity + resolution pair returned by [KeyRepository.importArmoredKeyDetailed]. */
data class ImportOutcome(
    val entity: PGPKeyEntity,
    val resolution: ImportResolution,
    /** 4.7.0 (item 24, #78): newer self-signatures of a key pair's owner taken
     *  from the import (preferences, expiry or bindings changed elsewhere). */
    val selfSignaturesApplied: Int = 0,
    /** 4.7.0 (item 40, #82): subkeys a re-import of your own key pair added
     *  (bound by the primary, missing from the stored key). */
    val subkeysAdded: Int = 0,
    /** 4.7.0 (item 47, #78): held secret keys replaced by the file's, when
     *  Use the secret keys from this file was chosen. */
    val secretsReplaced: Int = 0,
    /** 4.8.0 (item 4c): the key was in Recently Deleted and this import
     *  brought that row back, with its private key when it had one. */
    val restoredFromBin: Boolean = false
)

class KeyRepository(
    private val dao: PGPKeyDao,
    private val store: SecureKeyStore,
    // RC3 §N (#34): per-key fallback + signing-default tables. Nullable
    // with null defaults so existing test constructions compile
    // unchanged; production wiring in PGPonyApp passes both.
    private val fallbackDao: com.pgpony.android.data.FallbackKeyDao? = null,
    private val signingDefaultsDao: com.pgpony.android.data.SigningDefaultsDao? = null,
    // 4.8.0 RC8 (item 4n): recipient group members, so a key deleted for good
    // leaves every group. Nullable like the two above; PGPonyApp passes it.
    private val groupDao: com.pgpony.android.data.groups.RecipientGroupDao? = null,
    private val crypto: PGPCryptoService = PGPCryptoService.shared,
    // Phase A6: revocation primitives. Default to the shared instance
    // since RevocationService is stateless; the parameter is here so
    // tests can inject a stub.
    private val revocation: RevocationService = RevocationService.shared,
    private val keyExpiration: KeyExpirationService = KeyExpirationService.shared,
    // RC3 workstream I (#29): same stateless-service DI convention as
    // revocation/keyExpiration above.
    private val userIdService: UserIdService = UserIdService.shared
) {

    companion object {
        /** §5.6.1 recycle-bin retention: a binned key is auto-purged after
         *  this window. Manual empty removes them sooner. */
        const val RECYCLE_BIN_RETENTION_DAYS = 14
        const val RECYCLE_BIN_RETENTION_MS = RECYCLE_BIN_RETENTION_DAYS * 24L * 60 * 60 * 1000
    }

    // 4.0.0 Phase 1 (iOS v7.1.1 F3) — fingerprint-identity guard for
    // every import path, plus the merge engine Phases 2/5/7 reuse.
    // Built on the same dao + store this repository already owns, so
    // the "ViewModels call the repository, never storage directly"
    // rule holds for dedup too.
    private val dedup = KeyDeduplicationService(dao, store)

    // ── Generate ───────────────────────────────────────────────────────

    suspend fun generateKey(
        name: String,
        email: String,
        algorithm: KeyAlgorithm,
        passphrase: String?,
        expirationSeconds: Long? = null,
        includeDefaultEncryptionSubkey: Boolean = true
    ): PGPKeyEntity = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
        // 4.4.0 RC3 (#30/#31): a composite ML-DSA + EdDSA signing key cannot be
        // held by BouncyCastle, so it takes the raw-bytes composite path.
        if (algorithm.isCompositeSign) {
            return@withContext generateCompositeSigningKey(name, email, algorithm, expirationSeconds, passphrase)
        }
        // item 14 (#56): the v4 Ed25519 + algo-35 interop shape. The primary is
        // an ordinary v4 key, but the algo-35 subkey is unparseable by BC, so it
        // takes the raw-bytes path like the composite signing keys.
        if (algorithm == KeyAlgorithm.MLKEM768_X25519_V4) {
            return@withContext generateV4Algo35Key(name, email, passphrase, expirationSeconds)
        }
        val result = crypto.generateKeyPair(name, email, algorithm, passphrase, expirationSeconds, includeDefaultEncryptionSubkey)

        // Store key material in encrypted storage
        store.storePublicKey(result.fingerprint, result.publicKeyData)
        store.storePrivateKey(result.fingerprint, result.privateKeyData)
        // 4.5.3 (#57): add the passphrase recovery wrap so the key survives a
        // hardware-keystore wipe on OEMs that invalidate it.
        attachRecovery(result.fingerprint, passphrase)

        // Determine expiration from the generated key
        val importResult = crypto.importKeyData(result.publicKeyData)
        val masterKey = importResult.publicKeyRing?.publicKey
        val expiresAtMs = masterKey?.let { key ->
            val validSec = key.getValidSeconds()
            if (validSec > 0) (key.creationTime.time + validSec * 1000) else null
        }

        // Phase A6: pre-cache a revocation certificate at generation
        // time, while the passphrase (if any) is still in scope. This
        // gives the user something to fall back on if they later lose
        // access to their passphrase but still want to declare the key
        // revoked. Generated with reason=NO_REASON; revoke-from-UI
        // overwrites this with a user-chosen-reason cert.
        //
        // If pre-cache generation fails (very rare — same crypto path
        // that just succeeded at key generation), we fall back to
        // entity = null cert. The KeyDetailScreen revoke flow can
        // always generate fresh.
        // 4.1.0 Phase 12a — this block had never run. `importResult` above is
        // parsed from result.publicKeyData, so importResult.secretKeyRing is
        // ALWAYS null: a public-only import cannot carry a secret ring. Every
        // key generated since 4.0.3 stored a null revocation certificate, so
        // the "revoke even after losing your passphrase" fallback the
        // pre-cache exists for did not exist. The revoke-from-UI flow was
        // unaffected, which is why nothing looked broken.
        // PLANNING_4_2_0.md §10.2.
        //
        // Parsed from result.privateKeyData, the BINARY secret ring, and
        // deliberately NOT from result.armoredPrivateKey: exportArmoredPrivateKey
        // runs v5 composite rings through LibrePGPV5Interop.toLibrePGPFormat,
        // so the armored form is not always the framing BC produced, while
        // privateKeyData is exactly what storePrivateKey just persisted and
        // what loadSecretKeyRing reads back.
        val generatedSecretRing = try {
            crypto.importKeyData(result.privateKeyData).secretKeyRing
        } catch (_: Exception) {
            null
        }

        val preCachedRevocationCert: String? = try {
            generatedSecretRing?.let { secRing ->
                revocation.generateRevocationCertificate(
                    secretKeyRing = secRing,
                    reason = RevocationReason.NO_REASON,
                    comment = null,
                    passphrase = passphrase
                )
            }
        } catch (_: RevocationError) {
            // Non-fatal — user can still revoke later via the sheet
            // which generates fresh on demand. Logged-as-null in DB.
            null
        }

        val uid = PGPKeyEntity.composeUserID(name, email)
        val parsed = PGPKeyEntity.parseUserID(uid)
        val entity = PGPKeyEntity(
            id = UUID.randomUUID().toString(),
            fingerprint = result.fingerprint,
            userID = uid,
            userName = parsed.first,
            userEmail = parsed.second,
            algorithm = algorithm,
            isKeyPair = true,
            trustLevel = TrustLevel.ULTIMATE,
            createdAt = System.currentTimeMillis(),
            expiresAt = expiresAtMs,
            armoredPublicKey = result.armoredPublicKey,
            // Phase A6: pre-cached cert lives here until revoke time
            revocationCertificate = preCachedRevocationCert
        )

        dao.insert(entity)
        entity
    }

    /**
     * 4.4.0 RC3 (#30/#31): generate a composite ML-DSA + EdDSA signing key.
     * BouncyCastle cannot hold such a key (it rejects the algo-30/31
     * signatures), so it is generated, stored, and described entirely through
     * the raw-bytes composite path: CompositePrimaryKeyGen builds the ring and
     * CompositeKeyFacade derives the public ring and reads the metadata. The
     * material is stored unprotected and protected at rest by SecureKeyStore;
     * an OpenPGP-passphrase form for composite keys is a later addition.
     */
    private suspend fun generateCompositeSigningKey(
        name: String,
        email: String,
        algorithm: KeyAlgorithm,
        expirationSeconds: Long?,
        passphrase: String? = null
    ): PGPKeyEntity {
        val suite = if (algorithm == KeyAlgorithm.MLDSA87_ED448_V6)
            CompositeSignSuite.MLDSA87_ED448 else CompositeSignSuite.MLDSA65_ED25519
        val uid = PGPKeyEntity.composeUserID(name, email)
        var secretRing = CompositePrimaryKeyGen.assemble(
            uid, suite, expirationSeconds = expirationSeconds
        )
        // #26 (RC4): protect at generation when a passphrase was chosen.
        if (!passphrase.isNullOrEmpty()) {
            secretRing = CompositeKeyFacade.reprotect(secretRing, null, passphrase.toCharArray())
        }
        val publicRing = CompositeKeyFacade.publicRingOf(secretRing)
        val info = CompositeKeyFacade.parse(secretRing)
        val fingerprintHex = info.fingerprintHex.uppercase()

        store.storePublicKey(fingerprintHex, publicRing)
        store.storePrivateKey(fingerprintHex, secretRing)
        attachRecovery(fingerprintHex, passphrase)

        val expiresAtMs = info.expirationSeconds?.let { info.creationTimeMillis + it * 1000 }
        val armoredPublic = CompositeSigPacket.armor(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----",
            "-----END PGP PUBLIC KEY BLOCK-----",
            publicRing
        )

        val parsed = PGPKeyEntity.parseUserID(uid)
        val entity = PGPKeyEntity(
            id = UUID.randomUUID().toString(),
            fingerprint = fingerprintHex,
            userID = uid,
            userName = parsed.first,
            userEmail = parsed.second,
            algorithm = algorithm,
            isKeyPair = true,
            trustLevel = TrustLevel.ULTIMATE,
            createdAt = System.currentTimeMillis(),
            expiresAt = expiresAtMs,
            armoredPublicKey = armoredPublic,
            revocationCertificate = null
        )
        dao.insert(entity)
        return entity
    }

    /**
     * item 14 (#56): generate a v4 Ed25519 + algo-35 ML-KEM-768+X25519 interop
     * key. A v4 Ed25519 primary carrying a classical Cv25519 encryption subkey
     * (the compatibility fallback) is generated normally, then a v4 algo-35
     * composite encryption subkey is grafted on. Because the algo-35 subkey has
     * no material-length field BC cannot parse it, so the whole ring is stored
     * as raw transferable octets (secret + public) keyed by the v4 primary's
     * SHA-1 fingerprint, the same raw-bytes storage the composite signing keys
     * use. Export routes through hasV4Algo35Subkey so the subkey is never
     * dropped by a re-serialization.
     */
    private suspend fun generateV4Algo35Key(
        name: String,
        email: String,
        passphrase: String?,
        expirationSeconds: Long?
    ): PGPKeyEntity {
        // item 14 (#56): the base carries a Features subpacket advertising
        // SEIPDv2, so senders reach the algo-35 subkey with a v6 PKESK instead
        // of downgrading to the classical Cv25519 subkey.
        val uid = PGPKeyEntity.composeUserID(name, email)
        val baseRing = crypto.buildV4InteropBaseSecretRing(
            uid, passphrase, expirationSeconds = expirationSeconds
        )
        val rings = com.pgpony.android.crypto.pqc.CompositeKeyGen.addV4Algo35SubkeyRings(
            baseRing, passphrase, expirationSeconds = expirationSeconds
        )
        val fingerprintHex = rings.primaryFingerprintHex.uppercase()

        store.storePublicKey(fingerprintHex, rings.publicRaw)
        store.storePrivateKey(fingerprintHex, rings.secretRaw)
        attachRecovery(fingerprintHex, passphrase)

        val parsed = PGPKeyEntity.parseUserID(uid)
        val expiresAtMs = expirationSeconds?.let { System.currentTimeMillis() + it * 1000 }
        val armoredPublic = CompositeSigPacket.armor(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----",
            "-----END PGP PUBLIC KEY BLOCK-----",
            rings.publicRaw
        )
        val entity = PGPKeyEntity(
            id = UUID.randomUUID().toString(),
            fingerprint = fingerprintHex,
            userID = uid,
            userName = parsed.first,
            userEmail = parsed.second,
            algorithm = KeyAlgorithm.MLKEM768_X25519_V4,
            isKeyPair = true,
            trustLevel = TrustLevel.ULTIMATE,
            createdAt = System.currentTimeMillis(),
            expiresAt = expiresAtMs,
            armoredPublicKey = armoredPublic,
            revocationCertificate = null
        )
        dao.insert(entity)
        return entity
    }

    /**
     * item 7 (#55): advanced granular key generation. Builds a v6 Ed25519
     * primary, keeps or strips its default X25519 encryption subkey, then grafts
     * the chosen [subkeys] (classical, composite ML-KEM encryption, composite
     * ML-DSA signing). Every shape stays a BouncyCastle ring, so it persists like
     * an ordinary v6 key. The primary is labelled V6_ED25519; the subkey list
     * carries the rest.
     */
    suspend fun generateGranularKey(
        name: String,
        email: String,
        includeDefaultEncryptionSubkey: Boolean,
        subkeys: List<GranularSubkeySpec>,
        passphrase: String?,
        expirationSeconds: Long? = null,
        // 4.8.0 RC11 (#109): the primary picked in Generate Key. Ed25519 v6 is
        // the v6 composer; Ed25519, RSA and ECDSA build a v4 key on that
        // primary (4.8.0 item 4i made the v4 Ed25519 base).
        primary: com.pgpony.android.crypto.KeyAlgorithm = com.pgpony.android.crypto.KeyAlgorithm.V6_ED25519,
        // 4.8.0 RC11 (#109): a v4 primary with the Certify flag only.
        certifyOnly: Boolean = false
    ): PGPKeyEntity = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
        val uid = PGPKeyEntity.composeUserID(name, email)
        if (primary != com.pgpony.android.crypto.KeyAlgorithm.V6_ED25519) {
            return@withContext storeGranularV4Key(uid, includeDefaultEncryptionSubkey, subkeys, passphrase, expirationSeconds, primary, certifyOnly)
        }
        val ring = crypto.assembleGranularV6Ring(
            userID = uid,
            includeDefaultEncryptionSubkey = includeDefaultEncryptionSubkey,
            subkeys = subkeys,
            passphrase = passphrase,
            expirationSeconds = expirationSeconds
        )
        val publicRing = PGPPublicKeyRing(ring.publicKeys.asSequence().toList())
        val primaryKey = publicRing.publicKey
        val fpHex = primaryKey.fingerprint.joinToString("") { "%02X".format(it) }.uppercase()

        store.storePublicKey(fpHex, publicRing.encoded)
        store.storePrivateKey(fpHex, ring.encoded)
        // 4.8.0: the recovery wrap every other keygen path attaches.
        attachRecovery(fpHex, passphrase)

        val validSec = primaryKey.validSeconds
        val expiresAtMs = if (validSec > 0) primaryKey.creationTime.time + validSec * 1000 else null
        val parsed = PGPKeyEntity.parseUserID(uid)
        val entity = PGPKeyEntity(
            id = UUID.randomUUID().toString(),
            fingerprint = fpHex,
            userID = uid,
            userName = parsed.first,
            userEmail = parsed.second,
            algorithm = KeyAlgorithm.V6_ED25519,
            isKeyPair = true,
            trustLevel = TrustLevel.ULTIMATE,
            createdAt = System.currentTimeMillis(),
            expiresAt = expiresAtMs,
            armoredPublicKey = crypto.exportArmoredPublicKey(publicRing),
            // 4.8.0 RC11 (#109): pre-cached as plain Generate does.
            revocationCertificate = precacheRevocation(ring, passphrase)
        )
        dao.insert(entity)
        return@withContext entity
    }

    /**
     * 4.8.0 (item 4i): a granular key on a v4 base, stored like the key types
     * it matches. With an ML-KEM-768 subkey it is the raw-octet v4 interop key
     * (MLKEM768_X25519_V4, as generateV4Algo35Key stores it); without one it is
     * an ordinary v4 Ed25519 key.
     */
    private suspend fun storeGranularV4Key(
        uid: String,
        includeDefaultEncryptionSubkey: Boolean,
        subkeys: List<GranularSubkeySpec>,
        passphrase: String?,
        expirationSeconds: Long?,
        primary: com.pgpony.android.crypto.KeyAlgorithm = com.pgpony.android.crypto.KeyAlgorithm.ED25519_CV25519,
        certifyOnly: Boolean = false
    ): PGPKeyEntity {
        val key = crypto.assembleGranularV4(
            userID = uid,
            includeDefaultEncryptionSubkey = includeDefaultEncryptionSubkey,
            subkeys = subkeys,
            passphrase = passphrase,
            expirationSeconds = expirationSeconds,
            primary = primary,
            certifyOnly = certifyOnly
        )
        store.storePublicKey(key.fingerprintHex, key.public)
        store.storePrivateKey(key.fingerprintHex, key.secret)
        attachRecovery(key.fingerprintHex, passphrase)

        val armoredPublic = key.publicRing?.let { crypto.exportArmoredPublicKey(it) }
            ?: CompositeSigPacket.armor(
                "-----BEGIN PGP PUBLIC KEY BLOCK-----",
                "-----END PGP PUBLIC KEY BLOCK-----",
                key.public
            )
        val parsed = PGPKeyEntity.parseUserID(uid)
        val entity = PGPKeyEntity(
            id = UUID.randomUUID().toString(),
            fingerprint = key.fingerprintHex,
            userID = uid,
            userName = parsed.first,
            userEmail = parsed.second,
            // 4.8.0 RC11 (#109): labelled by the primary it was built on.
            algorithm = if (key.hasV4Algo35) KeyAlgorithm.MLKEM768_X25519_V4 else primary,
            isKeyPair = true,
            trustLevel = TrustLevel.ULTIMATE,
            createdAt = System.currentTimeMillis(),
            // 4.8.0 RC11 (#109): read from the primary, as plain Generate does,
            // when the key is a Bouncy Castle ring (an algo-35 key is not).
            expiresAt = key.publicRing?.publicKey?.let { pk ->
                val validSec = pk.validSeconds
                if (validSec > 0) pk.creationTime.time + validSec * 1000 else null
            } ?: expirationSeconds?.let { System.currentTimeMillis() + it * 1000 },
            armoredPublicKey = armoredPublic,
            // 4.8.0 RC11 (#109): pre-cached as plain Generate does. An algo-35 key
            // stays without one, like generateV4Algo35Key.
            revocationCertificate = if (key.hasV4Algo35) null else precacheRevocation(
                org.bouncycastle.openpgp.PGPSecretKeyRing(key.secret, org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator()),
                passphrase
            )
        )
        dao.insert(entity)
        return entity
    }

    /**
     * 4.8.0 RC11 (#109): the revocation certificate plain Generate pre-caches
     * (reason "no reason"), for composed keys too. Null when it cannot be made;
     * Revoke makes a fresh one then.
     */
    private fun precacheRevocation(secretRing: org.bouncycastle.openpgp.PGPSecretKeyRing, passphrase: String?): String? = try {
        revocation.generateRevocationCertificate(
            secretKeyRing = secretRing,
            reason = RevocationReason.NO_REASON,
            comment = null,
            passphrase = passphrase
        )
    } catch (_: Exception) {
        null
    }

    // ── Import ─────────────────────────────────────────────────────────

    /**
     * Phase A10a — metadata-only parse for the Import preview UI.
     *
     * Mirrors iOS ImportKeyView.previewArmoredKey: takes armored
     * text, runs the in-memory PGP parse via [PGPCryptoService.importArmoredKey],
     * and returns just the user-visible metadata + a duplicate flag.
     * NO key material is persisted to disk or DB — that happens only
     * when the user confirms via [importArmoredKey].
     *
     * The duplicate flag distinguishes three cases:
     *   • duplicate=false → not in keyring; import will add a new row
     *   • duplicate=true, willUpgrade=true → public key in keyring,
     *     preview text contains a matching private key → import will
     *     upgrade the existing row to a key pair
     *   • duplicate=true, willUpgrade=false → the commit resolves
     *     through KeyDeduplicationService: byte-identical material
     *     reports "already in keyring", differing material merges
     *     into the existing row (4.0.0 Phase 1; pre-4.0 this threw
     *     AlreadyExists and the UI disabled the Import button)
     *
     * Returns null only when the parse failed entirely (malformed
     * armor, unsupported key type). Caller surfaces the parse error
     * separately if needed.
     */
    // ── 4.4.0 RC3 (#30/#31): composite ML-DSA + EdDSA key import ──────────
    //
    // BouncyCastle rejects the algo-30/31 signatures, so a composite key is
    // dearmored, recognized, and stored as raw bytes via CompositeKeyFacade
    // rather than through crypto.importArmoredKey. previewArmoredKey and
    // importArmoredKeyDetailed try this path first and fall through to the
    // BouncyCastle path for every classical key.

    /**
     * KEYSTORE-4: how a private-key upgrade of an existing public-only row is
     * proven. [passphrase] unlocks a protected secret; [sameImport] holds the
     * normalized fingerprints of rows this same import call created a moment
     * ago (a file holding a public ring and then its secret ring, as an
     * OpenKeychain backup does), which were never a contact the user held.
     */
    private class SecretUpgrade(
        val passphrase: CharArray? = null,
        val sameImport: Set<String> = emptySet(),
        /** 4.7.0 (item 47, #78): replace held secrets that the file protects
         *  differently, proven with [passphrase] first. */
        val replaceSecrets: Boolean = false
    )

    /**
     * KEYSTORE-4: refuse to turn the public-only row [existing] into a key
     * pair unless [secretBytes] provably holds that row's secret
     * (SecretKeyCheck.checkSecretForPublic against the stored public key).
     * Throws [KeyRepoError.SecretNotProven] and leaves everything unchanged
     * otherwise. A row created earlier in the same import call is not a
     * held contact and is not checked. The proof (unlock, sign, decrypt)
     * runs on Dispatchers.Default, since import is called from the main
     * thread.
     *
     * A passphrase-protected secret whose primary matches the stored key and
     * whose packets all read (NEEDS_PASSPHRASE) is accepted without a
     * passphrase: refusing it would stop people importing their own
     * protected key onto a phone that already holds it as a contact, and
     * there is no import-time passphrase prompt yet. Its material is proved
     * at the first unlock. Junk, mismatched or unprotected-but-wrong secrets
     * are still refused.
     */
    private suspend fun requireSecretMatchesStored(existing: PGPKeyEntity, secretBytes: ByteArray, upgrade: SecretUpgrade) {
        if (KeyDeduplicationService.normalize(existing.fingerprint) in upgrade.sameImport) return
        val storedPublic = store.loadPublicKey(existing.fingerprint)
            ?: existing.armoredPublicKey?.toByteArray(Charsets.UTF_8)
            ?: throw KeyRepoError.SecretNotProven(existing.fingerprint, SecretKeyCheck.SecretMatch.UNREADABLE)
        val match = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            SecretKeyCheck.checkSecretForPublic(secretBytes, storedPublic, upgrade.passphrase)
        }
        if (match == SecretKeyCheck.SecretMatch.OK) return
        if (match == SecretKeyCheck.SecretMatch.NEEDS_PASSPHRASE && upgrade.passphrase == null) return
        throw KeyRepoError.SecretNotProven(existing.fingerprint, match)
    }

    private fun compositeFromArmored(armoredText: String): Pair<ByteArray, CompositeKeyFacade.Info>? =
        try {
            // 4.6.0 (item 17.1): only components the primary verifiably bound.
            // 4.8.6 RC2: an offline primary written as a stub is stored as its
            // public packet, the form sq writes (see offlinePrimaryAsPublic).
            val bytes = CompositeKeyFacade.offlinePrimaryAsPublic(
                com.pgpony.android.crypto.CertificateBindings.sanitized(CompositeSigPacket.dearmor(armoredText))
            )
            if (CompositeKeyFacade.isCompositePrimary(bytes)) {
                bytes to CompositeKeyFacade.parse(bytes)
            } else null
        } catch (_: Exception) { null }

    /**
     * 4.8.1: fold an imported copy of a key that is already held (a composite
     * ML-DSA key or a v4 key with an algo-35 ML-KEM subkey, which Bouncy Castle
     * cannot load) into the stored public copy as a verified union
     * (CertificateMerge), the way the Bouncy Castle import path already does.
     * [ownerCopy] is true when the import carries the key's own secret
     * material: then new subkeys and User IDs the owner bound are added, as for
     * a public-only key. Otherwise a key pair's stored copy stays authoritative.
     * The row's cached armor follows the stored copy. True when it changed.
     */
    private suspend fun mergeImportedPublic(existing: PGPKeyEntity, incoming: ByteArray, ownerCopy: Boolean): Boolean {
        val fp = existing.fingerprint
        val stored = store.loadPublicKey(fp)
        val merged = if (stored == null || stored.isEmpty()) incoming
        else com.pgpony.android.crypto.CertificateMerge.merge(
            stored = stored,
            fetched = incoming,
            isKeyPair = existing.isKeyPair && !ownerCopy,
            removedUserIds = com.pgpony.android.data.RemovedUserIdStore.removed(fp)
        )
        if (stored != null && merged.contentEquals(stored)) return false
        store.storePublicKey(fp, merged)
        val nowStored = store.loadPublicKey(fp) ?: merged
        // 4.8.5 (item 5): the expiry follows the merged certificate's newest
        // valid self-signature. It was read only on the first import, so an
        // expiry changed elsewhere (sq key expire, say) and imported again,
        // removed or moved, kept showing the old date. A certificate this app
        // cannot verify keeps the stored date.
        val report = runCatching { com.pgpony.android.crypto.CertificateBindings.analyze(nowStored) }
            .getOrNull()?.takeIf { it.supported }
        dao.update(
            existing.copy(
                armoredPublicKey = CompositeSigPacket.armor(
                    "-----BEGIN PGP PUBLIC KEY BLOCK-----",
                    "-----END PGP PUBLIC KEY BLOCK-----",
                    nowStored
                ),
                expiresAt = if (report != null) report.primaryExpiresAtMs else existing.expiresAt
            )
        )
        return true
    }

    private fun compositeAlgorithm(info: CompositeKeyFacade.Info): KeyAlgorithm =
        if (info.primaryAlgId == 31) KeyAlgorithm.MLDSA87_ED448_V6
        else KeyAlgorithm.MLDSA65_ED25519_V6

    private suspend fun compositeImportPreview(armoredText: String): ImportPreview? {
        val (bytes, info) = compositeFromArmored(armoredText) ?: return null
        val fpHex = info.fingerprintHex.uppercase()
        val uid = info.userIds.firstOrNull() ?: ""
        val parsed = PGPKeyEntity.parseUserID(uid)
        // #26 (RC4): a protected composite key still carries private material.
        // 4.8.6 RC2: so does one whose primary is offline (subkey secrets only).
        val hasPrivate = CompositeKeyFacade.hasSecret(bytes)
        val existing = dedup.findExisting(fpHex)
        return ImportPreview(
            fingerprint = fpHex,
            userId = uid,
            userName = parsed.first,
            userEmail = parsed.second,
            algorithmShortName = compositeAlgorithm(info).shortName,
            hasPrivateKey = hasPrivate,
            isDuplicate = existing != null,
            willUpgradeToKeyPair = existing != null && hasPrivate && !existing.isKeyPair,
            willPairWithCard = false,
            armoredText = armoredText,
            primaryStub = if (hasPrivate && !CompositeKeyFacade.hasSecretPrimary(bytes))
                com.pgpony.android.crypto.OfflineStub.Kind.OFFLINE else null
        )
    }

    private suspend fun importCompositeKey(
        bytes: ByteArray,
        info: CompositeKeyFacade.Info,
        @Suppress("UNUSED_PARAMETER") armoredText: String,
        upgrade: SecretUpgrade = SecretUpgrade()
    ): ImportOutcome {
        val fpHex = info.fingerprintHex.uppercase()
        val hasPrivate = CompositeKeyFacade.hasSecret(bytes)
        val publicRing = CompositeKeyFacade.publicRingOf(bytes)
        val armoredPublic = CompositeSigPacket.armor(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----",
            "-----END PGP PUBLIC KEY BLOCK-----",
            publicRing
        )
        reviveBinned(fpHex)
        val existing = dedup.findExisting(fpHex)
        if (existing != null) {
            if (hasPrivate && !existing.isKeyPair) {
                // KEYSTORE-4: only a secret that provably matches the held contact.
                requireSecretMatchesStored(existing, bytes, upgrade)
                mergeImportedPublic(existing, publicRing, ownerCopy = true)
                store.storePrivateKey(fpHex, bytes)
                val upgraded = (dao.getByFingerprint(existing.fingerprint) ?: existing).copy(isKeyPair = true)
                dao.update(upgraded)
                return ImportOutcome(upgraded, ImportResolution.UPGRADED_TO_KEY_PAIR)
            }
            // 4.8.1: merged into the stored copy, never written over it. Writing
            // the imported copy over the stored one dropped every subkey and
            // User ID the import lacked (a subkey "disappeared" after importing
            // an older or partial copy of the key). A key pair's own secret
            // export may add back what the stored public copy lost.
            val changed = mergeImportedPublic(existing, publicRing, ownerCopy = hasPrivate)
            // 4.8.6 RC2: a key pair takes secrets it lacks from the import (a
            // second subkey exported on its own beside an offline primary).
            val secretsAdded = hasPrivate && existing.isKeyPair && addCompositeSecrets(existing, bytes, upgrade)
            return ImportOutcome(
                if (changed || secretsAdded) dao.getByFingerprint(existing.fingerprint) ?: existing else existing,
                if (changed || secretsAdded) ImportResolution.MERGED_NEW_MATERIAL else ImportResolution.ALREADY_IN_KEYRING
            )
        }
        store.storePublicKey(fpHex, publicRing)
        if (hasPrivate) store.storePrivateKey(fpHex, bytes)
        val uid = info.userIds.firstOrNull() ?: ""
        val parsed = PGPKeyEntity.parseUserID(uid)
        val expiresAtMs = info.expirationSeconds?.let { info.creationTimeMillis + it * 1000 }
        val entity = PGPKeyEntity(
            id = UUID.randomUUID().toString(),
            fingerprint = fpHex,
            userID = uid,
            userName = parsed.first,
            userEmail = parsed.second,
            algorithm = compositeAlgorithm(info),
            isKeyPair = hasPrivate,
            createdAt = info.creationTimeMillis,
            expiresAt = expiresAtMs,
            armoredPublicKey = armoredPublic
        )
        dao.insert(entity)
        return ImportOutcome(entity, ImportResolution.INSERTED)
    }

    /**
     * 4.8.6 RC2: add to the stored secret of the key pair [existing] the
     * secrets in [incoming] it does not hold yet (CompositeKeyFacade.
     * mergeSecrets). The import has to prove it holds secrets of this key
     * first, as an upgrade to a key pair does. True when the stored secret
     * changed.
     */
    private suspend fun addCompositeSecrets(existing: PGPKeyEntity, incoming: ByteArray, upgrade: SecretUpgrade): Boolean {
        val fp = existing.fingerprint
        val stored = store.loadPrivateKey(fp) ?: return false
        val merged = CompositeKeyFacade.mergeSecrets(stored, incoming)
        if (merged.contentEquals(stored)) return false
        val storedPublic = store.loadPublicKey(fp) ?: return false
        val match = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            SecretKeyCheck.checkSecretForPublic(incoming, storedPublic, upgrade.passphrase)
        }
        val proven = match == SecretKeyCheck.SecretMatch.OK ||
            (match == SecretKeyCheck.SecretMatch.NEEDS_PASSPHRASE && upgrade.passphrase == null)
        if (!proven) throw KeyRepoError.SecretNotProven(fp, match)
        store.storePrivateKey(fp, merged)
        return true
    }

    // ── item 14 (#56): v4 Ed25519 + algo-35 interop key import ───────────
    //
    // A v4 interop key is an ordinary Ed25519 primary with a grafted algo-35
    // subkey. Its primary is NOT composite (algo 22, not 30/31), so the
    // composite path above skips it, and BouncyCastle cannot parse the algo-35
    // subkey (no material-length field), so crypto.importArmoredKey would drop
    // it. It takes the raw-bytes path instead: metadata is read from the
    // BC-parseable base ring, the whole key is stored as raw octets.

    private fun v4Algo35FromArmored(armoredText: String): ByteArray? =
        try {
            // 4.6.0 (item 17.1): only components the primary verifiably bound.
            val bytes = com.pgpony.android.crypto.CertificateBindings.sanitized(CompositeSigPacket.dearmor(armoredText))
            if (CompositeKeyFacade.hasV4Algo35Subkey(bytes) &&
                !CompositeKeyFacade.isCompositePrimary(bytes)
            ) bytes else null
        } catch (_: Exception) { null }

    private data class V4Algo35Meta(
        val fingerprintHex: String,
        val userId: String,
        val createdAtMs: Long,
        val expiresAtMs: Long?,
        val hasPrivate: Boolean
    )

    private fun v4Algo35Meta(bytes: ByteArray): V4Algo35Meta? {
        val baseBytes = CompositeKeyFacade.v4Algo35BaseBytes(bytes) ?: return null
        val hasPrivate = CompositeKeyFacade.hasSecretPrimaryPacket(bytes)
        return try {
            val pubKey = if (hasPrivate) {
                org.bouncycastle.openpgp.PGPSecretKeyRing(
                    java.io.ByteArrayInputStream(baseBytes),
                    org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator()
                ).publicKey
            } else {
                org.bouncycastle.openpgp.PGPPublicKeyRing(
                    java.io.ByteArrayInputStream(baseBytes),
                    org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator()
                ).publicKey
            }
            val fpHex = pubKey.fingerprint.joinToString("") { "%02X".format(it) }.uppercase()
            val uid = pubKey.userIDs.asSequence().firstOrNull() ?: ""
            val createdMs = pubKey.creationTime.time
            val valid = pubKey.validSeconds
            V4Algo35Meta(fpHex, uid, createdMs, if (valid > 0) createdMs + valid * 1000 else null, hasPrivate)
        } catch (_: Exception) { null }
    }

    private suspend fun v4Algo35ImportPreview(armoredText: String): ImportPreview? {
        val bytes = v4Algo35FromArmored(armoredText) ?: return null
        val meta = v4Algo35Meta(bytes) ?: return null
        val parsed = PGPKeyEntity.parseUserID(meta.userId)
        val existing = dedup.findExisting(meta.fingerprintHex)
        return ImportPreview(
            fingerprint = meta.fingerprintHex,
            userId = meta.userId,
            userName = parsed.first,
            userEmail = parsed.second,
            algorithmShortName = KeyAlgorithm.MLKEM768_X25519_V4.shortName,
            hasPrivateKey = meta.hasPrivate,
            isDuplicate = existing != null,
            willUpgradeToKeyPair = existing != null && meta.hasPrivate && !existing.isKeyPair,
            willPairWithCard = false,
            armoredText = armoredText
        )
    }

    private suspend fun importV4Algo35Key(bytes: ByteArray, upgrade: SecretUpgrade = SecretUpgrade()): ImportOutcome {
        val meta = v4Algo35Meta(bytes)
            ?: throw KeyRepoError.StorageFailed("v4 algo-35 key metadata could not be read")
        val fpHex = meta.fingerprintHex
        val hasPrivate = meta.hasPrivate
        val publicRing = CompositeKeyFacade.v4Algo35PublicRingOf(bytes)
        val armoredPublic = CompositeSigPacket.armor(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----",
            "-----END PGP PUBLIC KEY BLOCK-----",
            publicRing
        )
        reviveBinned(fpHex)
        val existing = dedup.findExisting(fpHex)
        if (existing != null) {
            if (hasPrivate && !existing.isKeyPair) {
                // KEYSTORE-4: only a secret that provably matches the held contact.
                requireSecretMatchesStored(existing, bytes, upgrade)
                mergeImportedPublic(existing, publicRing, ownerCopy = true)
                store.storePrivateKey(fpHex, bytes)
                val upgraded = (dao.getByFingerprint(existing.fingerprint) ?: existing).copy(isKeyPair = true)
                dao.update(upgraded)
                return ImportOutcome(upgraded, ImportResolution.UPGRADED_TO_KEY_PAIR)
            }
            // 4.8.1: merged into the stored copy, never written over it. Writing
            // the imported copy over the stored one dropped every subkey and
            // User ID the import lacked (a subkey "disappeared" after importing
            // an older or partial copy of the key). A key pair's own secret
            // export may add back what the stored public copy lost.
            val changed = mergeImportedPublic(existing, publicRing, ownerCopy = hasPrivate)
            return ImportOutcome(
                if (changed) dao.getByFingerprint(existing.fingerprint) ?: existing else existing,
                if (changed) ImportResolution.MERGED_NEW_MATERIAL else ImportResolution.ALREADY_IN_KEYRING
            )
        }
        store.storePublicKey(fpHex, publicRing)
        if (hasPrivate) store.storePrivateKey(fpHex, bytes)
        val parsed = PGPKeyEntity.parseUserID(meta.userId)
        val entity = PGPKeyEntity(
            id = UUID.randomUUID().toString(),
            fingerprint = fpHex,
            userID = meta.userId,
            userName = parsed.first,
            userEmail = parsed.second,
            algorithm = KeyAlgorithm.MLKEM768_X25519_V4,
            isKeyPair = hasPrivate,
            createdAt = meta.createdAtMs,
            expiresAt = meta.expiresAtMs,
            armoredPublicKey = armoredPublic
        )
        dao.insert(entity)
        return ImportOutcome(entity, ImportResolution.INSERTED)
    }

    suspend fun previewArmoredKey(armoredText: String): ImportPreview? {
        // 4.6.0 (item 17.9): preview the first ring as before, then list every
        // further ring the commit would import alongside it.
        val rings = runCatching { explodePerRing(armoredText) }.getOrDefault(emptyList())
        val first = previewSingle(if (rings.size > 1) rings.first() else armoredText) ?: return null
        if (rings.size <= 1) return first
        val others = rings.drop(1).mapNotNull { ring ->
            previewSingle(ring)?.let { PreviewKey(it.fingerprint, it.userId, it.hasPrivateKey) }
        }
        return first.copy(armoredText = armoredText, additionalKeys = others)
    }

    private suspend fun previewSingle(armoredText: String): ImportPreview? {
        val preview = previewSingleBase(armoredText) ?: return null
        // 4.7.0 (item 40, #82): list the subkeys the import drops (no valid
        // binding, a SHA-1 binding after the cutoff, no back-signature on a
        // signing subkey) or cannot use (revoked, expired), read from the
        // incoming octets as they are, before anything is sanitized.
        val leftOut: List<com.pgpony.android.crypto.SubkeyAdmission.LeftOut> =
            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
                runCatching {
                    com.pgpony.android.crypto.SubkeyAdmission.leftOut(CompositeSigPacket.dearmor(armoredText))
                }.getOrDefault(emptyList())
            }
        val withLeftOut = if (leftOut.isEmpty()) preview else preview.copy(leftOutSubkeys = leftOut)
        // 4.7.0 (item 47, #78): your own key pair's secrets under new protection.
        val replaceable = if (preview.isDuplicate && preview.hasPrivateKey) {
            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
                runCatching { replaceableSecretCount(preview.fingerprint, armoredText) }.getOrDefault(0)
            }
        } else 0
        return if (replaceable > 0) withLeftOut.copy(replaceableSecrets = replaceable) else withLeftOut
    }

    /** 4.7.0 (item 47): see [ImportPreview.replaceableSecrets]. */
    private suspend fun replaceableSecretCount(fingerprint: String, armoredText: String): Int {
        val existing = dedup.findExisting(fingerprint) ?: return 0
        if (!existing.isKeyPair || existing.isCardBacked || existing.algorithm.isCompositeSign) return 0
        val stored = store.loadPrivateKey(existing.fingerprint) ?: return 0
        if (CompositeKeyFacade.isCompositePrimary(stored) || CompositeKeyFacade.hasV4Algo35Subkey(stored)) return 0
        val incoming = crypto.importArmoredKey(armoredText).secretKeyRing?.encoded ?: return 0
        return com.pgpony.android.crypto.SubkeyAdmission.replaceableSecrets(stored, incoming).size
    }

    private suspend fun previewSingleBase(armoredText: String): ImportPreview? {
        compositeImportPreview(armoredText)?.let { return it }
        v4Algo35ImportPreview(armoredText)?.let { return it }
        return try {
            val importResult = crypto.importArmoredKey(armoredText)
            // 4.0.0 Phase 1 — normalized lookup (case/format variants
            // count as the same identity, matching the commit path).
            val existing = dedup.findExisting(importResult.fingerprint)
            val parsed = PGPKeyEntity.parseUserID(importResult.userID)
            val willUpgrade = existing != null
                    && importResult.hasPrivateKey
                    && !existing.isKeyPair
            // HW Phase 1.5 — a duplicate that's actually a card record we
            // can pair the public key onto (not a true collision).
            val willPairWithCard = existing != null
                    && existing.isCardBacked
                    && importResult.publicKeyRing != null
            ImportPreview(
                fingerprint = importResult.fingerprint,
                userId = importResult.userID,
                userName = parsed.first,
                userEmail = parsed.second,
                // 4.8.0 (#88): a key KeyAlgorithm does not model (DSA with ElGamal)
                // shows its algorithm and size rather than Unknown.
                algorithmShortName = if (importResult.algorithm != KeyAlgorithm.UNKNOWN) importResult.algorithm.shortName
                    else com.pgpony.android.crypto.KeyAlgorithmLabel.lookupCard(importResult.algorithm, importResult.publicKeyRing),
                hasPrivateKey = importResult.hasPrivateKey,
                isDuplicate = existing != null,
                willUpgradeToKeyPair = willUpgrade,
                willPairWithCard = willPairWithCard,
                armoredText = armoredText,
                primaryStub = importResult.primaryStub
            )
        } catch (e: Exception) {
            null
        }
    }

    /**
     * Legacy-shaped commit entry: returns just the entity. Every
     * pre-4.0.0 call site keeps its signature; the behavior change is
     * that a same-fingerprint duplicate no longer throws
     * [KeyRepoError.AlreadyExists] — it resolves through
     * [KeyDeduplicationService] (already-present, or merge of the
     * newer public material). Call sites that want to distinguish the
     * outcome use [importArmoredKeyDetailed] instead.
     */
    suspend fun importArmoredKey(armoredText: String): PGPKeyEntity =
        importArmoredKeyDetailed(armoredText).entity

    /**
     * 4.0.0 Phase 1 (iOS v7.1.1 F3) — outcome-aware import commit.
     * Same acquisition + card-pairing + secret-upgrade semantics as
     * before; the plain-duplicate branch that used to throw
     * AlreadyExists now resolves via the dedup service so a re-import
     * doubles as a manual refresh and the UI can say what happened.
     */
    suspend fun importArmoredKeyDetailed(armoredText: String): ImportOutcome =
        importArmoredKeyDetailed(armoredText, fromAutocrypt = false)

    /**
     * 4.6.0 (item 17.4): [fromAutocrypt] marks a row this import CREATES as
     * Autocrypt-origin (see PGPKeyEntity.autocryptImportedAt). Any other import
     * of a key that exists as Autocrypt-origin promotes it to user-managed,
     * because the user has now brought the key in themselves.
     */
    suspend fun importArmoredKeyDetailed(armoredText: String, fromAutocrypt: Boolean): ImportOutcome =
        importDetailedWith(armoredText, fromAutocrypt, SecretUpgrade())

    /**
     * KEYSTORE-4: as above, with the passphrase of the private key in
     * [armoredText]. Used to retry after [KeyRepoError.SecretNotProven] with
     * NEEDS_PASSPHRASE, when a protected private key arrives for a contact
     * already in the keyring: the passphrase lets SecretKeyCheck prove the
     * secret belongs to that contact before the row becomes a key pair. The
     * caller owns [secretPassphrase] and may clear it afterwards.
     */
    suspend fun importArmoredKeyDetailed(
        armoredText: String,
        fromAutocrypt: Boolean,
        secretPassphrase: CharArray?
    ): ImportOutcome = importDetailedWith(armoredText, fromAutocrypt, SecretUpgrade(passphrase = secretPassphrase))

    /**
     * 4.7.0 (item 47, #78): import [armoredText] and, for your own key pair,
     * replace the stored secret keys that the file protects differently with
     * the file's, so the passphrase becomes the one the file was exported
     * with. [secretPassphrase] must unlock every secret key in the file (null
     * for a file without a passphrase); otherwise
     * [KeyRepoError.SecretsNotReplaced] and nothing changes.
     */
    suspend fun importReplacingSecrets(armoredText: String, secretPassphrase: CharArray?): ImportOutcome =
        importDetailedWith(armoredText, false, SecretUpgrade(passphrase = secretPassphrase, replaceSecrets = true))

    private suspend fun importDetailedWith(
        armoredText: String,
        fromAutocrypt: Boolean,
        upgrade: SecretUpgrade
    ): ImportOutcome {
        val binnedIds = dao.getDeletedKeys().mapTo(HashSet()) { it.id }
        val outcome = importArmoredKeyDetailedInner(armoredText, upgrade, userImport = !fromAutocrypt).let {
            if (it.entity.id in binnedIds && it.entity.deletedAt == null) it.copy(restoredFromBin = true) else it
        }
        val e = outcome.entity
        val marked = when {
            fromAutocrypt && outcome.resolution == ImportResolution.INSERTED ->
                e.copy(autocryptImportedAt = System.currentTimeMillis())
            !fromAutocrypt && e.autocryptImportedAt != null -> e.copy(autocryptImportedAt = null)
            else -> null
        } ?: return outcome
        dao.update(marked)
        return outcome.copy(entity = marked)
    }

    /** 4.8.5: [userImport] is false for an Autocrypt header, which the user
     *  did not choose to import; it adds no subkeys to the user's own key. */
    private suspend fun importArmoredKeyDetailedInner(
        armoredText: String,
        upgrade: SecretUpgrade,
        userImport: Boolean = true
    ): ImportOutcome {
        compositeFromArmored(armoredText)?.let { (bytes, info) ->
            return importCompositeKey(bytes, info, armoredText, upgrade)
        }
        v4Algo35FromArmored(armoredText)?.let { return importV4Algo35Key(it, upgrade) }
        val importResult = crypto.importArmoredKey(armoredText)

        // Check for duplicate — normalized fingerprint identity via
        // the dedup service (exact DAO hit fast path, case/format
        // variant scan fallback).
        // 4.7.0 (item 54, #71): a card scanned before its key was imported is a
        // placeholder keyed by the Signature slot's fingerprint, which is a
        // subkey's when the primary stayed off the card. Pair onto it by any of
        // its slots, taking the key's real primary fingerprint.
        reviveBinned(importResult.fingerprint)
        val placeholder = importResult.publicKeyRing?.let { cardPlaceholderFor(it) }
        val found = dedup.findExisting(importResult.fingerprint)
        val existing = when {
            found == null -> placeholder?.copy(fingerprint = importResult.fingerprint)
            // Offline primary: the key is already here as its own row next to
            // the placeholder of a card that holds its subkeys. The key's row
            // takes the card link and the placeholder goes, so the card pairs
            // onto one row under the primary fingerprint.
            placeholder != null && placeholder.id != found.id && !found.isCardBacked && !found.isKeyPair -> {
                dao.delete(placeholder)
                CardPlaceholders.carryCard(found, placeholder)
            }
            else -> found
        }
        if (existing != null) {
            // HW Phase 1.5 — pair a real public key onto a card-backed
            // record. A card scanned in Phase 1 is stored as identity +
            // fingerprints only (no key material). When the user then
            // imports the matching public key (exported from gpg, fetched
            // from a keyserver, etc.) we fold it into the existing card
            // row instead of colliding — order-independent with the
            // scan-after-import path in importCardKey. The row STAYS
            // card-backed and public-only (isKeyPair = false): on-card
            // sign/decrypt is Phase 2/3, so even if the imported blob
            // carried a private key we don't store software secret
            // material for a card key. We do refresh the identity
            // (userID/name/email/algorithm/expiry) from the real key,
            // replacing the "<manufacturer> hardware key" placeholder.
            if (existing.isCardBacked) {
                val pub = importResult.publicKeyRing
                    ?: throw KeyRepoError.StorageFailed(
                        "Imported data has no public key to pair with the card"
                    )
                store.storePublicKey(importResult.fingerprint, pub.encoded)
                val parsed = PGPKeyEntity.parseUserID(importResult.userID)
                val masterKey = pub.publicKey
                val expiresAtMs = masterKey?.let { key ->
                    val validSec = key.getValidSeconds()
                    if (validSec > 0) (key.creationTime.time + validSec * 1000) else null
                }
                val merged = existing.copy(
                    userID = importResult.userID,
                    userName = parsed.first,
                    userEmail = parsed.second,
                    algorithm = importResult.algorithm,
                    expiresAt = expiresAtMs,
                    armoredPublicKey = crypto.exportArmoredPublicKey(pub),
                    isKeyPair = false
                )
                dao.update(merged)
                return ImportOutcome(merged, ImportResolution.PAIRED_WITH_CARD)
            }
            // If we're importing a private key for an existing public key, upgrade it,
            // but only once KEYSTORE-4's check proves the secret is that key's.
            if (importResult.hasPrivateKey && !existing.isKeyPair) {
                val secretBytes = importResult.secretKeyRing?.encoded
                    ?: throw KeyRepoError.SecretNotProven(existing.fingerprint, SecretKeyCheck.SecretMatch.UNREADABLE)
                requireSecretMatchesStored(existing, secretBytes, upgrade)
                store.storePrivateKey(importResult.fingerprint, secretBytes)
                val upgraded = existing.copy(isKeyPair = true)
                dao.update(upgraded)
                return ImportOutcome(upgraded, ImportResolution.UPGRADED_TO_KEY_PAIR)
            }
            // 4.0.0 Phase 1 (iOS v7.1.1 F3) — the plain-duplicate branch
            // no longer throws AlreadyExists. Byte-identical public
            // material reports already-in-keyring; differing material
            // merges into the existing row, preserving trust, contact
            // link, secret material, notes, and local metadata. A
            // private-only blob for a row that is already a pair
            // carries nothing to merge — the secret-upgrade path above
            // only fires for public-only rows, matching iOS
            // (resolveDuplicate never touches secret material).
            // 4.7.0 (item 47, #78): prove the file's secrets before anything changes.
            val replaceTargets: Set<String> =
                if (upgrade.replaceSecrets && existing.isKeyPair && !existing.isCardBacked &&
                    importResult.secretKeyRing != null
                ) {
                    replaceTargetsFor(existing, importResult.secretKeyRing, upgrade)
                } else emptySet()
            val dupPub = importResult.publicKeyRing
                ?: return ImportOutcome(existing, ImportResolution.ALREADY_IN_KEYRING)
            val dupExpiresAtMs = dupPub.publicKey?.let { key ->
                val validSec = key.getValidSeconds()
                if (validSec > 0) (key.creationTime.time + validSec * 1000) else null
            }
            val detailed = dedup.resolveDuplicateDetailed(
                existing = existing,
                newPublicRing = dupPub,
                newArmoredPublicKey = crypto.exportArmoredPublicKey(dupPub),
                newExpiresAtMs = dupExpiresAtMs
            )
            val resolution = detailed.resolution
            // 4.7.0 (item 40, #82): your own secret export with subkeys added
            // in gpg since adds those subkeys (public part into the
            // certificate here, secret or stub by the graft below).
            // 4.8.5: so does your own public export, imported by you (a
            // subkey moved to a security key is usually shared as the public
            // key alone, and never reached the phone). A refresh or an
            // Autocrypt header still adds none (item 24).
            val withSubkeys: Pair<PGPKeyEntity, Int> = when {
                existing.isKeyPair && !existing.isCardBacked && importResult.secretKeyRing != null &&
                    importResult.publicKeyRing != null ->
                    addBoundSubkeysFromImport(detailed.entity, importResult.publicKeyRing, importResult.secretKeyRing, upgrade)
                existing.isKeyPair && userImport && importResult.secretKeyRing == null &&
                    importResult.publicKeyRing != null ->
                    addBoundSubkeysFromImport(detailed.entity, importResult.publicKeyRing, null, upgrade)
                else -> Pair(detailed.entity, 0)
            }
            val resolved = withSubkeys.first
            val subkeysAdded = withSubkeys.second
            // 4.7.0 (item 22): your own key pair re-imported with a subkey
            // whose secret the stored ring lacks (one added in gpg where the
            // offline primary is kept) brings that secret in too.
            val grafted = if (existing.isKeyPair && !existing.isCardBacked) {
                importResult.secretKeyRing?.let { graftNewSecretSubkeys(existing.fingerprint, it) } ?: 0
            } else 0
            val replaced = if (replaceTargets.isNotEmpty()) {
                replaceStoredSecrets(existing.fingerprint, importResult.secretKeyRing!!, replaceTargets, upgrade.passphrase)
            } else 0
            return ImportOutcome(
                resolved,
                when {
                    grafted > 0 || subkeysAdded > 0 || replaced > 0 -> ImportResolution.MERGED_NEW_MATERIAL
                    resolution == KeyDeduplicationService.DuplicateResolution.ALREADY_IN_KEYRING ->
                        ImportResolution.ALREADY_IN_KEYRING
                    else -> ImportResolution.MERGED_NEW_MATERIAL
                },
                selfSignaturesApplied = detailed.selfSignaturesApplied,
                subkeysAdded = subkeysAdded,
                secretsReplaced = replaced
            )
        }

        // Store key material
        if (importResult.publicKeyRing != null) {
            store.storePublicKey(importResult.fingerprint, importResult.publicKeyRing.encoded)
        }
        if (importResult.secretKeyRing != null) {
            store.storePrivateKey(importResult.fingerprint, importResult.secretKeyRing.encoded)
        }

        // Determine expiration
        val masterKey = importResult.publicKeyRing?.publicKey
        val expiresAtMs = masterKey?.let { key ->
            val validSec = key.getValidSeconds()
            if (validSec > 0) (key.creationTime.time + validSec * 1000) else null
        }

        val parsed = PGPKeyEntity.parseUserID(importResult.userID)
        val entity = PGPKeyEntity(
            id = UUID.randomUUID().toString(),
            fingerprint = importResult.fingerprint,
            userID = importResult.userID,
            userName = parsed.first,
            userEmail = parsed.second,
            algorithm = importResult.algorithm,
            isKeyPair = importResult.hasPrivateKey,
            createdAt = importResult.creationDate.time,
            expiresAt = expiresAtMs,
            armoredPublicKey = importResult.publicKeyRing?.let {
                crypto.exportArmoredPublicKey(it)
            }
        )

        dao.insert(entity)
        return ImportOutcome(entity, ImportResolution.INSERTED)
    }

    // ── 4.0.0 Phase 3 (Succession) — multi-key import ──────────────────
    //
    // OpenKeychain's "export all keys" and its decrypted encrypted-backup
    // payload are MANY armored key blocks concatenated in one file;
    // importArmoredKeyDetailed only ever consumes the first. These split
    // a blob into its individual BEGIN/END key blocks and merge-import
    // each through the normal dedup path, so a whole OpenKeychain keyring
    // migrates in one shot.

    private val armoredKeyBlockRegex = Regex(
        "-----BEGIN PGP (?:PUBLIC|PRIVATE) KEY BLOCK-----" +
            ".*?" +
            "-----END PGP (?:PUBLIC|PRIVATE) KEY BLOCK-----",
        RegexOption.DOT_MATCHES_ALL
    )

    /** Every armored key block in [text], in order (empty if none). */
    fun splitArmoredKeyBlocks(text: String): List<String> =
        armoredKeyBlockRegex.findAll(text).map { it.value }.toList()

    /**
     * Merge-import EVERY key block in [armoredText]. Each block runs
     * through [importArmoredKeyDetailed] (so held secrets are never
     * overwritten, public-only rows upgrade in place, etc.). A block that
     * fails to parse is skipped, not fatal. Falls back to treating the
     * whole text as one key when no BEGIN/END blocks are found.
     */
    suspend fun importAllArmoredKeysDetailed(armoredText: String): List<ImportOutcome> {
        val perRing = explodePerRing(armoredText)
        val outcomes = ArrayList<ImportOutcome>(perRing.size)
        // KEYSTORE-4: a row this call inserts from one ring may take its
        // secret from a later ring of the same file without a proof (it was
        // never a contact the user held); every other upgrade is checked.
        val insertedHere = HashSet<String>()
        for (ring in perRing) {
            runCatching {
                importDetailedWith(ring, false, SecretUpgrade(sameImport = insertedHere))
            }.getOrNull()?.let {
                outcomes.add(it)
                if (it.resolution == ImportResolution.INSERTED) {
                    insertedHere.add(KeyDeduplicationService.normalize(it.entity.fingerprint))
                }
            }
        }
        return outcomes
    }

    /**
     * Split [armoredText] into one armored string per KEY RING.
     *
     * Two levels of nesting have to be undone, and conflating them is
     * what made 4.0.x import only the first key of a multi-key file:
     *
     *   1. A file may hold several BEGIN/END armor blocks (concatenated
     *      exports) — [splitArmoredKeyBlocks] handles that.
     *   2. A SINGLE armor block may hold several rings. This is the
     *      common case, not the exotic one: `gpg --export alice bob` emits
     *      all the rings inside one block, and a binary export gets
     *      wrapped into one block before it reaches here. The OpenKeychain
     *      backup payload (public ring + secret ring + …) is the same
     *      shape.
     *
     * A block BC cannot explode is passed through whole, so a parse
     * failure degrades to the old single-key behavior instead of
     * dropping the block.
     */
    private fun explodePerRing(armoredText: String): List<String> {
        val blocks = splitArmoredKeyBlocks(armoredText).ifEmpty { listOf(armoredText) }
        val perRing = ArrayList<String>()
        for (block in blocks) {
            val rings = crypto.explodeToArmoredKeys(block.toByteArray(Charsets.UTF_8))
            if (rings.isEmpty()) perRing.add(block) else perRing.addAll(rings)
        }
        return perRing
    }

    /**
     * How many key rings [armoredText] actually contains.
     *
     * Callers route on this rather than on [splitArmoredKeyBlocks]`.size`:
     * the block count is 1 for the most common multi-key file there is
     * (a single `gpg --export` of several keys), so routing on it sends
     * that file down the single-key path and silently discards every key
     * but the first.
     *
     * Shares [explodePerRing] with [importAllArmoredKeysDetailed] so the
     * number reported here can never disagree with the number imported.
     */
    fun countKeyRings(armoredText: String): Int = explodePerRing(armoredText).size

    // ── HW Phase 1: Import a hardware-key (OpenPGP card) record ────────

    /**
     * Import (or link) a physical OpenPGP card as a card-backed key.
     *
     * Phase 1 is read-only discovery: no on-card crypto is wired yet, so
     * the resulting row has isKeyPair = false and stores NO private (or
     * public-ring) material in SecureKeyStore. What it does store is the
     * card identity (serial / AID / manufacturer) and the per-slot
     * fingerprints the card reported, plus isCardBacked = true so the
     * future sign/decrypt routing branch can find it.
     *
     * The row is keyed on the signature slot's fingerprint (the card's
     * primary identity); if that slot is empty we fall back to the first
     * populated slot. If no slot has a key, this throws — a blank card
     * has nothing to import.
     *
     * Linking behavior: if a key with the same fingerprint already exists
     * in the keyring (e.g. the user imported the public cert earlier),
     * we stamp the card fields onto that existing row rather than create
     * a duplicate. Otherwise we insert a fresh card-backed contact row.
     */
    suspend fun importCardKey(cardInfo: CardInfo): PGPKeyEntity {
        return importCardKeyInternal(cardInfo)
    }

    /** The card-scan certificate lookup; replaced in tests. */
    internal var cardCertificateLookup = CardCertificateLookup()

    private fun cardSlotFingerprints(cardInfo: CardInfo): List<String> = listOfNotNull(
        cardInfo.fingerprintFor(com.pgpony.android.crypto.card.CardSlot.SIGNATURE),
        cardInfo.fingerprintFor(com.pgpony.android.crypto.card.CardSlot.DECRYPTION),
        cardInfo.fingerprintFor(com.pgpony.android.crypto.card.CardSlot.AUTHENTICATION)
    )

    /** The stored key whose certificate holds a key on [cardInfo], or null:
     *  when null, the scan asks the user whether to look the certificate up. */
    suspend fun cardCertificateOwner(cardInfo: CardInfo): PGPKeyEntity? =
        findEntityBySubkeyFingerprint(cardSlotFingerprints(cardInfo))

    /**
     * [importCardKey] after the user answered the lookup prompt: [source] is
     * where they chose to look (null: they skipped it). A certificate found
     * there that holds every key on the card is imported, merging into a
     * public-only row of the key or the card's placeholder, and the card is
     * linked to it under its primary fingerprint. Anything else keeps the
     * placeholder. The outcome says what the lookup did, for the UI.
     */
    suspend fun importCardKey(
        cardInfo: CardInfo,
        source: CardCertificateLookup.Source?
    ): Pair<PGPKeyEntity, CardCertificateLookup.Outcome?> =
        cardCertificateLookup.importScanned(
            source = source,
            cardUrl = cardInfo.publicKeyUrl,
            slotFingerprints = cardSlotFingerprints(cardInfo),
            hasOwner = { cardCertificateOwner(cardInfo) != null },
            importCertificate = { importArmoredKey(it) },
            link = { importCardKeyInternal(cardInfo) }
        )

    /**
     * 4.7.0 RC4 (item 13, #71): after Move to Security Key wrote and checked
     * [movedFingerprints] of the key pair [fingerprint] on the card
     * ([cardInfo], read after the write).
     *
     * With [removeFromPhone], and only when the move covered every key whose
     * secret is on the phone, those secrets become divert-to-card stubs
     * (gpg's `sec>`/`ssb>`) and the key becomes a key on a card (isKeyPair
     * false, isCardBacked true), like one generated on a card. 4.7.0 (item 55):
     * when every subkey moved and the primary stayed, the key stays a key pair
     * linked to the card (gpg's `sec` + `ssb>`): signing and decrypting go to
     * the card, and the primary here certifies and edits the key. Anything
     * else keeps the key a software key pair, untouched, with the card holding
     * a copy. Returns the row and whether the secrets left the phone.
     *
     * Either way, other keys linked to this card stop claiming the slots that
     * were just written.
     */
    suspend fun finishKeyToCard(
        fingerprint: String,
        cardInfo: CardInfo,
        movedFingerprints: List<String>,
        removeFromPhone: Boolean
    ): Pair<PGPKeyEntity, Boolean> = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
        val entity = dao.getByFingerprint(fingerprint) ?: throw KeyRepoError.NotFound(fingerprint)
        val moved = movedFingerprints.map { it.uppercase() }.toSet()
        releaseCardSlots(cardInfo, except = entity.id)
        if (!removeFromPhone) return@withContext Pair(entity, false)
        val stored = loadSecretKeyRing(fingerprint) ?: throw KeyRepoError.NotFound(fingerprint)
        val aid = com.pgpony.android.crypto.card.KeyToCard.hexToBytes(cardInfo.aidHex)
        var ring = stored
        for (sk in stored.secretKeys.asSequence().toList()) {
            val fp = org.bouncycastle.util.encoders.Hex.toHexString(sk.publicKey.fingerprint).uppercase()
            if (fp !in moved) continue
            ring = PGPSecretKeyRing.insertSecretKey(ring, com.pgpony.android.crypto.card.KeyToCard.divertToCardStub(sk, aid))
        }
        // 4.7.0 (item 55, #71): every subkey moved and the primary stayed (gpg's
        // sec + ssb>): the key stays a key pair, linked to the card, which signs
        // and decrypts; the primary here certifies and edits the key.
        val primaryStays = ring.secretKeys.asSequence().all { sk ->
            if (com.pgpony.android.crypto.BcPqcCompat.isMasterKey(sk)) !com.pgpony.android.crypto.OfflineStub.isStub(sk)
            else com.pgpony.android.crypto.OfflineStub.isStub(sk)
        }
        val allMoved = com.pgpony.android.crypto.OfflineStub.allStubs(ring)
        if (!allMoved && !primaryStays) return@withContext Pair(entity, false)
        store.storePrivateKey(fingerprint, ring.encoded)
        runCatching { com.pgpony.android.session.InAppPassphraseCache.clear(fingerprint) }
        val updated = entity.copy(
            isKeyPair = !allMoved,
            isCardBacked = true,
            cardSerial = cardInfo.serialHex,
            cardAid = cardInfo.aidHex,
            cardManufacturer = cardInfo.manufacturerName,
            cardSigFingerprint = cardInfo.fingerprintFor(com.pgpony.android.crypto.card.CardSlot.SIGNATURE),
            cardDecFingerprint = cardInfo.fingerprintFor(com.pgpony.android.crypto.card.CardSlot.DECRYPTION),
            cardAuthFingerprint = cardInfo.fingerprintFor(com.pgpony.android.crypto.card.CardSlot.AUTHENTICATION)
        )
        dao.update(updated)
        Pair(updated, true)
    }

    /**
     * Other keys linked to the card in [cardInfo] drop any slot fingerprint
     * the card no longer reports for that slot (it now holds another key).
     */
    private suspend fun releaseCardSlots(cardInfo: CardInfo, except: String) {
        val sig = cardInfo.fingerprintFor(com.pgpony.android.crypto.card.CardSlot.SIGNATURE)
        val dec = cardInfo.fingerprintFor(com.pgpony.android.crypto.card.CardSlot.DECRYPTION)
        val auth = cardInfo.fingerprintFor(com.pgpony.android.crypto.card.CardSlot.AUTHENTICATION)
        fun still(mine: String?, card: String?) = mine?.takeIf { card != null && it.equals(card, ignoreCase = true) }
        for (other in dao.getAllKeys()) {
            if (other.id == except || !other.isCardBacked || other.cardSerial != cardInfo.serialHex) continue
            val changed = other.copy(
                cardSigFingerprint = still(other.cardSigFingerprint, sig),
                cardDecFingerprint = still(other.cardDecFingerprint, dec),
                cardAuthFingerprint = still(other.cardAuthFingerprint, auth)
            )
            if (changed != other) dao.update(changed)
        }
    }

    /**
     * Persist a key just generated ON a card (Phase B1). [publicKeyBinary] is the
     * assembled transferable public key from CardKeygenService; [cardInfo] is the
     * post-generation card state (carrying the new fingerprints). The generated
     * secret keys live only on the card, so the stored row is public-only and
     * card-backed. Parsing the binary with BC also validates the assembled key
     * before anything is persisted. Reuses the order-independent card pair-up:
     * importCardKey creates/identifies the card-backed row, then importArmoredKey
     * folds the real public key (and UID) onto it.
     */
    suspend fun importGeneratedCardKey(publicKeyBinary: ByteArray, cardInfo: CardInfo): PGPKeyEntity {
        val ring = crypto.importKeyData(publicKeyBinary).publicKeyRing
            ?: throw KeyRepoError.StorageFailed("Generated key produced no public key ring")
        val armored = crypto.exportArmoredPublicKey(ring)
        importCardKeyInternal(cardInfo)
        val stored = importArmoredKey(armored)
        // 4.7.0 (item 49, #75): a key pair made in PGPony is the owner's own, so it
        // starts at Ultimate like the software keys generateKey stores. Only the
        // first default is raised; a level the owner already set is kept.
        if (stored.trustLevel != TrustLevel.UNKNOWN && stored.trustLevel != TrustLevel.UNVERIFIED) return stored
        val raised = stored.copy(trustLevel = TrustLevel.ULTIMATE)
        dao.update(raised)
        return raised
    }

    /**
     * 3.1.0 Phase 7 Fix1 (origin: Token2 offline-primary device test):
     * load a public key ring given ANY fingerprint a card can hand us —
     * the primary, a stored card slot fingerprint, or a subkey buried
     * in a stored ring. Card flows derive lookup fingerprints from the
     * card's slots, which are SUBKEYS on offline-primary layouts, so
     * the plain primary-keyed loadPublicKeyRing() missed and every
     * card flow (encrypt+sign, decrypt, share-in decrypt) reported
     * "pair this card first" despite a correct A1 link. Resolution
     * order: direct primary hit → entity whose stored card slot
     * fingerprints match → ring-subkey scan (covers keys imported as
     * plain public keys, never card-linked).
     *
     * NOT for the main thread (runBlocking over the DAO) — card
     * operation lambdas run on the NFC reader thread, which is the
     * intended caller.
     */
    fun loadPublicKeyRingByCardFingerprint(fp: String): org.bouncycastle.openpgp.PGPPublicKeyRing? {
        loadPublicKeyRing(fp)?.let { return it }
        val entity = kotlinx.coroutines.runBlocking {
            // 4.8.0 RC8 (#115): plain read, this runs on the NFC thread.
            getAllKeysPlain().firstOrNull {
                it.cardSigFingerprint.equals(fp, ignoreCase = true) ||
                    it.cardDecFingerprint.equals(fp, ignoreCase = true) ||
                    it.cardAuthFingerprint.equals(fp, ignoreCase = true)
            } ?: findEntityBySubkeyFingerprint(listOf(fp))
        }
        return entity?.let { loadPublicKeyRing(it.fingerprint) }
    }

    /**
     * 3.1.0 Phase 7 (A1): find the stored key entity whose public key
     * ring contains ANY of [fingerprints] — primary or subkey. Used to
     * link a hardware key onto an offline-primary keyring where the
     * card's slot fingerprints are all subkeys. Linear over the keyring
     * (import-time only; keyrings are small).
     */
    /** 4.7.0 (item 54): a scanned card's placeholder row (card-backed, no
     *  certificate yet) whose slot fingerprints include a key of [ring]. */
    private suspend fun cardPlaceholderFor(ring: PGPPublicKeyRing): PGPKeyEntity? {
        val ringFps = ring.publicKeys.asSequence()
            .map { org.bouncycastle.util.encoders.Hex.toHexString(it.fingerprint).uppercase() }.toSet()
        return CardPlaceholders.placeholderFor(getAllKeysPlain(), ringFps) // 4.8.0 RC8 (#115): plain read, card flow
    }

    private suspend fun findEntityBySubkeyFingerprint(
        fingerprints: List<String>
    ): PGPKeyEntity? {
        if (fingerprints.isEmpty()) return null
        val wanted = fingerprints.map { it.uppercase() }.toSet()
        for (entity in getAllKeysPlain()) { // 4.8.0 RC8 (#115): plain read, card flow
            val ring = loadPublicKeyRing(entity.fingerprint) ?: continue
            val ringFps = ring.publicKeys.asSequence().map {
                org.bouncycastle.util.encoders.Hex.toHexString(it.fingerprint).uppercase()
            }
            if (ringFps.any { it in wanted }) return entity
        }
        return null
    }

    /** The algorithm a card's slots name: the Signature slot's, else the first
     *  slot that maps to one. Null when no slot maps. */
    private fun cardAlgorithm(cardInfo: CardInfo): KeyAlgorithm? =
        cardInfo.slotFor(com.pgpony.android.crypto.card.CardSlot.SIGNATURE)?.algorithm
            ?: cardInfo.slots.firstOrNull { it.algorithm != null }?.algorithm

    private suspend fun importCardKeyInternal(cardInfo: CardInfo): PGPKeyEntity {
        val primaryFp = cardInfo.primaryFingerprint
            ?: throw KeyRepoError.StorageFailed(
                "No OpenPGP keys found on this card"
            )

        val sigFp = cardInfo.fingerprintFor(com.pgpony.android.crypto.card.CardSlot.SIGNATURE)
        val decFp = cardInfo.fingerprintFor(com.pgpony.android.crypto.card.CardSlot.DECRYPTION)
        val authFp = cardInfo.fingerprintFor(com.pgpony.android.crypto.card.CardSlot.AUTHENTICATION)

        // Link path — fold card identity onto an existing keyring row.
        //
        // 3.1.0 Phase 7 (A1): primaryFp here is derived from the card's
        // SIGNATURE-slot fingerprint. For offline-primary layouts (the
        // primary key stays in a vault; only subkeys live on the card)
        // that slot holds a SUBKEY fingerprint, so the primary-fp lookup
        // below misses and a duplicate card-contact row used to be
        // created next to the real keyring entry. The fallback scan
        // matches ANY card slot fingerprint against each stored ring's
        // full key set (primary + subkeys) and links onto the owning
        // entity, keeping ITS primary fingerprint.
        //
        // The certificate owner is looked for FIRST. Keyed by the Signature
        // slot, the lookup finds the placeholder an earlier scan left (live, or
        // revived from Recently Deleted by reviveBinned), and the card linked
        // to it again instead of to the key, leaving two rows.
        val existing = findEntityBySubkeyFingerprint(listOfNotNull(sigFp, decFp, authFp)) ?: run {
            reviveBinned(primaryFp)
            dao.getByFingerprint(primaryFp)
        }
        if (existing != null) {
            // 4.7.1 (#102): a row first stored with a wrong algorithm (a card on a
            // curve PGPony did not map fell back to Ed25519 + Cv25519) is put
            // right by scanning the card again: from the certificate when there
            // is one, else from the card's own slot attributes.
            val algorithm = loadPublicKeyRing(existing.fingerprint)
                ?.let { ring -> ring.publicKey?.let { crypto.detectAlgorithm(it, ring) } }
                ?: (if (existing.armoredPublicKey == null) cardAlgorithm(cardInfo) else null)
                ?: existing.algorithm
            val linked = existing.copy(
                algorithm = algorithm,
                isCardBacked = true,
                cardSerial = cardInfo.serialHex,
                cardAid = cardInfo.aidHex,
                cardManufacturer = cardInfo.manufacturerName,
                cardSigFingerprint = sigFp,
                cardDecFingerprint = decFp,
                cardAuthFingerprint = authFp
            )
            dao.update(linked)
            // 4.7.0 (item 54): a placeholder from an earlier scan of this card
            // (before the key was imported) is a duplicate once the card links
            // to the real key.
            for (other in getAllKeys()) {
                if (other.id != linked.id && other.isCardBacked && other.armoredPublicKey == null &&
                    other.cardSerial == cardInfo.serialHex
                ) dao.delete(other)
            }
            return linked
        }

        // Fresh card-backed contact row. No SecureKeyStore writes — the
        // private key lives on the card and there's no cert to cache yet.
        val algorithm = cardAlgorithm(cardInfo) ?: KeyAlgorithm.ED25519_CV25519

        val label = "${cardInfo.manufacturerName} hardware key"
        val entity = PGPKeyEntity(
            id = UUID.randomUUID().toString(),
            fingerprint = primaryFp,
            userID = label,
            userName = label,
            userEmail = "Serial ${cardInfo.serialHex}",
            algorithm = algorithm,
            isKeyPair = false,
            createdAt = cardInfo.slotFor(com.pgpony.android.crypto.card.CardSlot.SIGNATURE)?.generationTime
                ?: System.currentTimeMillis(),
            isCardBacked = true,
            cardSerial = cardInfo.serialHex,
            cardAid = cardInfo.aidHex,
            cardManufacturer = cardInfo.manufacturerName,
            cardSigFingerprint = sigFp,
            cardDecFingerprint = decFp,
            cardAuthFingerprint = authFp
        )
        dao.insert(entity)
        return entity
    }

    // ── Load Key Rings ─────────────────────────────────────────────────

    fun loadPublicKeyRing(fingerprint: String): PGPPublicKeyRing? {
        val data = store.loadPublicKey(fingerprint) ?: return null
        return try {
            crypto.importKeyData(data).publicKeyRing
        } catch (_: Exception) { null }
    }

    /**
     * 4.9.0 (item 6): the stored certificate for reading User IDs and
     * certifications, ML-DSA keys included (BcPqcCompat.certificateRing).
     * Never for encrypting, signing or edits: those need [loadPublicKeyRing]
     * or the composite paths.
     */
    fun loadCertificateRing(fingerprint: String): PGPPublicKeyRing? =
        loadPublicKeyRing(fingerprint)
            ?: store.loadPublicKey(fingerprint)?.takeIf { CompositeKeyFacade.isCompositePrimary(it) }
                ?.let { com.pgpony.android.crypto.BcPqcCompat.certificateRing(it) }

    /**
     * 4.4.1 (#36, Umotas): the public key ring to encrypt TO for a recipient.
     * Normal keys and standalone ML-KEM keys load through BouncyCastle as
     * usual. A composite ML-DSA signing key cannot (BC rejects its algo-30/31
     * primary), yet it carries an ML-KEM encryption subkey; that subkey is
     * lifted out via CompositeKeyFacade and returned as a bare ring. Returns
     * null only when the key truly has no encryption subkey to receive a
     * message.
     */
    fun loadEncryptionRecipientRing(fingerprint: String): PGPPublicKeyRing? {
        loadPublicKeyRing(fingerprint)?.let { return it }
        val raw = store.loadPublicKey(fingerprint) ?: return null
        return CompositeKeyFacade.encryptionSubkeyRing(raw)
    }

    /**
     * item 14 (#56): a v4 Ed25519 + algo-35 recipient's encryption material.
     * Such a key is not a BC ring (its algo-35 subkey is unparseable), so the
     * encrypt path takes it through the v4Algo35Recipients channel instead of
     * recipientPublicKeys. Returns null when the stored key has no v4 algo-35
     * subkey.
     */
    fun loadV4Algo35Recipient(
        fingerprint: String
    ): com.pgpony.android.crypto.pqc.V4Algo35Recipient? {
        val raw = store.loadPublicKey(fingerprint) ?: return null
        if (!CompositeKeyFacade.hasV4Algo35Subkey(raw)) return null
        // 4.6.0 (item 17.1): the newest algo-35 subkey the primary bound with a
        // verified, unrevoked 0x18. An unbound one is never a recipient.
        // Also unexpired, under a usable (unrevoked, unexpired) primary.
        val bindings = com.pgpony.android.crypto.CertificateBindings.analyze(raw) ?: return null
        val now = System.currentTimeMillis()
        val subBody = CompositeKeyFacade.v4Algo35SubkeyBodies(raw).lastOrNull { body ->
            if (!bindings.supported) return@lastOrNull true
            val fpHex = org.bouncycastle.util.encoders.Hex.toHexString(
                CompositeKeyFacade.v4Algo35SubkeyFingerprint(body)
            )
            bindings.isUsableEncryptionKey(fpHex, now)
        } ?: return null
        return com.pgpony.android.crypto.pqc.V4Algo35Recipient(
            CompositeKeyFacade.v4Algo35PublicMaterial(subBody),
            CompositeKeyFacade.v4Algo35SubkeyFingerprint(subBody)
        )
    }

    /**
     * 4.6.0 (item 19): store edited key octets without losing a v4 ML-KEM
     * (algo 35) subkey. Bouncy Castle loads such a key without that subkey, so
     * a ring it re-encodes after an edit no longer holds it; V4Algo35Carry
     * appends it back from what was stored before. A no-op for other keys.
     */
    private fun storeEditedPublicKey(fingerprint: String, bytes: ByteArray, dropSubkeys: Set<String> = emptySet()) =
        store.storePublicKey(
            fingerprint,
            com.pgpony.android.crypto.pqc.V4Algo35Carry.carry(store.loadPublicKey(fingerprint), bytes),
            dropSubkeys
        )

    private fun storeEditedPrivateKey(
        fingerprint: String,
        bytes: ByteArray,
        reprotect: ((ByteArray) -> ByteArray)? = null
    ) = store.storePrivateKey(
        fingerprint,
        com.pgpony.android.crypto.pqc.V4Algo35Carry.carry(store.loadPrivateKey(fingerprint), bytes, reprotect)
    )

    /** 4.6.0 (item 19): the armored public key as now stored (raw-aware, so a
     *  carried v4 ML-KEM subkey is included), else [fallback]. */
    private fun armoredAsStored(fingerprint: String, fallback: String?): String? =
        runCatching { exportArmoredPublicKey(fingerprint) }.getOrNull() ?: fallback

    fun loadSecretKeyRing(fingerprint: String): PGPSecretKeyRing? {
        val data = store.loadPrivateKey(fingerprint) ?: return null
        try {
            crypto.importKeyData(data).secretKeyRing?.let { return it }
        } catch (_: Exception) { }
        // item 7 (#55): a v4 interop key carries an algo-35 subkey BouncyCastle
        // cannot parse, so the whole ring fails to load. Fall back to the
        // BC-parseable base ring (Ed25519 primary + any classical subkey) so
        // signing and classical decrypt still work; the algo-35 subkey is opened
        // through the raw v4 paths.
        if (CompositeKeyFacade.hasV4Algo35Subkey(data)) {
            CompositeKeyFacade.v4Algo35BaseBytes(data)?.let { baseBytes ->
                return try {
                    org.bouncycastle.openpgp.PGPSecretKeyRing(
                        java.io.ByteArrayInputStream(baseBytes),
                        org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator()
                    )
                } catch (_: Exception) { null }
            }
        }
        return null
    }

    /**
     * 4.4.0 RC3 (#30/#31): load a composite ML-DSA + EdDSA key's material as a
     * CompositeKeyFacade.Info. These keys are stored as raw OpenPGP bytes
     * because BouncyCastle cannot parse their algo-30/31 signatures, so this is
     * the composite counterpart of loadSecretKeyRing.
     */
    /** #26 (RC4): raw composite-PRIMARY private ring bytes (algo 30/31 signing
     *  key), or null if not a composite primary or public-only. Fed to the
     *  decrypt path so the ML-KEM subkey can open composite-encrypted mail. */
    /**
     * 4.6.0 (item 16): the stored public certificate as raw octets, for
     * SshAuth.authSubkey. Raw (not a Bouncy Castle ring) so v4 algo-35 and
     * composite ML-DSA keys are read whole.
     */
    fun sshAuthCertificate(fingerprint: String): ByteArray? =
        store.loadPublicKey(fingerprint) ?: exportPublicKeyBytes(fingerprint)

    /**
     * 4.6.0 (item 16): the secret ring that holds an SSH authentication
     * subkey's private part: the ordinary ring, or for a composite ML-DSA
     * primary the carrier ring of its classical subkeys.
     */
    fun loadSshAuthSecretRing(fingerprint: String): PGPSecretKeyRing? =
        loadSecretKeyRing(fingerprint) ?: store.loadPrivateKey(fingerprint)
            ?.takeIf { CompositeKeyFacade.isCompositePrimary(it) && CompositeKeyFacade.hasSecret(it) }
            ?.let { CompositeKeyFacade.classicalAuthRing(it) }

    /** 4.6.0 (item 21): see CompositeKeyFacade.classicalDecryptionRing. */
    fun loadCompositeClassicalDecryptionRing(fingerprint: String): PGPSecretKeyRing? =
        store.loadPrivateKey(fingerprint)
            ?.takeIf { CompositeKeyFacade.isCompositePrimary(it) && CompositeKeyFacade.hasSecret(it) }
            ?.let { CompositeKeyFacade.classicalDecryptionRing(it) }

    fun loadCompositePrivateRing(fingerprint: String): ByteArray? {
        val raw = store.loadPrivateKey(fingerprint) ?: return null
        return when {
            CompositeKeyFacade.isCompositePrimary(raw) && CompositeKeyFacade.hasSecret(raw) -> raw
            // item 14 (#56): a v4 interop key's primary is an ordinary Ed25519
            // (not a composite primary), so surface it for decrypt by its v4
            // algo-35 subkey instead. The decrypt path matches the 20-octet
            // subkey fingerprint and decapsulates with the subkey secret.
            CompositeKeyFacade.hasV4Algo35Subkey(raw) -> raw
            else -> null
        }
    }

    fun loadCompositeKeyInfo(
        fingerprint: String,
        passphrase: CharArray? = null
    ): CompositeKeyFacade.Info? {
        val data = store.loadPrivateKey(fingerprint) ?: return null
        // #26 (RC4): parse threads the passphrase to unlock a protected signing
        // key. A wrong passphrase propagates (the sign path maps it to a retry);
        // a locked key with no passphrase yields Info with a null compositeSecret.
        // 4.7.0 (item 26): every caller signs, so unlock the signing key too.
        return CompositeKeyFacade.parse(data, passphrase, unlockSigner = true)
    }

    /**
     * A2 (ENGINE-4): every composite signing certificate in the keyring with
     * its row, as the raw bytes stored, for CompositeSignerGate. The gate's
     * certIndex points into this list.
     *
     * 4.8.0 (item 4j): a classical v6 key with a composite signing subkey is
     * listed too, so a signature from that subkey verifies and is credited to
     * the key. Its label is the classical primary's, so the stored certificate
     * is checked for a composite signing key.
     */
    suspend fun loadCompositeSignerCerts(): List<Pair<PGPKeyEntity, ByteArray>> =
        getAllKeys()
            .filter { it.algorithm.isCompositeSign || it.isV6Key }
            .mapNotNull { e -> store.loadPublicKey(e.fingerprint)?.let { e to it } }
            .filter { (e, cert) ->
                e.algorithm.isCompositeSign ||
                    runCatching { com.pgpony.android.crypto.pqc.CompositeSignerGate.hasCompositeSigningKey(cert) }
                        .getOrDefault(false)
            }

    /** Composite key metadata + public material from the stored PUBLIC ring. */
    fun loadCompositePublicInfo(fingerprint: String): CompositeKeyFacade.Info? {
        val data = store.loadPublicKey(fingerprint) ?: return null
        return try {
            CompositeKeyFacade.parse(data)
        } catch (_: Exception) { null }
    }

    /** 4.8.1: a composite key's User IDs with their primary and revoked state. */
    fun compositeUserIdStates(fingerprint: String): List<CompositePrimaryKeyGen.UserIdState> {
        val data = store.loadPublicKey(fingerprint) ?: return emptyList()
        return try {
            CompositePrimaryKeyGen.userIdStates(data)
        } catch (_: Exception) { emptyList() }
    }

    /** 4.8.0: a composite primary's key flags, for the Usage row in Key Details. */
    fun compositePrimaryKeyFlags(fingerprint: String): Int? {
        val data = store.loadPublicKey(fingerprint) ?: return null
        return try {
            CompositeKeyFacade.primaryKeyFlags(data)
        } catch (_: Exception) { null }
    }

    /** #55: every subkey on a composite primary, for the Key Detail list. */
    fun loadCompositeSubkeys(fingerprint: String): List<CompositeKeyFacade.SubkeyDescriptor> {
        val data = store.loadPublicKey(fingerprint) ?: return emptyList()
        return try {
            CompositeKeyFacade.listSubkeys(data)
        } catch (_: Exception) { emptyList() }
    }

    fun loadStoredKey(entity: PGPKeyEntity): StoredKey {
        return StoredKey(
            entity = entity,
            publicKeyRing = loadPublicKeyRing(entity.fingerprint),
            secretKeyRing = if (entity.isKeyPair) loadSecretKeyRing(entity.fingerprint) else null
        )
    }

    // ── Export ──────────────────────────────────────────────────────────

    /**
     * 4.7.0 (item 63, #93): several public keys in one armored block, as
     * `gpg --export --armor` writes them (the keys' binary certificates one
     * after another). Keys that cannot be exported are left out; null when
     * none can.
     */
    fun exportPublicKeysArmored(fingerprints: List<String>): String? {
        val out = java.io.ByteArrayOutputStream()
        fingerprints.distinct().forEach { fp -> exportPublicKeyBytes(fp)?.let { out.write(it) } }
        if (out.size() == 0) return null
        return CompositeSigPacket.armor(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----",
            "-----END PGP PUBLIC KEY BLOCK-----",
            out.toByteArray()
        )
    }

    fun exportArmoredPublicKey(fingerprint: String): String? {
        // Composite keys must use the raw-bytes path: BouncyCastle either
        // rejects the algo-30/31 signatures or returns a partial ring, so try
        // the composite export first and fall back to BouncyCastle otherwise.
        compositeArmoredPublicKey(fingerprint)?.let { return it }
        v4Algo35ArmoredPublicKey(fingerprint)?.let { return it }
        val ring = loadPublicKeyRing(fingerprint) ?: return null
        return crypto.exportArmoredPublicKey(ring)
    }

    /**
     * #55: the binary (unarmored) public key bytes for the OpenPGP provider's
     * ACTION_GET_KEY. Composite ML-DSA primaries and v4 algo-35 interop keys are
     * not BouncyCastle rings, so take their raw public bytes; classical keys
     * fall back to the BouncyCastle-encoded ring. Mirrors exportArmoredPublicKey.
     */
    /**
     * 4.5.3 (#57): true when SecureKeyStore found stored key material that
     * would not decrypt this session, meaning the device's Android Keystore
     * master key was invalidated and the bytes are unrecoverable. Callers use
     * this to tell the user to re-import instead of showing a generic export
     * failure.
     */
    fun keyMaterialUnreadable(): Boolean = store.hasUnreadableMaterial()

    fun exportPublicKeyBytes(fingerprint: String): ByteArray? {
        val raw = store.loadPublicKey(fingerprint) ?: store.loadPrivateKey(fingerprint)
        if (raw != null) {
            if (CompositeKeyFacade.isCompositePrimary(raw)) return CompositeKeyFacade.publicRingOf(raw)
            if (CompositeKeyFacade.hasV4Algo35Subkey(raw)) return CompositeKeyFacade.v4Algo35PublicRingOf(raw)
        }
        return loadPublicKeyRing(fingerprint)?.encoded
    }

    /**
     * 4.4.0 RC3 (#30/#31): armor a stored composite PUBLIC ring directly.
     * Returns null when the stored key is not composite, so classical keys fall
     * through to BouncyCastle. Accepts either the stored public ring or, as a
     * fallback, the secret ring (publicRingOf is a no-op on a public ring and
     * strips the secret material from a secret ring).
     */
    private fun compositeArmoredPublicKey(fingerprint: String): String? {
        val raw = store.loadPublicKey(fingerprint)
            ?: store.loadPrivateKey(fingerprint)
            ?: return null
        if (!CompositeKeyFacade.isCompositePrimary(raw)) return null
        val pub = CompositeKeyFacade.publicRingOf(raw)
        return CompositeSigPacket.armor(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----",
            "-----END PGP PUBLIC KEY BLOCK-----",
            pub
        )
    }

    /**
     * item 14 (#56): armor a v4 Ed25519 + algo-35 interop key's stored PUBLIC
     * ring directly. The stored bytes already are the full transferable public
     * ring (base + the algo-35 public subkey + binding); a BC re-serialization
     * would drop the unparseable algo-35 subkey, so export the raw bytes.
     * Returns null when the stored key has no v4 algo-35 subkey.
     */
    private fun v4Algo35ArmoredPublicKey(fingerprint: String): String? {
        val raw = store.loadPublicKey(fingerprint) ?: return null
        if (!CompositeKeyFacade.hasV4Algo35Subkey(raw)) return null
        return CompositeSigPacket.armor(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----",
            "-----END PGP PUBLIC KEY BLOCK-----",
            raw
        )
    }

    /**
     * #26 (RC4): armored composite private key for export/backup. The stored
     * raw bytes are already the transferable secret key (protected if the key
     * has a passphrase), so export armors them directly. When an export
     * passphrase is asked for and the key is not already protected, the export
     * copy is protected with it; an already-protected key exports as-is.
     */
    private fun compositeArmoredPrivateKey(fingerprint: String, exportPassphrase: String?): String? {
        val raw = store.loadPrivateKey(fingerprint) ?: return null
        if (!CompositeKeyFacade.isCompositePrimary(raw) || !CompositeKeyFacade.hasSecret(raw)) return null
        val toExport = if (!exportPassphrase.isNullOrBlank() && !CompositeKeyFacade.isProtected(raw)) {
            CompositeKeyFacade.reprotect(raw, null, exportPassphrase.toCharArray())
        } else {
            raw
        }
        return CompositeSigPacket.armor(
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            "-----END PGP PRIVATE KEY BLOCK-----",
            toExport
        )
    }

    /**
     * 4.0.0 Phase 9b (iOS 7.1.x parity) — armored public key for a
     * user-facing copy / share / save, honoring the "Include comment in
     * exported public keys" setting. Keyserver uploads, QR encodes, and
     * cache refreshes keep using [exportArmoredPublicKey] (comment-free).
     */
    fun exportArmoredPublicKeyForSharing(fingerprint: String): String? {
        compositeArmoredPublicKey(fingerprint)?.let { return it }
        v4Algo35ArmoredPublicKey(fingerprint)?.let { return it }
        val ring = loadPublicKeyRing(fingerprint) ?: return null
        return crypto.exportArmoredPublicKeyForSharing(ring)
    }

    /**
     * RC4 O5 (#16): export with an optional passphrase on the export
     * copy. Blank/null passphrase → plain export. A ring that already
     * carries its own passphrase exports as-is regardless (that
     * passphrase already guards the file; the UI says so).
     */
    /**
     * item 14 (#56): armored private key for a v4 algo-35 interop key. BouncyCastle
     * cannot re-serialize the algo-35 subkey (no material-length field), so the
     * stored raw transferable-secret octets are armored directly rather than routed
     * through BC. A key generated with a passphrase is already protected at the
     * OpenPGP layer (S2K usage 254, CFB) and exports as-is; a passphrase-less key
     * is reprotected under [exportPassphrase] when one is supplied, else exports
     * unprotected (the same contract as a classical key). The subkey's own
     * protection flag tells the two states apart, since generation sets both the
     * primary and the subkey together.
     */
    private fun v4Algo35ArmoredPrivateKey(fingerprint: String, exportPassphrase: String?): String? {
        val raw = store.loadPrivateKey(fingerprint) ?: return null
        if (!CompositeKeyFacade.hasV4Algo35Subkey(raw) || !CompositeKeyFacade.hasSecretPrimaryPacket(raw)) return null
        val subBody = CompositeKeyFacade.v4Algo35SubkeyBody(raw) ?: return null
        val alreadyProtected = CompositeKeyFacade.v4Algo35IsProtected(subBody)
        val toExport = if (!alreadyProtected && !exportPassphrase.isNullOrBlank()) {
            CompositeKeyFacade.protectV4Algo35ForExport(raw, exportPassphrase.toCharArray())
        } else {
            raw
        }
        return CompositeSigPacket.armor(
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            "-----END PGP PRIVATE KEY BLOCK-----",
            toExport
        )
    }

    fun exportArmoredPrivateKey(fingerprint: String, exportPassphrase: String?): String? {
        v4Algo35ArmoredPrivateKey(fingerprint, exportPassphrase)?.let { return it }
        compositeArmoredPrivateKey(fingerprint, exportPassphrase)?.let { return it }
        val ring = loadSecretKeyRing(fingerprint) ?: return null
        if (exportPassphrase.isNullOrBlank() || crypto.isPassphraseProtected(ring)) {
            return crypto.exportArmoredPrivateKey(ring)
        }
        return try {
            crypto.exportArmoredPrivateKeyWithPassphrase(ring, exportPassphrase)
        } catch (e: Exception) {
            null
        }
    }

    /**
     * 4.8.5 (item 3): can this key pair be exported with only its subkeys'
     * secrets? See SubkeysOnlyExport for which keys can.
     */
    fun canExportSubkeysOnly(fingerprint: String): Boolean {
        val raw = store.loadPrivateKey(fingerprint) ?: return false
        val binary = runCatching {
            if (raw.isNotEmpty() && raw[0] == '-'.code.toByte()) CompositeSigPacket.dearmor(String(raw, Charsets.UTF_8)) else raw
        }.getOrNull() ?: return false
        return com.pgpony.android.crypto.SubkeysOnlyExport.canExport(binary)
    }

    /**
     * 4.8.5 (item 3): the private key export with the primary key's secret
     * left out, as `gpg --export-secret-subkeys` writes it. The export is made
     * as usual first (export passphrase, gpg format), then the primary's
     * secret is replaced by a GNU stub. Null when the key cannot be exported
     * this way.
     */
    fun exportArmoredSubkeysOnly(fingerprint: String, exportPassphrase: String?, gpgCompat: Boolean): String? {
        val armored = (
            if (gpgCompat) exportArmoredPrivateKeyGpgCompat(fingerprint, exportPassphrase)
            else exportArmoredPrivateKey(fingerprint, exportPassphrase)
        ) ?: return null
        val binary = runCatching { CompositeSigPacket.dearmor(armored) }.getOrNull() ?: return null
        val stubbed = com.pgpony.android.crypto.SubkeysOnlyExport.stubPrimary(binary) ?: return null
        return CompositeSigPacket.armor(
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            "-----END PGP PRIVATE KEY BLOCK-----",
            stubbed
        )
    }

    /**
     * 4.7.0 (item 22): graft the secret subkeys of [incoming] that the stored
     * secret ring of [fingerprint] lacks, or holds only as a stub. Only a
     * subkey the stored certificate (already merged and sanitized by the
     * duplicate path) binds is taken, with that bound public part, and a
     * secret already held is never replaced. Returns how many were added.
     * 4.7.0 (item 40, #82): the rules live in SubkeyAdmission.graftSecrets,
     * which also takes a stub for a subkey the ring does not hold at all (a
     * subkey just added whose secret gpg exported as a stub), so the stored
     * ring matches the certificate and exports back to gpg as `ssb#`.
     */
    private fun graftNewSecretSubkeys(fingerprint: String, incoming: org.bouncycastle.openpgp.PGPSecretKeyRing): Int =
        runCatching {
            val storedBytes = store.loadPrivateKey(fingerprint) ?: return@runCatching 0
            if (CompositeKeyFacade.isCompositePrimary(storedBytes) || CompositeKeyFacade.hasV4Algo35Subkey(storedBytes)) {
                return@runCatching 0
            }
            val calc = org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator()
            val stored = org.bouncycastle.openpgp.PGPSecretKeyRing(storedBytes, calc)
            val certificate = org.bouncycastle.openpgp.PGPPublicKeyRing(
                store.loadPublicKey(fingerprint) ?: return@runCatching 0, calc
            )
            val grafted: Pair<org.bouncycastle.openpgp.PGPSecretKeyRing, Int> =
                com.pgpony.android.crypto.SubkeyAdmission.graftSecrets(stored, incoming, certificate)
            if (grafted.second > 0) store.storePrivateKey(fingerprint, grafted.first.encoded)
            grafted.second
        }.getOrDefault(0)

    /**
     * 4.7.0 (item 47, #78): the keys of [existing] whose secret [incoming]
     * protects differently, once [incoming] is proven to unlock with the
     * passphrase given and to hold this key's material (SecretKeyCheck, every
     * secret in the file). Throws [KeyRepoError.SecretsNotReplaced] when it is
     * not; an empty set when there is nothing to replace.
     */
    private suspend fun replaceTargetsFor(
        existing: PGPKeyEntity,
        incoming: PGPSecretKeyRing,
        upgrade: SecretUpgrade
    ): Set<String> {
        val stored = store.loadPrivateKey(existing.fingerprint) ?: return emptySet()
        if (CompositeKeyFacade.isCompositePrimary(stored) || CompositeKeyFacade.hasV4Algo35Subkey(stored)) return emptySet()
        val incomingBytes = incoming.encoded
        val targets = com.pgpony.android.crypto.SubkeyAdmission.replaceableSecrets(stored, incomingBytes)
        if (targets.isEmpty()) return emptySet()
        val storedPublic = store.loadPublicKey(existing.fingerprint)
            ?: throw KeyRepoError.SecretsNotReplaced(existing.fingerprint, SecretKeyCheck.SecretMatch.UNREADABLE)
        val match = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            runCatching { SecretKeyCheck.checkSecretForPublic(incomingBytes, storedPublic, upgrade.passphrase) }
                .getOrDefault(SecretKeyCheck.SecretMatch.UNREADABLE)
        }
        if (match != SecretKeyCheck.SecretMatch.OK) throw KeyRepoError.SecretsNotReplaced(existing.fingerprint, match)
        return targets
    }

    /**
     * 4.7.0 (item 47, #78): put the file's secrets for [targets] in place of
     * the stored ones, under the stored (already merged) certificate's public
     * parts, and point the passphrase recovery wrap at the new passphrase, as
     * Change Passphrase does. Returns how many were replaced.
     */
    private fun replaceStoredSecrets(
        fingerprint: String,
        incoming: PGPSecretKeyRing,
        targets: Set<String>,
        passphrase: CharArray?
    ): Int {
        val calc = org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator()
        val stored = com.pgpony.android.crypto.BcPqcCompat.secretRing(PGPSecretKeyRing(store.loadPrivateKey(fingerprint) ?: return 0, calc))
        val certificate = com.pgpony.android.crypto.BcPqcCompat.publicRing(PGPPublicKeyRing(store.loadPublicKey(fingerprint) ?: return 0, calc))
        val (ring, replaced) = com.pgpony.android.crypto.SubkeyAdmission.replaceSecrets(stored, incoming, certificate, targets)
        if (replaced == 0) return 0
        store.storePrivateKey(fingerprint, ring.encoded)
        refreshRecovery(fingerprint, passphrase?.let { String(it) })
        runCatching { com.pgpony.android.session.InAppPassphraseCache.clear(fingerprint) }
        return replaced
    }

    /**
     * 4.7.0 (item 40, #82): add to the stored certificate of [entity] every
     * subkey of [incomingPublic] it lacks and that the primary verifiably
     * binds (SubkeyAdmission.newBoundSubkeys), when the import carries secret
     * material ([incomingSecret]) that is proven to be this key's, by the same
     * check that upgrades a contact to a key pair (a protected secret without
     * a passphrase passes on its structure, as there). Not proven, or nothing
     * new: unchanged. Returns the row (its cached armor updated) and how many
     * subkeys were added; their secrets are grafted afterwards.
     * 4.8.5: [incomingSecret] null is the user's own public export, imported
     * by the user: the bound subkeys come in with no secret to prove, and
     * their secrets stay wherever they are (a security key, another device).
     */
    private suspend fun addBoundSubkeysFromImport(
        entity: PGPKeyEntity,
        incomingPublic: PGPPublicKeyRing,
        incomingSecret: PGPSecretKeyRing?,
        upgrade: SecretUpgrade
    ): Pair<PGPKeyEntity, Int> {
        val none: Pair<PGPKeyEntity, Int> = Pair(entity, 0)
        val storedSecret = store.loadPrivateKey(entity.fingerprint) ?: return none
        if (CompositeKeyFacade.isCompositePrimary(storedSecret) || CompositeKeyFacade.hasV4Algo35Subkey(storedSecret)) {
            return none
        }
        val storedPublic = store.loadPublicKey(entity.fingerprint) ?: return none
        val incomingBytes = incomingPublic.encoded
        val candidates: List<com.pgpony.android.crypto.CertificateBindings.SubkeyState> =
            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
                runCatching {
                    com.pgpony.android.crypto.SubkeyAdmission.newBoundSubkeys(
                        storedPublic, incomingBytes, ownImport = true
                    )
                }.getOrDefault(emptyList())
            }
        if (candidates.isEmpty()) return none
        if (incomingSecret != null &&
            !secretProvenForReimport(entity, incomingSecret.encoded, storedPublic, upgrade)
        ) return none
        val merged = com.pgpony.android.crypto.SubkeyAdmission.withSubkeys(
            storedPublic, incomingBytes, candidates.map { it.fingerprintHex.uppercase() }.toSet()
        )
        val added = com.pgpony.android.crypto.SubkeyAdmission.subkeyFingerprints(merged).size -
            com.pgpony.android.crypto.SubkeyAdmission.subkeyFingerprints(storedPublic).size
        if (added <= 0) return none
        // The merged octets must still read as a certificate before they replace the stored one.
        val ring = runCatching {
            com.pgpony.android.crypto.BcPqcCompat.publicRing(
                PGPPublicKeyRing(merged, org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator())
            )
        }.getOrNull() ?: return none
        store.storePublicKey(entity.fingerprint, merged)
        val armored: String? = armoredAsStored(
            entity.fingerprint,
            runCatching { crypto.exportArmoredPublicKey(ring) }.getOrNull() ?: entity.armoredPublicKey
        )
        val updated = entity.copy(armoredPublicKey = armored ?: entity.armoredPublicKey)
        dao.update(updated)
        return Pair(updated, added)
    }

    /** 4.7.0 (item 40): [secretBytes] is proven to hold the secret of the
     *  stored key pair [existing] (SecretKeyCheck, as KEYSTORE-4), without
     *  throwing: an unproven secret only means no subkeys are added. */
    private suspend fun secretProvenForReimport(
        existing: PGPKeyEntity,
        secretBytes: ByteArray,
        storedPublic: ByteArray,
        upgrade: SecretUpgrade
    ): Boolean {
        if (KeyDeduplicationService.normalize(existing.fingerprint) in upgrade.sameImport) return true
        val match: SecretKeyCheck.SecretMatch = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            runCatching { SecretKeyCheck.checkSecretForPublic(secretBytes, storedPublic, upgrade.passphrase) }
                .getOrDefault(SecretKeyCheck.SecretMatch.UNREADABLE)
        }
        return match == SecretKeyCheck.SecretMatch.OK ||
            (match == SecretKeyCheck.SecretMatch.NEEDS_PASSPHRASE && upgrade.passphrase == null)
    }

    /** 4.7.0 (item 40, #82): where each subkey's secret is in the stored
     *  secret ring of [fingerprint], by subkey fingerprint (Key Details). */
    fun subkeySecretLocations(fingerprint: String): Map<String, com.pgpony.android.crypto.SubkeyAdmission.SecretLocation> =
        runCatching { com.pgpony.android.crypto.SubkeyAdmission.secretLocations(store.loadPrivateKey(fingerprint)) }
            .getOrDefault(emptyMap())

    // ── 4.7.0 (item 31, #79): certifying other people's keys ────────────

    /** One certification of a User ID on a key, with the issuer's row when
     *  the issuer is in the keyring. [isMine]: made by one of your key pairs. */
    data class CertificationRow(
        val certification: com.pgpony.android.crypto.CertificationService.Certification,
        val issuer: PGPKeyEntity?
    ) {
        // 4.7.0 RC4 (item 31): a key on a card is yours too.
        val isMine: Boolean get() = issuer?.isOwnKey == true
    }

    /** True when [entity] is a key this device can certify: a certificate
     *  Bouncy Castle reads. 4.8.2 (item 5, #126): your own key pairs and
     *  card-backed keys too, so one of your keys can certify another;
     *  certifierChoices leaves the target itself out. 4.9.0 (item 6): and
     *  ML-DSA keys. */
    fun canBeCertified(entity: PGPKeyEntity): Boolean = loadCertificateRing(entity.fingerprint) != null

    /** Your key pairs that can certify [targetFingerprint] now: software
     *  (4.9.0, item 6: ML-DSA too), unrevoked, unexpired, not marked Don't use, with the
     *  primary's secret here and the Certify capability. */
    suspend fun certifierChoices(targetFingerprint: String): List<PGPKeyEntity> =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            // 4.7.0 (item 55): a key pair whose subkeys are on a card certifies
            // with the primary here (canCertify refuses a stub primary).
            val software = getAllKeys().filter {
                it.isKeyPair && !it.isRevoked && !it.isExpired &&
                    it.trustLevel != TrustLevel.DONT_USE &&
                    !it.fingerprint.equals(targetFingerprint, ignoreCase = true)
            }.filter { e ->
                compositeSecretRing(e.fingerprint)?.let { return@filter CertificationService.canCertifyComposite(it) }
                loadSecretKeyRing(e.fingerprint)?.let { com.pgpony.android.crypto.CertificationService.canCertify(it) } == true
            }
            software + cardCertifierChoices(targetFingerprint).filter { c -> software.none { it.id == c.id } }
        }

    /** 4.9.0 (item 6): the stored secret octets of an ML-DSA key pair, or null for any other key. */
    private fun compositeSecretRing(fingerprint: String): ByteArray? =
        store.loadPrivateKey(fingerprint)?.takeIf { CompositeKeyFacade.isCompositePrimary(it) }

    /** 4.7.0 RC4 (item 31): your keys whose certifying primary is on a card's signature slot. */
    private suspend fun cardCertifierChoices(targetFingerprint: String): List<PGPKeyEntity> =
        getAllKeys().filter {
            it.isCardBacked && !it.isKeyPair && it.primaryOnCard && !it.isRevoked && !it.isExpired &&
                it.trustLevel != TrustLevel.DONT_USE && !it.algorithm.isCompositeSign &&
                !it.fingerprint.equals(targetFingerprint, ignoreCase = true)
        }.filter { e ->
            loadPublicKeyRing(e.fingerprint)?.let { com.pgpony.android.crypto.CertificationService.canCertifyOnCard(it) } == true
        }

    /**
     * Certify [userIds] on [targetFingerprint] with [certifierFingerprint].
     * An exportable certification goes into the stored certificate (and its
     * cached armor), so sharing the key carries it; a local-only one is kept
     * in the key's local-certification blob and never leaves the device. A
     * newer certification by the same key replaces its older local one.
     */
    suspend fun certifyKey(
        targetFingerprint: String,
        certifierFingerprint: String,
        passphrase: String?,
        userIds: List<String>,
        level: com.pgpony.android.crypto.CertificationService.Level,
        expirySeconds: Long?,
        exportable: Boolean
    ): Unit = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
        val svc = com.pgpony.android.crypto.CertificationService
        val target = dao.getByFingerprint(targetFingerprint) ?: throw KeyRepoError.NotFound(targetFingerprint)
        if (!canBeCertified(target)) throw CertificationService.CertifyError(CERTIFY_TARGET_MESSAGE)
        val ring = loadCertificateRing(targetFingerprint) ?: throw CertificationService.CertifyError(CERTIFY_TARGET_MESSAGE)
        val certifierPrimary = loadCertificateRing(certifierFingerprint)?.publicKey
            ?: throw CertificationService.CertifyError(CERTIFY_CERTIFIER_MESSAGE)
        val composite = compositeSecretRing(certifierFingerprint) // 4.9.0 (item 6)
        val made = try {
            if (composite != null) {
                svc.certifyComposite(composite, passphrase, ring, userIds, level, expirySeconds, exportable)
            } else {
                val certifier = loadSecretKeyRing(certifierFingerprint)
                    ?: throw CertificationService.CertifyError(CERTIFY_CERTIFIER_MESSAGE)
                svc.certify(certifier, passphrase, ring, userIds, level, expirySeconds, exportable)
            }
        } catch (e: CertificationService.CertifyError) {
            throw CertificationService.CertifyError(
                if (e.message == CERTIFY_CERTIFIER_MESSAGE) CERTIFY_CERTIFIER_MESSAGE else CERTIFY_TARGET_MESSAGE
            )
        }
        keepCertifications(target, ring, certifierPrimary, made, userIds, exportable)
    }

    /**
     * 4.7.0 RC4 (item 31): store certifications [made] on the card by the key
     * [certifierFingerprint] (signed in the card operation), the same way
     * [certifyKey] stores its own.
     */
    suspend fun storeCardCertifications(
        targetFingerprint: String,
        certifierFingerprint: String,
        made: List<com.pgpony.android.crypto.CertificationService.Made>,
        userIds: List<String>,
        exportable: Boolean
    ): Unit = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
        val target = dao.getByFingerprint(targetFingerprint) ?: throw KeyRepoError.NotFound(targetFingerprint)
        if (!canBeCertified(target)) throw CertificationService.CertifyError(CERTIFY_TARGET_MESSAGE)
        val ring = loadCertificateRing(targetFingerprint) ?: throw CertificationService.CertifyError(CERTIFY_TARGET_MESSAGE)
        val certifier = loadPublicKeyRing(certifierFingerprint) ?: throw CertificationService.CertifyError(CERTIFY_CERTIFIER_MESSAGE)
        // The card's slot fingerprint is a label the card stores; each
        // signature has to verify under the certifier's primary before it is kept.
        if (!made.all { verifiesBy(it, certifier.publicKey, ring.publicKey) }) {
            throw CertificationService.CertifyError(CERTIFY_CERTIFIER_MESSAGE)
        }
        keepCertifications(target, ring, certifier.publicKey, made, userIds, exportable)
    }

    private fun verifiesBy(
        made: com.pgpony.android.crypto.CertificationService.Made,
        signer: org.bouncycastle.openpgp.PGPPublicKey,
        target: org.bouncycastle.openpgp.PGPPublicKey
    ): Boolean = CertificationService.verifyCertification(made.signature, made.userId, target, signer)

    /** 4.8.2 (item 5): [primary] (with its new certifications) as the secret
     *  ring's primary public key. Secret material is untouched. */
    private fun keepInSecretRing(fingerprint: String, primary: org.bouncycastle.openpgp.PGPPublicKey) {
        val secret = loadSecretKeyRing(fingerprint) ?: return
        val updated = org.bouncycastle.openpgp.PGPSecretKeyRing.insertSecretKey(
            secret,
            org.bouncycastle.openpgp.PGPSecretKey.replacePublicKey(secret.secretKey, primary)
        )
        storeEditedPrivateKey(fingerprint, updated.encoded)
    }

    /** An exportable certification goes into the certificate, a local one into its blob. */
    private suspend fun keepCertifications(
        target: PGPKeyEntity,
        ring: PGPPublicKeyRing,
        certifierPrimary: org.bouncycastle.openpgp.PGPPublicKey,
        made: List<com.pgpony.android.crypto.CertificationService.Made>,
        userIds: List<String>,
        exportable: Boolean
    ) {
        val svc = com.pgpony.android.crypto.CertificationService
        val targetFingerprint = target.fingerprint
        if (exportable && target.algorithm.isCompositeSign) {
            storeCompositeSignatures(target, made)
        } else if (exportable) {
            val updated = svc.withSignatures(ring, made)
            store.storePublicKey(targetFingerprint, updated.encoded)
            // 4.8.2 (item 5, #126): a key pair's edits rebuild its public copy
            // from the secret ring, so the certification goes into the secret
            // ring's primary too, or the next edit would drop it.
            if (target.isKeyPair) keepInSecretRing(targetFingerprint, updated.publicKey)
            dao.update(target.copy(armoredPublicKey = armoredAsStored(targetFingerprint, crypto.exportArmoredPublicKey(updated))))
        } else {
            val mine = certifierPrimary.fingerprint
            val kept = svc.decodeLocal(store.loadLocalCertifications(targetFingerprint)).filterNot { m ->
                m.userId in userIds && issuedByKey(m.signature, mine, certifierPrimary.keyID)
            }
            store.storeLocalCertifications(targetFingerprint, svc.encodeLocal(kept + made))
        }
    }

    /**
     * 4.9.0 (item 6): add [made] to an ML-DSA [target]'s stored octets: the
     * public copy, and for a key pair the secret one too, since an edit
     * rebuilds the public copy from it (as [keepInSecretRing] does for others).
     */
    private suspend fun storeCompositeSignatures(
        target: PGPKeyEntity,
        made: List<com.pgpony.android.crypto.CertificationService.Made>
    ) {
        val fingerprint = target.fingerprint
        val public = store.loadPublicKey(fingerprint) ?: throw CertificationService.CertifyError(CERTIFY_TARGET_MESSAGE)
        store.storePublicKey(fingerprint, CertificationService.withSignaturesRaw(public, made))
        compositeSecretRing(fingerprint)?.let {
            store.storePrivateKey(fingerprint, CertificationService.withSignaturesRaw(it, made))
        }
        dao.update(target.copy(armoredPublicKey = armoredAsStored(fingerprint, target.armoredPublicKey)))
    }

    /**
     * 4.9.0 (item 6): add a certification revocation to [target]'s certificate,
     * and to a key pair's secret ring too. The certification itself has been in
     * both since 4.8.2, so a revocation in the public copy alone was lost at the
     * next edit of the key and the withdrawn certification counted again.
     */
    private suspend fun storeRevocation(
        target: PGPKeyEntity,
        ring: PGPPublicKeyRing,
        made: com.pgpony.android.crypto.CertificationService.Made
    ) {
        if (target.algorithm.isCompositeSign) {
            storeCompositeSignatures(target, listOf(made))
            return
        }
        val updated = CertificationService.withSignatures(ring, listOf(made))
        store.storePublicKey(target.fingerprint, updated.encoded)
        if (target.isKeyPair) keepInSecretRing(target.fingerprint, updated.publicKey)
        dao.update(target.copy(armoredPublicKey = armoredAsStored(target.fingerprint, crypto.exportArmoredPublicKey(updated))))
    }

    /**
     * 4.7.0 RC4 (item 31): add a certification revocation [made] on the card
     * (signed in the card operation) to [targetFingerprint]'s certificate.
     */
    suspend fun storeCardCertificationRevocation(
        targetFingerprint: String,
        certifierFingerprint: String,
        made: com.pgpony.android.crypto.CertificationService.Made
    ): Unit = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
        val target = dao.getByFingerprint(targetFingerprint) ?: throw KeyRepoError.NotFound(targetFingerprint)
        val ring = loadCertificateRing(targetFingerprint) ?: throw CertificationService.CertifyError(CERTIFY_TARGET_MESSAGE)
        val certifier = loadPublicKeyRing(certifierFingerprint) ?: throw CertificationService.CertifyError(CERTIFY_CERTIFIER_MESSAGE)
        if (!verifiesBy(made, certifier.publicKey, ring.publicKey)) throw CertificationService.CertifyError(CERTIFY_CERTIFIER_MESSAGE)
        storeRevocation(target, ring, made)
    }

    /**
     * Withdraw your certification of [userId] on [targetFingerprint]. A
     * local-only one is simply removed from this device. An exportable one is
     * revoked with a 0x30 by [certifierFingerprint], added to the certificate,
     * so the key needs sharing again for others to see it.
     */
    suspend fun revokeCertification(
        targetFingerprint: String,
        certifierFingerprint: String,
        passphrase: String?,
        userId: String,
        localOnly: Boolean
    ): Unit = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
        val svc = com.pgpony.android.crypto.CertificationService
        if (localOnly) {
            // Removing a local one signs nothing, so a key on a card (no secret here) can do it too.
            val certifierPublic = loadCertificateRing(certifierFingerprint)?.publicKey
                ?: throw CertificationService.CertifyError(CERTIFY_CERTIFIER_MESSAGE)
            val kept = svc.decodeLocal(store.loadLocalCertifications(targetFingerprint)).filterNot { m ->
                m.userId == userId && issuedByKey(m.signature, certifierPublic.fingerprint, certifierPublic.keyID)
            }
            store.storeLocalCertifications(targetFingerprint, svc.encodeLocal(kept))
            return@withContext
        }
        val target = dao.getByFingerprint(targetFingerprint) ?: throw KeyRepoError.NotFound(targetFingerprint)
        val ring = loadCertificateRing(targetFingerprint) ?: throw CertificationService.CertifyError(CERTIFY_TARGET_MESSAGE)
        val composite = compositeSecretRing(certifierFingerprint) // 4.9.0 (item 6)
        val made = if (composite != null) {
            svc.revokeComposite(composite, passphrase, ring, userId)
        } else {
            val certifier = loadSecretKeyRing(certifierFingerprint)
                ?: throw CertificationService.CertifyError(CERTIFY_CERTIFIER_MESSAGE)
            svc.revoke(certifier, passphrase, ring, userId)
        }
        storeRevocation(target, ring, made)
    }

    /** Every third-party certification of [fingerprint]'s User IDs, the
     *  local-only ones included, with each issuer's row when held. */
    suspend fun certificationsOf(fingerprint: String): List<CertificationRow> =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            val ring = loadCertificateRing(fingerprint) ?: return@withContext emptyList()
            val all = getAllKeys()
            val local = com.pgpony.android.crypto.CertificationService.decodeLocal(store.loadLocalCertifications(fingerprint))
            fun entityFor(fp: String?, keyId: Long): PGPKeyEntity? =
                all.firstOrNull { e -> fp != null && e.fingerprint.equals(fp, ignoreCase = true) }
                    ?: all.firstOrNull { e -> e.longKeyId.equals(String.format("%016X", keyId), ignoreCase = true) }
            val certs = com.pgpony.android.crypto.CertificationService.certifications(ring, local) { fp, keyId ->
                entityFor(fp, keyId)?.let { loadCertificateRing(it.fingerprint)?.publicKey }
            }
            certs.map { CertificationRow(it, entityFor(it.issuerFingerprint, it.issuerKeyId)) }
        }

    private fun issuedByKey(sig: org.bouncycastle.openpgp.PGPSignature, fingerprint: ByteArray, keyId: Long): Boolean {
        val fp = sig.hashedSubPackets?.issuerFingerprint?.fingerprint ?: sig.unhashedSubPackets?.issuerFingerprint?.fingerprint
        return if (fp != null) fp.contentEquals(fingerprint) else sig.keyID == keyId
    }

    /** 4.7.0 (item 22): the kind of stub [fingerprint]'s stored primary is
     *  (offline, or divert-to-card), or null when its secret is stored here. */
    fun primaryStubKind(fingerprint: String): com.pgpony.android.crypto.OfflineStub.Kind? {
        // 4.8.6 RC2: a composite key pair whose primary is offline.
        store.loadPrivateKey(fingerprint)?.takeIf { CompositeKeyFacade.isCompositePrimary(it) }?.let { raw ->
            return if (CompositeKeyFacade.hasSecret(raw) && !CompositeKeyFacade.hasSecretPrimary(raw))
                com.pgpony.android.crypto.OfflineStub.Kind.OFFLINE else null
        }
        val ring = loadSecretKeyRing(fingerprint) ?: return null
        return com.pgpony.android.crypto.OfflineStub.primaryKind(ring)
    }

    /** RC4 O5: whether the stored secret ring carries its own passphrase. */
    fun isPrivateKeyPassphraseProtected(fingerprint: String): Boolean {
        // #26 (RC4): composite signing keys are not BC rings; read their
        // protection state from the raw bytes.
        val rawPriv = store.loadPrivateKey(fingerprint)
        if (rawPriv != null && CompositeKeyFacade.isCompositePrimary(rawPriv)) {
            return CompositeKeyFacade.isProtected(rawPriv)
        }
        val ring = loadSecretKeyRing(fingerprint) ?: return false
        return crypto.isPassphraseProtected(ring)
    }

    /**
     * 4.8.0 (item 3a): whether Export Private Key asks for this key's
     * passphrase first. Read from the stored packets, so composite keys and
     * keys with a v4 ML-KEM subkey are covered as well as Bouncy Castle rings.
     */
    fun privateExportNeedsPassphrase(fingerprint: String): Boolean {
        val raw = store.loadPrivateKey(fingerprint) ?: return false
        return SecretKeyCheck.exportNeedsPassphrase(raw)
    }

    /**
     * 4.8.0 (item 3a): does [passphrase] unlock this key's stored secret? The
     * passphrase is typed for this check every time: the passphrase cache and
     * the hold service are not consulted, and nothing is cached here. The S2K
     * work (Argon2 on v6 keys) runs off the main thread.
     */
    suspend fun privateKeyPassphraseUnlocks(fingerprint: String, passphrase: CharArray): Boolean =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            val raw = store.loadPrivateKey(fingerprint) ?: return@withContext false
            SecretKeyCheck.passphraseUnlocks(raw, passphrase)
        }

    fun exportArmoredPrivateKey(fingerprint: String): String? {
        v4Algo35ArmoredPrivateKey(fingerprint, null)?.let { return it }
        compositeArmoredPrivateKey(fingerprint, null)?.let { return it }
        val ring = loadSecretKeyRing(fingerprint) ?: return null
        return crypto.exportArmoredPrivateKey(ring)
    }

    /**
     * issue #2 symptom D: export in GnuPG's native composite-secret format
     * (a GNU S-expression gpg 2.5.x can import; standard OpenPGP composite
     * secrets are rejected). [exportPassphrase] both unlocks a protected
     * source ring and, when non-blank, AES-128-OCB protects the ECC secret
     * exactly as gpg does. Blank/null → unprotected export.
     */
    fun exportArmoredPrivateKeyGpgCompat(fingerprint: String, exportPassphrase: String?): String? {
        // A v4 interop key is an ordinary OpenPGP key (Ed25519 primary + algo-35
        // subkey) that gpg reads natively, so its "gpg compat" export is just the
        // standard armored private key — no GNU S-expression rewrite (that is for
        // composite PRIMARY keys, whose secrets gpg rejects in OpenPGP form).
        v4Algo35ArmoredPrivateKey(fingerprint, exportPassphrase)?.let { return it }
        val ring = loadSecretKeyRing(fingerprint) ?: return null
        val source = if (crypto.isPassphraseProtected(ring)) exportPassphrase else null
        val protect = exportPassphrase?.takeIf { it.isNotBlank() }
        return try {
            crypto.exportArmoredPrivateKeyGpgCompat(ring, source, protect)
        } catch (e: Exception) {
            null
        }
    }

    // ── Delete ─────────────────────────────────────────────────────────

    suspend fun deleteKey(entity: PGPKeyEntity) {
        store.deleteKeys(entity.fingerprint)
        dao.delete(entity)
        // RC3 §N (#34): drop any fallback rows referencing this key on
        // either side, and its signing-defaults row. A dangling signer
        // fingerprint would be harmless (resolution falls back to self
        // when the referenced key is gone) but clean is clean.
        fallbackDao?.deleteAllReferencing(entity.fingerprint)
        signingDefaultsDao?.deleteFor(entity.fingerprint)
        // 4.8.0 RC8 (item 4n): deleted for good, so out of every group.
        leaveAllGroups(entity.fingerprint)
    }

    suspend fun deleteByFingerprint(fingerprint: String) {
        store.deleteKeys(fingerprint)
        dao.getByFingerprint(fingerprint)?.let { dao.delete(it) }
        leaveAllGroups(fingerprint) // 4.8.0 RC8 (item 4n)
    }

    /**
     * 4.8.0 RC8 (item 4n): a key deleted for good (purge from Recently Deleted,
     * the automatic purge after the retention window, Empty, a hard delete,
     * Clear All Data) is removed from every recipient group. A key moved to
     * Recently Deleted stays a member, so restoring it puts it back.
     */
    private suspend fun leaveAllGroups(fingerprint: String) {
        try {
            groupDao?.removeFromAllGroups(com.pgpony.android.data.groups.RecipientGroups.normalize(fingerprint))
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            // A failed group cleanup never stops the delete itself.
        }
    }

    // ── §5.6.1 (#36 part 1) recycle bin ─────────────────────────────────
    /** Soft-delete: move [entity] to the bin. Secret material and related
     *  rows stay put so a restore is lossless; the DAO clears the default
     *  flag so a binned key can never remain the default. */
    suspend fun softDeleteKey(entity: PGPKeyEntity) {
        dao.softDelete(entity.id, System.currentTimeMillis())
    }

    suspend fun softDeleteByFingerprint(fingerprint: String) {
        dao.getByFingerprint(fingerprint)?.let { dao.softDelete(it.id, System.currentTimeMillis()) }
    }

    suspend fun getDeletedKeys(): List<PGPKeyEntity> = dao.getDeletedKeys()
    suspend fun deletedKeyCount(): Int = dao.deletedCount()

    /** Restore a binned key to live. Its material was never removed. */
    suspend fun restoreKey(id: String) = dao.restoreFromBin(id)

    /**
     * 4.8.0 (item 4c): an import of a key that sits in Recently Deleted brings
     * that row back first, so the import lands on it (a duplicate, a secret
     * upgrade or a card link) instead of adding a second row with the same
     * fingerprint. The binned row keeps its notes, trust and card link, and
     * its key material never left the store. No-op when a live row exists.
     */
    private suspend fun reviveBinned(fingerprint: String) {
        val target = KeyDeduplicationService.normalize(fingerprint)
        if (target.isEmpty() || dedup.findExisting(fingerprint) != null) return
        dao.getDeletedKeys()
            .firstOrNull { KeyDeduplicationService.normalize(it.fingerprint) == target }
            ?.let { dao.restoreFromBin(it.id) }
    }

    /** Permanently destroy a binned key: secret material, related rows, and
     *  the DB row. Mirrors the old hard-delete cleanup. */
    suspend fun purgeKey(entity: PGPKeyEntity) {
        // 4.8.0 (item 4c): rows that share a fingerprint share their store
        // entry. Before the unique index (MIGRATION_12_13) a binned row could
        // sit next to a live copy of the same key, and purging it wiped the
        // live copy's material. If another row still holds this fingerprint,
        // only this row goes.
        val target = KeyDeduplicationService.normalize(entity.fingerprint)
        val shared = (dao.getAllKeys() + dao.getDeletedKeys())
            .any { it.id != entity.id && KeyDeduplicationService.normalize(it.fingerprint) == target }
        if (shared) {
            dao.purgeById(entity.id)
            return
        }
        com.pgpony.android.data.RemovedUserIdStore.clear(entity.fingerprint)
        com.pgpony.android.data.KeyPublicationStore.clear(entity.fingerprint)
        com.pgpony.android.data.KeyServerCheckStore.clear(entity.fingerprint) // 4.7.0 (item 60)
        store.deleteKeys(entity.fingerprint)
        fallbackDao?.deleteAllReferencing(entity.fingerprint)
        signingDefaultsDao?.deleteFor(entity.fingerprint)
        runCatching { com.pgpony.android.crypto.SigningSubkeyPins.clear(entity.fingerprint) } // 4.7.0 (item 46)
        runCatching { com.pgpony.android.crypto.ssh.AuthSubkeyPins.clear(entity.fingerprint) } // 4.8.4 (item 5)
        leaveAllGroups(entity.fingerprint) // 4.8.0 RC8 (item 4n)
        dao.purgeById(entity.id)
    }

    /**
     * 4.7.0 (item 46, #82): the signing keys of the key pair [fingerprint] that
     * may sign now, in the automatic order (newest valid subkey first), for the
     * Use for signing chooser on Key Details. Empty for a key without a usable
     * software secret.
     */
    suspend fun signingSubkeyChoices(fingerprint: String): List<com.pgpony.android.crypto.SigningKeyOption> =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            runCatching {
                loadSecretKeyRing(fingerprint)?.let { crypto.signingKeyOptions(it, applyPin = false) }
            }.getOrNull().orEmpty()
        }

    /**
     * 4.7.0 (item 33): Clear All Data. Before this, the reset deleted only live
     * keys (getAllKeys is `deletedAt IS NULL`), so keys in Recently Deleted kept
     * their rows and secret material and came back in the bin after the reset.
     * Purges live and binned keys alike, then wipes the secure store wholesale.
     */
    suspend fun clearAllKeys() = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
        try {
            dao.getAllKeys().forEach { deleteKey(it) }
            dao.getDeletedKeys().forEach { purgeKey(it) }
        } finally {
            // Whatever a single delete did, the store goes.
            store.wipeAll()
        }
    }

    /** Empty the bin. */
    suspend fun emptyRecycleBin() {
        dao.getDeletedKeys().forEach { purgeKey(it) }
    }

    /** §5.6.1 retention: purge keys binned longer than [windowMs]. Called on
     *  launch. Returns how many were purged. */
    suspend fun purgeExpiredDeleted(windowMs: Long): Int {
        val cutoff = System.currentTimeMillis() - windowMs
        val expired = dao.getDeletedKeys().filter { (it.deletedAt ?: 0L) < cutoff }
        expired.forEach { purgeKey(it) }
        return expired.size
    }

    // ── §4.3 last-backed-up ─────────────────────────────────────────────
    suspend fun markBackedUp(fingerprint: String) {
        dao.setLastBackedUp(fingerprint, System.currentTimeMillis())
    }

    suspend fun lastBackedUpAt(fingerprint: String): Long? =
        dao.getByFingerprint(fingerprint)?.lastBackedUpAt

    // ── Query ──────────────────────────────────────────────────────────

    // 4.8.0 RC8 (#115): every full keyring read also starts a background
    // refresh of the trust worked out from your own Ultimate keys'
    // certifications (see data/CertifiedTrust). It never waits for it: the
    // answers land in Compose state and the screens redraw.
    // The read's order is taken before the read (CertifiedTrust.nextSeq).
    suspend fun getAllKeys(): List<PGPKeyEntity> {
        val seq = com.pgpony.android.data.CertifiedTrust.nextSeq()
        return dao.getAllKeys().also { refreshCertifiedTrustLater(seq, it) }
    }

    /** 4.8.0 RC8 (#115): the keyring without starting a trust refresh, for
     *  lookups that run while a card is on the phone. */
    suspend fun getAllKeysPlain(): List<PGPKeyEntity> = dao.getAllKeys()

    /**
     * 4.8.0 RC8 (#115): bring the trust worked out from certifications up to
     * date now, for [fingerprints] only when given, for a caller that needs
     * the answer before it goes on (the OpenPGP provider's confirmed checks,
     * Key Details).
     */
    suspend fun ensureCertifiedTrust(fingerprints: Collection<String>? = null) {
        try {
            val seq = com.pgpony.android.data.CertifiedTrust.nextSeq()
            com.pgpony.android.data.CertifiedTrust.refresh(
                seq, dao.getAllKeys(), fingerprints, ::loadCertificateRing, ::localCertificationsOf, ::certificationStamp
            )
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Exception) {
            // Trust shown stays as it was; the next read tries again.
        }
    }

    private fun refreshCertifiedTrustLater(seq: Long, keys: List<PGPKeyEntity>) {
        com.pgpony.android.data.CertifiedTrust.refreshLater(seq, keys, ::loadCertificateRing, ::localCertificationsOf, ::certificationStamp)
    }

    private fun localCertificationsOf(fingerprint: String): List<Pair<String, org.bouncycastle.openpgp.PGPSignature>> =
        com.pgpony.android.crypto.CertificationService.decodeLocal(store.loadLocalCertifications(fingerprint))
            .map { it.userId to it.signature }

    private fun certificationStamp(fingerprint: String): String = store.blobStamp(fingerprint)

    suspend fun getKeyPairs(): List<PGPKeyEntity> = dao.getKeyPairs()
    suspend fun getByFingerprint(fp: String): PGPKeyEntity? = dao.getByFingerprint(fp)

    /**
     * item 24 (#55, lukascomer): the primary key's expiry is captured on the
     * entity at import time and can go stale when the key is later updated on
     * disk and re-imported, or when it was first imported by an older build
     * that missed a UID-self-cert expiry. Subkeys are always read live from the
     * ring each time Key Details opens, so a stale primary shows "Never" beside
     * a subkey that shows the real date. This reconciles the primary the same
     * way, reading its Key Expiration Time straight off the ring, and persists
     * the corrected value so the fix survives without a manual re-import.
     * Composite-sign primaries do not load as a PGPPublicKeyRing (their expiry
     * is read elsewhere), so they are returned unchanged.
     */
    suspend fun reconcilePrimaryExpiry(entity: PGPKeyEntity): PGPKeyEntity =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            if (entity.algorithm.isCompositeSign) return@withContext entity
            val ring = loadPublicKeyRing(entity.fingerprint) ?: return@withContext entity
            val master = ring.publicKey
            val live = master.validSeconds.takeIf { it > 0L }?.let { secs ->
                master.creationTime.time + secs * 1000L
            }
            if (live == entity.expiresAt) return@withContext entity
            val corrected = entity.copy(expiresAt = live)
            dao.update(corrected)
            corrected
        }

    /**
     * 4.7.0 (item 52): keep the identity a key shows (userID, userName,
     * userEmail) on the ring's primary User ID ([UserIdService.shownUserId]).
     * Keys imported before 4.7.0 took the first User ID in ring order, which
     * could be revoked; this corrects them when Key Details opens, like
     * [reconcilePrimaryExpiry].
     */
    suspend fun reconcileShownUserId(entity: PGPKeyEntity): PGPKeyEntity =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            if (entity.algorithm.isCompositeSign) return@withContext entity
            val ring = loadPublicKeyRing(entity.fingerprint) ?: return@withContext entity
            val shown = UserIdService.shared.shownUserId(ring.publicKey) ?: return@withContext entity
            if (shown == entity.userID) return@withContext entity
            val parsed = PGPKeyEntity.parseUserID(shown)
            val corrected = entity.copy(userID = shown, userName = parsed.first, userEmail = parsed.second)
            dao.update(corrected)
            corrected
        }

    suspend fun getByEmail(email: String): List<PGPKeyEntity> = dao.getByEmail(email)

    /**
     * 4.2.1 (#27, bluemle): resolve an email to every held key that
     * carries it on ANY user id, primary or secondary.
     *
     * The indexed `userEmail` column holds only a key's PRIMARY parsed
     * address, so [getByEmail] alone misses a key whose match is a
     * SECONDARY identity added via multiple-identities (4.2.0 #29). That
     * is why a mail client (which resolves a recipient address through
     * the OpenPGP provider) could not encrypt to a secondary address:
     * the lookup returned nothing and the client concluded there was no
     * key. Reported by bluemle on 4.2.0 with v6 ML-KEM-1024 keys.
     *
     * This returns the UNION of the indexed primary matches and a scan
     * of every key's full user-id set, deduped by fingerprint. The
     * scan parses each stored public key once per resolve; the keyring
     * is small and provider resolves are not a hot loop, so a scan is
     * the right fix for a point release and needs no schema migration.
     * A dedicated searchable user-id index is the 4.3.0 option if the
     * scan ever proves too slow (it will not for realistic keyrings).
     *
     * Matching is case-insensitive on the address inside the angle
     * brackets, which also makes this more robust than [getByEmail]'s
     * case-sensitive column equality. Callers keep their own
     * firstOrNull()/filter shape.
     */
    suspend fun getByAnyUserEmail(email: String): List<PGPKeyEntity> {
        val target = email.substringAfterLast('<').substringBefore('>').trim()
            .ifEmpty { email.trim() }
        val byFingerprint = LinkedHashMap<String, PGPKeyEntity>()
        dao.getByEmail(target).forEach { byFingerprint[it.fingerprint] = it }
        dao.getAllKeys().forEach { entity ->
            if (byFingerprint.containsKey(entity.fingerprint)) return@forEach
            val hit = storedUserIds(entity.fingerprint).any { uid ->
                val addr = uid.substringAfterLast('<').substringBefore('>').trim()
                    .ifEmpty { uid.trim() }
                addr.equals(target, ignoreCase = true)
            }
            if (hit) byFingerprint[entity.fingerprint] = entity
        }
        return byFingerprint.values.toList()
    }

    /**
     * 4.8.5 RC3 (#143): the user ID on [fingerprint]'s key whose address is
     * [email] (a bare address or "Name <address>"), or null when the key has
     * none or its ring cannot be read. The signing-key answer to a mail app
     * names this identity, not the primary one, so an account on a secondary
     * identity is not reported as a mismatch.
     */
    fun userIdForEmail(fingerprint: String, email: String): String? {
        val target = email.substringAfterLast('<').substringBefore('>').trim()
            .ifEmpty { email.trim() }
        if (target.isEmpty()) return null
        return runCatching { storedUserIds(fingerprint) }.getOrDefault(emptyList()).firstOrNull { uid ->
            uid.substringAfterLast('<').substringBefore('>').trim()
                .ifEmpty { uid.trim() }
                .equals(target, ignoreCase = true)
        }
    }

    /**
     * 4.8.6 RC2 (#143): every user ID on [fingerprint]'s stored key, empty when
     * it cannot be read. A key with an ML-DSA primary is not a Bouncy Castle
     * ring, so its user IDs come from the stored packets; before, such a key
     * was only ever found by its first identity.
     */
    private fun storedUserIds(fingerprint: String): List<String> {
        loadPublicKeyRing(fingerprint)?.let { return it.publicKey.userIDs.asSequence().toList() }
        return store.loadPublicKey(fingerprint)?.let { CompositeKeyFacade.userIdsOf(it) } ?: emptyList()
    }

    suspend fun getDefaultKey(): PGPKeyEntity? = dao.getDefaultKey()
    suspend fun keyCount(): Int = dao.count()

    /**
     * Phase AU-1 — record a successful decrypt for [fingerprint], bumping its
     * usage counter so the "Decrypt With" picker can default to the most-used
     * key. No-op if the fingerprint has no row.
     */
    suspend fun incrementDecryptUseCount(fingerprint: String) =
        dao.incrementDecryptUseCount(fingerprint)

    // ── Update ─────────────────────────────────────────────────────────

    suspend fun setDefaultKey(fingerprint: String) {
        // Clear previous default
        dao.getDefaultKey()?.let { old ->
            dao.update(old.copy(isDefault = false))
        }
        dao.getByFingerprint(fingerprint)?.let { key ->
            dao.update(key.copy(isDefault = true))
        }
    }

    suspend fun updateTrustLevel(fingerprint: String, trust: TrustLevel) {
        dao.getByFingerprint(fingerprint)?.let { key ->
            dao.update(key.copy(trustLevel = trust))
        }
    }

    suspend fun updateNotes(fingerprint: String, notes: String?) {
        dao.getByFingerprint(fingerprint)?.let { key ->
            dao.update(key.copy(notes = notes))
        }
    }

    /**
     * 4.6.0 (item 11): record that the key was changed here, so a published
     * key can show that its server copy is behind (lastLocalEditAt newer than
     * lastUploadedAt).
     */
    private suspend fun stampLocalEdit(fingerprint: String) {
        dao.getByFingerprint(fingerprint)?.let { key ->
            dao.update(key.copy(lastLocalEditAt = System.currentTimeMillis()))
        }
    }

    /**
     * 4.6.0 (item 9): what an upload of [fingerprint] would send, built from
     * the stored key (the same builder for Key Detail and the Exchange tab).
     * Refused when the key's primary identity is ambiguous: more than one
     * live User ID carries the primary flag, or the flagged one is not the
     * identity the app shows for the key. A server would then show a
     * different name than the owner expects.
     */
    sealed class PublishPayload {
        data class Ready(val armored: String) : PublishPayload()
        data class NeedsRepair(val flagged: List<String>, val shown: String) : PublishPayload()
        object Unavailable : PublishPayload()
    }

    fun publishPayload(fingerprint: String, shownUserId: String): PublishPayload {
        val armored = exportArmoredPublicKey(fingerprint) ?: return PublishPayload.Unavailable
        // Composite ML-DSA keys are not Bouncy Castle rings; there is nothing
        // further to check them with here.
        val primary = loadPublicKeyRing(fingerprint)?.publicKey ?: return PublishPayload.Ready(armored)
        val flagged = UserIdService.shared.primaryFlaggedLiveUserIds(primary)
        // 4.7.0 (item 52): a shown User ID that is revoked or no longer on the
        // key is a stale label (fixed by reconcileShownUserId), not a second
        // primary; one flagged live User ID is unambiguous to a key server.
        val shownIsLive = shownUserId in primary.userIDs.asSequence().toList() &&
            !UserIdService.shared.isRevoked(primary, shownUserId)
        val ok = when (flagged.size) {
            0 -> true
            1 -> flagged[0] == shownUserId || !shownIsLive
            else -> false
        }
        return if (ok) PublishPayload.Ready(armored) else PublishPayload.NeedsRepair(flagged, shownUserId)
    }

    /** 4.6.0 (item 9): [markKeyServerUploaded] plus the per-server record. */
    suspend fun markKeyServerUploaded(fingerprint: String, serverId: String) {
        com.pgpony.android.data.KeyPublicationStore.record(fingerprint, serverId)
        markKeyServerUploaded(fingerprint)
    }

    suspend fun markKeyServerUploaded(fingerprint: String) {
        dao.getByFingerprint(fingerprint)?.let { key ->
            // 3.0.0-KS1: also stamp the upload time so the detail screen can
            // show "Last uploaded: <date>".
            dao.update(
                key.copy(
                    keyServerUploaded = true,
                    lastUploadedAt = System.currentTimeMillis(),
                )
            )
        }
    }

    /**
     * 3.0.0-KS1 — record that the user checked/refreshed this key against a
     * keyserver. Drives the "Last checked: <date>" line. Independent of
     * whether the lookup found the key; the timestamp marks the attempt.
     */
    suspend fun markKeyServerChecked(fingerprint: String) {
        dao.getByFingerprint(fingerprint)?.let { key ->
            dao.update(key.copy(lastCheckedAt = System.currentTimeMillis()))
        }
    }

    suspend fun updateContactLink(
        fingerprint: String,
        contactId: String?,
        contactName: String?,
        contactPhotoUri: String?
    ) {
        dao.getByFingerprint(fingerprint)?.let { key ->
            dao.update(key.copy(
                contactId = contactId,
                contactName = contactName,
                contactPhotoUri = contactPhotoUri
            ))
        }
    }

    // ── Phase A6: Revocation ───────────────────────────────────────────

    /**
     * Apply a revocation to the key with the supplied fingerprint:
     *   1. Generate a fresh armored revocation certificate with the
     *      user-chosen reason + comment.
     *   2. Apply it to the cached public key ring → updated ring carries
     *      the revocation as a self-signature on the primary key.
     *   3. Re-armor the updated ring and write it back to both the
     *      secure key store (as raw bytes) AND the entity's
     *      armoredPublicKey field.
     *   4. Stamp isRevoked / revokedAt / revocationReason /
     *      revocationCertificate on the entity.
     *
     * Returns the armored revocation certificate so the UI can display
     * and offer to share it. Throws RevocationError on crypto failure
     * (passphrase wrong, key not a key pair, etc.).
     */
    /** 4.6.0 (item 11): stamps lastLocalEditAt once the edit has been stored. */
    // 4.6.3 (4.7.0 item 19 A, Play ANR): every public Key Detail edit below
    // runs on Dispatchers.Default. Each unlocks the secret key (S2K, Argon2 on
    // v6 keys) and signs, and Key Detail called them from viewModelScope on the
    // main thread; Add subkey with RSA generation was the reported ANR. Doing
    // it here means no caller can run them on Main.
    suspend fun applyRevocation(fingerprint: String, reason: RevocationReason, comment: String?, passphrase: String?): String =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            applyRevocationEdit(fingerprint, reason, comment, passphrase).also { stampLocalEdit(fingerprint) }
        }

    private suspend fun applyRevocationEdit(
        fingerprint: String,
        reason: RevocationReason,
        comment: String?,
        passphrase: String?
    ): String {
        val entity = dao.getByFingerprint(fingerprint)
            ?: throw KeyRepoError.NotFound(fingerprint)
        if (!entity.isKeyPair) {
            throw RevocationError.UnsupportedKey(
                "Cannot revoke a public-only key — the private key is required to sign"
            )
        }
        // 4.8.1: revoke an ML-DSA key on its packets.
        if (entity.algorithm.isCompositeSign) {
            var certPacket: ByteArray? = null
            compositeSelfSigEdit(
                entity, passphrase,
                required = { RevocationError.PassphraseRequired() },
                invalid = { RevocationError.InvalidPassphrase() }
            ) { raw, pass ->
                val (ring, cert) = CompositePrimaryKeyGen.revokeKey(raw, reason.rfcCode, comment.orEmpty(), pass)
                certPacket = cert
                ring
            }
            val armoredCert = CompositeSigPacket.armor(
                "-----BEGIN PGP PUBLIC KEY BLOCK-----",
                "-----END PGP PUBLIC KEY BLOCK-----",
                certPacket ?: ByteArray(0)
            )
            dao.getByFingerprint(fingerprint)?.let {
                dao.update(
                    it.copy(
                        isRevoked = true,
                        revokedAt = System.currentTimeMillis(),
                        revocationReason = reason,
                        revocationCertificate = armoredCert
                    )
                )
            }
            return armoredCert
        }

        val secRing = loadSecretKeyRing(fingerprint)
            ?: throw RevocationError.UnsupportedKey(
                "Secret key ring could not be loaded for $fingerprint"
            )
        val pubRing = loadPublicKeyRing(fingerprint)
            ?: throw RevocationError.UnsupportedKey(
                "Public key ring could not be loaded for $fingerprint"
            )

        // 1. Generate the cert
        val armoredCert = revocation.generateRevocationCertificate(
            secretKeyRing = secRing,
            reason = reason,
            comment = comment,
            passphrase = passphrase
        )

        // 2. Apply it to the public ring
        val revokedRing = revocation.applyRevocation(pubRing, armoredCert)

        // 3. Re-armor + persist. Two writes:
        //    (a) SecureKeyStore — so future loadPublicKeyRing reads
        //        return the post-revocation ring.
        //    (b) Entity.armoredPublicKey — so QR sheets and share
        //        actions surface the post-revocation form too.
        //
        // SecureKeyStore stores raw bytes; PGPPublicKeyRing.encoded
        // gives us the binary serialization directly. Earlier draft
        // round-tripped through importKeyData() but ImportResult exposes
        // `publicKeyRing` not `publicKeyData` — same bytes either way,
        // just less work.
        storeEditedPublicKey(fingerprint, revokedRing.encoded) // 4.6.0 (item 19)
        val updatedArmored = armoredAsStored(fingerprint, revocation.armorPublicKeyRing(revokedRing))

        // 4. Stamp entity
        dao.update(
            entity.copy(
                armoredPublicKey = updatedArmored,
                isRevoked = true,
                revokedAt = System.currentTimeMillis(),
                revocationReason = reason,
                revocationCertificate = armoredCert
            )
        )

        return armoredCert
    }

    // ── Subkey revoke / remove (item 16, #54) ────────────────────

    /**
     * item 16 (#54): revoke a subkey (type 0x28) so correspondents stop
     * encrypting to / trusting it. [subkeyFingerprint] is the target subkey's
     * hex fingerprint (SubkeyDisplayInfo.fingerprint). The revocation is signed
     * by the PRIMARY and applied to the public ring, then re-stored. Composite
     * ML-DSA keys route through CompositePrimaryKeyGen; classical keys through
     * RevocationService. Throws KeyRepoError.LastEncryptionSubkey when the
     * target is the key's only usable encryption subkey and
     * [allowLastEncryptionSubkey] is false, so the UI can confirm first.
     */
    /** 4.6.0 (item 11): stamps lastLocalEditAt once the edit has been stored. */
    suspend fun revokeSubkey(fingerprint: String, subkeyFingerprint: String, reason: RevocationReason, comment: String?, passphrase: String?, allowLastEncryptionSubkey: Boolean = false) =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            revokeSubkeyEdit(fingerprint, subkeyFingerprint, reason, comment, passphrase, allowLastEncryptionSubkey).also { stampLocalEdit(fingerprint) }
        }

    private suspend fun revokeSubkeyEdit(
        fingerprint: String,
        subkeyFingerprint: String,
        reason: RevocationReason,
        comment: String?,
        passphrase: String?,
        allowLastEncryptionSubkey: Boolean = false
    ) {
        val entity = dao.getByFingerprint(fingerprint)
            ?: throw KeyRepoError.NotFound(fingerprint)
        if (!entity.isKeyPair) {
            throw KeyRepoError.InvalidSubkey("Cannot revoke a subkey on a public-only key")
        }
        // 4.7.0 (item 55, #71): a key pair whose subkeys are on a card keeps its
        // primary here (gpg sec + ssb>), and the primary signs this edit.
        if (entity.isCardBacked && !entity.isKeyPair) {
            throw KeyRepoError.InvalidSubkey("Subkeys can't be revoked on a card-backed key from here")
        }
        val targetHex = subkeyFingerprint.uppercase()
        if (targetHex == fingerprint.uppercase()) {
            throw KeyRepoError.InvalidSubkey("The primary key cannot be revoked as a subkey")
        }

        if (entity.algorithm.isCompositeSign) {
            // The composite key's ML-KEM subkey is its only encryption path, so
            // revoking it always leaves the key unable to encrypt.
            if (!allowLastEncryptionSubkey) throw KeyRepoError.LastEncryptionSubkey(targetHex)
            val raw = store.loadPrivateKey(fingerprint)
                ?: throw KeyRepoError.InvalidSubkey("Composite secret key could not be loaded for $fingerprint")
            val pass = passphrase?.takeIf { it.isNotEmpty() }?.toCharArray()
            val updated = CompositePrimaryKeyGen.revokeSubkey(
                raw, hexToBytes(targetHex),
                reasonCode = reason.rfcCode, reasonText = comment.orEmpty(), passphrase = pass
            )
            // 4.6.3 (item 20): the ring comes back still protected, so the old
            // passphrase is [pass], as in the add-subkey paths. A null old
            // passphrase made reprotect throw ProtectedKeyException, so revoking
            // a subkey on a protected ML-DSA key always failed.
            val restored = if (pass != null) CompositeKeyFacade.reprotect(updated, pass, pass) else updated
            val publicRing = CompositeKeyFacade.publicRingOf(restored)
            val armoredPublic = CompositeSigPacket.armor(
                "-----BEGIN PGP PUBLIC KEY BLOCK-----",
                "-----END PGP PUBLIC KEY BLOCK-----",
                publicRing
            )
            store.storePrivateKey(fingerprint, restored)
            store.storePublicKey(fingerprint, publicRing)
            dao.update(entity.copy(armoredPublicKey = armoredPublic))
            return
        }

        val secRing = loadSecretKeyRing(fingerprint)
            ?: throw KeyRepoError.InvalidSubkey("Secret key ring could not be loaded for $fingerprint")

        // 4.6.0 (item 19 follow-up): a v4 ML-KEM subkey is not in the Bouncy
        // Castle ring; revoke it on the stored octets.
        val v4Body = store.loadPublicKey(fingerprint)
            ?.let { com.pgpony.android.crypto.pqc.V4Algo35Edit.find(it, targetHex) }
        if (v4Body != null) {
            if (!allowLastEncryptionSubkey && isLastEncryptionSubkeyStored(fingerprint, targetHex) == true) {
                throw KeyRepoError.LastEncryptionSubkey(targetHex)
            }
            val priv = unlockPrimary(secRing, passphrase) { missing ->
                if (missing) RevocationError.PassphraseRequired() else RevocationError.InvalidPassphrase()
            }
            val sig = com.pgpony.android.crypto.pqc.V4Algo35Edit.revocation(secRing, priv, v4Body, reason, comment)
            applyV4Algo35Edits(fingerprint) {
                com.pgpony.android.crypto.pqc.V4Algo35Edit.edit(it, v4Body, addSignature = sig)
            }
            return
        }

        val pubRing = loadPublicKeyRing(fingerprint)
            ?: throw KeyRepoError.InvalidSubkey("Public key ring could not be loaded for $fingerprint")
        val target = secRing.publicKeys.asSequence()
            .firstOrNull { !com.pgpony.android.crypto.BcPqcCompat.isMasterKey(it) && subkeyFpHex(it) == targetHex }
            ?: throw KeyRepoError.InvalidSubkey("Subkey $targetHex not found on this key")
        val lastRevoke = isLastEncryptionSubkeyStored(fingerprint, targetHex)
            ?: isLastEncryptionSubkey(pubRing, target.keyID)
        if (!allowLastEncryptionSubkey && lastRevoke) {
            throw KeyRepoError.LastEncryptionSubkey(targetHex)
        }

        val cert = revocation.generateSubkeyRevocation(secRing, target.keyID, reason, comment, passphrase)
        val updatedPub = revocation.applySubkeyRevocation(pubRing, target.keyID, cert)
        storeEditedPublicKey(fingerprint, updatedPub.encoded) // 4.6.0 (item 19)
        dao.update(entity.copy(armoredPublicKey = armoredAsStored(fingerprint, crypto.exportArmoredPublicKey(updatedPub))))
    }

    /**
     * item 16 (#54): remove a subkey from the stored key (local delete, no
     * revocation). Correspondents who already hold the public key keep the
     * subkey; this only stops THIS install from using it. [subkeyFingerprint]
     * is the target subkey's hex fingerprint. Same last-encryption-subkey guard
     * as [revokeSubkey].
     */
    /** 4.6.0 (item 11): stamps lastLocalEditAt once the edit has been stored. */
    suspend fun removeSubkey(fingerprint: String, subkeyFingerprint: String, allowLastEncryptionSubkey: Boolean = false) =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            removeSubkeyEdit(fingerprint, subkeyFingerprint, allowLastEncryptionSubkey).also { stampLocalEdit(fingerprint) }
        }

    private suspend fun removeSubkeyEdit(
        fingerprint: String,
        subkeyFingerprint: String,
        allowLastEncryptionSubkey: Boolean = false
    ) {
        val entity = dao.getByFingerprint(fingerprint)
            ?: throw KeyRepoError.NotFound(fingerprint)
        if (!entity.isKeyPair) {
            throw KeyRepoError.InvalidSubkey("Cannot remove a subkey from a public-only key")
        }
        val targetHex = subkeyFingerprint.uppercase()
        if (targetHex == fingerprint.uppercase()) {
            throw KeyRepoError.InvalidSubkey("The primary key cannot be removed as a subkey")
        }

        if (entity.algorithm.isCompositeSign) {
            if (!allowLastEncryptionSubkey) throw KeyRepoError.LastEncryptionSubkey(targetHex)
            val raw = store.loadPrivateKey(fingerprint)
                ?: throw KeyRepoError.InvalidSubkey("Composite secret key could not be loaded for $fingerprint")
            val updated = CompositePrimaryKeyGen.removeSubkey(raw, hexToBytes(targetHex))
            val publicRing = CompositeKeyFacade.publicRingOf(updated)
            val armoredPublic = CompositeSigPacket.armor(
                "-----BEGIN PGP PUBLIC KEY BLOCK-----",
                "-----END PGP PUBLIC KEY BLOCK-----",
                publicRing
            )
            store.storePrivateKey(fingerprint, updated)
            // 4.8.1 (#119): only the subkey removed may leave the stored copy.
            store.storePublicKey(fingerprint, publicRing, dropSubkeys = setOf(targetHex))
            dao.update(
                entity.copy(
                    isKeyPair = if (entity.isCardBacked) hasPhoneSecretMaterial(fingerprint) else entity.isKeyPair,
                    armoredPublicKey = armoredAsStored(fingerprint, armoredPublic)
                )
            )
            return
        }

        // 4.6.0 (item 19 follow-up): a v4 ML-KEM subkey is not in the Bouncy
        // Castle ring; remove it from the stored octets.
        val v4Body = store.loadPublicKey(fingerprint)
            ?.let { com.pgpony.android.crypto.pqc.V4Algo35Edit.find(it, targetHex) }
        if (v4Body != null) {
            if (!allowLastEncryptionSubkey && isLastEncryptionSubkeyStored(fingerprint, targetHex) == true) {
                throw KeyRepoError.LastEncryptionSubkey(targetHex)
            }
            applyV4Algo35Edits(fingerprint, dropSubkeys = setOf(targetHex)) {
                com.pgpony.android.crypto.pqc.V4Algo35Edit.edit(it, v4Body, remove = true)
            }
            // The last ML-KEM subkey gone: the key is an ordinary v4 key again.
            val left = store.loadPublicKey(fingerprint)
            if (left != null && com.pgpony.android.crypto.pqc.V4Algo35Edit.publicBodies(left).isEmpty()) {
                runCatching { crypto.importKeyData(left).algorithm }.getOrNull()?.let { algo ->
                    dao.getByFingerprint(fingerprint)?.let { dao.update(it.copy(algorithm = algo)) }
                }
            }
            // 4.8.6: removing the last phone secret on a card-backed key makes it
            // a card-backed key again, including this algo-35 branch.
            if (entity.isCardBacked) {
                val still = hasPhoneSecretMaterial(fingerprint)
                dao.getByFingerprint(fingerprint)?.let { current ->
                    if (current.isKeyPair != still) dao.update(current.copy(isKeyPair = still))
                }
            }
            return
        }

        val secRing = loadSecretKeyRing(fingerprint)
            ?: throw KeyRepoError.InvalidSubkey("Secret key ring could not be loaded for $fingerprint")
        val target = secRing.publicKeys.asSequence()
            .firstOrNull { !com.pgpony.android.crypto.BcPqcCompat.isMasterKey(it) && subkeyFpHex(it) == targetHex }
            ?: throw KeyRepoError.InvalidSubkey("Subkey $targetHex not found on this key")
        // 4.8.6: a subkey whose secret lives on a card (a divert-to-card stub)
        // cannot be removed here; the card still holds it. A subkey made on
        // the phone under a card-primary key can.
        val targetSecret = secRing.getSecretKey(target.keyID)
        if (targetSecret != null && com.pgpony.android.crypto.OfflineStub.isCardStub(targetSecret)) {
            throw KeyRepoError.InvalidSubkey("Subkeys can't be removed from a card-backed key from here")
        }
        val lastRemove = isLastEncryptionSubkeyStored(fingerprint, targetHex)
            ?: isLastEncryptionSubkey(secRing.let { PGPPublicKeyRing(it.publicKeys.asSequence().toList()) }, target.keyID)
        if (!allowLastEncryptionSubkey && lastRemove) {
            throw KeyRepoError.LastEncryptionSubkey(targetHex)
        }

        val updatedSec = ClassicalSubkeyGen.removeSubkey(secRing, target.keyID)
        val updatedPub = PGPPublicKeyRing(updatedSec.publicKeys.asSequence().toList())
        storeEditedPrivateKey(fingerprint, updatedSec.encoded) // 4.6.0 (item 19)
        storeEditedPublicKey(fingerprint, updatedPub.encoded, dropSubkeys = setOf(targetHex))
        // 4.8.6: removing the last phone-held secret from a card-backed key
        // leaves only card stubs, so it is a card-backed key again (isKeyPair
        // false), as when every secret moved to the card. Read the stored
        // packets: the BC ring can lack an algo-35 secret re-carried on store.
        val stillHasPhoneSecret = hasPhoneSecretMaterial(fingerprint)
        dao.update(
            entity.copy(
                isKeyPair = if (entity.isCardBacked) stillHasPhoneSecret else entity.isKeyPair,
                armoredPublicKey = armoredAsStored(fingerprint, crypto.exportArmoredPublicKey(updatedPub))
            )
        )
    }

    /**
     * 4.8.6: true when the stored private-key packets still hold real secret
     * material (not only GNU stubs). Packet-based, so composite and algo-35
     * keys Bouncy Castle cannot parse are covered too.
     */
    private fun hasPhoneSecretMaterial(fingerprint: String): Boolean {
        val raw = store.loadPrivateKey(fingerprint) ?: return false
        return com.pgpony.android.crypto.SubkeyAdmission.materialBodies(raw).isNotEmpty()
    }

    /** Uppercase hex fingerprint of a BC public (sub)key, matching SubkeyDisplayInfo.fingerprint. */
    private fun subkeyFpHex(pubKey: org.bouncycastle.openpgp.PGPPublicKey): String =
        pubKey.fingerprint.joinToString("") { String.format("%02X", it) }

    /** True if [targetKeyId] is the only non-revoked encryption subkey on [ring]. */
    private fun isLastEncryptionSubkey(ring: PGPPublicKeyRing, targetKeyId: Long): Boolean {
        val encSubkeys = ring.publicKeys.asSequence()
            .filter { !com.pgpony.android.crypto.BcPqcCompat.isMasterKey(it) && com.pgpony.android.crypto.BcPqcCompat.isEncryptionKey(it) && !it.hasRevocation() }
            .map { it.keyID }
            .toList()
        return encSubkeys.isNotEmpty() && encSubkeys.all { it == targetKeyId }
    }

    private fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim()
        require(clean.length % 2 == 0) { "odd-length fingerprint hex" }
        return ByteArray(clean.length / 2) {
            ((Character.digit(clean[it * 2], 16) shl 4) + Character.digit(clean[it * 2 + 1], 16)).toByte()
        }
    }

    // ── Key expiration editing ──────────────────────────────────────────

    /**
     * Change a software key pair's expiration. [expiresAtEpochSeconds] null
     * = never. Re-signs the self-cert + subkey bindings with the primary
     * secret key (passphrase if protected), then persists the updated
     * secret + public rings and stamps entity.expiresAt. Throws
     * ExpirationError on crypto failure (passphrase, etc.).
     */
    /** 4.6.0 (item 11): stamps lastLocalEditAt once the edit has been stored.
     *  4.8.0 (#86): [hashAlgorithm] signs every new signature the edit makes. */
    suspend fun setKeyExpirationSoftware(
        fingerprint: String,
        expiresAtEpochSeconds: Long?,
        passphrase: String?,
        target: KeyExpirationService.Target = KeyExpirationService.Target.Primary(),
        hashAlgorithm: Int = org.bouncycastle.bcpg.HashAlgorithmTags.SHA256
    ) =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            setKeyExpirationSoftwareEdit(fingerprint, expiresAtEpochSeconds, passphrase, target, hashAlgorithm)
                .also { stampLocalEdit(fingerprint) }
        }

    /** 4.8.0 (#86): see KeyExpirationService.selfSigHashFixedByKey. */
    suspend fun selfSigHashFixed(fingerprint: String): Boolean =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            runCatching { loadPublicKeyRing(fingerprint)?.let { KeyExpirationService.selfSigHashFixedByKey(it) } }
                .getOrNull() ?: false
        }

    /**
     * 4.8.0 (#86): the hash a self-signature edit of [fingerprint] starts on
     * (KeyExpirationService.defaultSelfSigHash), or SHA-256 when the stored
     * certificate cannot be read.
     */
    suspend fun defaultSelfSigHash(fingerprint: String): Int =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            runCatching { loadPublicKeyRing(fingerprint)?.let { KeyExpirationService.defaultSelfSigHash(it) } }
                .getOrNull() ?: org.bouncycastle.bcpg.HashAlgorithmTags.SHA256
        }

    private suspend fun setKeyExpirationSoftwareEdit(
        fingerprint: String,
        expiresAtEpochSeconds: Long?,
        passphrase: String?,
        target: KeyExpirationService.Target,
        hashAlgorithm: Int
    ) {
        val entity = dao.getByFingerprint(fingerprint)
            ?: throw KeyRepoError.NotFound(fingerprint)
        if (!entity.isKeyPair) {
            throw KeyExpirationService.ExpirationError.UnsupportedKey(
                "Cannot edit expiration on a public-only key — the private key is required to re-sign."
            )
        }
        // 4.7.0 (item 55, #71): a key pair whose subkeys are on a card keeps its
        // primary here (gpg sec + ssb>), and the primary signs this edit.
        if (entity.isCardBacked && !entity.isKeyPair) {
            throw KeyExpirationService.ExpirationError.UnsupportedKey(
                "This key lives on a hardware key — use the card flow to edit its expiration."
            )
        }
        // 4.8.1: an ML-DSA key's expiry, which Bouncy Castle cannot edit.
        if (entity.algorithm.isCompositeSign) {
            setCompositeExpiration(entity, expiresAtEpochSeconds, passphrase, target)
            return
        }
        val secRing = loadSecretKeyRing(fingerprint)
            ?: throw KeyExpirationService.ExpirationError.UnsupportedKey(
                "Secret key ring could not be loaded for $fingerprint"
            )
        val pubRing = loadPublicKeyRing(fingerprint)
            ?: throw KeyExpirationService.ExpirationError.UnsupportedKey(
                "Public key ring could not be loaded for $fingerprint"
            )

        val updated = keyExpiration.setExpirationSoftware(
            secretRing = secRing,
            publicRing = pubRing,
            expiresAtEpochSeconds = expiresAtEpochSeconds,
            passphrase = passphrase,
            target = target,
            hashAlgorithm = hashAlgorithm
        )
        // 4.6.0 (item 19 follow-up): the ML-KEM bindings Bouncy Castle cannot
        // see are made first, so a failure leaves the stored key untouched.
        // 4.7.0 (item 53, #86): only with Primary(currentSubkeys), and only for
        // the ones valid now, like the other subkeys.
        val v4Bindings = if ((target as? KeyExpirationService.Target.Primary)?.currentSubkeys == true)
            v4Algo35Bindings(fingerprint, secRing, passphrase, expiresAtEpochSeconds, hashAlgorithm) else emptyList()
        persistExpiration(entity, updated.publicRing, updated.secretRing, expiresAtEpochSeconds, target)
        if (v4Bindings.isNotEmpty()) {
            applyV4Algo35Edits(fingerprint) { raw ->
                v4Bindings.fold(raw) { acc, (body, sig) ->
                    com.pgpony.android.crypto.pqc.V4Algo35Edit.edit(acc, body, replaceBinding = sig)
                }
            }
        }
    }

    /**
     * 4.8.1: [setKeyExpirationSoftwareEdit] for a composite ML-DSA key pair.
     * Primary sets the primary's expiry (with currentSubkeys, also each subkey
     * that is valid now); Subkey one subkey's, found by its key ID (the first
     * eight octets of its v6 fingerprint); Refresh re-signs everything, each
     * keeping its expiry.
     */
    private suspend fun setCompositeExpiration(
        entity: PGPKeyEntity,
        expiresAtEpochSeconds: Long?,
        passphrase: String?,
        target: KeyExpirationService.Target
    ) {
        val nowMs = System.currentTimeMillis()
        val stored = compositeSelfSigEdit(
            entity, passphrase,
            required = { KeyExpirationService.ExpirationError.PassphraseRequired() },
            invalid = { KeyExpirationService.ExpirationError.InvalidPassphrase() }
        ) { raw, pass ->
            val subkeys = CompositeKeyFacade.listSubkeys(raw)
            when (target) {
                is KeyExpirationService.Target.Primary -> {
                    val current = if (!target.currentSubkeys) emptySet() else subkeys.filter { d ->
                        !d.isRevoked && (d.expirationSeconds == null || d.createdAtMillis + d.expirationSeconds * 1000L > nowMs)
                    }.map { it.fingerprintHex }.toSet()
                    CompositePrimaryKeyGen.setExpiry(raw, CompositePrimaryKeyGen.ExpiryTarget.Primary(current), expiresAtEpochSeconds, pass)
                }
                is KeyExpirationService.Target.Subkey -> {
                    val want = String.format("%016x", target.keyId)
                    val sub = subkeys.firstOrNull { it.fingerprintHex.lowercase().startsWith(want) }
                        ?: throw KeyExpirationService.ExpirationError.UnsupportedKey("Subkey not found in this key")
                    CompositePrimaryKeyGen.setExpiry(raw, CompositePrimaryKeyGen.ExpiryTarget.Subkey(sub.fingerprintHex), expiresAtEpochSeconds, pass)
                }
                KeyExpirationService.Target.Refresh -> CompositePrimaryKeyGen.refreshSelfSignatures(raw, pass)
            }
        }
        if (target is KeyExpirationService.Target.Primary) {
            dao.getByFingerprint(entity.fingerprint)?.let { dao.update(it.copy(expiresAt = compositeExpiresAt(stored))) }
        }
    }

    /**
     * 4.7.0 (item 51, #86): re-sign a software key pair's self-signatures,
     * each keeping its expiry, and bring back subkeys left out only for a
     * weak-hash binding whose secret is stored (KeyExpirationService
     * .refreshSelfSignatures). Returns how many subkeys came back.
     * 4.8.0 (#86): with [hashAlgorithm], SHA-256 or SHA-512.
     */
    suspend fun refreshSelfSignatures(
        fingerprint: String,
        passphrase: String?,
        hashAlgorithm: Int = org.bouncycastle.bcpg.HashAlgorithmTags.SHA256
    ): Int =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            val entity = dao.getByFingerprint(fingerprint) ?: throw KeyRepoError.NotFound(fingerprint)
            if (!entity.isKeyPair) {
                throw KeyExpirationService.ExpirationError.UnsupportedKey(
                    "Self-signatures can be refreshed only on a key pair whose primary key is on this phone"
                )
            }
            // 4.8.1: an ML-DSA key, re-signed on its packets.
            if (entity.algorithm.isCompositeSign) {
                setCompositeExpiration(entity, null, passphrase, KeyExpirationService.Target.Refresh)
                stampLocalEdit(fingerprint)
                return@withContext 0
            }
            val secRing = loadSecretKeyRing(fingerprint)
                ?: throw KeyExpirationService.ExpirationError.UnsupportedKey("Secret key ring could not be loaded for $fingerprint")
            val pubRing = loadPublicKeyRing(fingerprint)
                ?: throw KeyExpirationService.ExpirationError.UnsupportedKey("Public key ring could not be loaded for $fingerprint")
            val out = keyExpiration.refreshSelfSignatures(secRing, pubRing, passphrase, hashAlgorithm)
            persistExpiration(entity, out.rings.publicRing, out.rings.secretRing, null, KeyExpirationService.Target.Refresh)
            stampLocalEdit(fingerprint)
            out.restoredSubkeys.size
        }

    /** 4.6.0 (item 19 follow-up): the primary's private key for a hand-built
     *  v4 ML-KEM signature, or the same passphrase errors the caller's flow uses.
     *  The unlock goes through SecretKeyUnlock, so an Argon2 S2K outside the
     *  policy is refused (PGPCryptoError.ResourceLimitExceeded) before any
     *  key derivation runs. */
    private fun unlockPrimary(
        secRing: PGPSecretKeyRing,
        passphrase: String?,
        onFailure: (Boolean) -> Exception
    ): org.bouncycastle.openpgp.PGPPrivateKey = try {
        com.pgpony.android.crypto.OfflineStub.requireSecret(secRing.secretKey) // 4.7.0 (item 22)
        SecretKeyUnlock.extract(secRing.secretKey, (passphrase ?: "").toCharArray())
            ?: throw onFailure(passphrase.isNullOrEmpty())
    } catch (e: org.bouncycastle.openpgp.PGPException) {
        throw onFailure(passphrase.isNullOrEmpty())
    }

    /** New 0x18 bindings, carrying [expiresAtEpochSeconds], for every v4 ML-KEM
     *  subkey stored for [fingerprint], paired with that subkey's public body.
     *  4.8.0 (#86): signed with [hashAlgorithm], like the other bindings. */
    private fun v4Algo35Bindings(
        fingerprint: String,
        secRing: PGPSecretKeyRing,
        passphrase: String?,
        expiresAtEpochSeconds: Long?,
        hashAlgorithm: Int
    ): List<Pair<ByteArray, ByteArray>> {
        val raw = store.loadPublicKey(fingerprint) ?: return emptyList()
        // 4.7.0 (item 53): never an expired or revoked one.
        val now = System.currentTimeMillis()
        val current = com.pgpony.android.crypto.CertificateBindings.analyze(raw)?.subkeys
            ?.filter { it.bound && !it.revoked && (it.expiresAtMs == null || now < it.expiresAtMs) }
            ?.map { it.fingerprintHex.lowercase() }?.toSet() ?: emptySet()
        val bodies = com.pgpony.android.crypto.pqc.V4Algo35Edit.publicBodies(raw).filter {
            com.pgpony.android.crypto.util.V4Fingerprint.computeHex(it).lowercase() in current
        }
        if (bodies.isEmpty()) return emptyList()
        val priv = unlockPrimary(secRing, passphrase) { missing ->
            if (missing) KeyExpirationService.ExpirationError.PassphraseRequired()
            else KeyExpirationService.ExpirationError.InvalidPassphrase()
        }
        return bodies.map { body ->
            val sig = try {
                com.pgpony.android.crypto.pqc.V4Algo35Edit.binding(secRing, priv, body, expiresAtEpochSeconds, hashAlgorithm)
            } catch (e: IllegalArgumentException) {
                throw KeyExpirationService.ExpirationError.UnsupportedKey(e.message ?: "Invalid expiration date")
            }
            body to sig
        }
    }

    /** Apply [transform] to the stored public and secret octets of [fingerprint]
     *  and refresh the entity's armored public key. */
    private suspend fun applyV4Algo35Edits(
        fingerprint: String,
        dropSubkeys: Set<String> = emptySet(),
        transform: (ByteArray) -> ByteArray
    ) {
        store.loadPublicKey(fingerprint)?.let { store.storePublicKey(fingerprint, transform(it), dropSubkeys) }
        store.loadPrivateKey(fingerprint)?.let { store.storePrivateKey(fingerprint, transform(it)) }
        dao.getByFingerprint(fingerprint)?.let { e ->
            dao.update(e.copy(armoredPublicKey = armoredAsStored(fingerprint, e.armoredPublicKey)))
        }
    }

    /** 4.6.0 (item 19 follow-up): would taking [targetHex] out leave the key
     *  with no usable encryption subkey? Read from the stored certificate, so
     *  v4 ML-KEM subkeys count. Null (use the Bouncy Castle check) for keys
     *  without a v4 ML-KEM subkey, or when the certificate cannot be evaluated. */
    private val ENCRYPTION_ALGORITHMS = setOf(1, 2, 8, 16, 18, 25, 26, 35, 36)

    private fun isLastEncryptionSubkeyStored(fingerprint: String, targetHex: String): Boolean? {
        val raw = store.loadPublicKey(fingerprint) ?: return null
        if (com.pgpony.android.crypto.pqc.V4Algo35Edit.publicBodies(raw).isEmpty()) return null
        val report = com.pgpony.android.crypto.CertificateBindings.analyze(raw) ?: return null
        if (!report.supported) return null
        val now = System.currentTimeMillis()
        val usable = report.subkeys.filter { s ->
            s.bound && !s.revoked && (s.expiresAtMs == null || now < s.expiresAtMs) &&
                (s.keyFlags?.let { (it and 0x0C) != 0 } ?: (s.algorithm in ENCRYPTION_ALGORITHMS))
        }.map { it.fingerprintHex.uppercase() }
        return usable.isNotEmpty() && usable.all { it == targetHex }
    }

    /**
     * Persist the result of a card-backed expiration edit. The NFC op (run
     * by the UI) calls KeyExpirationService.setExpirationCard and hands the
     * updated public ring here. No secret ring exists for card keys.
     */
    /** 4.6.0 (item 11): stamps lastLocalEditAt once the edit has been stored. */
    suspend fun persistCardExpiration(
        fingerprint: String,
        updatedPublicRing: org.bouncycastle.openpgp.PGPPublicKeyRing,
        expiresAtEpochSeconds: Long?,
        target: KeyExpirationService.Target = KeyExpirationService.Target.Primary()
    ) =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            persistCardExpirationEdit(fingerprint, updatedPublicRing, expiresAtEpochSeconds, target).also { stampLocalEdit(fingerprint) }
        }

    private suspend fun persistCardExpirationEdit(
        fingerprint: String,
        updatedPublicRing: org.bouncycastle.openpgp.PGPPublicKeyRing,
        expiresAtEpochSeconds: Long?,
        target: KeyExpirationService.Target
    ) {
        val entity = dao.getByFingerprint(fingerprint)
            ?: throw KeyRepoError.NotFound(fingerprint)
        // 4.8.0 (#71): a key whose primary was moved to the card keeps a ring of
        // divert-to-card stubs; it takes the new signatures too, so a later
        // private export or edit does not bring the old ones back.
        val stubs = if (entity.algorithm.isCompositeSign) null
            else loadSecretKeyRing(fingerprint)?.let { com.pgpony.android.crypto.SignedEdit.of(updatedPublicRing, it).secretRing }
        persistExpiration(entity, updatedPublicRing, stubs, expiresAtEpochSeconds, target)
    }

    /**
     * 4.8.1: run a self-signature edit on a composite ML-DSA key pair, which
     * Bouncy Castle cannot load, through CompositePrimaryKeyGen, then store the
     * ring and its public copy and refresh the row's cached armor. The edit
     * keeps the key packets as they are, so a protected key stays protected.
     * [required] and [invalid] make the caller's own passphrase errors; any
     * other failure of [edit] reaches the caller as it is. Returns the stored
     * secret ring.
     */
    private suspend fun compositeSelfSigEdit(
        entity: PGPKeyEntity,
        passphrase: String?,
        required: () -> Exception,
        invalid: () -> Exception,
        edit: (ByteArray, CharArray?) -> ByteArray
    ): ByteArray {
        val fp = entity.fingerprint
        val raw = store.loadPrivateKey(fp)
            ?: throw IllegalStateException("Composite secret key could not be loaded for $fp")
        val isProtected = CompositeKeyFacade.isProtected(raw)
        val pass = passphrase?.takeIf { it.isNotEmpty() }?.toCharArray()
        if (isProtected && pass == null) throw required()
        // The passphrase is checked only after a failure, so a good one costs
        // a single unlock.
        fun passphraseOpens(): Boolean =
            runCatching { CompositeKeyFacade.parse(raw, pass).compositeSecret != null }.getOrDefault(false)
        val updated = try {
            edit(raw, if (isProtected) pass else null)
        } catch (e: Exception) {
            if (isProtected && !passphraseOpens()) throw invalid()
            throw e
        }
        // Every new signature must verify: sanitize may drop no more of the
        // edited key than it drops of the key as it was. A wrong passphrase
        // that unlocks to the wrong secret (no integrity check in the old
        // CFB protection) signs with it, and those signatures fail here.
        val before = CompositeKeyFacade.publicRingOf(raw)
        val fresh = CompositeKeyFacade.publicRingOf(updated)
        val dropped = { r: ByteArray -> r.size - com.pgpony.android.crypto.CertificateBindings.sanitized(r).size }
        if (dropped(fresh) > dropped(before)) {
            if (isProtected) throw invalid()
            throw IllegalStateException("The key's new signatures did not verify")
        }
        // The stored public copy can hold what the secret ring lacks (a subkey
        // or User ID merged in from the owner's own export, third-party
        // certifications, revocations), so the edited copy is merged into it
        // instead of written over it.
        val stored = store.loadPublicKey(fp)
        val publicRing = if (stored == null || stored.isEmpty()) fresh else {
            val merged = com.pgpony.android.crypto.CertificateMerge.merge(stored = fresh, fetched = stored, isKeyPair = true)
            CompositePrimaryKeyGen.withMissingComponents(merged, stored)
        }
        store.storePrivateKey(fp, updated)
        store.storePublicKey(fp, publicRing)
        dao.update(
            (dao.getByFingerprint(fp) ?: entity).copy(
                armoredPublicKey = CompositeSigPacket.armor(
                    "-----BEGIN PGP PUBLIC KEY BLOCK-----",
                    "-----END PGP PUBLIC KEY BLOCK-----",
                    store.loadPublicKey(fp) ?: publicRing
                )
            )
        )
        return updated
    }

    /** 4.8.1: the composite key's own expiry, epoch ms, from its newest direct-key signature. */
    private fun compositeExpiresAt(ring: ByteArray): Long? = runCatching {
        val info = CompositeKeyFacade.parse(ring)
        info.expirationSeconds?.let { info.creationTimeMillis + it * 1000L }
    }.getOrNull()

    private suspend fun persistExpiration(
        entity: PGPKeyEntity,
        publicRing: org.bouncycastle.openpgp.PGPPublicKeyRing,
        secretRing: org.bouncycastle.openpgp.PGPSecretKeyRing?,
        expiresAtEpochSeconds: Long?,
        target: KeyExpirationService.Target
    ) {
        storeEditedPublicKey(entity.fingerprint, publicRing.encoded) // 4.6.0 (item 19)
        secretRing?.let { storeEditedPrivateKey(entity.fingerprint, it.encoded) }
        // The key's own expiry changes only when the primary was the target.
        val expiresAt = if (target is KeyExpirationService.Target.Primary)
            expiresAtEpochSeconds?.let { it * 1000L } else entity.expiresAt
        dao.update(
            entity.copy(
                armoredPublicKey = armoredAsStored(entity.fingerprint, crypto.exportArmoredPublicKey(publicRing)),
                expiresAt = expiresAt
            )
        )
    }

    /**
     * Return the stored revocation certificate (either pre-cached at
     * key generation or applied via applyRevocation), or null if none
     * exists. Surfaced in Danger Zone as "Export Revocation Certificate"
     * once the key is revoked.
     */
    suspend fun exportRevocationCertificate(fingerprint: String): String? {
        return dao.getByFingerprint(fingerprint)?.revocationCertificate
    }

    // ── Add Subkey (RC3 §17.2 H) ─────────────────────────────────────────

    /**
     * 4.6.0 (item 16): the keygen "SSH authentication subkey" option. The same
     * edit as Add Subkey with an Authenticate subkey, without marking the
     * brand-new key as having unpublished local changes. An RSA key gets an
     * RSA subkey of the same size (so the key stays all-RSA for servers and
     * policies that expect it); every other key gets Ed25519.
     */
    suspend fun addSshAuthSubkeyAtGeneration(
        fingerprint: String,
        algorithm: com.pgpony.android.crypto.KeyAlgorithm,
        expirationSeconds: Long?,
        passphrase: String?
    ) = addSubkeyEdit(fingerprint, ClassicalSubkeyGen.sshAuthTypeFor(algorithm), expirationSeconds, passphrase)

    /**
     * 4.8.0 RC11 (#109): the keygen "Authentication subkey" option, with the
     * subkey type chosen by the caller (ClassicalSubkeyGen.authTypeFor): the
     * primary's own algorithm and curve, or Ed25519 for SSH on a curve SSH
     * has no type for.
     */
    suspend fun addAuthSubkeyAtGeneration(
        fingerprint: String,
        type: ClassicalSubkeyGen.ClassicalSubkeyType,
        expirationSeconds: Long?,
        passphrase: String?
    ) = addSubkeyEdit(fingerprint, type, expirationSeconds, passphrase)

    // ── 4.9.0 (item 8): an existing key as a subkey ─────────────────────

    /** A key of one of your key pairs that can become a subkey of another. */
    data class ExistingSubkeyChoice(
        val source: PGPKeyEntity,
        val fingerprint: String,
        val algorithmLabel: String,
        val isPrimary: Boolean,
        val uses: List<ClassicalSubkeyGen.Capability>
    )

    /** Your keys that can become a subkey of [targetFingerprint], by key pair. */
    suspend fun existingSubkeyChoices(targetFingerprint: String): List<ExistingSubkeyChoice> =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            val target = dao.getByFingerprint(targetFingerprint)?.takeIf { it.isKeyPair } ?: return@withContext emptyList()
            val certificate = loadCertificateRing(targetFingerprint) ?: return@withContext emptyList()
            val existing = com.pgpony.android.crypto.ExistingSubkey
            val into = com.pgpony.android.crypto.ExistingSubkey.Target(
                certificate.publicKey.version,
                target.algorithm.isCompositeSign,
                certificate.publicKeys.asSequence()
                    .map { org.bouncycastle.util.encoders.Hex.toHexString(it.fingerprint).uppercase() }.toSet()
            )
            getAllKeys().filter {
                it.isKeyPair && !it.isRevoked && !it.isExpired && it.trustLevel != TrustLevel.DONT_USE &&
                    !it.fingerprint.equals(targetFingerprint, ignoreCase = true)
            }.flatMap { e ->
                val secret = store.loadPrivateKey(e.fingerprint) ?: return@flatMap emptyList()
                val public = store.loadPublicKey(e.fingerprint) ?: return@flatMap emptyList()
                runCatching {
                    existing.candidates(secret, sourceRing(e, secret), public, into).map { c ->
                        ExistingSubkeyChoice(
                            e, c.fingerprintHex,
                            com.pgpony.android.crypto.KeyAlgorithmLabel.of(c.key.publicKey)
                                ?: crypto.detectAlgorithm(c.key.publicKey).displayName,
                            c.isPrimary, c.uses
                        )
                    }
                }.getOrDefault(emptyList())
            }
        }

    /** The classical ring of [source]'s [secret]; null for an ML-DSA key pair. */
    private fun sourceRing(source: PGPKeyEntity, secret: ByteArray): PGPSecretKeyRing? =
        if (CompositeKeyFacade.isCompositePrimary(secret)) null else loadSecretKeyRing(source.fingerprint)

    /**
     * Bind [subkeyFingerprint], a key of your key pair [sourceFingerprint], as a
     * subkey of [targetFingerprint] for [use]. The source key is not changed.
     */
    suspend fun addExistingSubkey(
        targetFingerprint: String,
        sourceFingerprint: String,
        subkeyFingerprint: String,
        use: ClassicalSubkeyGen.Capability,
        expiresAtEpochSeconds: Long?,
        passphrase: String?,
        sourcePassphrase: String?
    ): Unit = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
        val existing = com.pgpony.android.crypto.ExistingSubkey
        val entity = dao.getByFingerprint(targetFingerprint) ?: throw KeyRepoError.NotFound(targetFingerprint)
        val source = dao.getByFingerprint(sourceFingerprint) ?: throw KeyRepoError.NotFound(sourceFingerprint)
        val key = store.loadPrivateKey(sourceFingerprint)?.let { existing.find(it, sourceRing(source, it), subkeyFingerprint) }
            ?: throw ClassicalSubkeyGen.SubkeyAddError(existing.NOT_USABLE_MESSAGE)
        val composite = compositeSecretRing(targetFingerprint)
        if (composite != null) {
            val pass = passphrase?.takeIf { it.isNotEmpty() }?.toCharArray()
            val updated = existing.addToComposite(composite, key, use, passphrase, sourcePassphrase, expiresAtEpochSeconds)
            val restored = if (pass != null) CompositeKeyFacade.reprotect(updated, pass, pass) else updated
            store.storePrivateKey(targetFingerprint, restored)
            store.storePublicKey(targetFingerprint, CompositeKeyFacade.publicRingOf(restored))
            dao.update(entity.copy(armoredPublicKey = armoredAsStored(targetFingerprint, entity.armoredPublicKey)))
        } else {
            val ring = loadSecretKeyRing(targetFingerprint)
                ?: throw ClassicalSubkeyGen.SubkeyAddError("Secret key ring could not be loaded for $targetFingerprint")
            val updated = existing.add(ring, key, use, passphrase, sourcePassphrase, expiresAtEpochSeconds)
            val public = PGPPublicKeyRing(updated.publicKeys.asSequence().toList())
            storeEditedPublicKey(targetFingerprint, public.encoded)
            storeEditedPrivateKey(targetFingerprint, updated.encoded)
            dao.update(entity.copy(armoredPublicKey = armoredAsStored(targetFingerprint, crypto.exportArmoredPublicKey(public))))
        }
        stampLocalEdit(targetFingerprint)
    }

    /**
     * Add a classical subkey (RSA / Ed25519 / X25519) to an existing
     * software key pair. Mirrors setKeyExpirationSoftware's shape: load
     * both rings, hand them to the crypto layer (ClassicalSubkeyGen),
     * then persist the result through the same store-both-derive-public-
     * armor-update-entity sequence persistExpiration uses.
     *
     * Composite (post-quantum) subkey types are added through
     * CompositeKeyGen.addCompositeSubkey directly rather than this
     * method; the Add Subkey UI offers both families from one sheet but
     * routes to whichever generator matches the chosen type.
     *
     * Throws KeyRepoError.NotFound if the key doesn't exist,
     * ClassicalSubkeyGen.SubkeyAddError if the key can't take a
     * software subkey (public-only, card-backed) or the crypto layer
     * fails (wrong passphrase, binding failure).
     */
    /** 4.6.0 (item 11): stamps lastLocalEditAt once the edit has been stored. */
    suspend fun addSubkey(fingerprint: String, type: ClassicalSubkeyGen.ClassicalSubkeyType, expirationSeconds: Long?, passphrase: String?) =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            addSubkeyEdit(fingerprint, type, expirationSeconds, passphrase).also { stampLocalEdit(fingerprint) }
        }

    private suspend fun addSubkeyEdit(
        fingerprint: String,
        type: ClassicalSubkeyGen.ClassicalSubkeyType,
        expirationSeconds: Long?,
        passphrase: String?
    ) {
        val entity = dao.getByFingerprint(fingerprint)
            ?: throw KeyRepoError.NotFound(fingerprint)
        if (!entity.isKeyPair) {
            throw ClassicalSubkeyGen.SubkeyAddError(
                "Cannot add a subkey to a public-only key — the private key is required to sign the binding"
            )
        }
        // 4.7.0 (item 55, #71): a key pair whose subkeys are on a card keeps its
        // primary here (gpg sec + ssb>), and the primary signs this edit.
        if (entity.isCardBacked && !entity.isKeyPair) {
            throw ClassicalSubkeyGen.SubkeyAddError(
                "This key lives on a hardware key — subkeys can't be added to a card-backed key from here"
            )
        }
        if (entity.algorithm.isCompositeSign) {
            // #55: composite ML-DSA primaries are not BouncyCastle rings, so add
            // the subkey through the raw composite path and re-store the bytes.
            val raw = store.loadPrivateKey(fingerprint)
                ?: throw ClassicalSubkeyGen.SubkeyAddError("Composite secret key could not be loaded for $fingerprint")
            val pass = passphrase?.takeIf { it.isNotEmpty() }?.toCharArray()
            val updated = com.pgpony.android.crypto.pqc.CompositePrimaryKeyGen.addClassicalSubkey(
                raw, type, expirationSeconds, pass
            )
            val restored = if (pass != null) CompositeKeyFacade.reprotect(updated, pass, pass) else updated
            val publicRing = CompositeKeyFacade.publicRingOf(restored)
            val armoredPublic = com.pgpony.android.crypto.pqc.CompositeSigPacket.armor(
                "-----BEGIN PGP PUBLIC KEY BLOCK-----",
                "-----END PGP PUBLIC KEY BLOCK-----",
                publicRing
            )
            store.storePrivateKey(fingerprint, restored)
            store.storePublicKey(fingerprint, publicRing)
            dao.update(entity.copy(armoredPublicKey = armoredPublic))
            return
        }
        val secRing = loadSecretKeyRing(fingerprint)
            ?: throw ClassicalSubkeyGen.SubkeyAddError(
                "Secret key ring could not be loaded for $fingerprint"
            )

        // RC2 (planning §1.1): a v6 primary needs a v6 binding signature, which
        // ClassicalSubkeyGen (v4) cannot emit. Route v6 keys through V6SubkeyGen
        // (BC's high-level OpenPGPKeyEditor); v4 keys stay on the classic path.
        val updatedSecretRing = if (entity.isV6Key) {
            val v6Type = when (type) {
                ClassicalSubkeyGen.ClassicalSubkeyType.ED25519_SIGN ->
                    V6SubkeyGen.V6SubkeyType.ED25519_SIGN
                ClassicalSubkeyGen.ClassicalSubkeyType.X25519_ENCRYPT ->
                    V6SubkeyGen.V6SubkeyType.X25519_ENCRYPT
                ClassicalSubkeyGen.ClassicalSubkeyType.ED25519_AUTH ->
                    V6SubkeyGen.V6SubkeyType.ED25519_AUTH
                else -> throw ClassicalSubkeyGen.SubkeyAddError(
                    "Only Ed25519 and X25519 subkeys are supported on a v6 key."
                )
            }
            V6SubkeyGen.addSubkey(secRing, v6Type, passphrase, expirationSeconds)
        } else {
            ClassicalSubkeyGen.addSubkey(
                secretRing = secRing,
                type = type,
                passphrase = passphrase,
                expirationSeconds = expirationSeconds
            )
        }
        val updatedPublicRing = PGPPublicKeyRing(updatedSecretRing.publicKeys.asSequence().toList())

        storeEditedPublicKey(fingerprint, updatedPublicRing.encoded) // 4.6.0 (item 19)
        storeEditedPrivateKey(fingerprint, updatedSecretRing.encoded)
        dao.update(
            entity.copy(
                armoredPublicKey = armoredAsStored(fingerprint, crypto.exportArmoredPublicKey(updatedPublicRing))
            )
        )
    }

    /**
     * item 7 (#55): graft a post-quantum composite ML-KEM encryption subkey onto
     * an existing classical key pair. A v6 key uses CompositeKeyGen.addCompositeSubkey
     * (the same path generation uses for MLKEM768_X25519_V6); the v6 composite
     * subkey has a material-length field, so the ring stays BC-parseable and
     * persists through the ordinary flow. A v4 key uses the RFC 9980 v4 shape
     * (addV4Algo35SubkeyRings): the algo-35 subkey is unparseable by BC, so the
     * key converts to raw-octet storage and its label becomes MLKEM768_X25519_V4.
     * Composite ML-DSA primaries take their own path (slice 3).
     *
     * [suite] selects the level: CompositeSuite.IETF_768 (algo 35) or IETF_1024
     * (algo 36). ML-KEM-1024 has no v4 encoding, so a v4 key rejects IETF_1024.
     */
    /** 4.6.0 (item 11): stamps lastLocalEditAt once the edit has been stored. */
    suspend fun addCompositeEncryptionSubkey(fingerprint: String, suite: com.pgpony.android.crypto.pqc.CompositeSuite, expirationSeconds: Long?, passphrase: String?) =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            addCompositeEncryptionSubkeyEdit(fingerprint, suite, expirationSeconds, passphrase).also { stampLocalEdit(fingerprint) }
        }

    private suspend fun addCompositeEncryptionSubkeyEdit(
        fingerprint: String,
        suite: com.pgpony.android.crypto.pqc.CompositeSuite,
        expirationSeconds: Long?,
        passphrase: String?
    ) {
        val entity = dao.getByFingerprint(fingerprint)
            ?: throw KeyRepoError.NotFound(fingerprint)
        if (!entity.isKeyPair) {
            throw ClassicalSubkeyGen.SubkeyAddError(
                "Cannot add a subkey to a public-only key — the private key is required to sign the binding"
            )
        }
        // 4.7.0 (item 55, #71): a key pair whose subkeys are on a card keeps its
        // primary here (gpg sec + ssb>), and the primary signs this edit.
        if (entity.isCardBacked && !entity.isKeyPair) {
            throw ClassicalSubkeyGen.SubkeyAddError(
                "This key lives on a hardware key — subkeys can't be added to a card-backed key from here"
            )
        }
        if (entity.algorithm.isCompositeSign) {
            // #55: composite ML-DSA primaries are not BouncyCastle rings, so add
            // the subkey through the raw composite path and re-store the bytes.
            val raw = store.loadPrivateKey(fingerprint)
                ?: throw ClassicalSubkeyGen.SubkeyAddError("Composite secret key could not be loaded for $fingerprint")
            val pass = passphrase?.takeIf { it.isNotEmpty() }?.toCharArray()
            val updated = com.pgpony.android.crypto.pqc.CompositePrimaryKeyGen.addCompositeEncryptionSubkey(
                raw, suite, expirationSeconds, pass
            )
            val restored = if (pass != null) CompositeKeyFacade.reprotect(updated, pass, pass) else updated
            val publicRing = CompositeKeyFacade.publicRingOf(restored)
            val armoredPublic = com.pgpony.android.crypto.pqc.CompositeSigPacket.armor(
                "-----BEGIN PGP PUBLIC KEY BLOCK-----",
                "-----END PGP PUBLIC KEY BLOCK-----",
                publicRing
            )
            store.storePrivateKey(fingerprint, restored)
            store.storePublicKey(fingerprint, publicRing)
            dao.update(entity.copy(armoredPublicKey = armoredPublic))
            return
        }
        val secRing = loadSecretKeyRing(fingerprint)
            ?: throw ClassicalSubkeyGen.SubkeyAddError(
                "Secret key ring could not be loaded for $fingerprint"
            )
        if (entity.isV6Key) {
            // v6: the composite subkey has a material-length field, so the ring
            // stays BC-parseable and persists through the ordinary flow.
            val updatedSecretRing = com.pgpony.android.crypto.pqc.CompositeKeyGen.addCompositeSubkey(
                secretRing = secRing,
                suite = suite,
                passphrase = passphrase,
                expirationSeconds = expirationSeconds
            )
            val updatedPublicRing = PGPPublicKeyRing(updatedSecretRing.publicKeys.asSequence().toList())
            storeEditedPublicKey(fingerprint, updatedPublicRing.encoded) // 4.6.0 (item 19)
            storeEditedPrivateKey(fingerprint, updatedSecretRing.encoded)
            dao.update(
                entity.copy(
                    armoredPublicKey = armoredAsStored(fingerprint, crypto.exportArmoredPublicKey(updatedPublicRing))
                )
            )
            return
        }
        // item 7 (#55): a v4 key takes the RFC 9980 v4 shape — a v4 algo-35
        // (ML-KEM-768 + X25519) subkey grafted on. That subkey is unparseable by
        // BouncyCastle, so the key converts to raw-octet storage and its label
        // becomes MLKEM768_X25519_V4 (the item-14 interop shape). Only ML-KEM-768
        // has a v4 encoding; ML-KEM-1024 is v6-only.
        if (suite.ietfAlgId != 35) {
            throw ClassicalSubkeyGen.SubkeyAddError(
                "A v4 key supports the ML-KEM-768 (algorithm 35) post-quantum subkey only"
            )
        }
        // 4.8.0 RC11 (#109): the algorithm 35 binding is an EdDSA signature made by
        // hand, so only an Ed25519 primary can sign it. Add subkey no longer offers
        // it on an RSA or ECDSA key; this stops any other way in.
        if (secRing.publicKey.algorithm != org.bouncycastle.bcpg.PublicKeyAlgorithmTags.EDDSA_LEGACY) {
            throw ClassicalSubkeyGen.SubkeyAddError("An ML-KEM-768 subkey on a v4 key needs an Ed25519 primary")
        }
        val rings = com.pgpony.android.crypto.pqc.CompositeKeyGen.addV4Algo35SubkeyRings(
            baseSecretRing = secRing,
            passphrase = passphrase,
            expirationSeconds = expirationSeconds
        )
        // 4.6.0 (item 19): a second ML-KEM subkey used to replace the first.
        storeEditedPublicKey(fingerprint, rings.publicRaw)
        storeEditedPrivateKey(fingerprint, rings.secretRaw)
        dao.update(
            entity.copy(
                algorithm = KeyAlgorithm.MLKEM768_X25519_V4,
                armoredPublicKey = armoredAsStored(
                    fingerprint,
                    CompositeSigPacket.armor(
                        "-----BEGIN PGP PUBLIC KEY BLOCK-----",
                        "-----END PGP PUBLIC KEY BLOCK-----",
                        rings.publicRaw
                    )
                )
            )
        )
    }

    /**
     * item 7 (#55): graft a post-quantum composite ML-DSA + EdDSA SIGNING subkey
     * (algo 30/31) onto an existing v6 classical EdDSA key, via
     * CompositeSignSubkeyGen (which hand-emits the 0x18 binding plus the embedded
     * 0x19 back-signature a signing subkey requires). The primary stays classical,
     * so the ring is BC-parseable and persists through the ordinary flow; the
     * algo-30 subkey rides as an UnknownBCPGKey. [suite] picks the level
     * (MLDSA65_ED25519 or MLDSA87_ED448).
     */
    /** 4.6.0 (item 11): stamps lastLocalEditAt once the edit has been stored. */
    suspend fun addCompositeSigningSubkey(fingerprint: String, suite: com.pgpony.android.crypto.pqc.CompositeSignSuite, expirationSeconds: Long?, passphrase: String?) =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            addCompositeSigningSubkeyEdit(fingerprint, suite, expirationSeconds, passphrase).also { stampLocalEdit(fingerprint) }
        }

    private suspend fun addCompositeSigningSubkeyEdit(
        fingerprint: String,
        suite: com.pgpony.android.crypto.pqc.CompositeSignSuite,
        expirationSeconds: Long?,
        passphrase: String?
    ) {
        val entity = dao.getByFingerprint(fingerprint)
            ?: throw KeyRepoError.NotFound(fingerprint)
        if (!entity.isKeyPair) {
            throw ClassicalSubkeyGen.SubkeyAddError(
                "Cannot add a subkey to a public-only key — the private key is required to sign the binding"
            )
        }
        // 4.7.0 (item 55, #71): a key pair whose subkeys are on a card keeps its
        // primary here (gpg sec + ssb>), and the primary signs this edit.
        if (entity.isCardBacked && !entity.isKeyPair) {
            throw ClassicalSubkeyGen.SubkeyAddError(
                "This key lives on a hardware key — subkeys can't be added to a card-backed key from here"
            )
        }
        if (!entity.isV6Key) {
            throw ClassicalSubkeyGen.SubkeyAddError(
                "A composite signing subkey needs a v6 EdDSA primary; this key is not v6"
            )
        }
        if (entity.algorithm.isCompositeSign) {
            // #55: composite ML-DSA primaries are not BouncyCastle rings, so add
            // the subkey through the raw composite path and re-store the bytes.
            val raw = store.loadPrivateKey(fingerprint)
                ?: throw ClassicalSubkeyGen.SubkeyAddError("Composite secret key could not be loaded for $fingerprint")
            val pass = passphrase?.takeIf { it.isNotEmpty() }?.toCharArray()
            val updated = com.pgpony.android.crypto.pqc.CompositePrimaryKeyGen.addCompositeSigningSubkey(
                raw, suite, expirationSeconds, pass
            )
            val restored = if (pass != null) CompositeKeyFacade.reprotect(updated, pass, pass) else updated
            val publicRing = CompositeKeyFacade.publicRingOf(restored)
            val armoredPublic = com.pgpony.android.crypto.pqc.CompositeSigPacket.armor(
                "-----BEGIN PGP PUBLIC KEY BLOCK-----",
                "-----END PGP PUBLIC KEY BLOCK-----",
                publicRing
            )
            store.storePrivateKey(fingerprint, restored)
            store.storePublicKey(fingerprint, publicRing)
            dao.update(entity.copy(armoredPublicKey = armoredPublic))
            return
        }
        val secRing = loadSecretKeyRing(fingerprint)
            ?: throw ClassicalSubkeyGen.SubkeyAddError(
                "Secret key ring could not be loaded for $fingerprint"
            )
        val updatedSecretRing = com.pgpony.android.crypto.pqc.CompositeSignSubkeyGen.addCompositeSigningSubkey(
            secretRing = secRing,
            suite = suite,
            passphrase = passphrase,
            expirationSeconds = expirationSeconds
        )
        val updatedPublicRing = PGPPublicKeyRing(updatedSecretRing.publicKeys.asSequence().toList())
        storeEditedPublicKey(fingerprint, updatedPublicRing.encoded) // 4.6.0 (item 19)
        storeEditedPrivateKey(fingerprint, updatedSecretRing.encoded)
        dao.update(
            entity.copy(
                armoredPublicKey = armoredAsStored(fingerprint, crypto.exportArmoredPublicKey(updatedPublicRing))
            )
        )
    }

    // ── User ID editing (RC3 §17.2 I / #29) ──────────────────────────────

    /**
     * Add [userId] to a software key pair. When [makePrimary] is true and
     * the new UID becomes primary, entity.userID/userName/userEmail are
     * updated to match so KeyCard/getByEmail/contact matching pick up the
     * new primary immediately rather than waiting on a re-derive; when
     * false, the entity's cached fields are left alone (still describe
     * whichever UID is actually primary).
     */
    /** 4.6.0 (item 11): stamps lastLocalEditAt once the edit has been stored. */
    suspend fun addUserId(fingerprint: String, userId: String, makePrimary: Boolean, passphrase: String?) =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            addUserIdEdit(fingerprint, userId, makePrimary, passphrase).also { stampLocalEdit(fingerprint) }
        }

    private suspend fun addUserIdEdit(
        fingerprint: String,
        userId: String,
        makePrimary: Boolean,
        passphrase: String?
    ) {
        val entity = dao.getByFingerprint(fingerprint)
            ?: throw KeyRepoError.NotFound(fingerprint)
        if (!entity.isKeyPair) {
            throw UserIdService.UserIdError.UnsupportedKey(
                "Cannot add a User ID to a public-only key — the private key is required to sign it"
            )
        }
        // 4.7.0 (item 55, #71): a key pair whose subkeys are on a card keeps its
        // primary here (gpg sec + ssb>), and the primary signs this edit.
        if (entity.isCardBacked && !entity.isKeyPair) {
            throw UserIdService.UserIdError.UnsupportedKey(
                "This key lives on a hardware key — User IDs can't be edited on a card-backed key from here"
            )
        }
        com.pgpony.android.data.RemovedUserIdStore.forget(fingerprint, userId)
        if (entity.algorithm.isCompositeSign) {
            // #55 item 4: composite ML-DSA keys are not BouncyCastle rings, so
            // add the User ID with the composite signer and re-store the raw
            // bytes. 4.8.1: makePrimary then marks it primary.
            val raw = store.loadPrivateKey(fingerprint)
                ?: throw UserIdService.UserIdError.UnsupportedKey(
                    "Composite secret key could not be loaded for $fingerprint"
                )
            val pass = passphrase?.takeIf { it.isNotEmpty() }?.toCharArray()
            val updated = com.pgpony.android.crypto.pqc.CompositePrimaryKeyGen.addUserId(raw, userId, pass)
            // 4.6.3 (item 20): the ring comes back still protected, so the old
            // passphrase is [pass]. With null, reprotect threw
            // ProtectedKeyException and adding a User ID to a protected ML-DSA
            // key always failed, even with the right passphrase.
            val restored = if (pass != null)
                CompositeKeyFacade.reprotect(updated, pass, pass) else updated
            val publicRing = CompositeKeyFacade.publicRingOf(restored)
            val armoredPublic = com.pgpony.android.crypto.pqc.CompositeSigPacket.armor(
                "-----BEGIN PGP PUBLIC KEY BLOCK-----",
                "-----END PGP PUBLIC KEY BLOCK-----",
                publicRing
            )
            store.storePrivateKey(fingerprint, restored)
            store.storePublicKey(fingerprint, publicRing)
            dao.update(entity.copy(armoredPublicKey = armoredPublic))
            // 4.8.1: Make primary works on ML-DSA keys too.
            if (makePrimary) setPrimaryUserIdEdit(fingerprint, userId, passphrase)
            return
        }
        val secRing = loadSecretKeyRing(fingerprint)
            ?: throw UserIdService.UserIdError.UnsupportedKey("Secret key ring could not be loaded for $fingerprint")
        val pubRing = loadPublicKeyRing(fingerprint)
            ?: throw UserIdService.UserIdError.UnsupportedKey("Public key ring could not be loaded for $fingerprint")

        val updated = userIdService.addUserId(secRing, pubRing, userId, makePrimary, passphrase)
        persistUserIdChange(entity, updated, newPrimaryUserId = if (makePrimary) userId else null)
    }

    /** §5.6.7: read the primary UID's human-readable notations. */
    fun readNotations(fingerprint: String): List<UserIdService.Notation> {
        // 4.8.1: an ML-DSA key's notations, read from its packets.
        store.loadPublicKey(fingerprint)?.takeIf { CompositeKeyFacade.isCompositePrimary(it) }?.let { raw ->
            return runCatching {
                CompositePrimaryKeyGen.readNotations(raw).map { (n, v) -> UserIdService.Notation(n, v) }
            }.getOrDefault(emptyList())
        }
        return loadPublicKeyRing(fingerprint)?.let { userIdService.readNotations(it.publicKey) } ?: emptyList()
    }

    /**
     * §5.6.7: replace the primary UID's notation set on a software key pair,
     * re-signing the self-cert with [passphrase], then persist. Mirrors
     * addUserId's gating and persistence.
     */
    /** 4.6.0 (item 11): stamps lastLocalEditAt once the edit has been stored. */
    suspend fun setNotations(fingerprint: String, notations: List<UserIdService.Notation>, passphrase: String?) =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            setNotationsEdit(fingerprint, notations, passphrase).also { stampLocalEdit(fingerprint) }
        }

    private suspend fun setNotationsEdit(
        fingerprint: String,
        notations: List<UserIdService.Notation>,
        passphrase: String?
    ) {
        val entity = dao.getByFingerprint(fingerprint)
            ?: throw KeyRepoError.NotFound(fingerprint)
        if (!entity.isKeyPair) {
            throw UserIdService.UserIdError.UnsupportedKey(
                "Cannot edit notations on a public-only key — the private key is required to sign them"
            )
        }
        // 4.7.0 (item 55, #71): a key pair whose subkeys are on a card keeps its
        // primary here (gpg sec + ssb>), and the primary signs this edit.
        if (entity.isCardBacked && !entity.isKeyPair) {
            throw UserIdService.UserIdError.UnsupportedKey(
                "Notations can't be edited on a card-backed key from here"
            )
        }
        // 4.8.1: an ML-DSA key's notations, on its packets.
        if (entity.algorithm.isCompositeSign) {
            notations.firstOrNull { !it.name.contains('@') }?.let {
                throw UserIdService.UserIdError.UnsupportedKey("Notation name must contain '@': ${it.name}")
            }
            compositeSelfSigEdit(
                entity, passphrase,
                required = { UserIdService.UserIdError.PassphraseRequired() },
                invalid = { UserIdService.UserIdError.InvalidPassphrase() }
            ) { raw, pass -> CompositePrimaryKeyGen.setNotations(raw, notations.map { it.name to it.value }, pass) }
            return
        }
        val secRing = loadSecretKeyRing(fingerprint)
            ?: throw UserIdService.UserIdError.UnsupportedKey("Secret key ring could not be loaded for $fingerprint")
        val pubRing = loadPublicKeyRing(fingerprint)
            ?: throw UserIdService.UserIdError.UnsupportedKey("Public key ring could not be loaded for $fingerprint")
        val updated = userIdService.setNotations(secRing, pubRing, notations, passphrase)
        persistUserIdChange(entity, updated, newPrimaryUserId = null)
    }

    /** Revoke [userId] on a software key pair. See UserIdService.revokeUserId
     *  for the "can't revoke the last UID" guard. */
    /** 4.6.0 (item 11): stamps lastLocalEditAt once the edit has been stored. */
    suspend fun revokeUserId(fingerprint: String, userId: String, reason: RevocationReason, comment: String?, passphrase: String?) =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            revokeUserIdEdit(fingerprint, userId, reason, comment, passphrase).also { stampLocalEdit(fingerprint) }
        }

    private suspend fun revokeUserIdEdit(
        fingerprint: String,
        userId: String,
        reason: RevocationReason,
        comment: String?,
        passphrase: String?
    ) {
        val entity = dao.getByFingerprint(fingerprint)
            ?: throw KeyRepoError.NotFound(fingerprint)
        if (!entity.isKeyPair) {
            throw UserIdService.UserIdError.UnsupportedKey(
                "Cannot revoke a User ID on a public-only key — the private key is required to sign the revocation"
            )
        }
        // 4.7.0 (item 55, #71): a key pair whose subkeys are on a card keeps its
        // primary here (gpg sec + ssb>), and the primary signs this edit.
        if (entity.isCardBacked && !entity.isKeyPair) {
            throw UserIdService.UserIdError.UnsupportedKey(
                "This key lives on a hardware key — User IDs can't be edited on a card-backed key from here"
            )
        }
        // 4.8.1: revoke a User ID of an ML-DSA key on its packets.
        if (entity.algorithm.isCompositeSign) {
            val stored = compositeSelfSigEdit(
                entity, passphrase,
                required = { UserIdService.UserIdError.PassphraseRequired() },
                invalid = { UserIdService.UserIdError.InvalidPassphrase() }
            ) { raw, pass ->
                try {
                    CompositePrimaryKeyGen.revokeUserId(raw, userId, reason.rfcCode, comment.orEmpty(), pass)
                } catch (e: IllegalArgumentException) {
                    throw UserIdService.UserIdError.Failed(e.message ?: "The User ID could not be revoked")
                }
            }
            updateCompositeIdentity(entity.fingerprint, stored)
            return
        }
        val secRing = loadSecretKeyRing(fingerprint)
            ?: throw UserIdService.UserIdError.UnsupportedKey("Secret key ring could not be loaded for $fingerprint")
        val pubRing = loadPublicKeyRing(fingerprint)
            ?: throw UserIdService.UserIdError.UnsupportedKey("Public key ring could not be loaded for $fingerprint")

        val updated = userIdService.revokeUserId(secRing, pubRing, userId, reason, comment, passphrase)
        persistUserIdChange(entity, updated, newPrimaryUserId = null)
    }

    /** Remove [userId] locally from a key pair: strip the User ID packet and its
     *  self-certification. Structural only, no signing, so no passphrase. If the
     *  removed UID was the key's cached identity, the cached name/email move to
     *  the first remaining UID. See UserIdService.removeUserId /
     *  CompositePrimaryKeyGen.removeUserId for the last-UID guard. */
    /** 4.6.0 (item 11): stamps lastLocalEditAt once the edit has been stored. */
    suspend fun removeUserId(fingerprint: String, userId: String) =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            removeUserIdEdit(fingerprint, userId).also { stampLocalEdit(fingerprint) }
        }

    private suspend fun removeUserIdEdit(fingerprint: String, userId: String) {
        val entity = dao.getByFingerprint(fingerprint)
            ?: throw KeyRepoError.NotFound(fingerprint)
        if (!entity.isKeyPair) {
            throw UserIdService.UserIdError.UnsupportedKey(
                "Removing a User ID is only supported on your own key pairs"
            )
        }
        // 4.7.0 (item 55, #71): a key pair whose subkeys are on a card keeps its
        // primary here (gpg sec + ssb>), and the primary signs this edit.
        if (entity.isCardBacked && !entity.isKeyPair) {
            throw UserIdService.UserIdError.UnsupportedKey(
                "This key lives on a hardware key, so User IDs cannot be edited on a card-backed key from here"
            )
        }
        val removedWasCached = userId == entity.userID
        if (entity.algorithm.isCompositeSign) {
            val raw = store.loadPrivateKey(fingerprint)
                ?: throw UserIdService.UserIdError.UnsupportedKey(
                    "Composite secret key could not be loaded for $fingerprint"
                )
            val updated = com.pgpony.android.crypto.pqc.CompositePrimaryKeyGen.removeUserId(raw, userId)
            val publicRing = CompositeKeyFacade.publicRingOf(updated)
            val armoredPublic = com.pgpony.android.crypto.pqc.CompositeSigPacket.armor(
                "-----BEGIN PGP PUBLIC KEY BLOCK-----",
                "-----END PGP PUBLIC KEY BLOCK-----",
                publicRing
            )
            store.storePrivateKey(fingerprint, updated)
            store.storePublicKey(fingerprint, publicRing)
            val newPrimary = if (removedWasCached)
                CompositeKeyFacade.parse(updated).userIds.firstOrNull() else null
            val parsed = newPrimary?.let { PGPKeyEntity.parseUserID(it) }
            dao.update(
                entity.copy(
                    armoredPublicKey = armoredPublic,
                    userID = newPrimary ?: entity.userID,
                    userName = parsed?.first ?: entity.userName,
                    userEmail = parsed?.second ?: entity.userEmail
                )
            )
            com.pgpony.android.data.RemovedUserIdStore.addRemoved(fingerprint, userId)
            return
        }
        val secRing = loadSecretKeyRing(fingerprint)
            ?: throw UserIdService.UserIdError.UnsupportedKey("Secret key ring could not be loaded for $fingerprint")
        val pubRing = loadPublicKeyRing(fingerprint)
            ?: throw UserIdService.UserIdError.UnsupportedKey("Public key ring could not be loaded for $fingerprint")
        val updated = userIdService.removeUserId(secRing, pubRing, userId)
        val newPrimary = if (removedWasCached)
            updated.publicRing.publicKey.userIDs.asSequence().firstOrNull() else null
        persistUserIdChange(entity, updated, newPrimaryUserId = newPrimary)
        com.pgpony.android.data.RemovedUserIdStore.addRemoved(fingerprint, userId)
    }

    /** Make [userId] the primary identity on a software key pair. */
    /** 4.6.0 (item 11): stamps lastLocalEditAt once the edit has been stored. */
    suspend fun setPrimaryUserId(fingerprint: String, userId: String, passphrase: String?) =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            setPrimaryUserIdEdit(fingerprint, userId, passphrase).also { stampLocalEdit(fingerprint) }
        }

    private suspend fun setPrimaryUserIdEdit(
        fingerprint: String,
        userId: String,
        passphrase: String?
    ) {
        val entity = dao.getByFingerprint(fingerprint)
            ?: throw KeyRepoError.NotFound(fingerprint)
        if (!entity.isKeyPair) {
            throw UserIdService.UserIdError.UnsupportedKey(
                "Cannot change the primary User ID on a public-only key — the private key is required to sign it"
            )
        }
        // 4.7.0 (item 55, #71): a key pair whose subkeys are on a card keeps its
        // primary here (gpg sec + ssb>), and the primary signs this edit.
        if (entity.isCardBacked && !entity.isKeyPair) {
            throw UserIdService.UserIdError.UnsupportedKey(
                "This key lives on a hardware key — User IDs can't be edited on a card-backed key from here"
            )
        }
        // 4.8.1: make a User ID of an ML-DSA key primary, on its packets.
        if (entity.algorithm.isCompositeSign) {
            val stored = compositeSelfSigEdit(
                entity, passphrase,
                required = { UserIdService.UserIdError.PassphraseRequired() },
                invalid = { UserIdService.UserIdError.InvalidPassphrase() }
            ) { raw, pass -> CompositePrimaryKeyGen.setPrimaryUserId(raw, userId, pass) }
            updateCompositeIdentity(entity.fingerprint, stored)
            return
        }
        val secRing = loadSecretKeyRing(fingerprint)
            ?: throw UserIdService.UserIdError.UnsupportedKey("Secret key ring could not be loaded for $fingerprint")
        val pubRing = loadPublicKeyRing(fingerprint)
            ?: throw UserIdService.UserIdError.UnsupportedKey("Public key ring could not be loaded for $fingerprint")

        val updated = userIdService.setPrimaryUserId(secRing, pubRing, userId, passphrase)
        persistUserIdChange(entity, updated, newPrimaryUserId = userId)
    }

    /** 4.8.1: the row's cached name and email follow an ML-DSA key's primary User ID. */
    private suspend fun updateCompositeIdentity(fingerprint: String, ring: ByteArray) {
        val uid = runCatching { CompositePrimaryKeyGen.primaryUserIdOf(ring) }.getOrNull() ?: return
        val row = dao.getByFingerprint(fingerprint) ?: return
        if (row.userID == uid) return
        val parsed = PGPKeyEntity.parseUserID(uid)
        dao.update(row.copy(userID = uid, userName = parsed.first, userEmail = parsed.second))
    }

    private suspend fun persistUserIdChange(
        entity: PGPKeyEntity,
        updated: UserIdService.UpdatedRings,
        newPrimaryUserId: String?
    ) = persistUserIdRings(entity, updated.publicRing, updated.secretRing, newPrimaryUserId)

    private suspend fun persistUserIdRings(
        entity: PGPKeyEntity,
        publicRing: PGPPublicKeyRing,
        secretRing: PGPSecretKeyRing?,
        newPrimaryUserId: String?
    ) {
        storeEditedPublicKey(entity.fingerprint, publicRing.encoded) // 4.6.0 (item 19)
        secretRing?.let { storeEditedPrivateKey(entity.fingerprint, it.encoded) }
        // 4.7.0 (item 52): revoking the shown User ID moves the shown identity
        // to the ring's primary instead of keeping a revoked name.
        val shown = newPrimaryUserId
            ?: entity.userID.takeIf { it in publicRing.publicKey.userIDs.asSequence().toList() &&
                !UserIdService.shared.isRevoked(publicRing.publicKey, it) }
            ?: UserIdService.shared.shownUserId(publicRing.publicKey)
        val parsed = shown?.takeIf { it != entity.userID }?.let { PGPKeyEntity.parseUserID(it) }
        dao.update(
            entity.copy(
                armoredPublicKey = armoredAsStored(entity.fingerprint, crypto.exportArmoredPublicKey(publicRing)),
                userID = shown ?: entity.userID,
                userName = parsed?.first ?: entity.userName,
                userEmail = parsed?.second ?: entity.userEmail
            )
        )
    }

    // ── 4.8.0 (#71): edits signed on the card that holds the primary ────
    //
    // The screen runs the card operation (NFC or USB, through
    // MainActivity.startCardOperation): it loads the rings, opens a
    // CardPrimarySigner and calls the crypto edit's ...With function. The
    // result is stored here, the way the passphrase edits store theirs.

    /**
     * 4.8.0 (#71): true when [entity]'s primary key signs on the card that is
     * linked to it: the card's Signature slot holds the primary, and the phone
     * has no secret for the primary (a divert-to-card stub, or no secret ring
     * at all for a key generated on the card). v4 classical keys only, since
     * only those move to a card. A key pair whose primary is on the phone keeps
     * the passphrase path even when a card holds a copy.
     */
    fun primarySignsOnCard(entity: PGPKeyEntity): Boolean {
        if (!entity.primaryOnCard || entity.isV6Key || entity.algorithm.isCompositeSign) return false
        val ring = loadSecretKeyRing(entity.fingerprint) ?: return !entity.isKeyPair
        return com.pgpony.android.crypto.OfflineStub.primaryKind(ring) == com.pgpony.android.crypto.OfflineStub.Kind.CARD
    }

    /**
     * 4.8.6: the secret ring an Add Subkey signed on the card builds on. The
     * stored ring when there is one (the divert-to-card stubs after Move to
     * security key), else an all-stub ring made from the public ring: a key
     * generated on the card, or one linked from a card scan, has no secret
     * ring here. Its primary stub is what marks the primary as on the card;
     * the new subkey's secret goes into this ring when the edit is stored.
     * Null when the key has no card to sign its binding or no usable public
     * ring to build on.
     */
    fun cardSubkeyAddRing(entity: PGPKeyEntity): PGPSecretKeyRing? {
        if (!entity.isCardBacked || !entity.primaryOnCard) return null
        loadSecretKeyRing(entity.fingerprint)?.let { return it }
        val inputs = cardStubRingInputs(entity) ?: return null
        return runCatching {
            com.pgpony.android.crypto.card.KeyToCard.cardStubRing(
                inputs.publicRing, inputs.aid, inputs.cardFingerprints
            )
        }.getOrNull()
    }

    /**
     * 4.8.6: whether Add Subkey signed on the card has a ring to build on.
     * Same conditions as [cardSubkeyAddRing] without encoding and reparsing an
     * all-stub ring just to answer a boolean.
     */
    fun cardCanAddSubkey(entity: PGPKeyEntity): Boolean {
        if (!primarySignsOnCard(entity)) return false
        if (loadSecretKeyRing(entity.fingerprint) != null) return true
        return cardStubRingInputs(entity) != null
    }

    private class CardStubRingInputs(
        val publicRing: PGPPublicKeyRing,
        val aid: ByteArray,
        val cardFingerprints: Set<String>
    )

    private fun cardStubRingInputs(entity: PGPKeyEntity): CardStubRingInputs? {
        if (!entity.isCardBacked || !entity.primaryOnCard) return null
        val aid = entity.cardAid?.let {
            runCatching { com.pgpony.android.crypto.card.KeyToCard.hexToBytes(it) }.getOrNull()
        } ?: return null
        val pub = runCatching { loadPublicKeyRing(entity.fingerprint) }.getOrNull() ?: return null
        val cards = listOfNotNull(entity.cardSigFingerprint, entity.cardDecFingerprint, entity.cardAuthFingerprint).toSet()
        return CardStubRingInputs(pub, aid, cards)
    }

    /** 4.8.0 (#71): store a User ID add, revoke or make-primary signed on the card. */
    suspend fun persistCardUserIdEdit(
        fingerprint: String,
        edit: com.pgpony.android.crypto.SignedEdit,
        newPrimaryUserId: String?,
        addedUserId: String? = null
    ) = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
        val entity = dao.getByFingerprint(fingerprint) ?: throw KeyRepoError.NotFound(fingerprint)
        addedUserId?.let { com.pgpony.android.data.RemovedUserIdStore.forget(fingerprint, it) }
        persistUserIdRings(entity, edit.publicRing, edit.secretRing, newPrimaryUserId)
        stampLocalEdit(fingerprint)
    }

    /**
     * 4.8.0 (#71): store a subkey added with its binding signed on the card.
     * The new subkey's secret is on the phone, so a key on a card whose every
     * secret had moved (isKeyPair false) becomes a key pair linked to the card
     * again, which is what offers Move to Security Key for the new subkey.
     */
    suspend fun persistCardSubkeyAdd(
        fingerprint: String,
        edit: com.pgpony.android.crypto.SignedEdit
    ) = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
        val entity = dao.getByFingerprint(fingerprint) ?: throw KeyRepoError.NotFound(fingerprint)
        val secret = edit.secretRing ?: throw ClassicalSubkeyGen.SubkeyAddError(
            "Secret key ring could not be loaded for $fingerprint"
        )
        storeEditedPublicKey(fingerprint, edit.publicRing.encoded)
        storeEditedPrivateKey(fingerprint, secret.encoded)
        dao.update(
            entity.copy(
                isKeyPair = entity.isKeyPair || !com.pgpony.android.crypto.OfflineStub.allStubs(secret),
                armoredPublicKey = armoredAsStored(fingerprint, crypto.exportArmoredPublicKey(edit.publicRing))
            )
        )
        stampLocalEdit(fingerprint)
    }

    /** 4.8.0 (#71): store a subkey revocation signed on the card. */
    suspend fun persistCardSubkeyRevocation(
        fingerprint: String,
        edit: com.pgpony.android.crypto.SignedEdit
    ) = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
        val entity = dao.getByFingerprint(fingerprint) ?: throw KeyRepoError.NotFound(fingerprint)
        storeEditedPublicKey(fingerprint, edit.publicRing.encoded)
        edit.secretRing?.let { storeEditedPrivateKey(fingerprint, it.encoded) }
        dao.update(entity.copy(armoredPublicKey = armoredAsStored(fingerprint, crypto.exportArmoredPublicKey(edit.publicRing))))
        stampLocalEdit(fingerprint)
    }

    /**
     * 4.8.0 (#71): would revoking [subkeyFingerprint] leave [fingerprint] with no
     * usable encryption subkey? The card path asks before the tap, as
     * revokeSubkey does with KeyRepoError.LastEncryptionSubkey.
     */
    fun isLastEncryptionSubkeyOf(fingerprint: String, subkeyFingerprint: String): Boolean {
        val targetHex = subkeyFingerprint.uppercase()
        isLastEncryptionSubkeyStored(fingerprint, targetHex)?.let { return it }
        val ring = loadPublicKeyRing(fingerprint) ?: return false
        val target = ring.publicKeys.asSequence().firstOrNull { !com.pgpony.android.crypto.BcPqcCompat.isMasterKey(it) && subkeyFpHex(it) == targetHex }
            ?: return false
        return isLastEncryptionSubkey(ring, target.keyID)
    }

    // ── 4.0.0 Phase 2: keyserver refresh support (iOS v7.1.1 F5) ────────

    /**
     * Merge public material fetched from a keyserver into [existing].
     * Same engine as duplicate imports (KeyDeduplicationService), so
     * trust level, contact link, secret material, notes, and card
     * backing all survive. Returns the (possibly updated) row plus
     * whether anything actually changed. KeyRefreshService is the
     * intended caller and has already fingerprint-verified
     * [fetchedRing] against [existing] — this method trusts that check.
     */
    suspend fun mergeFetchedPublicMaterial(
        existing: PGPKeyEntity,
        fetchedRing: PGPPublicKeyRing,
        fetchedArmored: String?,
        fetchedExpiresAtMs: Long?
    ): Pair<PGPKeyEntity, Boolean> {
        // Tombstone (4.5.1): a User ID removed locally must not creep back when
        // the append-only key server hands it to us again on refresh. Strip any
        // tombstoned UIDs from the fetched ring before it is merged, keeping at
        // least one. Classical only: composite keys do not round-trip the
        // BouncyCastle refresh path.
        var ring = fetchedRing
        var armored = fetchedArmored
        val tombstoned = com.pgpony.android.data.RemovedUserIdStore.removed(existing.fingerprint)
        if (tombstoned.isNotEmpty()) {
            var primary = ring.publicKey
            val present = primary.userIDs.asSequence().toList()
            val toStrip = present.filter { it in tombstoned }
            if (toStrip.isNotEmpty() && present.size - toStrip.size >= 1) {
                for (uid in toStrip) {
                    primary = org.bouncycastle.openpgp.PGPPublicKey.removeCertification(primary, uid) ?: primary
                }
                ring = org.bouncycastle.openpgp.PGPPublicKeyRing.insertPublicKey(ring, primary)
                armored = crypto.exportArmoredPublicKey(ring)
            }
        }
        val (row, resolution) = dedup.resolveDuplicate(
            existing = existing,
            newPublicRing = ring,
            newArmoredPublicKey = armored,
            newExpiresAtMs = fetchedExpiresAtMs
        )
        return row to (resolution == KeyDeduplicationService.DuplicateResolution.MERGED_NEW_MATERIAL)
    }

    /**
     * Stamp upstream revocation onto [fingerprint]'s row: the fetched
     * keyserver copy carried a key-revocation signature (0x20). The
     * revocation-bearing ring itself has already been merged into the
     * secure store + armored cache by [mergeFetchedPublicMaterial];
     * this records the flags the UI reads. revocationCertificate stays
     * untouched — no isolated cert armor exists on this path, and the
     * stored ring now carries the signature (matches iOS F5). No-op
     * (returns the row unchanged) when already revoked, so a locally
     * revoked key keeps its own revokedAt / reason.
     */
    suspend fun markRevokedFromUpstream(
        fingerprint: String,
        revokedAtMs: Long,
        reason: RevocationReason?
    ): PGPKeyEntity? {
        val entity = dao.getByFingerprint(fingerprint) ?: return null
        if (entity.isRevoked) return entity
        val updated = entity.copy(
            isRevoked = true,
            revokedAt = revokedAtMs,
            revocationReason = reason
        )
        dao.update(updated)
        return updated
    }

    // ── 4.0.0 Phase 1: one-time duplicate sweep ─────────────────────────

    /**
     * Collapse duplicate keyring rows left behind by pre-3.1.0 imports
     * (the offline-primary card-linking bug fixed forward in 3.1.0
     * Phase 7 A1 created duplicate card-contact rows on existing
     * installs). Delegates to [KeyDeduplicationService.runSweepIfNeeded];
     * run-once via a SharedPreferences flag, safe to call on every
     * launch. PGPonyApp fires this off applicationScope at startup so
     * the DB work stays off the main thread.
     */
    suspend fun runDedupeSweepIfNeeded(prefs: SharedPreferences) {
        dedup.runSweepIfNeeded(prefs)
    }

    /** 4.6.0 (item 17.1): one-time re-validation of stored certificates; see
     *  [KeyDeduplicationService.revalidateStoredCertificatesIfNeeded]. */
    suspend fun revalidateStoredCertificatesIfNeeded(prefs: SharedPreferences) {
        dedup.revalidateStoredCertificatesIfNeeded(prefs)
    }

    // ── RC3 §N (#34): decryption fallbacks + signing defaults ──────────

    /** Enabled fallback fingerprints for [primary], in user order. */
    suspend fun fallbacksFor(primary: String): List<String> =
        fallbackDao?.fallbacksFor(primary)?.map { it.fallbackFingerprint } ?: emptyList()

    /** Replace [primary]'s fallback list with [fingerprints] in order. */
    suspend fun setFallbacks(primary: String, fingerprints: List<String>) {
        val d = fallbackDao ?: return
        d.clearFor(primary)
        if (fingerprints.isNotEmpty()) {
            d.insertAll(fingerprints.mapIndexed { index, fp ->
                com.pgpony.android.data.FallbackKeyEntity(primary, fp, index)
            })
        }
    }

    suspend fun signingDefaultsFor(fp: String): com.pgpony.android.data.SigningDefaultsEntity? =
        signingDefaultsDao?.forKey(fp)

    suspend fun setSigningDefaults(row: com.pgpony.android.data.SigningDefaultsEntity) {
        signingDefaultsDao?.upsert(row)
    }

    /**
     * RC3 §J (#15): the passphrase-change cache-invalidation hook.
     * Resolves every key id on the ring (primary + subkeys) and drops
     * any provider-cached passphrase for them, so a passphrase that
     * just changed can never be replayed from cache. Nothing calls
     * this yet — 4.3.0 §1.1 (change key passphrase) consumes it, and
     * landing the hook with #15 was an explicit plan item so that
     * feature can't ship without it.
     */
    fun invalidateCachedPassphrases(fingerprint: String) {
        val ring = loadPublicKeyRing(fingerprint) ?: return
        val ids = mutableListOf<Long>()
        val it = ring.publicKeys
        while (it.hasNext()) ids.add(it.next().keyID)
        com.pgpony.android.provider.ProviderPassphraseCache.clearKeys(ids)
        // #2.1: also reach the provider process, where the real cache lives.
        com.pgpony.android.provider.ProviderCacheClearReceiver.requestClearKeys(ids)
    }

    /**
     * §1.1 (#26) Change [fingerprint]'s passphrase. Loads the software
     * secret ring, re-protects it under [newPassphrase] via
     * crypto.changePassphrase (which unlocks with [oldPassphrase]), stores
     * the result in the same BC binary framing loadSecretKeyRing reads back
     * (storePrivateKey, matching persistUserIdChange, NOT the toLibrePGPFormat
     * export framing), then drops any provider-cached passphrase for the key
     * so the old one can never be replayed.
     *
     * Returns false only when the key is not found. A wrong [oldPassphrase]
     * makes BC throw PGPException, which the caller surfaces as a retry.
     * Caller gates: software-backed keys only (card keys point at the card
     * PIN instead), and the sheet says existing backups keep the old
     * passphrase until re-exported.
     */
    // 4.6.3 (4.7.0 item 19 A): the S2K work (Argon2 on v6 keys) runs off the
    // main thread whoever calls, like the Key Detail edits above.
    suspend fun changePassphrase(
        fingerprint: String,
        oldPassphrase: String,
        newPassphrase: String
    ): Boolean = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
        changePassphraseOnCaller(fingerprint, oldPassphrase, newPassphrase)
    }

    private suspend fun changePassphraseOnCaller(
        fingerprint: String,
        oldPassphrase: String,
        newPassphrase: String
    ): Boolean {
        // #26 (RC4): a composite ML-DSA signing key cannot be held by
        // BouncyCastle, so it re-protects at the raw-bytes level via the facade.
        // A wrong old passphrase throws (BC AEAD tag mismatch), which the caller
        // maps to the incorrect-passphrase retry.
        val rawPriv = store.loadPrivateKey(fingerprint)
        if (rawPriv != null && CompositeKeyFacade.isCompositePrimary(rawPriv)) {
            val reprotected = try {
                CompositeKeyFacade.reprotect(
                    rawPriv,
                    oldPassphrase.ifEmpty { null }?.toCharArray(),
                    newPassphrase.ifEmpty { null }?.toCharArray()
                )
            } catch (e: com.pgpony.android.crypto.pqc.CompositeSecretProtection.ProtectedKeyException) {
                throw e
            } catch (e: Exception) {
                throw org.bouncycastle.openpgp.PGPException("composite passphrase change failed", e)
            }
            store.storePrivateKey(fingerprint, reprotected)
            refreshRecovery(fingerprint, newPassphrase)
            invalidateCachedPassphrases(fingerprint)
            return true
        }
        val ring = loadSecretKeyRing(fingerprint) ?: return false
        val changed = crypto.changePassphrase(ring, oldPassphrase, newPassphrase)
        // 4.6.0 (item 19): a v4 ML-KEM subkey is carried over and re-protected
        // under the new passphrase with the rest of the key.
        storeEditedPrivateKey(fingerprint, changed.encoded) { body ->
            com.pgpony.android.crypto.pqc.V4Algo35Carry.reprotectBody(
                body,
                oldPassphrase.ifEmpty { null }?.toCharArray(),
                newPassphrase.ifEmpty { null }?.toCharArray()
            )
        }
        refreshRecovery(fingerprint, newPassphrase)
        invalidateCachedPassphrases(fingerprint)
        return true
    }

    // 4.5.3 (#57): keystore-wipe recovery plumbing.

    /** Add/refresh the passphrase recovery wrap when a passphrase is in hand. */
    private fun attachRecovery(fingerprint: String, passphrase: String?) {
        if (passphrase.isNullOrEmpty()) return
        val pass = passphrase.toCharArray()
        try { store.attachRecoveryPassphrase(fingerprint, pass) } finally { pass.fill('\u0000') }
    }

    /** On a passphrase change: refresh the wrap, or drop it if the passphrase
     *  was removed. */
    private fun refreshRecovery(fingerprint: String, newPassphrase: String?) {
        if (newPassphrase.isNullOrEmpty()) store.clearRecoveryPassphrase(fingerprint)
        else attachRecovery(fingerprint, newPassphrase)
    }

    /** True when some stored material failed the hardware read this session but
     *  can be recovered with its passphrase. */
    fun keyMaterialRecoverable(): Boolean = store.hasRecoverableMaterial()

    /** True when [fingerprint] specifically needs passphrase recovery. */
    fun needsPassphraseRecovery(fingerprint: String): Boolean =
        store.needsPassphraseRecovery(fingerprint)

    /** Re-derive [fingerprint]'s key material from its passphrase after a
     *  hardware-keystore wipe. Also records the passphrase recovery wrap for
     *  keys that never had one (e.g. imported keys unlocked for the first
     *  time). Returns true on success. */
    suspend fun recoverKeyWithPassphrase(fingerprint: String, passphrase: String): Boolean =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            ensureKeyRecoverable(fingerprint, passphrase)
        }

    /**
     * Verified-unlock hook (see SecureKeyStore.ensureRecoveryWrap). Called from
     * paths that just proved [passphrase] good for [fingerprint] (in-app decrypt
     * or sign, the provider decrypt/sign success points) so the key gains a
     * recovery wrap the first time it is used, and from the explicit recovery
     * prompt. Callers must be off the main thread. Cheap when a wrap already
     * exists. Returns true when the key ends up recoverable.
     */
    fun ensureKeyRecoverable(fingerprint: String, passphrase: String?): Boolean {
        if (passphrase.isNullOrEmpty()) return false
        val pass = passphrase.toCharArray()
        return try {
            store.ensureRecoveryWrap(fingerprint, pass)
        } finally {
            pass.fill('\u0000')
        }
    }
}
