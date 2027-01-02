// SubkeyCapability.kt
// PGPony Android
//
// Cross-platform-parity enum of subkey capabilities. Bit flag values
// MATCH iOS PGPony SubkeyCapabilitySet on purpose so subkey rows
// migrate cleanly if we ever sync the keyring across platforms:
//
//   Certify      = 0x01
//   Sign         = 0x02
//   Encrypt      = 0x04
//   Authenticate = 0x08
//
// Note: these values DIFFER from the OpenPGP wire-protocol KeyFlags
// values (where encrypt-comms is 0x04, encrypt-storage is 0x08, and
// authenticate is 0x20). iOS chose to fold encrypt-comms and
// encrypt-storage into a single Encrypt bit, and to compact
// Authenticate down from 0x20 to 0x08. We preserve that scheme here.
// Conversions happen at the BC boundary in `fromBcKeyFlags()` below.
//
// Added in Phase A1 (Subkey Model Refactor). Used by:
// - PgpSubkeyEntity.capabilities column
// - Phase A2 SigningService when picking a signing-capable subkey
// - Phase A6 SigningService when picking the certify-capable primary
//   for revocation signatures

package com.pgpony.android.crypto

import org.bouncycastle.bcpg.sig.KeyFlags as BcKeyFlags
import org.bouncycastle.bcpg.SignatureSubpacketTags
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPSignature

enum class SubkeyCapability(val flag: Int, val displayName: String) {
    Certify(0x01, "Certify"),
    Sign(0x02, "Sign"),
    Encrypt(0x04, "Encrypt"),
    Authenticate(0x08, "Authenticate");

    companion object {

        // ── Bit-set helpers ───────────────────────────────────────────

        /** True iff `bits` contains this capability. */
        fun hasCapability(bits: Int, cap: SubkeyCapability): Boolean =
            (bits and cap.flag) != 0

        /** Expand a packed bit-set into the matching enum values. */
        fun fromBits(bits: Int): List<SubkeyCapability> =
            values().filter { hasCapability(bits, it) }

        /** Pack a list of capabilities back into a bit-set. */
        fun toBits(caps: List<SubkeyCapability>): Int =
            caps.fold(0) { acc, c -> acc or c.flag }

        /** Short comma-joined display string, e.g. "Certify, Sign". */
        fun displayString(bits: Int): String =
            fromBits(bits).joinToString(", ") { it.displayName }
                .ifEmpty { "None" }

        // ── BC interop ────────────────────────────────────────────────

        /**
         * Convert a Bouncy Castle (= OpenPGP wire) KeyFlags bit-set to
         * the PGPony scheme used in this enum.
         *
         * Wire-protocol flags (RFC 4880 §5.2.3.21):
         *   0x01 CERTIFY_OTHER     -> our Certify
         *   0x02 SIGN_DATA         -> our Sign
         *   0x04 ENCRYPT_COMMS     -> our Encrypt
         *   0x08 ENCRYPT_STORAGE   -> our Encrypt (folded)
         *   0x10 SPLIT             -> dropped (not a capability)
         *   0x20 AUTHENTICATION    -> our Authenticate
         *   0x80 SHARED            -> dropped (not a capability)
         */
        fun fromBcKeyFlags(bcKeyFlags: Int): Int {
            var ours = 0
            if (bcKeyFlags and BcKeyFlags.CERTIFY_OTHER != 0) ours = ours or Certify.flag
            if (bcKeyFlags and BcKeyFlags.SIGN_DATA != 0) ours = ours or Sign.flag
            if (bcKeyFlags and (BcKeyFlags.ENCRYPT_COMMS or BcKeyFlags.ENCRYPT_STORAGE) != 0) {
                ours = ours or Encrypt.flag
            }
            if (bcKeyFlags and BcKeyFlags.AUTHENTICATION != 0) ours = ours or Authenticate.flag
            return ours
        }

        // ── Heuristic fallback ────────────────────────────────────────

        /**
         * When the key has no usable self-signature (rare in v4 — but
         * possible for stripped public-key exports), guess capabilities
         * from algorithm + primary-vs-subkey position.
         *
         * Heuristic table:
         *   primary RSA            -> Certify | Sign | Encrypt
         *   primary Ed25519        -> Certify | Sign
         *   primary v6 Ed25519/Ed448 -> Certify | Sign
         *   subkey  RSA            -> Sign | Encrypt
         *   subkey  Ed25519/Ed448  -> Sign
         *   subkey  Cv25519/X25519/X448 -> Encrypt
         */
        fun heuristic(algorithm: KeyAlgorithm, isPrimary: Boolean): Int {
            return when (algorithm) {
                KeyAlgorithm.RSA_2048,
                KeyAlgorithm.RSA_3072,
                KeyAlgorithm.RSA_4096,
                KeyAlgorithm.RSA_8192 ->
                    if (isPrimary) Certify.flag or Sign.flag or Encrypt.flag
                    else Sign.flag or Encrypt.flag

                // 4.8.1: an EdDSA primary with no Key Flags subpacket in any
                // self-signature signs too. RFC 9580 puts no limit on a key
                // without one, and CertificateBindings already reads it that
                // way; Certify alone left such a key with "No signing-capable
                // key found" (a Proton key whose newest User ID certification
                // carries no flags, reported by email on 4.8.0).
                KeyAlgorithm.ED25519_CV25519 ->
                    if (isPrimary) Certify.flag or Sign.flag else Encrypt.flag

                KeyAlgorithm.V6_ED25519,
                KeyAlgorithm.V6_ED448 ->
                    if (isPrimary) Certify.flag or Sign.flag else Sign.flag

                KeyAlgorithm.V6_X25519,
                KeyAlgorithm.V6_X448 ->
                    if (isPrimary) Certify.flag else Encrypt.flag

                // 4.0.0 Phase 2b — composite ML-KEM+X25519 is an encryption
                // (sub)key; the primary of such a key is Ed25519, not this.
                KeyAlgorithm.MLKEM768_X25519_V6 ->
                    if (isPrimary) Certify.flag else Encrypt.flag
                // item 14 (#56): v4 interop shape labels the whole key; its
                // primary is Ed25519 (Certify), the algo-35 subkey encrypts.
                KeyAlgorithm.MLKEM768_X25519_V4 ->
                    if (isPrimary) Certify.flag else Encrypt.flag
                KeyAlgorithm.MLKEM768_X25519_LIBREPGP ->
                    if (isPrimary) Certify.flag else Encrypt.flag

                // 4.2.0 §1.1 — ML-KEM-1024 + X448 composites, same shape:
                // an encryption (sub)key under an Ed25519/EdDSA primary.
                KeyAlgorithm.MLKEM1024_X448_V6 ->
                    if (isPrimary) Certify.flag else Encrypt.flag
                KeyAlgorithm.MLKEM1024_X448_LIBREPGP ->
                    if (isPrimary) Certify.flag else Encrypt.flag
                KeyAlgorithm.MLKEM1024_BP384_LIBREPGP,
                KeyAlgorithm.MLKEM768_BP256_LIBREPGP,
                KeyAlgorithm.MLKEM1024_P521_LIBREPGP,
                KeyAlgorithm.MLKEM1024_BP512_LIBREPGP ->
                    if (isPrimary) Certify.flag else Encrypt.flag

                // issue #2: an ECDSA primary (gpg LibrePGP PQC keys) is a signing
                // key, so Certify + Sign on a primary and Sign on a subkey. This is
                // only the fallback; a real key's KeyFlags self-sig is read first.
                KeyAlgorithm.ECDSA,
                KeyAlgorithm.ECDSA_NIST_P256,
                KeyAlgorithm.ECDSA_NIST_P384,
                KeyAlgorithm.ECDSA_NIST_P521,
                KeyAlgorithm.ECDSA_BRAINPOOL_P256,
                KeyAlgorithm.ECDSA_BRAINPOOL_P384,
                KeyAlgorithm.ECDSA_BRAINPOOL_P512,
                KeyAlgorithm.ECDSA_SECP256K1 ->
                    if (isPrimary) Certify.flag or Sign.flag else Sign.flag

                // 4.4.0 RC3 (#30/#31): composite ML-DSA + EdDSA is a SIGNING key.
                // As a primary it certifies and signs; as a subkey it signs. This
                // fallback only runs without a self-sig; a real key's KeyFlags win.
                KeyAlgorithm.MLDSA65_ED25519_V6,
                KeyAlgorithm.MLDSA87_ED448_V6 ->
                    if (isPrimary) Certify.flag or Sign.flag else Sign.flag

                // item 17: an unmodeled key — conservative neutral fallback (only
                // used when the key carries no KeyFlags self-signature to read).
                KeyAlgorithm.UNKNOWN ->
                    if (isPrimary) Certify.flag else Encrypt.flag
            }
        }

        /**
         * Best-effort capability extraction from a Bouncy Castle public
         * key. Reads the most recent self-signature's KeyFlags subpacket
         * if present; falls back to the heuristic table when no flags
         * subpacket can be found.
         *
         * `algorithm` and `isPrimary` are passed by the caller because
         * they're already computed at the migration site — saves a
         * second `detectAlgorithm(pubKey)` call.
         */
        @JvmStatic
        fun fromPgpPublicKey(
            pubKey: PGPPublicKey,
            algorithm: KeyAlgorithm,
            isPrimary: Boolean
        ): Int {
            val flagsFromSig = readKeyFlagsFromSelfSig(pubKey)
            return flagsFromSig ?: heuristic(algorithm, isPrimary)
        }

        private fun readKeyFlagsFromSelfSig(pubKey: PGPPublicKey): Int? {
            try {
                val sigIter = pubKey.signatures ?: return null
                var newestTime = Long.MIN_VALUE
                var newestFlags: Int? = null
                while (sigIter.hasNext()) {
                    val sig = sigIter.next() as? PGPSignature ?: continue
                    val hashed = sig.hashedSubPackets ?: continue
                    if (!hashed.hasSubpacket(SignatureSubpacketTags.KEY_FLAGS)) continue
                    val flagsValue = hashed.keyFlags  // BC packs flags in an Int
                    // Prefer the most recent self-sig in case multiple
                    // self-sigs are present (re-bind on key edit, etc.)
                    val sigTime = sig.creationTime?.time ?: 0L
                    if (sigTime >= newestTime) {
                        newestTime = sigTime
                        newestFlags = flagsValue
                    }
                }
                return newestFlags?.let { fromBcKeyFlags(it) }
            } catch (_: Exception) {
                return null
            }
        }
    }
}
