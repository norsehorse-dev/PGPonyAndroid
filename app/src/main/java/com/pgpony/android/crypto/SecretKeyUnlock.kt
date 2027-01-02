// SecretKeyUnlock.kt
// PGPony Android: the one way to unlock a Bouncy Castle secret key.
//
// A secret key protected with Argon2 names its own memory size, passes and
// parallelism. A key from a GnuPG home, a backup, an archive or a paired
// device could name values large enough to exhaust memory or stall for
// minutes. Every unlock therefore checks the S2K against the Argon2 policy
// (enforceArgon2Policy, SecurityLimits) before the KDF runs: once on the key
// up front, and again inside the decryptor, where Bouncy Castle derives the
// key, so a path that hands the decryptor to Bouncy Castle directly is
// covered too.
//
// 4.9.0 (item 20, #152): the decryptor also opens a key that gpg exported with
// mode1003 (GnuAgentSecret), so a key has to be unlocked with it and not with
// a BcPBESecretKeyDecryptorBuilder of its own.

package com.pgpony.android.crypto

import org.bouncycastle.bcpg.S2K
import org.bouncycastle.openpgp.PGPPrivateKey
import org.bouncycastle.openpgp.PGPSecretKey
import org.bouncycastle.openpgp.operator.PBESecretKeyDecryptor
import org.bouncycastle.openpgp.operator.PGPDigestCalculator
import org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyDecryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider

object SecretKeyUnlock {

    private const val GNU_MODE_AGENT = 3
    /** Stands for the key of a secret in gpg-agent's form, which GnuAgentSecret opens whole. */
    private val AGENT_FORM = ByteArray(0)

    /**
     * A secret-key decryptor for [passphrase] that refuses an Argon2 S2K
     * outside the policy (PGPCryptoError.ResourceLimitExceeded) before
     * deriving anything. Use it wherever BcPBESecretKeyDecryptorBuilder was
     * used to unlock a stored key.
     */
    fun decryptor(passphrase: CharArray?): PBESecretKeyDecryptor {
        val provider = BcPGPDigestCalculatorProvider()
        return Guarded(BcPBESecretKeyDecryptorBuilder(provider).build(passphrase), passphrase, provider)
    }

    /** [decryptor] for a String passphrase (null or empty for none). */
    fun decryptor(passphrase: String?): PBESecretKeyDecryptor = decryptor((passphrase ?: "").toCharArray())

    /**
     * Unlock [key] with [passphrase] after checking its S2K against the
     * Argon2 policy. Throws PGPCryptoError.ResourceLimitExceeded for a
     * refused S2K and Bouncy Castle's PGPException as before otherwise.
     */
    fun extract(key: PGPSecretKey, passphrase: CharArray?): PGPPrivateKey? {
        enforceArgon2Policy(key.s2K)
        return key.extractPrivateKey(decryptor(passphrase))
    }

    private class Guarded(
        private val inner: PBESecretKeyDecryptor,
        passphrase: CharArray?,
        provider: BcPGPDigestCalculatorProvider
    ) : PBESecretKeyDecryptor(passphrase, provider) {
        private val typed = passphrase

        override fun makeKeyFromPassPhrase(keyAlgorithm: Int, s2k: S2K?): ByteArray {
            // 4.9.0 (item 20, #152): a key gpg exported in mode 1003. The S2K
            // is inside the S-expression, so there is no key to derive here.
            if (s2k != null && s2k.type == S2K.GNU_DUMMY_S2K && s2k.protectionMode == GNU_MODE_AGENT) return AGENT_FORM
            enforceArgon2Policy(s2k)
            return inner.makeKeyFromPassPhrase(keyAlgorithm, s2k)
        }

        override fun getChecksumCalculator(hashAlgorithm: Int): PGPDigestCalculator =
            inner.getChecksumCalculator(hashAlgorithm)

        override fun recoverKeyData(
            encAlgorithm: Int, key: ByteArray, iv: ByteArray, keyData: ByteArray, keyOff: Int, keyLen: Int
        ): ByteArray =
            if (key === AGENT_FORM) GnuAgentSecret.recover(keyData.copyOfRange(keyOff, keyOff + keyLen), typed)
            else inner.recoverKeyData(encAlgorithm, key, iv, keyData, keyOff, keyLen)

        override fun recoverKeyData(
            encAlgorithm: Int, aeadAlgorithm: Int, s2kKey: ByteArray, iv: ByteArray,
            packetTag: Int, keyVersion: Int, keyData: ByteArray, pubkeyData: ByteArray
        ): ByteArray = inner.recoverKeyData(encAlgorithm, aeadAlgorithm, s2kKey, iv, packetTag, keyVersion, keyData, pubkeyData)
    }
}
