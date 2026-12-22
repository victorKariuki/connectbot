/*
 * ConnectBot: simple, powerful, open-source SSH client for Android
 * Copyright 2007-2026 Kenny Root
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.connectbot.util

import org.connectbot.data.entity.Pubkey
import org.connectbot.sshlib.SshKeys
import timber.log.Timber
import java.security.Key
import java.security.KeyFactory
import java.security.KeyPair
import java.security.NoSuchAlgorithmException
import java.security.PrivateKey
import java.security.PublicKey
import java.security.spec.InvalidKeySpecException
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Arrays

object PubkeyUtils {
    private const val TAG = "CB.PubkeyUtils"

    // Size in bytes of salt to use.
    private const val SALT_SIZE = 8

    // Number of iterations for password hashing. PKCS#5 recommends 1000
    private const val ITERATIONS = 1000

    fun formatKey(key: Key): String {
        val algo = key.algorithm
        val fmt = key.format
        val encoded = key.encoded
        return "Key[algorithm=" + algo + ", format=" + fmt +
            ", bytes=" + encoded.size + "]"
    }

    /** Encrypts with the current (v3) format. */
    @Throws(Exception::class)
    private fun encrypt(cleartext: ByteArray?, secret: String): ByteArray {
        val data = cleartext ?: throw IllegalArgumentException("Encryption failed: cleartext is null")
        return Encryptor.encryptV3(secret, data)
    }

    /**
     * Decrypts a stored blob. The format is chosen by its magic prefix: "CB3" is v3, "CB2" is v2,
     * and anything else is the legacy format (8-byte salt, 1000 SHA-256 rounds). A matching v3 or
     * v2 magic never falls through to another format: a failed decryption throws.
     */
    @Throws(Exception::class)
    private fun decrypt(saltAndCiphertext: ByteArray, secret: String): ByteArray? {
        // A legacy blob's random 8-byte salt can begin with a magic prefix by chance (about 2^-24),
        // so if a magic-prefixed decrypt fails, retry as legacy and rethrow the original error if that fails too.
        val versioned: Exception? = try {
            if (Encryptor.hasMagic(saltAndCiphertext, Encryptor.V3_MAGIC)) {
                return Encryptor.decryptV3(saltAndCiphertext, secret)
            }
            if (Encryptor.hasMagic(saltAndCiphertext, Encryptor.V2_MAGIC)) {
                return Encryptor.decryptV2(saltAndCiphertext, secret)
                    ?: throw IllegalArgumentException("Truncated v2 key blob")
            }
            null
        } catch (e: Exception) {
            e
        }
        try {
            return decryptLegacy(saltAndCiphertext, secret)
        } catch (legacyError: Exception) {
            if (versioned != null) throw versioned
            throw legacyError
        }
    }

    @Throws(Exception::class)
    private fun decryptLegacy(saltAndCiphertext: ByteArray, secret: String): ByteArray? {
        val salt = ByteArray(SALT_SIZE)
        val ciphertext = ByteArray(saltAndCiphertext.size - salt.size)

        System.arraycopy(saltAndCiphertext, 0, salt, 0, salt.size)
        System.arraycopy(saltAndCiphertext, salt.size, ciphertext, 0, ciphertext.size)

        return Encryptor.decrypt(salt, ITERATIONS, secret, ciphertext)
    }

    @Throws(Exception::class)
    fun getEncodedPrivate(pk: PrivateKey, secret: String?): ByteArray {
        val encoded = pk.encoded
        if (secret == null || secret.isEmpty()) {
            return encoded
        }
        return encrypt(pk.encoded, secret)
    }

    @Throws(NoSuchAlgorithmException::class, InvalidKeySpecException::class)
    fun decodePrivate(encoded: ByteArray?, keyType: String?): PrivateKey? {
        val privateKeyBytes = encoded ?: throw InvalidKeySpecException("Missing private key data")
        val sshKeyType = SshKeyType.fromStoredType(keyType)
            ?: throw NoSuchAlgorithmException("Unsupported key type: $keyType")
        val algorithm = sshKeyType.keyFactoryAlgorithm
            ?: throw NoSuchAlgorithmException("Unsupported key type: $keyType")
        val privKeySpec = PKCS8EncodedKeySpec(privateKeyBytes)
        val kf = KeyFactory.getInstance(algorithm)
        return kf.generatePrivate(privKeySpec)
    }

    @Throws(Exception::class)
    fun decodePrivate(encoded: ByteArray, keyType: String?, secret: String?): PrivateKey? = if (secret != null && secret.isNotEmpty()) {
        decodePrivate(
            decrypt(encoded, secret),
            keyType,
        )
    } else {
        decodePrivate(encoded, keyType)
    }

    @Throws(NoSuchAlgorithmException::class, InvalidKeySpecException::class)
    fun decodePublic(encoded: ByteArray?, keyType: String?): PublicKey {
        val publicKeyBytes = encoded ?: throw InvalidKeySpecException("Missing public key data")
        val sshKeyType = SshKeyType.fromStoredType(keyType)
            ?: throw NoSuchAlgorithmException("Unsupported key type: $keyType")
        val algorithm = sshKeyType.keyFactoryAlgorithm
            ?: throw NoSuchAlgorithmException("Unsupported key type: $keyType")
        val pubKeySpec = X509EncodedKeySpec(publicKeyBytes)
        val kf = KeyFactory.getInstance(algorithm)
        return kf.generatePublic(pubKeySpec)
    }

    @Throws(BadPasswordException::class, InvalidKeySpecException::class)
    fun convertToKeyPair(pubkey: Pubkey, password: String?): KeyPair? {
        if ("IMPORTED" == pubkey.type) {
            // load specific key using pem format
            try {
                return SshKeys.decodePemPrivateKey(
                    String(pubkey.privateKey!!, charset("UTF-8")),
                    password,
                )
            } catch (e: Exception) {
                Timber.e(e, "Cannot decode imported key")
                throw BadPasswordException()
            }
        } else {
            // load using internal generated format
            try {
                val privKey = decodePrivate(pubkey.privateKey!!, pubkey.type, password)
                val pubKey = decodePublic(pubkey.publicKey, pubkey.type)
                Timber.d("Unlocked key " + formatKey(pubKey))

                return KeyPair(pubKey, privKey)
            } catch (e: Exception) {
                if (!pubkey.encrypted) throw InvalidKeySpecException("Cannot decode stored key", e)
                Timber.e(e, "Cannot decode pubkey from database")
                throw BadPasswordException()
            }
        }
    }

    /**
     * Returns true when a stored private key blob is in the current (v3, "CB3") format. Legacy and
     * v2 blobs return false, as does a null blob.
     */
    fun isCurrentFormat(privateKey: ByteArray?): Boolean =
        privateKey != null && Encryptor.hasMagic(privateKey, Encryptor.V3_MAGIC)

    class BadPasswordException : Exception()
}
