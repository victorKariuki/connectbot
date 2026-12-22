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

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/*
 * This class is from:
 *
 * Encryptor.java
 * Copyright 2008 Zach Scrivena
 * zachscrivena@gmail.com
 * http://zs.freeshell.org/
 */

/**
 * Perform AES-128 encryption.
 */
object Encryptor {
    /** name of the character set to use for converting between characters and bytes  */
    private const val CHARSET_NAME = "UTF-8"

    /** random number generator algorithm  */
    private const val RNG_ALGORITHM = "SHA1PRNG"

    /** message digest algorithm (must be sufficiently long to provide the key and initialization vector)  */
    private const val DIGEST_ALGORITHM = "SHA-256"

    /** key algorithm (must be compatible with CIPHER_ALGORITHM)  */
    private const val KEY_ALGORITHM = "AES"

    /** cipher algorithm (must be compatible with KEY_ALGORITHM)  */
    private const val CIPHER_ALGORITHM = "AES/CBC/PKCS5Padding"

    /**
     * Encrypt the specified cleartext using the given password.
     * With the correct salt, number of iterations, and password, the decrypt() method reverses
     * the effect of this method.
     * This method generates and uses a random salt, and the user-specified number of iterations
     * and password to create a 16-byte secret key and 16-byte initialization vector.
     * The secret key and initialization vector are then used in the AES-128 cipher to encrypt
     * the given cleartext.
     *
     * @param salt
     * salt that was used in the encryption (to be populated)
     * @param iterations
     * number of iterations to use in salting
     * @param password
     * password to be used for encryption
     * @param cleartext
     * cleartext to be encrypted
     * @return
     * ciphertext
     * @throws Exception
     * on any error encountered in encryption
     */
    @Deprecated(
        "Writes the legacy SHA1PRNG/AES-CBC format with no integrity check. " +
            "Use encryptV3 for new data; this is kept only so tests can produce legacy blobs.",
    )
    @Throws(Exception::class)
    fun encrypt(
        salt: ByteArray,
        iterations: Int,
        password: String,
        cleartext: ByteArray?,
    ): ByteArray? {
        /* generate salt randomly */
        SecureRandom.getInstance(RNG_ALGORITHM).nextBytes(salt)

        /* compute key and initialization vector */
        val shaDigest = MessageDigest.getInstance(DIGEST_ALGORITHM)
        var pw = password.toByteArray(charset(CHARSET_NAME))

        for (i in 0..<iterations) {
            /* add salt */
            val salted = ByteArray(pw.size + salt.size)
            System.arraycopy(pw, 0, salted, 0, pw.size)
            System.arraycopy(salt, 0, salted, pw.size, salt.size)
            Arrays.fill(pw, 0x00.toByte())

            /* compute SHA-256 digest */
            shaDigest.reset()
            pw = shaDigest.digest(salted)
            Arrays.fill(salted, 0x00.toByte())
        }

        /* extract the 16-byte key and initialization vector from the SHA-256 digest */
        val key = ByteArray(16)
        val iv = ByteArray(16)
        System.arraycopy(pw, 0, key, 0, 16)
        System.arraycopy(pw, 16, iv, 0, 16)
        Arrays.fill(pw, 0x00.toByte())

        /* perform AES-128 encryption */
        val cipher = Cipher.getInstance(CIPHER_ALGORITHM)

        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(key, KEY_ALGORITHM),
            IvParameterSpec(iv),
        )

        Arrays.fill(key, 0x00.toByte())
        Arrays.fill(iv, 0x00.toByte())

        return cipher.doFinal(cleartext)
    }

    /**
     * Decrypt the specified ciphertext using the given password.
     * With the correct salt, number of iterations, and password, this method reverses the effect
     * of the encrypt() method.
     * This method uses the user-specified salt, number of iterations, and password
     * to recreate the 16-byte secret key and 16-byte initialization vector.
     * The secret key and initialization vector are then used in the AES-128 cipher to decrypt
     * the given ciphertext.
     *
     * @param salt
     * salt to be used in decryption
     * @param iterations
     * number of iterations to use in salting
     * @param password
     * password to be used for decryption
     * @param ciphertext
     * ciphertext to be decrypted
     * @return
     * cleartext
     * @throws Exception
     * on any error encountered in decryption
     */
    @Throws(Exception::class)
    fun decrypt(
        salt: ByteArray,
        iterations: Int,
        password: String,
        ciphertext: ByteArray?,
    ): ByteArray? {
        /* compute key and initialization vector */
        val shaDigest = MessageDigest.getInstance(DIGEST_ALGORITHM)
        var pw = password.toByteArray(charset(CHARSET_NAME))

        for (i in 0..<iterations) {
            /* add salt */
            val salted = ByteArray(pw.size + salt.size)
            System.arraycopy(pw, 0, salted, 0, pw.size)
            System.arraycopy(salt, 0, salted, pw.size, salt.size)
            Arrays.fill(pw, 0x00.toByte())

            /* compute SHA-256 digest */
            shaDigest.reset()
            pw = shaDigest.digest(salted)
            Arrays.fill(salted, 0x00.toByte())
        }

        /* extract the 16-byte key and initialization vector from the SHA-256 digest */
        val key = ByteArray(16)
        val iv = ByteArray(16)
        System.arraycopy(pw, 0, key, 0, 16)
        System.arraycopy(pw, 16, iv, 0, 16)
        Arrays.fill(pw, 0x00.toByte())

        /* perform AES-128 decryption */
        val cipher = Cipher.getInstance(CIPHER_ALGORITHM)

        cipher.init(
            Cipher.DECRYPT_MODE,
            SecretKeySpec(key, KEY_ALGORITHM),
            IvParameterSpec(iv),
        )

        Arrays.fill(key, 0x00.toByte())
        Arrays.fill(iv, 0x00.toByte())

        return cipher.doFinal(ciphertext)
    }

    /** Magic prefix that marks the v2 key-encryption format ("CB2"). */
    val V2_MAGIC: ByteArray = byteArrayOf(0x43, 0x42, 0x32)

    /** Salt size in bytes for the v2 format. */
    const val V2_SALT_SIZE = 16

    /** PBKDF2 iteration count for the v2 format (OWASP guidance for PBKDF2-HMAC-SHA256). */
    private const val V2_ITERATIONS = 600_000

    /**
     * Encrypt with the v2 format: magic || salt || AES-256-CBC ciphertext.
     * The key and IV are derived with PBKDF2-HMAC-SHA256 using a random 16-byte salt.
     */
    @Throws(Exception::class)
    fun encryptV2(password: String, cleartext: ByteArray): ByteArray {
        val salt = ByteArray(V2_SALT_SIZE)
        SecureRandom().nextBytes(salt)

        val material = deriveV2(password, salt)
        try {
            val cipher = Cipher.getInstance(CIPHER_ALGORITHM)
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(material.copyOfRange(0, 32), KEY_ALGORITHM),
                IvParameterSpec(material.copyOfRange(32, 48)),
            )
            val ciphertext = cipher.doFinal(cleartext)
            return V2_MAGIC + salt + ciphertext
        } finally {
            Arrays.fill(material, 0x00.toByte())
        }
    }

    /**
     * Decrypt a v2 blob (magic || salt || ciphertext). Returns null if the blob is not v2.
     */
    @Throws(Exception::class)
    fun decryptV2(data: ByteArray, password: String): ByteArray? {
        if (data.size < V2_MAGIC.size + V2_SALT_SIZE || !data.copyOfRange(0, V2_MAGIC.size).contentEquals(V2_MAGIC)) {
            return null
        }
        val salt = data.copyOfRange(V2_MAGIC.size, V2_MAGIC.size + V2_SALT_SIZE)
        val ciphertext = data.copyOfRange(V2_MAGIC.size + V2_SALT_SIZE, data.size)

        val material = deriveV2(password, salt)
        try {
            val cipher = Cipher.getInstance(CIPHER_ALGORITHM)
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(material.copyOfRange(0, 32), KEY_ALGORITHM),
                IvParameterSpec(material.copyOfRange(32, 48)),
            )
            return cipher.doFinal(ciphertext)
        } finally {
            Arrays.fill(material, 0x00.toByte())
        }
    }

    /**
     * Magic prefix for the v3 format ("CB3"). Layout:
     * magic(3) || salt(16) || nonce(12) || AES-256-GCM ciphertext || tag(16).
     * AAD for GCM is magic || salt, so changing either fails authentication.
     */
    val V3_MAGIC: ByteArray = byteArrayOf(0x43, 0x42, 0x33)

    /** Salt size in bytes for the v3 format. */
    const val V3_SALT_SIZE = 16

    /** GCM nonce size in bytes for the v3 format (96-bit, the NIST recommended size). */
    const val V3_NONCE_SIZE = 12

    /** GCM authentication tag length in bits for the v3 format. */
    private const val V3_TAG_BITS = 128

    /** GCM authentication tag length in bytes, appended to the ciphertext. */
    private const val V3_TAG_BYTES = V3_TAG_BITS / 8

    /** Total bytes before the ciphertext: magic, salt and nonce. */
    private const val V3_HEADER_SIZE = 3 + V3_SALT_SIZE + V3_NONCE_SIZE

    /** PBKDF2-HMAC-SHA256 iterations for the v3 master secret. */
    private const val V3_ITERATIONS = 600_000

    /** Master secret length in bytes, fed into HKDF. */
    private const val V3_MASTER_SIZE = 32

    /** AES key length in bytes (AES-256). */
    private const val V3_KEY_SIZE = 32

    /** HKDF info string that binds the derived key to this format. */
    private val V3_KEY_INFO: ByteArray = "connectbot-key-v3".toByteArray(Charsets.US_ASCII)

    private const val GCM_CIPHER_ALGORITHM = "AES/GCM/NoPadding"

    private const val HMAC_ALGORITHM = "HmacSHA256"

    /** Returns true if [data] starts with [magic]. */
    fun hasMagic(data: ByteArray, magic: ByteArray): Boolean = data.size >= magic.size &&
        data.copyOfRange(0, magic.size).contentEquals(magic)

    /**
     * Encrypt with the v3 format: magic || salt || nonce || (ciphertext || tag).
     *
     * Derivation:
     * 1. master = PBKDF2-HMAC-SHA256(password, salt, 600000, 32 bytes)
     * 2. key = HKDF-SHA256(ikm = master, salt = salt, info = "connectbot-key-v3", 32 bytes)
     * 3. AES-256-GCM with a fresh 12-byte nonce, AAD = magic || salt.
     */
    @Throws(Exception::class)
    fun encryptV3(password: String, cleartext: ByteArray): ByteArray {
        val random = SecureRandom()
        val salt = ByteArray(V3_SALT_SIZE).also { random.nextBytes(it) }
        val nonce = ByteArray(V3_NONCE_SIZE).also { random.nextBytes(it) }
        val header = V3_MAGIC + salt

        val key = deriveV3Key(password, salt)
        try {
            val cipher = Cipher.getInstance(GCM_CIPHER_ALGORITHM)
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(key, KEY_ALGORITHM),
                GCMParameterSpec(V3_TAG_BITS, nonce),
            )
            cipher.updateAAD(header)
            val ciphertext = cipher.doFinal(cleartext)
            return header + nonce + ciphertext
        } finally {
            Arrays.fill(key, 0x00.toByte())
        }
    }

    /**
     * Decrypt a v3 blob. Throws if the blob is malformed, the password is wrong, or any byte
     * of the header, salt, nonce, ciphertext or tag was modified.
     */
    @Throws(Exception::class)
    fun decryptV3(data: ByteArray, password: String): ByteArray {
        require(hasMagic(data, V3_MAGIC) && data.size >= V3_HEADER_SIZE + V3_TAG_BYTES) {
            "Not a valid v3 key blob"
        }
        val header = data.copyOfRange(0, V3_MAGIC.size + V3_SALT_SIZE)
        val salt = data.copyOfRange(V3_MAGIC.size, V3_MAGIC.size + V3_SALT_SIZE)
        val nonce = data.copyOfRange(V3_MAGIC.size + V3_SALT_SIZE, V3_HEADER_SIZE)
        val ciphertext = data.copyOfRange(V3_HEADER_SIZE, data.size)

        val key = deriveV3Key(password, salt)
        try {
            val cipher = Cipher.getInstance(GCM_CIPHER_ALGORITHM)
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(key, KEY_ALGORITHM),
                GCMParameterSpec(V3_TAG_BITS, nonce),
            )
            cipher.updateAAD(header)
            return cipher.doFinal(ciphertext)
        } finally {
            Arrays.fill(key, 0x00.toByte())
        }
    }

    /** PBKDF2 to a 32-byte master secret, then HKDF-SHA256 to the AES key. */
    private fun deriveV3Key(password: String, salt: ByteArray): ByteArray {
        val master = pbkdf2Sha256(password, salt, V3_ITERATIONS, V3_MASTER_SIZE)
        try {
            return hkdfSha256(master, salt, V3_KEY_INFO, V3_KEY_SIZE)
        } finally {
            Arrays.fill(master, 0x00.toByte())
        }
    }

    private fun pbkdf2Sha256(password: String, salt: ByteArray, iterations: Int, lengthBytes: Int): ByteArray {
        val spec = PBEKeySpec(password.toCharArray(), salt, iterations, lengthBytes * 8)
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    /**
     * HKDF-SHA256 (RFC 5869) built on javax.crypto.Mac.
     * Extract: PRK = HMAC(salt, ikm). Expand: T(i) = HMAC(PRK, T(i-1) || info || i).
     */
    private fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val mac = Mac.getInstance(HMAC_ALGORITHM)

        mac.init(SecretKeySpec(salt, HMAC_ALGORITHM))
        val prk = mac.doFinal(ikm)
        try {
            mac.init(SecretKeySpec(prk, HMAC_ALGORITHM))
            val okm = ByteArray(length)
            var previous = ByteArray(0)
            var offset = 0
            var counter = 1
            while (offset < length) {
                mac.update(previous)
                mac.update(info)
                mac.update(counter.toByte())
                previous = mac.doFinal()
                val n = minOf(previous.size, length - offset)
                System.arraycopy(previous, 0, okm, offset, n)
                offset += n
                counter++
            }
            return okm
        } finally {
            Arrays.fill(prk, 0x00.toByte())
        }
    }

    /** Derive 48 bytes: 32-byte AES-256 key followed by a 16-byte IV. */
    private fun deriveV2(password: String, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(password.toCharArray(), salt, V2_ITERATIONS, 48 * 8)
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }
}
