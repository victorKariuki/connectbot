/*
 * ConnectBot: simple, powerful, open-source SSH client for Android
 * Copyright 2026 Kenny Root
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

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator

class EncryptorV3Test {

    private val cleartext = "-----BEGIN PRIVATE KEY-----test-key-material".toByteArray()

    private val saltStart = Encryptor.V3_MAGIC.size
    private val nonceStart = saltStart + Encryptor.V3_SALT_SIZE
    private val ciphertextStart = nonceStart + Encryptor.V3_NONCE_SIZE

    private fun flipByte(blob: ByteArray, index: Int): ByteArray = blob.copyOf().also {
        it[index] = (it[index].toInt() xor 0x01).toByte()
    }

    @Test
    fun v3RoundTrip() {
        val blob = Encryptor.encryptV3("correct horse", cleartext)

        assertTrue(Encryptor.hasMagic(blob, Encryptor.V3_MAGIC))
        assertArrayEquals(cleartext, Encryptor.decryptV3(blob, "correct horse"))
    }

    @Test
    fun v3LayoutIsMagicSaltNonceCiphertextTag() {
        val blob = Encryptor.encryptV3("pw", cleartext)

        // magic(3) + salt(16) + nonce(12) + ciphertext(same length as cleartext for GCM) + tag(16)
        assertEquals(3 + 16 + 12 + cleartext.size + 16, blob.size)
        assertArrayEquals(byteArrayOf(0x43, 0x42, 0x33), blob.copyOfRange(0, 3))
    }

    @Test
    fun v3UsesFreshSaltAndNonceEachCall() {
        val first = Encryptor.encryptV3("pw", cleartext)
        val second = Encryptor.encryptV3("pw", cleartext)

        assertFalse(first.copyOfRange(saltStart, nonceStart).contentEquals(second.copyOfRange(saltStart, nonceStart)))
        assertFalse(first.copyOfRange(nonceStart, ciphertextStart).contentEquals(second.copyOfRange(nonceStart, ciphertextStart)))
        assertFalse(first.contentEquals(second))
    }

    @Test
    fun v3TamperedCiphertextFails() {
        val blob = Encryptor.encryptV3("pw", cleartext)

        assertThrows(Exception::class.java) { Encryptor.decryptV3(flipByte(blob, ciphertextStart), "pw") }
    }

    @Test
    fun v3TamperedTagFails() {
        val blob = Encryptor.encryptV3("pw", cleartext)

        assertThrows(Exception::class.java) { Encryptor.decryptV3(flipByte(blob, blob.size - 1), "pw") }
    }

    @Test
    fun v3TamperedSaltFails() {
        val blob = Encryptor.encryptV3("pw", cleartext)

        assertThrows(Exception::class.java) { Encryptor.decryptV3(flipByte(blob, saltStart), "pw") }
    }

    @Test
    fun v3TamperedNonceFails() {
        val blob = Encryptor.encryptV3("pw", cleartext)

        assertThrows(Exception::class.java) { Encryptor.decryptV3(flipByte(blob, nonceStart), "pw") }
    }

    @Test
    fun v3WrongPasswordFails() {
        val blob = Encryptor.encryptV3("right", cleartext)

        assertThrows(Exception::class.java) { Encryptor.decryptV3(blob, "wrong") }
    }

    @Test
    fun v3TruncatedBlobIsRejected() {
        val blob = Encryptor.encryptV3("pw", cleartext)

        assertThrows(IllegalArgumentException::class.java) {
            Encryptor.decryptV3(blob.copyOfRange(0, 30), "pw")
        }
    }

    @Test
    fun v3StoredKeyRoundTripsThroughPubkeyUtils() {
        val keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val stored = PubkeyUtils.getEncodedPrivate(keyPair.private, "passphrase")

        assertTrue(Encryptor.hasMagic(stored, Encryptor.V3_MAGIC))
        val restored = PubkeyUtils.decodePrivate(stored, "Ed25519", "passphrase")
        assertNotNull(restored)
        assertThrows(Exception::class.java) { PubkeyUtils.decodePrivate(stored, "Ed25519", "wrong") }
    }

    @Test
    fun v2BlobStillDecryptsThroughPubkeyUtils() {
        val keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val v2Blob = Encryptor.encryptV2("passphrase", keyPair.private.encoded)

        assertNotNull(PubkeyUtils.decodePrivate(v2Blob, "Ed25519", "passphrase"))
    }

    @Test
    fun legacyBlobStillDecryptsThroughPubkeyUtils() {
        val keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val salt = ByteArray(8)

        @Suppress("DEPRECATION")
        val legacy = Encryptor.encrypt(salt, 1000, "passphrase", keyPair.private.encoded)!!
        val legacyBlob = salt + legacy

        assertFalse(Encryptor.hasMagic(legacyBlob, Encryptor.V3_MAGIC))
        assertNotNull(PubkeyUtils.decodePrivate(legacyBlob, "Ed25519", "passphrase"))
    }
}
