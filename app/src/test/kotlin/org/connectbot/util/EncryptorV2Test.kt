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
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class EncryptorV2Test {

    private val cleartext = "-----BEGIN PRIVATE KEY-----test-key-material".toByteArray()

    @Test
    fun v2RoundTrip() {
        val blob = Encryptor.encryptV2("correct horse", cleartext)

        assertArrayEquals(Encryptor.V2_MAGIC, blob.copyOfRange(0, Encryptor.V2_MAGIC.size))
        assertArrayEquals(cleartext, Encryptor.decryptV2(blob, "correct horse"))
    }

    @Test
    fun v2UsesFreshSaltEachTime() {
        val first = Encryptor.encryptV2("pw", cleartext)
        val second = Encryptor.encryptV2("pw", cleartext)

        assertFalse(first.contentEquals(second))
    }

    @Test
    fun v2WrongPasswordFails() {
        val blob = Encryptor.encryptV2("right", cleartext)

        assertThrows(Exception::class.java) { Encryptor.decryptV2(blob, "wrong") }
    }

    @Test
    @Suppress("DEPRECATION")
    fun legacyBlobIsNotV2() {
        val salt = ByteArray(8)
        val legacy = Encryptor.encrypt(salt, 1000, "pw", cleartext)!!
        val blob = salt + legacy

        assertNull(Encryptor.decryptV2(blob, "pw"))
    }
}
