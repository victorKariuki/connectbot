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

package org.connectbot.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HostKeyPolicyTest {

    private val expected = "SHA256:abcDEF123+/xyz"

    @Test
    fun fingerprintMatchesExactText() {
        assertTrue(fingerprintMatches(expected, expected))
    }

    @Test
    fun fingerprintMatchesIgnoresCaseAndSurroundingWhitespace() {
        assertTrue(fingerprintMatches("  sha256:abcdef123+/XYZ\n", expected))
    }

    @Test
    fun fingerprintRejectsDifferentText() {
        assertFalse(fingerprintMatches("SHA256:abcDEF123+/xy", expected))
        assertFalse(fingerprintMatches("", expected))
        assertFalse(fingerprintMatches("   ", expected))
    }

    @Test
    fun fingerprintRejectsWhenExpectedIsBlank() {
        assertFalse(fingerprintMatches("", ""))
        assertFalse(fingerprintMatches("   ", "  "))
    }

    @Test
    fun selectExtraHostKeysKeepsOnlyVerifiedAlgorithm() {
        val keys = listOf("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ssh-ed25519")

        val selected = selectExtraHostKeys("ssh-ed25519", keys) { it }

        assertEquals(listOf("ssh-ed25519", "ssh-ed25519"), selected)
    }

    @Test
    fun selectExtraHostKeysReturnsEmptyWithoutVerifiedKey() {
        val keys = listOf("ssh-ed25519", "ssh-rsa")

        assertEquals(emptyList<String>(), selectExtraHostKeys(null, keys) { it })
    }

    @Test
    fun selectExtraHostKeysReturnsEmptyWhenNoAlgorithmMatches() {
        assertEquals(emptyList<String>(), selectExtraHostKeys("ssh-rsa", listOf("ssh-ed25519")) { it })
    }
}
