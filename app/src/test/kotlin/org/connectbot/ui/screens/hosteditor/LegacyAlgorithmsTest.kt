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

package org.connectbot.ui.screens.hosteditor

import org.connectbot.data.entity.HostCryptoConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LegacyAlgorithmsTest {
    @Test
    fun legacyNamesAreCbcTripleDesAndSha1() {
        assertTrue(isLegacyAlgorithm("aes128-cbc"))
        assertTrue(isLegacyAlgorithm("3des-cbc"))
        assertTrue(isLegacyAlgorithm("hmac-sha1"))
        assertTrue(isLegacyAlgorithm("diffie-hellman-group14-sha1"))
    }

    @Test
    fun modernNamesAreNotLegacy() {
        assertFalse(isLegacyAlgorithm("aes256-gcm@openssh.com"))
        assertFalse(isLegacyAlgorithm("chacha20-poly1305@openssh.com"))
        assertFalse(isLegacyAlgorithm("hmac-sha2-256"))
        assertFalse(isLegacyAlgorithm("curve25519-sha256"))
        assertFalse(isLegacyAlgorithm("ssh-ed25519"))
    }

    @Test
    fun visibilityHidesLegacyUnlessAllowed() {
        assertFalse(isAlgorithmVisible("aes128-cbc", legacyVisible = false))
        assertTrue(isAlgorithmVisible("aes128-cbc", legacyVisible = true))
        assertTrue(isAlgorithmVisible("aes256-gcm@openssh.com", legacyVisible = false))
    }

    @Test
    fun defaultAndModernPresetsDoNotEnableLegacy() {
        assertFalse(HostCryptoConfig(preset = "DEFAULT").enablesLegacyAlgorithms())
        assertFalse(HostCryptoConfig(preset = "FUTURE").enablesLegacyAlgorithms())
        assertFalse(HostCryptoConfig(preset = "FIPS").enablesLegacyAlgorithms())
    }

    @Test
    fun legacyPresetEnablesLegacy() {
        assertTrue(HostCryptoConfig(preset = "LEGACY").enablesLegacyAlgorithms())
    }

    @Test
    fun customAddedLegacyEnablesLegacy() {
        val config = HostCryptoConfig(preset = "CUSTOM", cipher = "+aes128-cbc")
        assertTrue(config.enablesLegacyAlgorithms())
    }

    @Test
    fun customExcludedLegacyDoesNotEnableLegacy() {
        val config = HostCryptoConfig(preset = "CUSTOM", mac = "-hmac-sha1")
        assertFalse(config.enablesLegacyAlgorithms())
    }

    @Test
    fun customExactListWithLegacyEnablesLegacy() {
        val config = HostCryptoConfig(preset = "CUSTOM", mac = "=hmac-sha2-256,hmac-sha1")
        assertTrue(config.enablesLegacyAlgorithms())
    }

    @Test
    fun malformedExpressionDoesNotCrash() {
        val config = HostCryptoConfig(preset = "CUSTOM", kex = "=,,")
        assertFalse(config.enablesLegacyAlgorithms())
    }

    @Test
    fun filterKeepsOnlyModernNamesWhenLegacyHidden() {
        val catalog = listOf("aes256-gcm@openssh.com", "aes128-cbc", "hmac-sha2-256", "hmac-sha1")
        val visible = catalog.filter { isAlgorithmVisible(it, legacyVisible = false) }
        assertEquals(listOf("aes256-gcm@openssh.com", "hmac-sha2-256"), visible)
    }
}
