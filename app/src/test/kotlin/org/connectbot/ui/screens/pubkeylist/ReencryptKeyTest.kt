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

package org.connectbot.ui.screens.pubkeylist

import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.connectbot.data.PubkeyRepository
import org.connectbot.data.entity.KeyStorageType
import org.connectbot.data.entity.Pubkey
import org.connectbot.di.CoroutineDispatchers
import org.connectbot.util.BiometricKeyManager
import org.connectbot.util.Encryptor
import org.connectbot.util.PubkeyUtils
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.ArgumentCaptor
import org.mockito.ArgumentMatchers.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.robolectric.RobolectricTestRunner
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

@RunWith(RobolectricTestRunner::class)
@OptIn(ExperimentalCoroutinesApi::class)
class ReencryptKeyTest {
    private val dispatcher = UnconfinedTestDispatcher()
    private val dispatchers = CoroutineDispatchers(default = dispatcher, io = dispatcher, main = dispatcher)
    private val passphrase = "correct horse"

    @Before
    fun setUp() {
        Dispatchers.setMain(dispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    /** A passphrase-protected key in the CB2 format, which re-encrypt should upgrade to CB3. */
    private fun legacyPubkey(): Pubkey {
        val pair = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val plaintext = PubkeyUtils.getEncodedPrivate(pair.private, null)
        return Pubkey(
            nickname = "old",
            type = "EC",
            storageType = KeyStorageType.EXPORTABLE,
            privateKey = Encryptor.encryptV2(passphrase, plaintext),
            publicKey = pair.public.encoded,
            encrypted = true,
            startup = false,
            confirmation = false,
            createdDate = 1,
        )
    }

    private fun newModel(repository: PubkeyRepository) = PubkeyListViewModel(
        ApplicationProvider.getApplicationContext(),
        repository,
        dispatchers,
        mock(BiometricKeyManager::class.java),
    )

    @Test
    fun wrongPassphraseLeavesStoredKeyUnchanged() = runTest {
        val key = legacyPubkey()
        val repository = mock(PubkeyRepository::class.java)
        `when`(repository.observeAll()).thenReturn(MutableStateFlow(emptyList()))
        `when`(repository.getById(key.id)).thenReturn(key)
        val model = newModel(repository)

        model.reencryptKey(key, "wrong passphrase")

        assertNull(model.uiState.value.notice)
        assertNotNull(model.uiState.value.error)
        verify(repository, never()).save(any<Pubkey>() ?: key)
    }

    @Test
    fun correctPassphraseWritesCurrentFormatBlob() = runTest {
        val key = legacyPubkey()
        val repository = mock(PubkeyRepository::class.java)
        `when`(repository.observeAll()).thenReturn(MutableStateFlow(emptyList()))
        `when`(repository.getById(key.id)).thenReturn(key)
        val model = newModel(repository)

        model.reencryptKey(key, passphrase)

        val captor = ArgumentCaptor.forClass(Pubkey::class.java)
        verify(repository).save(captor.capture() ?: key)
        val saved = captor.value
        assertTrue(PubkeyUtils.isCurrentFormat(saved.privateKey))
        assertArrayEquals(key.publicKey, saved.publicKey)
        assertNotNull(model.uiState.value.notice)
        assertNull(model.uiState.value.error)
    }

    @Test
    fun emptyPassphraseIsRejectedWithoutSaving() = runTest {
        val key = legacyPubkey()
        val repository = mock(PubkeyRepository::class.java)
        `when`(repository.observeAll()).thenReturn(MutableStateFlow(emptyList()))
        `when`(repository.getById(key.id)).thenReturn(key)
        val model = newModel(repository)

        model.reencryptKey(key, "")

        assertEquals(null, model.uiState.value.notice)
        verify(repository, never()).save(any<Pubkey>() ?: key)
    }
}
