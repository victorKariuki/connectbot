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
import org.connectbot.sshlib.AlgorithmCategory

/** Returns true for algorithm names that use CBC mode, 3DES, or SHA-1. */
internal fun isLegacyAlgorithm(name: String): Boolean {
    val lower = name.lowercase()
    return lower.contains("-cbc") || lower.contains("3des") || lower.contains("sha1")
}

/** Legacy names stay selectable only when the host already has a legacy algorithm enabled. */
internal fun isAlgorithmVisible(name: String, legacyVisible: Boolean): Boolean = legacyVisible || !isLegacyAlgorithm(name)

/** True when the saved configuration enables a legacy algorithm, directly or through the LEGACY preset. */
internal fun HostCryptoConfig.enablesLegacyAlgorithms(): Boolean {
    if (preset == "LEGACY") return true
    if (preset != "CUSTOM") return false
    return AlgorithmCategory.entries.any { category ->
        runCatching { algorithmRules(expression(category).orEmpty()) }
            .getOrDefault(emptyList())
            .any { it.operation != '-' && isLegacyAlgorithm(it.name) }
    }
}
