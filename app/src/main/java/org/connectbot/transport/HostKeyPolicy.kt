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

/**
 * Returns true when the fingerprint the user typed matches the expected fingerprint.
 * Surrounding whitespace is ignored and the comparison is case-insensitive.
 */
internal fun fingerprintMatches(typed: String, expected: String): Boolean {
    val normalizedExpected = expected.trim()
    if (normalizedExpected.isEmpty()) return false
    return typed.trim().equals(normalizedExpected, ignoreCase = true)
}

/**
 * Keeps only the extra host keys whose algorithm equals the verified host key's algorithm.
 * Returns an empty list when no key was verified.
 */
internal fun <T> selectExtraHostKeys(
    verifiedAlgorithm: String?,
    keys: List<T>,
    algorithmOf: (T) -> String,
): List<T> {
    if (verifiedAlgorithm == null) return emptyList()
    return keys.filter { algorithmOf(it) == verifiedAlgorithm }
}
