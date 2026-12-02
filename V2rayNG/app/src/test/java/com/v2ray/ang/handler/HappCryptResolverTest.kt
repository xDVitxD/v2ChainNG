package com.v2ray.ang.handler

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class HappCryptResolverTest {

    private val sampleUrl = "https://sub.example.com/profile?token=abc123&key=key01"

    @Test
    fun roundTripAllHappModesAndCrypt5Layouts() {
        for (mode in HappCryptResolver.HappMode.entries) {
            val encrypted = HappCryptResolver.encryptHapp(mode, sampleUrl, crypt5Salted = true).getOrThrow()
            assertTrue(encrypted.startsWith("happ://${mode.modeName}/"), "Unexpected prefix: $encrypted")
            val decoded = HappCryptResolver.decryptBuiltIn(encrypted)
            assertTrue(decoded.success, "Failed to decrypt ${mode.modeName}: ${decoded.errorMessage}")
            assertEquals(sampleUrl, decoded.decryptedText)
        }

        val legacy = HappCryptResolver.encryptHapp(HappCryptResolver.HappMode.CRYPT5, sampleUrl, crypt5Salted = false).getOrThrow()
        val legacyDecoded = HappCryptResolver.decryptBuiltIn(legacy)
        assertTrue(legacyDecoded.success, "Legacy crypt5 failed: ${legacyDecoded.errorMessage}")
        assertEquals(sampleUrl, legacyDecoded.decryptedText)
        assertTrue(legacyDecoded.method?.contains("legacy") == true)
    }

    @Test
    fun roundTripV2RayTunAllKeys() {
        for (keyName in HappCryptResolver.V2_KEY_NAMES) {
            val encrypted = HappCryptResolver.encryptV2(keyName, sampleUrl).getOrThrow()
            assertTrue(encrypted.startsWith("v2raytun://crypt/"))
            assertFalse(encrypted.contains("__"))
            assertFalse(encrypted.contains("--"))
            val decoded = HappCryptResolver.decryptBuiltIn(encrypted)
            assertTrue(decoded.success, "Failed v2raytun $keyName: ${decoded.errorMessage}")
            assertEquals(sampleUrl, decoded.decryptedText)
        }
    }

    @Test
    fun unwrapWrappersAndEmbeddedHttpLinks() {
        val inner = HappCryptResolver.encryptHapp(HappCryptResolver.HappMode.CRYPT5, sampleUrl).getOrThrow()
        val encodedInner = java.net.URLEncoder.encode(inner, "UTF-8")

        assertEquals(sampleUrl, HappCryptResolver.unwrapLink("happ://add/https%3A%2F%2Fsub.example.com%2Fprofile%3Ftoken%3Dabc123%26key%3Dkey01"))
        assertEquals(inner, HappCryptResolver.unwrapLink("https://redirect.example.com/open?u=$encodedInner"))
        assertEquals(sampleUrl, HappCryptResolver.unwrapLink("v2raytun://import/https%3A%2F%2Fsub.example.com%2Fprofile%3Ftoken%3Dabc123%26key%3Dkey01"))

        val b64 = HappCryptoPrimitives.base64EncodeStandard("https://incy.example.com/sub".toByteArray(Charsets.UTF_8))
        assertEquals("https://incy.example.com/sub", HappCryptResolver.unwrapLink("incy://import/$b64"))

        val info = HappCryptResolver.inspect(inner)
        assertEquals("happ:crypt5", info.kind)
        assertNotNull(info.crypt5Marker)
        assertEquals(8, info.crypt5Marker?.length)
    }

    @Test
    fun aes128GcmResponseBodyDecryption() {
        val plain = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#Node1"
        val (bodyB64, tagB64) = HappCryptResolver.encryptResponseBodyForTest("key01", plain.toByteArray(Charsets.UTF_8))

        val decrypted = HappCryptResolver.decryptResponseBody(sampleUrl, bodyB64.toByteArray(Charsets.ISO_8859_1), tagB64)
        assertEquals(plain, String(decrypted, Charsets.UTF_8))

        // Without Encrypt-Tag or without ?key= param, body must pass through unchanged
        val untouched = HappCryptResolver.decryptResponseBody("https://example.com/sub", bodyB64.toByteArray(), tagB64)
        assertEquals(bodyB64, String(untouched, Charsets.ISO_8859_1))
    }
}
