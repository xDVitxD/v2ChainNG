package com.v2ray.ang.handler

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.MessageDigest

/**
 * Pure-Kotlin cryptographic and encoding primitives compatible with Android API 24+
 * and local JVM unit tests (no android.util.Base64 or API 28+ ChaCha20-Poly1305 JCA dependency).
 */
internal object HappCryptoPrimitives {

    private const val STD_ALPHABET =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    private const val URL_ALPHABET =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    private val DECODE_TABLE = IntArray(256) { -1 }.apply {
        for (i in STD_ALPHABET.indices) this[STD_ALPHABET[i].code] = i
        this['-'.code] = 62
        this['_'.code] = 63
    }

    fun base64EncodeStandard(data: ByteArray): String = encodeBase64(data, STD_ALPHABET, pad = true)

    fun base64EncodeUrlNoPad(data: ByteArray): String = encodeBase64(data, URL_ALPHABET, pad = false)

    private fun encodeBase64(data: ByteArray, alphabet: String, pad: Boolean): String {
        if (data.isEmpty()) return ""
        val out = StringBuilder(((data.size + 2) / 3) * 4)
        var i = 0
        while (i < data.size) {
            val b0 = data[i].toInt() and 0xFF
            val has1 = i + 1 < data.size
            val has2 = i + 2 < data.size
            val b1 = if (has1) data[i + 1].toInt() and 0xFF else 0
            val b2 = if (has2) data[i + 2].toInt() and 0xFF else 0

            val triple = (b0 shl 16) or (b1 shl 8) or b2
            out.append(alphabet[(triple ushr 18) and 0x3F])
            out.append(alphabet[(triple ushr 12) and 0x3F])
            if (has1) {
                out.append(alphabet[(triple ushr 6) and 0x3F])
            } else if (pad) {
                out.append('=')
            }
            if (has2) {
                out.append(alphabet[triple and 0x3F])
            } else if (pad) {
                out.append('=')
            }
            i += 3
        }
        return out.toString()
    }

    /**
     * Flexible Base64 decoder matching hpwnr's `b64_dec`:
     * strips whitespace, accepts both standard (+/) and URL-safe (-_), handles missing padding.
     */
    fun base64DecodeFlexible(input: ByteArray): ByteArray? {
        val clean = ByteArrayOutputStream(input.size)
        for (b in input) {
            when (b.toInt()) {
                ' '.code, '\n'.code, '\r'.code, '\t'.code -> continue
                '-'.code -> clean.write('+'.code)
                '_'.code -> clean.write('/'.code)
                else -> clean.write(b.toInt())
            }
        }
        val bytes = clean.toByteArray()
        if (bytes.isEmpty()) return ByteArray(0)
        return decodeCleanBase64(bytes)
    }

    fun base64DecodeFlexible(input: String): ByteArray? =
        base64DecodeFlexible(input.toByteArray(Charsets.ISO_8859_1))

    /**
     * Strict Base64 decoder without mixed standard/url alphabets.
     */
    fun base64DecodeStrict(input: String, allowUrlSafe: Boolean = true, allowStandard: Boolean = true): ByteArray? {
        val clean = ByteArrayOutputStream(input.length)
        for (ch in input) {
            val code = ch.code
            if (code > 0x7F) return null
            when (ch) {
                ' ', '\n', '\r', '\t' -> continue
                '+', '/' -> {
                    if (!allowStandard) return null
                    clean.write(code)
                }
                '-', '_' -> {
                    if (!allowUrlSafe) return null
                    clean.write(if (ch == '-') '+'.code else '/'.code)
                }
                '=' -> clean.write(code)
                else -> {
                    if (DECODE_TABLE[code] < 0) return null
                    clean.write(code)
                }
            }
        }
        return decodeCleanBase64(clean.toByteArray())
    }

    private fun decodeCleanBase64(raw: ByteArray): ByteArray? {
        // Strip trailing '=' so we can re-pad cleanly
        var end = raw.size
        while (end > 0 && raw[end - 1] == '='.code.toByte()) {
            end--
        }
        if (end % 4 == 1) return null
        val outLen = (end / 4) * 3 + when (end % 4) {
            2 -> 1
            3 -> 2
            else -> 0
        }
        val out = ByteArray(outLen)
        var i = 0
        var o = 0
        while (i < end) {
            val c0 = DECODE_TABLE[raw[i].toInt() and 0xFF]
            val c1 = if (i + 1 < end) DECODE_TABLE[raw[i + 1].toInt() and 0xFF] else -1
            if (c0 < 0 || c1 < 0) return null

            if (i + 2 >= end) {
                out[o++] = ((c0 shl 2) or (c1 ushr 4)).toByte()
                break
            }
            val c2 = DECODE_TABLE[raw[i + 2].toInt() and 0xFF]
            if (c2 < 0) return null

            if (i + 3 >= end) {
                out[o++] = ((c0 shl 2) or (c1 ushr 4)).toByte()
                out[o++] = (((c1 and 0x0F) shl 4) or (c2 ushr 2)).toByte()
                break
            }
            val c3 = DECODE_TABLE[raw[i + 3].toInt() and 0xFF]
            if (c3 < 0) return null

            out[o++] = ((c0 shl 2) or (c1 ushr 4)).toByte()
            out[o++] = (((c1 and 0x0F) shl 4) or (c2 ushr 2)).toByte()
            out[o++] = (((c2 and 0x03) shl 6) or c3).toByte()
            i += 4
        }
        return out
    }

    /**
     * Swap adjacent bytes in pairs (ABCD -> BADC); self-inverse.
     */
    fun swapPairs(data: ByteArray): ByteArray {
        val r = data.copyOf()
        var i = 0
        while (i + 1 < r.size) {
            val tmp = r[i]
            r[i] = r[i + 1]
            r[i + 1] = tmp
            i += 2
        }
        return r
    }

    /**
     * Swap the two halves of each 4-byte block (ABCD -> CDAB); self-inverse.
     */
    fun blockPairSwap(data: ByteArray): ByteArray {
        val r = data.copyOf()
        val full = r.size - (r.size % 4)
        var i = 0
        while (i < full) {
            val t0 = r[i]
            val t1 = r[i + 1]
            r[i] = r[i + 2]
            r[i + 1] = r[i + 3]
            r[i + 2] = t0
            r[i + 3] = t1
            i += 4
        }
        return r
    }

    // =========================================================================
    // RFC 8439 ChaCha20-Poly1305 AEAD (pure Kotlin, works on API 24+ & JVM)
    // =========================================================================

    private val POLY1305_P: BigInteger = BigInteger.ONE.shiftLeft(130).subtract(BigInteger.valueOf(5))

    fun chaCha20Poly1305Seal(
        key: ByteArray,
        nonce: ByteArray,
        plaintext: ByteArray,
        aad: ByteArray = ByteArray(0)
    ): ByteArray {
        require(key.size == 32) { "ChaCha20 key must be 32 bytes" }
        require(nonce.size == 12) { "ChaCha20 nonce must be 12 bytes" }

        val otk = chaCha20Block(key, 0, nonce).copyOfRange(0, 32)
        val ciphertext = chaCha20Xor(key, 1, nonce, plaintext)
        val tag = poly1305AeadTag(otk, aad, ciphertext)
        val out = ByteArray(ciphertext.size + 16)
        System.arraycopy(ciphertext, 0, out, 0, ciphertext.size)
        System.arraycopy(tag, 0, out, ciphertext.size, 16)
        return out
    }

    fun chaCha20Poly1305Open(
        key: ByteArray,
        nonce: ByteArray,
        ciphertextWithTag: ByteArray,
        aad: ByteArray = ByteArray(0)
    ): ByteArray? {
        if (key.size != 32 || nonce.size != 12 || ciphertextWithTag.size < 16) return null
        val ctLen = ciphertextWithTag.size - 16
        val ciphertext = ciphertextWithTag.copyOfRange(0, ctLen)
        val receivedTag = ciphertextWithTag.copyOfRange(ctLen, ciphertextWithTag.size)

        val otk = chaCha20Block(key, 0, nonce).copyOfRange(0, 32)
        val expectedTag = poly1305AeadTag(otk, aad, ciphertext)
        if (!MessageDigest.isEqual(expectedTag, receivedTag)) return null

        return chaCha20Xor(key, 1, nonce, ciphertext)
    }

    private fun chaCha20Xor(
        key: ByteArray,
        initialCounter: Int,
        nonce: ByteArray,
        input: ByteArray
    ): ByteArray {
        val output = ByteArray(input.size)
        var counter = initialCounter
        var offset = 0
        while (offset < input.size) {
            val block = chaCha20Block(key, counter++, nonce)
            val chunk = minOf(64, input.size - offset)
            for (i in 0 until chunk) {
                output[offset + i] = (input[offset + i].toInt() xor block[i].toInt()).toByte()
            }
            offset += chunk
        }
        return output
    }

    private fun chaCha20Block(key: ByteArray, counter: Int, nonce: ByteArray): ByteArray {
        val state = IntArray(16)
        state[0] = 0x61707865
        state[1] = 0x3320646e
        state[2] = 0x79622d32
        state[3] = 0x6b206574
        for (i in 0 until 8) {
            state[4 + i] = loadLe32(key, i * 4)
        }
        state[12] = counter
        state[13] = loadLe32(nonce, 0)
        state[14] = loadLe32(nonce, 4)
        state[15] = loadLe32(nonce, 8)

        val working = state.copyOf()
        repeat(10) {
            // Column rounds
            quarterRound(working, 0, 4, 8, 12)
            quarterRound(working, 1, 5, 9, 13)
            quarterRound(working, 2, 6, 10, 14)
            quarterRound(working, 3, 7, 11, 15)
            // Diagonal rounds
            quarterRound(working, 0, 5, 10, 15)
            quarterRound(working, 1, 6, 11, 12)
            quarterRound(working, 2, 7, 8, 13)
            quarterRound(working, 3, 4, 9, 14)
        }

        val out = ByteArray(64)
        for (i in 0 until 16) {
            storeLe32(working[i] + state[i], out, i * 4)
        }
        return out
    }

    private fun quarterRound(s: IntArray, a: Int, b: Int, c: Int, d: Int) {
        s[a] += s[b]; s[d] = Integer.rotateLeft(s[d] xor s[a], 16)
        s[c] += s[d]; s[b] = Integer.rotateLeft(s[b] xor s[c], 12)
        s[a] += s[b]; s[d] = Integer.rotateLeft(s[d] xor s[a], 8)
        s[c] += s[d]; s[b] = Integer.rotateLeft(s[b] xor s[c], 7)
    }

    private fun poly1305AeadTag(otk: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray {
        val macData = ByteArrayOutputStream(aad.size + ciphertext.size + 48)
        macData.write(aad)
        val aadPad = (16 - (aad.size % 16)) % 16
        repeat(aadPad) { macData.write(0) }
        macData.write(ciphertext)
        val ctPad = (16 - (ciphertext.size % 16)) % 16
        repeat(ctPad) { macData.write(0) }
        macData.write(longToLe64(aad.size.toLong()))
        macData.write(longToLe64(ciphertext.size.toLong()))
        return poly1305Mac(otk, macData.toByteArray())
    }

    private fun poly1305Mac(otk: ByteArray, msg: ByteArray): ByteArray {
        val rBytes = otk.copyOfRange(0, 16)
        rBytes[3] = (rBytes[3].toInt() and 0x0F).toByte()
        rBytes[7] = (rBytes[7].toInt() and 0x0F).toByte()
        rBytes[11] = (rBytes[11].toInt() and 0x0F).toByte()
        rBytes[15] = (rBytes[15].toInt() and 0x0F).toByte()
        rBytes[4] = (rBytes[4].toInt() and 0xFC).toByte()
        rBytes[8] = (rBytes[8].toInt() and 0xFC).toByte()
        rBytes[12] = (rBytes[12].toInt() and 0xFC).toByte()

        val r = leBytesToBigInt(rBytes)
        val s = leBytesToBigInt(otk.copyOfRange(16, 32))

        var acc = BigInteger.ZERO
        var offset = 0
        while (offset < msg.size) {
            val chunkLen = minOf(16, msg.size - offset)
            val block = ByteArray(chunkLen + 1)
            System.arraycopy(msg, offset, block, 0, chunkLen)
            block[chunkLen] = 1
            val n = leBytesToBigInt(block)
            acc = acc.add(n).multiply(r).mod(POLY1305_P)
            offset += chunkLen
        }
        val tagInt = acc.add(s)
        return bigIntToLe16(tagInt)
    }

    private fun leBytesToBigInt(le: ByteArray): BigInteger {
        val be = ByteArray(le.size)
        for (i in le.indices) {
            be[le.size - 1 - i] = le[i]
        }
        return BigInteger(1, be)
    }

    private fun bigIntToLe16(v: BigInteger): ByteArray {
        val be = v.toByteArray()
        val out = ByteArray(16)
        for (i in 0 until 16) {
            val beIdx = be.size - 1 - i
            out[i] = if (beIdx >= 0) be[beIdx] else 0
        }
        return out
    }

    private fun loadLe32(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xFF) or
            ((b[off + 1].toInt() and 0xFF) shl 8) or
            ((b[off + 2].toInt() and 0xFF) shl 16) or
            ((b[off + 3].toInt() and 0xFF) shl 24)

    private fun storeLe32(v: Int, b: ByteArray, off: Int) {
        b[off] = (v and 0xFF).toByte()
        b[off + 1] = ((v ushr 8) and 0xFF).toByte()
        b[off + 2] = ((v ushr 16) and 0xFF).toByte()
        b[off + 3] = ((v ushr 24) and 0xFF).toByte()
    }

    private fun longToLe64(v: Long): ByteArray = ByteArray(8) { i ->
        ((v ushr (i * 8)) and 0xFFL).toByte()
    }
}
