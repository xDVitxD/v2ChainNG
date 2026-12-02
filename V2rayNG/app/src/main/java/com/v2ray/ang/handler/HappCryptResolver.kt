package com.v2ray.ang.handler

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.tencent.mmkv.MMKV
import com.v2ray.ang.AppConfig
import com.v2ray.ang.util.LogUtil
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.ByteArrayOutputStream
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.interfaces.RSAPrivateCrtKey
import java.security.interfaces.RSAPrivateKey
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.RSAPublicKeySpec
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Full Kotlin port of hpwnr (v1.0.3) decryption, link unwrapping, and AES-128-GCM response body
 * decryption for Happ (`happ://crypt`..`happ://crypt5`), v2RayTun (`v2raytun://crypt/`),
 * and wrapper/redirect links (`happ://add/`, `v2raytun://import/`, `incy://add/`, `incy://import/`,
 * and links embedded in `http(s)://` URLs).
 *
 * Also retains optional user overrides: custom local PEM RSA keys (PKCS#1 / PKCS#8) and
 * an optional external HTTP decryption endpoint for future/custom schemes (e.g. `crypt6`).
 */
object HappCryptResolver {

    val CRYPT_REGEX = Regex(
        """^happ://crypt(\d*)/(.+)$""",
        setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)
    )

    val V2RAYTUN_CRYPT_REGEX = Regex(
        """^v2raytun://crypt/(.+)$""",
        setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)
    )

    val KNOWN_VERSIONS = listOf("crypt", "crypt2", "crypt3", "crypt4", "crypt5")

    private const val V2_PREFIX = "v2raytun://crypt/"
    private const val INCY_ADD_PREFIX = "incy://add/"
    private const val INCY_IMPORT_PREFIX = "incy://import/"
    private const val INCY_SCHEME = "incy://"
    private const val INCY_EXTRACT_MAX_DEPTH = 2

    private val WRAPPER_PREFIXES = listOf(
        "happ://add-sub/",
        "happ://add/",
        "happ://sub/",
        "happ://import/",
        "happ://open/",
        "v2raytun://import/"
    )

    private val HAPP_PREFIXES = listOf(
        "happ://crypt5/" to 4,
        "happ://crypt4/" to 3,
        "happ://crypt3/" to 2,
        "happ://crypt2/" to 1,
        "happ://crypt/" to 0
    )

    private val MODE_NAMES = arrayOf("crypt", "crypt2", "crypt3", "crypt4", "crypt5")

    private val INCY_SCHEMES = arrayOf(
        "http://", "https://", "vless://", "vmess://", "trojan://", "ss://",
        "hy2://", "hysteria2://", "socks://", "socks5://", "wireguard://", "wg://"
    )

    // Fixed 12-byte IV "kkkkkkkkkkkk" (12 x 0x6b) for AES-128-GCM subscription body decryption
    private val AES_GCM_IV = "kkkkkkkkkkkk".toByteArray(Charsets.US_ASCII)

    private const val KEY_REMOTE_API = "remote_decrypt_api_url"
    private const val KEY_PEM_PREFIX = "rsa_pem_"

    private val keyCache = ConcurrentHashMap<String, RSAPrivateKey>()
    private val secureRandom = SecureRandom()

    private val mmkvOrNull: MMKV? by lazy {
        runCatching { MMKV.mmkvWithID("happ_crypt_config") }.getOrNull()
    }

    private val httpClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(12, TimeUnit.SECONDS)
            .readTimeout(15, TimeUnit.SECONDS)
            .followRedirects(true)
            .build()
    }

    enum class HappMode(val ordinalIndex: Int, val modeName: String) {
        CRYPT(0, "crypt"),
        CRYPT2(1, "crypt2"),
        CRYPT3(2, "crypt3"),
        CRYPT4(3, "crypt4"),
        CRYPT5(4, "crypt5")
    }

    data class CryptLinkParts(
        val versionTag: String, // "crypt", "crypt2", ..., "crypt5", "v2raytun"
        val payload: String
    )

    data class ResolveResult(
        val success: Boolean,
        val versionTag: String,
        val decryptedText: String? = null,
        val method: String? = null,
        val errorMessage: String? = null
    )

    fun isEncryptedLink(uri: String): Boolean {
        val t = uri.trim()
        return CRYPT_REGEX.matches(t) || V2RAYTUN_CRYPT_REGEX.matches(t)
    }

    fun parseCryptUri(uri: String): CryptLinkParts? {
        val trimmed = uri.trim()
        V2RAYTUN_CRYPT_REGEX.matchEntire(trimmed)?.let { m ->
            val payload = m.groupValues[1].trim()
            if (payload.isEmpty()) return null
            return CryptLinkParts("v2raytun", payload)
        }
        val m = CRYPT_REGEX.matchEntire(trimmed) ?: return null
        val num = m.groupValues[1]
        val versionTag = if (num.isEmpty()) "crypt" else "crypt$num"
        val payload = m.groupValues[2].trim()
        if (payload.isEmpty()) return null
        return CryptLinkParts(versionTag, payload)
    }

    // --- MMKV settings storage (optional user overrides) ---

    fun getRemoteDecryptApiUrl(): String =
        mmkvOrNull?.decodeString(KEY_REMOTE_API, "").orEmpty()

    fun setRemoteDecryptApiUrl(url: String) {
        mmkvOrNull?.encode(KEY_REMOTE_API, url.trim())
    }

    fun getPrivateKeyPem(versionTag: String): String =
        mmkvOrNull?.decodeString(KEY_PEM_PREFIX + versionTag.lowercase(), "").orEmpty()

    fun setPrivateKeyPem(versionTag: String, pem: String) {
        val store = mmkvOrNull ?: return
        val k = KEY_PEM_PREFIX + versionTag.lowercase()
        val cleaned = pem.trim()
        if (cleaned.isEmpty()) store.removeValueForKey(k) else store.encode(k, cleaned)
    }

    fun listConfiguredKeyVersions(): List<String> {
        val allKeys = mmkvOrNull?.allKeys().orEmpty()
        return allKeys.filter { it.startsWith(KEY_PEM_PREFIX) }
            .map { it.removePrefix(KEY_PEM_PREFIX) }
            .filter { getPrivateKeyPem(it).isNotBlank() }
            .sorted()
    }

    // =========================================================================
    // Main decryption entry point
    // =========================================================================

    /**
     * Resolves and decrypts `happ://crypt*` or `v2raytun://crypt/` links.
     * Call from an IO/background thread when remote API fallback may be used.
     */
    fun resolve(encryptedUri: String): ResolveResult {
        val unwrapped = unwrapLink(encryptedUri)
        val target = if (isEncryptedLink(unwrapped)) unwrapped else encryptedUri.trim()
        val parts = parseCryptUri(target)
            ?: return ResolveResult(false, "unknown", errorMessage = "Некорректный формат happ://crypt* или v2raytun://crypt/")

        // 0. Custom programmatic hook (if set)
        HappSubscriptionManager.customCryptResolver?.invoke(target)?.takeIf { it.isNotBlank() }?.let {
            return ResolveResult(true, parts.versionTag, it.trim(), method = "custom_resolver")
        }

        // 1. User-configured PEM override for this exact version (allows overriding or adding crypt6+)
        val exactPem = getPrivateKeyPem(parts.versionTag)
        if (exactPem.isNotBlank()) {
            val rawBytes = decodePayloadBytes(parts.payload)
            if (rawBytes != null) {
                tryDecryptWithPem(rawBytes, exactPem)?.takeIf { it.isNotBlank() }?.let { decrypted ->
                    safeLogI("HappCrypt: decrypted ${parts.versionTag} using user PEM override")
                    return ResolveResult(true, parts.versionTag, decrypted.trim(), method = "local_rsa(${parts.versionTag})")
                }
            }
        }

        // 2. Built-in hpwnr decryption (happ://crypt..crypt5 and v2raytun://crypt/)
        val builtIn = decryptBuiltIn(target)
        if (builtIn.success && !builtIn.decryptedText.isNullOrBlank()) {
            safeLogI("HappCrypt: decrypted ${parts.versionTag} via ${builtIn.method}")
            return builtIn
        }

        // 3. Unencrypted / plain base64 wrapper fallback from custom panels
        tryPlainOrBase64Decode(parts.payload)?.let { plain ->
            return ResolveResult(true, parts.versionTag, plain, method = "plain_base64")
        }

        // 4. Other user-configured PEM keys fallback
        val otherVersions = listConfiguredKeyVersions().filter { it != parts.versionTag }
        if (otherVersions.isNotEmpty()) {
            val rawBytes = decodePayloadBytes(parts.payload)
            if (rawBytes != null) {
                for (ver in otherVersions) {
                    val decrypted = tryDecryptWithPem(rawBytes, getPrivateKeyPem(ver))
                    if (!decrypted.isNullOrBlank()) {
                        safeLogI("HappCrypt: decrypted ${parts.versionTag} using fallback user key '$ver'")
                        return ResolveResult(true, parts.versionTag, decrypted.trim(), method = "local_rsa($ver)")
                    }
                }
            }
        }

        // 5. External HTTP decryptor (if configured by user)
        val remoteApi = getRemoteDecryptApiUrl()
        if (remoteApi.isNotBlank()) {
            val remoteRes = callRemoteDecryptEndpoint(remoteApi, target, parts.versionTag)
            if (remoteRes.success) return remoteRes
            return ResolveResult(
                success = false,
                versionTag = parts.versionTag,
                errorMessage = "Внешний декриптор вернул ошибку для ${parts.versionTag}: ${remoteRes.errorMessage}"
            )
        }

        return ResolveResult(
            success = false,
            versionTag = parts.versionTag,
            errorMessage = builtIn.errorMessage
                ?: "Не удалось расшифровать ссылку (${parts.versionTag}). При необходимости добавьте PEM-ключ или внешний декриптор в «Crypt / UA»."
        )
    }

    /**
     * Pure built-in decryption ported from hpwnr (no MMKV, no Android framework, no network).
     */
    fun decryptBuiltIn(rawInput: String): ResolveResult {
        val link = unwrapLink(rawInput)

        stripPrefixCi(link, V2_PREFIX)?.let { payload ->
            return decryptV2(payload)
        }

        for ((prefix, ordinal) in HAPP_PREFIXES) {
            val rest = stripPrefixCi(link, prefix)
            if (rest != null) {
                val versionTag = MODE_NAMES[ordinal]
                return if (ordinal == 4) {
                    decryptCrypt5(rest)
                } else {
                    decryptCrypt1to4(ordinal, rest, versionTag)
                }
            }
        }

        val parts = parseCryptUri(link)
        val versionTag = parts?.versionTag ?: "unknown"
        return ResolveResult(
            success = false,
            versionTag = versionTag,
            errorMessage = "Формат $versionTag не поддерживается встроенными ключами (поддерживаются crypt..crypt5 и v2raytun)."
        )
    }

    // =========================================================================
    // hpwnr: happ://crypt .. happ://crypt4 (block RSA/PKCS1)
    // =========================================================================

    private fun decryptCrypt1to4(ordinal: Int, payload: String, versionTag: String): ResolveResult {
        val privKey = loadEmbeddedPkcs1(ordinal)
            ?: return ResolveResult(false, versionTag, errorMessage = "Не удалось загрузить встроенный ключ $versionTag")
        val ct = HappCryptoPrimitives.base64DecodeFlexible(payload)
            ?: return ResolveResult(false, versionTag, errorMessage = "Некорректный Base64 в $versionTag")
        if (ct.isEmpty()) {
            return ResolveResult(false, versionTag, errorMessage = "Пустые зашифрованные данные $versionTag")
        }
        val keySize = (privKey.modulus.bitLength() + 7) / 8
        if (ct.size % keySize != 0) {
            return ResolveResult(false, versionTag, errorMessage = "Длина шифротекста $versionTag не кратна размеру блока RSA ($keySize)")
        }
        return try {
            val cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding")
            cipher.init(Cipher.DECRYPT_MODE, privKey)
            val out = ByteArrayOutputStream()
            var offset = 0
            while (offset < ct.size) {
                out.write(cipher.doFinal(ct, offset, keySize))
                offset += keySize
            }
            val plain = String(out.toByteArray(), Charsets.UTF_8)
            ResolveResult(true, versionTag, plain, method = "builtin_$versionTag")
        } catch (t: Throwable) {
            ResolveResult(false, versionTag, errorMessage = "Ошибка RSA-расшифровки $versionTag: ${t.message}")
        }
    }

    // =========================================================================
    // hpwnr: happ://crypt5 (blockPairSwap + RSA PKCS#8 + salted/legacy ChaCha20-Poly1305)
    // =========================================================================

    private fun decryptCrypt5(payload: String): ResolveResult {
        val shuffled = HappCryptoPrimitives.blockPairSwap(payload.toByteArray(Charsets.ISO_8859_1))
        if (shuffled.size < 8) {
            return ResolveResult(false, "crypt5", errorMessage = "Payload crypt5 слишком короткий")
        }
        val n = shuffled.size
        val markerBytes = ByteArray(8)
        System.arraycopy(shuffled, 0, markerBytes, 0, 4)
        System.arraycopy(shuffled, n - 4, markerBytes, 4, 4)
        val marker = String(markerBytes, Charsets.ISO_8859_1)

        val body = shuffled.copyOfRange(4, n - 4)
        if (body.size < 13) {
            return ResolveResult(false, "crypt5", errorMessage = "Тело crypt5 слишком короткое")
        }

        val privKey = loadEmbeddedCrypt5(marker)
            ?: return ResolveResult(false, "crypt5", errorMessage = "Неизвестный маркер ключа crypt5: $marker")

        val preferSalted = body.size > 12 && !isAsciiDigit(body[12])
        val layouts = if (preferSalted) booleanArrayOf(true, false) else booleanArrayOf(false, true)

        var lastError = "Ошибка расшифровки crypt5"
        for (salted in layouts) {
            val attempt = decryptCrypt5Body(body, privKey, salted, marker)
            if (attempt.success) return attempt
            attempt.errorMessage?.let { lastError = it }
        }
        return ResolveResult(false, "crypt5", errorMessage = lastError)
    }

    private fun decryptCrypt5Body(
        body: ByteArray,
        privKey: RSAPrivateKey,
        salted: Boolean,
        marker: String
    ): ResolveResult {
        val nonce = body.copyOfRange(0, 12)
        val salt: ByteArray?
        val lenStart: Int
        if (salted) {
            if (body.size < 22) {
                return ResolveResult(false, "crypt5", errorMessage = "Заголовок salted crypt5 слишком короткий")
            }
            salt = body.copyOfRange(14, 22)
            lenStart = 22
        } else {
            salt = null
            lenStart = 12
        }

        var digitCount = 0
        while (lenStart + digitCount < body.size && isAsciiDigit(body[lenStart + digitCount])) {
            digitCount++
        }
        if (digitCount == 0) {
            return ResolveResult(false, "crypt5", errorMessage = "Отсутствует длина сегмента crypt5")
        }

        var segLenLong = 0L
        for (i in 0 until digitCount) {
            segLenLong = segLenLong * 10 + (body[lenStart + i].toInt() - '0'.code)
            if (segLenLong > Int.MAX_VALUE) {
                return ResolveResult(false, "crypt5", errorMessage = "Переполнение длины сегмента crypt5")
            }
        }
        val segLen = segLenLong.toInt()

        val packedStart = lenStart + digitCount
        val packedLen = body.size - packedStart
        if (packedLen <= 0 || segLen > packedLen - 1) {
            return ResolveResult(false, "crypt5", errorMessage = "Сегмент crypt5 усечён")
        }

        val urlB64 = body.copyOfRange(packedStart + 1, packedStart + 1 + segLen)
        val rsaCipher = body.copyOfRange(packedStart + 1 + segLen, body.size)

        val rsaCt = HappCryptoPrimitives.base64DecodeFlexible(rsaCipher)
            ?: return ResolveResult(false, "crypt5", errorMessage = "Некорректный Base64 RSA-блока crypt5")

        val rsaPlain = try {
            val cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding")
            cipher.init(Cipher.DECRYPT_MODE, privKey)
            cipher.doFinal(rsaCt)
        } catch (t: Throwable) {
            return ResolveResult(false, "crypt5", errorMessage = "Ошибка RSA-расшифровки crypt5: ${t.message}")
        }

        val rsaValue = HappCryptoPrimitives.base64DecodeFlexible(HappCryptoPrimitives.swapPairs(rsaPlain))
            ?: return ResolveResult(false, "crypt5", errorMessage = "Некорректный Base64 ChaCha-ключа crypt5")
        if (rsaValue.size != 32) {
            return ResolveResult(false, "crypt5", errorMessage = "Неверная длина ChaCha-ключа crypt5: ${rsaValue.size}")
        }

        val chachaKey = if (salt != null) {
            if (salt.size != 8) {
                return ResolveResult(false, "crypt5", errorMessage = "Неверная длина соли crypt5: ${salt.size}")
            }
            ByteArray(32) { i -> (rsaValue[i].toInt() xor salt[i % 8].toInt()).toByte() }
        } else {
            rsaValue
        }

        val ciphertext = HappCryptoPrimitives.base64DecodeFlexible(urlB64)
            ?: return ResolveResult(false, "crypt5", errorMessage = "Некорректный Base64 ChaCha-сегмента crypt5")

        val intermediate = HappCryptoPrimitives.chaCha20Poly1305Open(chachaKey, nonce, ciphertext)
            ?: return ResolveResult(false, "crypt5", errorMessage = "Ошибка аутентификации ChaCha20-Poly1305 в crypt5")

        val plainBytes = HappCryptoPrimitives.base64DecodeFlexible(HappCryptoPrimitives.swapPairs(intermediate))
            ?: return ResolveResult(false, "crypt5", errorMessage = "Некорректный Base64 открытого текста crypt5")

        val layoutLabel = if (salted) "salted" else "legacy"
        return ResolveResult(
            success = true,
            versionTag = "crypt5",
            decryptedText = String(plainBytes, Charsets.UTF_8),
            method = "builtin_crypt5($marker/$layoutLabel)"
        )
    }

    // =========================================================================
    // hpwnr: v2raytun://crypt/ (multi-key block RSA/PKCS1)
    // =========================================================================

    private fun decryptV2(payload: String): ResolveResult {
        val ct = HappCryptoPrimitives.base64DecodeFlexible(payload)
            ?: return ResolveResult(false, "v2raytun", errorMessage = "Некорректный Base64 в v2raytun://crypt/")
        if (ct.isEmpty()) {
            return ResolveResult(false, "v2raytun", errorMessage = "Пустые данные v2raytun://crypt/")
        }

        var lastError = "Ни один встроенный ключ v2RayTun не подошёл"
        for ((keyName, b64Key) in HappEmbeddedKeys.V2_KEYS) {
            val privKey = loadEmbeddedPkcs8("v2_$keyName", b64Key) ?: continue
            val keySize = (privKey.modulus.bitLength() + 7) / 8
            if (ct.size % keySize != 0) {
                lastError = "Длина шифротекста v2raytun не кратна размеру блока RSA ($keySize)"
                continue
            }
            val out = ByteArrayOutputStream(ct.size)
            var ok = true
            var off = 0
            try {
                val cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding")
                cipher.init(Cipher.DECRYPT_MODE, privKey)
                while (off < ct.size) {
                    out.write(cipher.doFinal(ct, off, keySize))
                    off += keySize
                }
            } catch (_: Throwable) {
                ok = false
            }
            if (!ok) continue

            val text = decodeStrictUtf8(out.toByteArray()) ?: continue
            val trimmed = text.trim()
            if (looksLikeSchemeLink(trimmed)) {
                return ResolveResult(
                    success = true,
                    versionTag = "v2raytun",
                    decryptedText = trimmed,
                    method = "builtin_v2raytun($keyName)"
                )
            }
        }
        return ResolveResult(false, "v2raytun", errorMessage = lastError)
    }

    // =========================================================================
    // hpwnr: AES-128-GCM subscription response body decryption (`Encrypt-Tag`)
    // =========================================================================

    /**
     * Decrypts an AES-128-GCM subscription response body when `url` carries `?key=keyNN`
     * and the server returned an `Encrypt-Tag` header; otherwise returns `body` unchanged.
     */
    fun decryptResponseBody(url: String, body: ByteArray, encryptTag: String?): ByteArray {
        val keyName = extractUrlKeyParam(url)
        if (keyName.isEmpty()) return body
        val key = HappEmbeddedKeys.AES_GCM_KEYS[keyName] ?: return body
        val tagStr = encryptTag?.trim().orEmpty()
        if (tagStr.isEmpty()) return body

        return try {
            val bodyText = String(body, Charsets.ISO_8859_1)
            val ct = HappCryptoPrimitives.base64DecodeFlexible(bodyText) ?: return body
            val tag = HappCryptoPrimitives.base64DecodeFlexible(tagStr) ?: return body
            if (tag.size != 16) return body

            val joined = ByteArray(ct.size + 16)
            System.arraycopy(ct, 0, joined, 0, ct.size)
            System.arraycopy(tag, 0, joined, ct.size, 16)

            val gcm = Cipher.getInstance("AES/GCM/NoPadding")
            gcm.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, AES_GCM_IV))
            gcm.doFinal(joined)
        } catch (t: Throwable) {
            safeLogW("HappCrypt: AES-128-GCM body decrypt failed for key=$keyName: ${t.message}")
            body
        }
    }

    internal fun encryptResponseBodyForTest(keyName: String, plaintext: ByteArray): Pair<String, String> {
        val key = requireNotNull(HappEmbeddedKeys.AES_GCM_KEYS[keyName]) { "Unknown AES key: $keyName" }
        val gcm = Cipher.getInstance("AES/GCM/NoPadding")
        gcm.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, AES_GCM_IV))
        val sealed = gcm.doFinal(plaintext)
        val ct = sealed.copyOfRange(0, sealed.size - 16)
        val tag = sealed.copyOfRange(sealed.size - 16, sealed.size)
        return HappCryptoPrimitives.base64EncodeStandard(ct) to HappCryptoPrimitives.base64EncodeStandard(tag)
    }

    private fun extractUrlKeyParam(rawUrl: String): String {
        val qIdx = rawUrl.indexOf('?')
        if (qIdx < 0) return ""
        val afterQ = rawUrl.substring(qIdx + 1).substringBefore('#')
        for (pair in afterQ.split('&')) {
            val eqIdx = pair.indexOf('=')
            val k = if (eqIdx >= 0) pair.substring(0, eqIdx) else pair
            if (k == "key") {
                return if (eqIdx >= 0) pair.substring(eqIdx + 1) else ""
            }
        }
        return ""
    }

    // =========================================================================
    // hpwnr: Wrapper & embedded link unwrapper (`unwrap_link`)
    // =========================================================================

    /**
     * Resolves nested wrappers (`happ://add/`, `happ://add-sub/`, `v2raytun://import/`,
     * `incy://add/`, `incy://import/`) and `happ://` / `v2raytun://` / `incy://` links
     * embedded inside `http(s)://` URLs.
     */
    fun unwrapLink(raw: String): String {
        var cur = raw.trim()
        repeat(6) {
            val next = unwrapOnce(cur)
            if (next != null && next != cur) {
                cur = next
            } else {
                return cur
            }
        }
        return cur
    }

    private fun unwrapOnce(s: String): String? {
        val t = s.trim()
        unwrapWrapper(t)?.let { return it }
        stripIncyPrefix(t)?.let { return it }
        if (startsWithCi(t, "http://") || startsWithCi(t, "https://")) {
            extractEmbedded(t, "happ")?.let { return it }
            extractEmbedded(t, "v2raytun")?.let { return it }
            extractEmbeddedIncyLink(t)?.let { return it }
        }
        return null
    }

    private fun unwrapWrapper(s: String): String? {
        val t = s.trim()
        val inner = WRAPPER_PREFIXES.firstNotNullOfOrNull { prefix -> stripPrefixCi(t, prefix) }
            ?: return null
        var rest = inner.trim()
        if (rest.isEmpty()) return null
        if (rest.contains('%')) {
            val dec = percentDecode(rest)
            if (dec.isNotEmpty()) rest = dec.trim()
        }
        if (looksLikeSchemeLink(rest)) return rest
        decodeBase64SchemeLink(rest)?.let { return it }
        return rest.ifEmpty { null }
    }

    private fun isIncyLink(link: String): Boolean {
        val t = link.trim()
        return startsWithCi(t, INCY_ADD_PREFIX) || startsWithCi(t, INCY_IMPORT_PREFIX)
    }

    private fun incyLooksLikeSchemeLink(s: String): Boolean =
        INCY_SCHEMES.any { startsWithCi(s, it) }

    private fun stripIncyPrefix(link: String): String? {
        val trimmed = link.trim()
        val tail = (stripPrefixCi(trimmed, INCY_ADD_PREFIX)
            ?: stripPrefixCi(trimmed, INCY_IMPORT_PREFIX))
            ?.trim()
            ?: return null
        if (tail.isEmpty()) return null
        val decoded = percentDecode(tail).ifEmpty { tail }
        if (decoded.isEmpty()) return null
        if (incyLooksLikeSchemeLink(decoded)) return decoded
        val std = decoded.replace('-', '+').replace('_', '/')
        decodeBase64Utf8(std)?.let { return it }
        decodeBase64Utf8(decoded)?.let { return it }
        return null
    }

    private fun decodeBase64Utf8(s: String): String? {
        val data = HappCryptoPrimitives.base64DecodeFlexible(s) ?: return null
        if (data.isEmpty()) return null
        return String(data, Charsets.UTF_8)
    }

    private fun extractEmbeddedIncyLink(raw: String, depth: Int = 0): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        if (startsWithCi(trimmed, INCY_SCHEME)) return null
        if (!startsWithCi(trimmed, "http://") && !startsWithCi(trimmed, "https://")) return null

        val start = indexOfScheme(trimmed, "incy")
        if (start == null) {
            if (depth < INCY_EXTRACT_MAX_DEPTH && trimmed.contains("incy%", ignoreCase = true)) {
                val once = percentDecode(trimmed)
                if (once != trimmed) return extractEmbeddedIncyLink(once, depth + 1)
            }
            return null
        }
        val candidate = carveCandidate(trimmed, start)
        var decoded = percentDecode(candidate).trim()
        var guard = 0
        while (guard < INCY_EXTRACT_MAX_DEPTH && startsWithCi(decoded, "incy%")) {
            val next = percentDecode(decoded).trim()
            if (next == decoded) break
            decoded = next
            guard++
        }
        if (!isIncyLink(decoded) || decoded == trimmed) return null
        return decoded
    }

    private fun extractEmbedded(raw: String, scheme: String, depth: Int = 0): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        val full = "$scheme://"
        if (startsWithCi(trimmed, full)) return null
        if (!startsWithCi(trimmed, "http://") && !startsWithCi(trimmed, "https://")) return null

        val start = indexOfScheme(trimmed, scheme)
        if (start == null) {
            if (depth < 2 && trimmed.contains("$scheme%", ignoreCase = true)) {
                val once = percentDecode(trimmed)
                if (once != trimmed) return extractEmbedded(once, scheme, depth + 1)
            }
            return null
        }
        val candidate = carveCandidate(trimmed, start)
        var decoded = percentDecode(candidate).trim()
        var guard = 0
        while (guard < 2 && startsWithCi(decoded, "$scheme%")) {
            val next = percentDecode(decoded).trim()
            if (next == decoded) break
            decoded = next
            guard++
        }
        if (!startsWithCi(decoded, full) || decoded.length <= full.length || decoded == trimmed) {
            return null
        }
        return decoded
    }

    private fun indexOfScheme(s: String, scheme: String): Int? {
        val n = s.length
        val m = scheme.length
        var i = 0
        while (i + m <= n) {
            if (s.regionMatches(i, scheme, 0, m, ignoreCase = true)) {
                val rest = i + m
                if (rest + 3 <= n && s[rest] == ':' && s[rest + 1] == '/' && s[rest + 2] == '/') {
                    return i
                }
                if (rest + 3 <= n && s[rest] == '%' && s[rest + 1] == '3' && (s[rest + 2] == 'a' || s[rest + 2] == 'A')) {
                    return i
                }
            }
            i++
        }
        return null
    }

    private fun carveCandidate(s: String, start: Int): String {
        var end = start
        while (end < s.length && !isLinkDelimiter(s[end])) {
            end++
        }
        return s.substring(start, end)
    }

    private fun isLinkDelimiter(c: Char): Boolean {
        val code = c.code
        if (code !in 0x20..0x7E) return true
        return c == ' ' || c == '&' || c == '#' || c == '"' || c == '\'' || c == '`' ||
            c == '<' || c == '>' || c == '\\' || c == '|' || c == '^' ||
            c == '{' || c == '}' || c == '[' || c == ']'
    }

    private fun decodeBase64SchemeLink(s: String): String? {
        val cleaned = s.trim()
        if (cleaned.length < 8) return null
        var hasStd = false
        var hasUrl = false
        for (c in cleaned) {
            when (c) {
                in 'A'..'Z', in 'a'..'z', in '0'..'9', '=' -> {}
                '+', '/' -> hasStd = true
                '-', '_' -> hasUrl = true
                else -> return null
            }
        }
        if (hasStd && hasUrl) return null
        val data = HappCryptoPrimitives.base64DecodeStrict(
            cleaned,
            allowUrlSafe = hasUrl,
            allowStandard = !hasUrl
        ) ?: return null
        if (data.isEmpty()) return null
        for (v in data) {
            val u = v.toInt() and 0xFF
            if (u !in 0x20..0x7E && u != 0x09 && u != 0x0A && u != 0x0D) return null
        }
        val decoded = String(data, Charsets.UTF_8).trim()
        return decoded.takeIf { looksLikeSchemeLink(it) }
    }

    fun looksLikeSchemeLink(s: String): Boolean {
        val t = s.trimStart()
        if (t.isEmpty() || !isAsciiAlpha(t[0])) return false
        var i = 1
        while (i < t.length) {
            val c = t[i]
            if (c == ':') {
                return t.length >= i + 3 && t[i + 1] == '/' && t[i + 2] == '/'
            }
            if (isAsciiAlphaNum(c) || c == '+' || c == '.' || c == '-') {
                i++
                continue
            }
            return false
        }
        return false
    }

    private fun percentDecode(s: String): String {
        val b = s.toByteArray(Charsets.UTF_8)
        val out = ByteArrayOutputStream(b.size)
        var i = 0
        while (i < b.size) {
            if (b[i] == '%'.code.toByte() && i + 2 < b.size) {
                val h = hexVal(b[i + 1])
                val l = hexVal(b[i + 2])
                if (h >= 0 && l >= 0) {
                    out.write((h shl 4) or l)
                    i += 3
                    continue
                }
            }
            out.write(b[i].toInt())
            i++
        }
        return String(out.toByteArray(), Charsets.UTF_8)
    }

    private fun hexVal(b: Byte): Int = when (val c = b.toInt() and 0xFF) {
        in '0'.code..'9'.code -> c - '0'.code
        in 'a'.code..'f'.code -> c - 'a'.code + 10
        in 'A'.code..'F'.code -> c - 'A'.code + 10
        else -> -1
    }

    // =========================================================================
    // Encryption helpers (used by unit tests for full round-trip verification)
    // =========================================================================

    val V2_KEY_NAMES = listOf("crypt3", "crypt4", "key3")

    data class LinkInspectInfo(
        val kind: String,        // "happ:crypt5", "v2raytun", "wrapper", "plain"
        val payloadLen: Int,
        val crypt5Marker: String? = null
    )

    fun inspect(rawInput: String): LinkInspectInfo {
        val trimmed = rawInput.trim()
        stripPrefixCi(trimmed, V2_PREFIX)?.let { rest ->
            return LinkInspectInfo("v2raytun", rest.length)
        }
        for ((prefix, ordinal) in HAPP_PREFIXES) {
            val rest = stripPrefixCi(trimmed, prefix)
            if (rest != null) {
                val marker = if (ordinal == 4) {
                    val shuffled = HappCryptoPrimitives.blockPairSwap(rest.toByteArray(Charsets.ISO_8859_1))
                    if (shuffled.size >= 8) {
                        val m = ByteArray(8)
                        System.arraycopy(shuffled, 0, m, 0, 4)
                        System.arraycopy(shuffled, shuffled.size - 4, m, 4, 4)
                        String(m, Charsets.ISO_8859_1)
                    } else null
                } else null
                return LinkInspectInfo("happ:${MODE_NAMES[ordinal]}", rest.length, marker)
            }
        }
        val unwrapped = unwrapLink(trimmed)
        if (unwrapped != trimmed) {
            return LinkInspectInfo("wrapper", trimmed.length)
        }
        return LinkInspectInfo("plain", trimmed.length)
    }

    /**
     * Шифрует произвольный URL/текст в формат `happ://crypt`..`happ://crypt5` (salted или legacy).
     */
    fun encryptHapp(
        mode: HappMode = HappMode.CRYPT5,
        plaintext: String,
        crypt5Salted: Boolean = true
    ): Result<String> = runCatching {
        val clean = plaintext.trim()
        require(clean.isNotEmpty()) { "Текст для шифрования пуст" }
        encryptHappForTest(mode, clean, crypt5Salted)
    }

    /**
     * Шифрует URL в формат `v2raytun://crypt/` с выбранным ключом (`crypt3`, `crypt4`, `key3`).
     */
    fun encryptV2(
        keyName: String = "crypt3",
        plaintext: String
    ): Result<String> = runCatching {
        val clean = plaintext.trim()
        require(clean.isNotEmpty()) { "Текст для шифрования пуст" }
        val entry = HappEmbeddedKeys.V2_KEYS.firstOrNull { it.first.equals(keyName, ignoreCase = true) }
            ?: error("Неизвестный ключ v2RayTun: $keyName")
        val privKey = loadEmbeddedPkcs8("v2_${entry.first}", entry.second)
            ?: error("Не удалось загрузить ключ ${entry.first}")
        val pubKey = derivePublicKey(privKey)
        val ks = (privKey.modulus.bitLength() + 7) / 8
        val maxBytes = ks - 11
        val data = clean.toByteArray(Charsets.UTF_8)
        require(data.size <= maxBytes) { "Текст слишком длинный для v2raytun (${data.size} > $maxBytes байт)" }
        val cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding")
        val decCipher = Cipher.getInstance("RSA/ECB/PKCS1Padding")
        repeat(2000) {
            cipher.init(Cipher.ENCRYPT_MODE, pubKey)
            val ct = cipher.doFinal(data)
            val b64 = HappCryptoPrimitives.base64EncodeUrlNoPad(ct)
            if (b64.contains("__") || b64.contains("--")) return@repeat
            val backBytes = HappCryptoPrimitives.base64DecodeFlexible(b64) ?: return@repeat
            decCipher.init(Cipher.DECRYPT_MODE, privKey)
            if (decCipher.doFinal(backBytes).contentEquals(data)) {
                return@runCatching "$V2_PREFIX$b64"
            }
        }
        error("Не удалось сгенерировать чистую ссылку v2raytun")
    }

    internal fun encryptHappForTest(mode: HappMode, plaintext: String, crypt5Salted: Boolean = true): String {
        if (mode == HappMode.CRYPT5) {
            return encryptCrypt5Internal(plaintext, salted = crypt5Salted)
        }
        val privKey = requireNotNull(loadEmbeddedPkcs1(mode.ordinalIndex))
        val pubKey = derivePublicKey(privKey)
        val ks = (privKey.modulus.bitLength() + 7) / 8
        val maxChunk = ks - 11
        val data = plaintext.toByteArray(Charsets.UTF_8)
        val out = ByteArrayOutputStream()
        val cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding")
        cipher.init(Cipher.ENCRYPT_MODE, pubKey)
        var off = 0
        while (off < data.size) {
            val n = minOf(maxChunk, data.size - off)
            out.write(cipher.doFinal(data, off, n))
            off += n
        }
        return "happ://${mode.modeName}/${HappCryptoPrimitives.base64EncodeStandard(out.toByteArray())}"
    }

    private fun encryptCrypt5Internal(plaintext: String, salted: Boolean): String {
        val candidates = HappEmbeddedKeys.CRYPT5_PKCS8.keys
            .filter { it != HappEmbeddedKeys.CRYPT5_ENCRYPT_EXCLUDE_MARKER }
        val marker = candidates[secureRandom.nextInt(candidates.size)]
        val privKey = requireNotNull(loadEmbeddedCrypt5(marker))
        val pubKey = derivePublicKey(privKey)

        val alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        val letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

        val chachaKey = ByteArray(32).also { secureRandom.nextBytes(it) }
        val salt: ByteArray?
        val tag: ByteArray?
        if (salted) {
            salt = ByteArray(8) { alnum[secureRandom.nextInt(alnum.length)].code.toByte() }
            tag = ByteArray(2) { letters[secureRandom.nextInt(letters.length)].code.toByte() }
        } else {
            salt = null
            tag = null
        }

        val rsaValue = if (salt != null) {
            ByteArray(32) { i -> (chachaKey[i].toInt() xor salt[i % 8].toInt()).toByte() }
        } else {
            chachaKey
        }
        val swappedKey = HappCryptoPrimitives.swapPairs(
            HappCryptoPrimitives.base64EncodeStandard(rsaValue).toByteArray(Charsets.US_ASCII)
        )
        val rsaCipher = Cipher.getInstance("RSA/ECB/PKCS1Padding")
        rsaCipher.init(Cipher.ENCRYPT_MODE, pubKey)
        val rsaCtB64 = HappCryptoPrimitives.base64EncodeStandard(rsaCipher.doFinal(swappedKey))

        val nonceRaw = ByteArray(12) { alnum[secureRandom.nextInt(alnum.length)].code.toByte() }
        val ptB64 = HappCryptoPrimitives.base64EncodeStandard(plaintext.toByteArray(Charsets.UTF_8))
        val swappedPt = HappCryptoPrimitives.swapPairs(ptB64.toByteArray(Charsets.US_ASCII))
        val ctWithTag = HappCryptoPrimitives.chaCha20Poly1305Seal(chachaKey, nonceRaw, swappedPt)
        val urlB64 = HappCryptoPrimitives.base64EncodeStandard(ctWithTag)

        val body = ByteArrayOutputStream()
        body.write(nonceRaw)
        if (tag != null && salt != null) {
            body.write(tag)
            body.write(salt)
        }
        body.write(urlB64.length.toString().toByteArray(Charsets.US_ASCII))
        body.write(':'.code)
        body.write(urlB64.toByteArray(Charsets.US_ASCII))
        body.write(rsaCtB64.toByteArray(Charsets.US_ASCII))

        val markerBytes = marker.toByteArray(Charsets.US_ASCII)
        val pre = ByteArrayOutputStream()
        pre.write(markerBytes, 0, 4)
        pre.write(body.toByteArray())
        pre.write(markerBytes, 4, 4)

        val shuffled = HappCryptoPrimitives.blockPairSwap(pre.toByteArray())
        return "happ://crypt5/${String(shuffled, Charsets.ISO_8859_1)}"
    }

    internal fun encryptV2ForTest(keyName: String, plaintext: String): String {
        val entry = requireNotNull(HappEmbeddedKeys.V2_KEYS.firstOrNull { it.first == keyName })
        val privKey = requireNotNull(loadEmbeddedPkcs8("v2_${entry.first}", entry.second))
        val pubKey = derivePublicKey(privKey)
        val data = plaintext.toByteArray(Charsets.UTF_8)
        val cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding")
        repeat(100) {
            cipher.init(Cipher.ENCRYPT_MODE, pubKey)
            val ct = cipher.doFinal(data)
            val b64 = HappCryptoPrimitives.base64EncodeUrlNoPad(ct)
            if (!b64.contains("__") && !b64.contains("--")) {
                return "$V2_PREFIX$b64"
            }
        }
        error("Could not generate clean v2raytun link")
    }

    private fun derivePublicKey(privKey: RSAPrivateKey): PublicKey {
        val crt = privKey as RSAPrivateCrtKey
        return KeyFactory.getInstance("RSA").generatePublic(RSAPublicKeySpec(crt.modulus, crt.publicExponent))
    }

    // =========================================================================
    // Embedded key loaders (cached)
    // =========================================================================

    private fun loadEmbeddedPkcs1(ordinal: Int): RSAPrivateKey? {
        if (ordinal !in HappEmbeddedKeys.PKCS1_KEYS.indices) return null
        val cacheKey = "pkcs1_$ordinal"
        keyCache[cacheKey]?.let { return it }
        return try {
            val der = HappCryptoPrimitives.base64DecodeFlexible(HappEmbeddedKeys.PKCS1_KEYS[ordinal]) ?: return null
            val pkcs8 = wrapPkcs1ToPkcs8(der)
            val key = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(pkcs8)) as RSAPrivateKey
            keyCache[cacheKey] = key
            key
        } catch (t: Throwable) {
            safeLogW("HappCrypt: failed to load PKCS1 key #$ordinal: ${t.message}")
            null
        }
    }

    private fun loadEmbeddedCrypt5(marker: String): RSAPrivateKey? {
        val b64 = HappEmbeddedKeys.CRYPT5_PKCS8[marker] ?: return null
        return loadEmbeddedPkcs8("c5_$marker", b64)
    }

    private fun loadEmbeddedPkcs8(cacheKey: String, b64: String): RSAPrivateKey? {
        keyCache[cacheKey]?.let { return it }
        return try {
            val der = HappCryptoPrimitives.base64DecodeFlexible(b64) ?: return null
            val key = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(der)) as RSAPrivateKey
            keyCache[cacheKey] = key
            key
        } catch (t: Throwable) {
            safeLogW("HappCrypt: failed to load PKCS8 key '$cacheKey': ${t.message}")
            null
        }
    }

    // =========================================================================
    // Fallback / User PEM / Remote HTTP API helpers
    // =========================================================================

    private fun tryPlainOrBase64Decode(payload: String): String? {
        val urlDecoded = runCatching { URLDecoder.decode(payload, "UTF-8") }.getOrDefault(payload).trim()
        if (looksLikeDecryptedContent(urlDecoded)) return urlDecoded

        val bytes = decodePayloadBytes(payload) ?: return null
        val text = decodeStrictUtf8(bytes)?.trim() ?: return null
        if (looksLikeDecryptedContent(text)) return text
        return null
    }

    private fun decodePayloadBytes(payload: String): ByteArray? {
        val unescaped = runCatching { URLDecoder.decode(payload, "UTF-8") }.getOrDefault(payload)
        val cleaned = unescaped.replace("\n", "").replace("\r", "").replace(" ", "").trim()
        if (cleaned.isEmpty()) return null

        if (cleaned.length >= 32 && cleaned.length % 2 == 0 && cleaned.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
            runCatching {
                return ByteArray(cleaned.length / 2) { i ->
                    cleaned.substring(i * 2, i * 2 + 2).toInt(16).toByte()
                }
            }
        }
        return HappCryptoPrimitives.base64DecodeFlexible(cleaned)
    }

    private fun tryDecryptWithPem(cipherBytes: ByteArray, pem: String): String? {
        val privateKey = parseRsaPrivateKey(pem) ?: return null
        val blockSize = ((privateKey as? RSAPrivateKey)?.modulus?.bitLength()?.plus(7)?.div(8)) ?: 256

        val transformations = listOf(
            "RSA/ECB/PKCS1Padding",
            "RSA/ECB/OAEPWithSHA-256AndMGF1Padding",
            "RSA/ECB/OAEPWithSHA-1AndMGF1Padding"
        )

        if (cipherBytes.size >= blockSize && cipherBytes.size % blockSize == 0) {
            for (alg in transformations) {
                val plain = runCatching {
                    val cipher = Cipher.getInstance(alg)
                    cipher.init(Cipher.DECRYPT_MODE, privateKey)
                    val out = ByteArrayOutputStream()
                    var offset = 0
                    while (offset < cipherBytes.size) {
                        val len = minOf(blockSize, cipherBytes.size - offset)
                        out.write(cipher.doFinal(cipherBytes, offset, len))
                        offset += len
                    }
                    String(out.toByteArray(), Charsets.UTF_8).trim()
                }.getOrNull()
                if (!plain.isNullOrBlank() && looksLikeDecryptedContent(plain)) {
                    return plain
                }
            }
        }

        if (cipherBytes.size > blockSize + 16) {
            val encKey = cipherBytes.copyOfRange(0, blockSize)
            val rest = cipherBytes.copyOfRange(blockSize, cipherBytes.size)
            for (alg in transformations) {
                val aesKey = runCatching {
                    val cipher = Cipher.getInstance(alg)
                    cipher.init(Cipher.DECRYPT_MODE, privateKey)
                    cipher.doFinal(encKey)
                }.getOrNull() ?: continue

                val validKey = when (aesKey.size) {
                    16, 24, 32 -> aesKey
                    else -> null
                } ?: continue

                if (rest.size > 28) {
                    runCatching {
                        val gcm = Cipher.getInstance("AES/GCM/NoPadding")
                        gcm.init(
                            Cipher.DECRYPT_MODE,
                            SecretKeySpec(validKey, "AES"),
                            GCMParameterSpec(128, rest, 0, 12)
                        )
                        String(gcm.doFinal(rest, 12, rest.size - 12), Charsets.UTF_8).trim()
                    }.getOrNull()?.takeIf { looksLikeDecryptedContent(it) }?.let { return it }
                }

                if (rest.size > 16 && (rest.size - 16) % 16 == 0) {
                    runCatching {
                        val cbc = Cipher.getInstance("AES/CBC/PKCS5Padding")
                        cbc.init(
                            Cipher.DECRYPT_MODE,
                            SecretKeySpec(validKey, "AES"),
                            IvParameterSpec(rest, 0, 16)
                        )
                        String(cbc.doFinal(rest, 16, rest.size - 16), Charsets.UTF_8).trim()
                    }.getOrNull()?.takeIf { looksLikeDecryptedContent(it) }?.let { return it }
                }
            }
        }
        return null
    }

    private fun parseRsaPrivateKey(pem: String): PrivateKey? {
        return try {
            val isPkcs1 = pem.contains("BEGIN RSA PRIVATE KEY", ignoreCase = true)
            val base64Body = pem
                .replace(Regex("-----[A-Z0-9 ]+-----"), "")
                .replace("\\s+".toRegex(), "")
                .trim()
            if (base64Body.isEmpty()) return null
            val derBytes = HappCryptoPrimitives.base64DecodeFlexible(base64Body) ?: return null
            val pkcs8Bytes = if (isPkcs1) wrapPkcs1ToPkcs8(derBytes) else derBytes
            KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(pkcs8Bytes))
        } catch (t: Throwable) {
            safeLogW("HappCrypt: invalid PEM key: ${t.message}")
            null
        }
    }

    private fun wrapPkcs1ToPkcs8(pkcs1Der: ByteArray): ByteArray {
        val version = byteArrayOf(0x02, 0x01, 0x00)
        val algId = byteArrayOf(
            0x30, 0x0D,
            0x06, 0x09, 0x2A, 0x86.toByte(), 0x48, 0x86.toByte(),
            0xF7.toByte(), 0x0D, 0x01, 0x01, 0x01,
            0x05, 0x00
        )
        val octetLen = encodeDerLength(pkcs1Der.size)
        val innerSize = version.size + algId.size + 1 + octetLen.size + pkcs1Der.size
        val outerLen = encodeDerLength(innerSize)

        val out = ByteArrayOutputStream(1 + outerLen.size + innerSize)
        out.write(0x30)
        out.write(outerLen)
        out.write(version)
        out.write(algId)
        out.write(0x04)
        out.write(octetLen)
        out.write(pkcs1Der)
        return out.toByteArray()
    }

    private fun encodeDerLength(len: Int): ByteArray {
        if (len < 128) return byteArrayOf(len.toByte())
        val bytes = mutableListOf<Byte>()
        var v = len
        while (v > 0) {
            bytes.add(0, (v and 0xFF).toByte())
            v = v ushr 8
        }
        return byteArrayOf((0x80 or bytes.size).toByte()) + bytes.toByteArray()
    }

    private fun callRemoteDecryptEndpoint(
        endpoint: String,
        encryptedUri: String,
        versionTag: String
    ): ResolveResult {
        return try {
            val req = if (endpoint.contains("{url}")) {
                val fullUrl = endpoint.replace("{url}", URLEncoder.encode(encryptedUri, "UTF-8"))
                Request.Builder().url(fullUrl).get().build()
            } else {
                val jsonBody = JsonObject().apply {
                    addProperty("url", encryptedUri)
                    addProperty("uri", encryptedUri)
                    addProperty("version", versionTag)
                }.toString()
                Request.Builder()
                    .url(endpoint)
                    .post(jsonBody.toRequestBody("application/json; charset=utf-8".toMediaType()))
                    .build()
            }

            httpClient.newCall(req).execute().use { resp ->
                val body = resp.body.string().trim()
                if (!resp.isSuccessful) {
                    return ResolveResult(false, versionTag, errorMessage = "HTTP ${resp.code}: ${body.take(120)}")
                }
                val extracted = extractResultFromApiResponse(body)
                if (!extracted.isNullOrBlank()) {
                    ResolveResult(true, versionTag, extracted, method = "remote_api")
                } else {
                    ResolveResult(false, versionTag, errorMessage = "Пустой или нераспознанный ответ API")
                }
            }
        } catch (t: Throwable) {
            ResolveResult(false, versionTag, errorMessage = "${t.javaClass.simpleName}: ${t.message}")
        }
    }

    private fun extractResultFromApiResponse(body: String): String? {
        if (body.isBlank()) return null
        if (body.startsWith("{")) {
            val parsed = runCatching { JsonParser.parseString(body).asJsonObject }.getOrNull()
            if (parsed != null) {
                for (field in listOf("url", "uri", "result", "decrypted", "data", "link", "subscription")) {
                    val el = parsed.get(field)
                    if (el != null && el.isJsonPrimitive) {
                        val s = el.asString.trim()
                        if (s.isNotEmpty()) return s
                    }
                }
                if (parsed.has("outbounds") || parsed.has("protocol") || parsed.has("type")) {
                    return body
                }
            }
        }
        return body.takeIf { looksLikeDecryptedContent(it) }
    }

    fun looksLikeDecryptedContent(text: String): Boolean {
        val t = text.trim()
        if (t.length < 6) return false
        val lower = t.lowercase()
        if (lower.startsWith("http://") || lower.startsWith("https://") ||
            lower.startsWith("happ://") || lower.startsWith("v2raytun://") ||
            lower.startsWith("incy://")
        ) {
            return true
        }
        if (lower.startsWith("{") || lower.startsWith("[")) return true
        val schemes = listOf(
            "vless://", "vmess://", "trojan://", "ss://", "ssr://",
            "hysteria2://", "hy2://", "hysteria://", "tuic://",
            "wireguard://", "wg://", "socks://", "socks5://", "masque://"
        )
        if (schemes.any { lower.contains(it) }) return true
        val nonPrintable = t.count { it.code < 0x20 && it != '\n' && it != '\r' && it != '\t' }
        return nonPrintable == 0 && (t.contains("://") || t.contains("\n"))
    }

    private fun decodeStrictUtf8(bytes: ByteArray): String? = try {
        Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes))
            .toString()
    } catch (_: Throwable) {
        null
    }

    private fun startsWithCi(s: String, prefix: String): Boolean =
        s.length >= prefix.length && s.regionMatches(0, prefix, 0, prefix.length, ignoreCase = true)

    private fun stripPrefixCi(s: String, prefix: String): String? =
        if (startsWithCi(s, prefix)) s.substring(prefix.length) else null

    private fun isAsciiDigit(b: Byte): Boolean = b in '0'.code.toByte()..'9'.code.toByte()

    private fun isAsciiAlpha(c: Char): Boolean = c in 'a'..'z' || c in 'A'..'Z'

    private fun isAsciiAlphaNum(c: Char): Boolean = isAsciiAlpha(c) || c in '0'..'9'

    private fun safeLogI(msg: String) {
        runCatching { LogUtil.i(AppConfig.TAG, msg) }
    }

    private fun safeLogW(msg: String) {
        runCatching { LogUtil.w(AppConfig.TAG, msg) }
    }
}
