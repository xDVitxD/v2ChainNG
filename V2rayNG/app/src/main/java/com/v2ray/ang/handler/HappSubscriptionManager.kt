package com.v2ray.ang.handler

import android.annotation.SuppressLint
import android.content.Context
import android.net.Uri
import android.os.Build
import android.provider.Settings
import com.google.gson.GsonBuilder
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.HappNodeItem
import com.v2ray.ang.dto.HappSubscriptionRecord
import com.v2ray.ang.util.LogUtil
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.MessageDigest
import java.util.Locale
import java.util.UUID
import java.util.concurrent.TimeUnit

object HappSubscriptionManager {

    const val DEFAULT_HAPP_USER_AGENT = "Happ/4.10.1"
    const val DEFAULT_INCY_USER_AGENT = "INCY/3.9.9"
    const val DEFAULT_V2RAYTUN_USER_AGENT = "v2raytun/android"

    private val SUPPORTED_SCHEMES = setOf(
        "vless", "vmess", "trojan", "ss", "ssr", "socks", "socks4", "socks5",
        "http", "wireguard", "wg", "hysteria", "hysteria2", "hy2", "tuic",
        "masque", "v2chain"
    )

    private val UTILITY_OUTBOUND_PROTOCOLS = setOf(
        "freedom", "blackhole", "dns", "direct", "block", "reject", "selector", "urltest"
    )

    private val URI_EXTRACT_REGEX = Regex(
        """(?i)\b(?:vless|vmess|trojan|ssr?|socks[45]?|wireguard|wg|hysteria2?|hy2|tuic|masque|v2chain)://[^\s"'<>]+"""
    )

    private val EMBEDDED_CRYPT_REGEX = Regex(
        """(?i)(?:happ://crypt\d*/|v2raytun://crypt/)[^\s"'<>]+"""
    )

    private val prettyGson = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()
    private val compactGson = GsonBuilder().disableHtmlEscaping().create()

    private val httpClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .followRedirects(true)
            .followSslRedirects(true)
            .build()
    }

    var customCryptResolver: ((encryptedUri: String) -> String?)? = null

    data class FetchResult(
        val success: Boolean,
        val record: HappSubscriptionRecord? = null,
        val errorMessage: String? = null,
        val diagnosticInfo: String? = null
    )

    sealed class ResolvedHappInput {
        data class RemoteUrl(val url: String, val note: String? = null) : ResolvedHappInput()
        data class InlinePayload(val payload: String, val sourceLabel: String) : ResolvedHappInput()
        data class Error(val message: String, val diagnostic: String? = null) : ResolvedHappInput()
    }

    private val HAPP_PREFIX_REGEX = Regex(
        """^(?:happ://(?:add-sub|add|sub|import|open)|v2raytun://import|incy://(?:add|import))/(.+)$""",
        setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)
    )

    private val HAPP_ROUTING_REGEX = Regex(
        """^happ://routing/(.+)$""",
        setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)
    )

    private val FALLBACK_USER_AGENTS = listOf(
        DEFAULT_HAPP_USER_AGENT,
        DEFAULT_V2RAYTUN_USER_AGENT,
        "v2rayNG/2.4.3",
        "sing-box/1.11.0",
        "clash-verge/v2.0.0"
    )

    fun resolveUserAgentAlias(ua: String): String = when (ua.trim().lowercase()) {
        "happ" -> DEFAULT_HAPP_USER_AGENT
        "incy" -> DEFAULT_INCY_USER_AGENT
        "v2raytun", "v2r", "v2ray", "v2" -> DEFAULT_V2RAYTUN_USER_AGENT
        else -> ua.trim()
    }

    fun buildHappHeadersMap(
        context: Context,
        customHwid: String? = null
    ): Map<String, String> {
        val hwid = customHwid?.takeIf { it.isNotBlank() }
            ?: ChainStorageManager.getHappCustomHwid().takeIf { it.isNotBlank() }
            ?: computeStableDeviceHwid(context)
        return linkedMapOf(
            "x-hwid" to hwid,
            "x-device-os" to "Android",
            "x-ver-os" to (Build.VERSION.RELEASE ?: "14"),
            "x-device-model" to "${Build.MANUFACTURER} ${Build.MODEL}".trim(),
            "x-device-locale" to (Locale.getDefault().language.ifBlank { "en" })
        )
    }

    /**
     * Полный рекурсивный разбор любых ссылок HAPP / v2RayTun / INCY:
     *  - happ://add/..., happ://add-sub/..., happ://sub/..., happ://import/..., happ://open/...
     *  - v2raytun://import/..., incy://add/..., incy://import/...
     *  - happ://crypt..crypt5/..., v2raytun://crypt/...
     *  - https://.../happ%3A%2F%2Fcrypt... (вложенные в http(s)://)
     *  - happ://routing/...
     *  - https://..., http://..., прямые прокси-ссылки или JSON
     */
    fun resolveHappInput(rawInput: String, depth: Int = 0): ResolvedHappInput {
        val trimmed = rawInput.trim()
        if (trimmed.isEmpty()) return ResolvedHappInput.Error("URL подписки пуст")
        if (depth > 6) return ResolvedHappInput.Error("Слишком глубокая вложенность ссылок")

        // 0. Сначала разворачиваем обёртки и вложенные в http(s):// ссылки (hpwnr unwrap_link)
        val unwrapped = HappCryptResolver.unwrapLink(trimmed)
        if (unwrapped.isNotEmpty() && unwrapped != trimmed) {
            return resolveHappInput(unwrapped, depth + 1)
        }

        // 1. happ://routing/... (профиль маршрутизации, не подписка серверов)
        HAPP_ROUTING_REGEX.matchEntire(trimmed)?.let { m ->
            val rest = m.groupValues[1]
            val decoded = tryDecodeBase64(rest.substringAfterLast("/")) ?: rest
            return ResolvedHappInput.Error(
                message = "Это ссылка профиля маршрутизации (happ://routing/...), а не подписка с серверами.",
                diagnostic = "Содержимое routing:\n${decoded.take(400)}"
            )
        }

        // 2. happ://crypt..crypt5/... и v2raytun://crypt/...
        if (HappCryptResolver.isEncryptedLink(trimmed)) {
            val res = HappCryptResolver.resolve(trimmed)
            if (!res.success || res.decryptedText.isNullOrBlank()) {
                return ResolvedHappInput.Error(
                    message = res.errorMessage ?: "Не удалось расшифровать ссылку ${res.versionTag}",
                    diagnostic = "Формат: ${res.versionTag} (длина=${trimmed.length})"
                )
            }
            val inner = res.decryptedText.trim()
            return when (val next = resolveHappInput(inner, depth + 1)) {
                is ResolvedHappInput.RemoteUrl -> next.copy(note = "Расшифровано (${res.versionTag} via ${res.method})")
                is ResolvedHappInput.InlinePayload -> next.copy(sourceLabel = "HAPP ${res.versionTag.uppercase()}")
                is ResolvedHappInput.Error -> next
            }
        }

        // 3. Дополнительный fallback для wrapper-ссылок с двойным percent-encoding / base64
        HAPP_PREFIX_REGEX.matchEntire(trimmed)?.let { m ->
            val rawRest = m.groupValues[1].trim()
            val candidates = buildList {
                add(rawRest)
                val once = runCatching { URLDecoder.decode(rawRest, "UTF-8") }.getOrDefault(rawRest)
                if (once != rawRest) add(once)
                val twice = runCatching { URLDecoder.decode(once, "UTF-8") }.getOrDefault(once)
                if (twice != once) add(twice)
                tryDecodeBase64(once)?.trim()?.let { add(it) }
            }
            for (cand in candidates) {
                val c = cand.trim()
                if (c.startsWith("http://", ignoreCase = true) ||
                    c.startsWith("https://", ignoreCase = true) ||
                    c.startsWith("happ://", ignoreCase = true) ||
                    c.startsWith("v2raytun://", ignoreCase = true) ||
                    c.startsWith("incy://", ignoreCase = true)
                ) {
                    return resolveHappInput(c, depth + 1)
                }
                val scheme = c.substringBefore("://", "").lowercase()
                if (scheme in SUPPORTED_SCHEMES || c.startsWith("{") || c.startsWith("[")) {
                    return ResolvedHappInput.InlinePayload(c, "HAPP Direct Link")
                }
            }
            return ResolvedHappInput.Error(
                "Не удалось извлечь URL или конфиг из обёртки ссылки",
                diagnostic = "Payload: ${rawRest.take(250)}"
            )
        }

        // 4. Обычная HTTP(S) подписка
        if (trimmed.startsWith("http://", ignoreCase = true) ||
            trimmed.startsWith("https://", ignoreCase = true)
        ) {
            return ResolvedHappInput.RemoteUrl(trimmed)
        }

        // 5. Прямые ссылки или JSON, вставленные напрямую
        val scheme = trimmed.substringBefore("://", "").lowercase()
        if (scheme in SUPPORTED_SCHEMES || trimmed.startsWith("{") || trimmed.startsWith("[")) {
            return ResolvedHappInput.InlinePayload(trimmed, "HAPP Inline Import")
        }

        return ResolvedHappInput.Error(
            "Неподдерживаемый формат. Поддерживаются https://, happ://add/..., happ://crypt..crypt5/..., v2raytun://..., incy://..., vless://, hy2:// и JSON."
        )
    }

    fun normalizeHappInputUrl(rawInput: String): Pair<String?, String?> {
        return when (val r = resolveHappInput(rawInput)) {
            is ResolvedHappInput.RemoteUrl -> r.url to null
            is ResolvedHappInput.InlinePayload -> null to null
            is ResolvedHappInput.Error -> null to r.message
        }
    }

    /**
     * Форматирует однострочный JSON в читаемый многострочный вид (если вход — валидный JSON).
     */
    fun formatJsonIfNeeded(raw: String): String {
        val t = raw.trim()
        if (!t.startsWith("{") && !t.startsWith("[")) return raw
        return try {
            prettyGson.toJson(JsonParser.parseString(t))
        } catch (_: Throwable) {
            raw
        }
    }

    /**
     * Возвращает чистую прокси-ссылку (vless://, hysteria2:// и т.д.) для узла,
     * даже если узел был сохранён в MMKV ранее как 1-строчный JSON.
     */
    fun resolveCleanUri(node: HappNodeItem): String? {
        if (!node.extractedUri.isNullOrBlank()) return node.extractedUri
        if (!node.isJsonSource()) return node.rawUri
        return try {
            val obj = JsonParser.parseString(node.rawUri).asJsonObject
            convertJsonConfigToCleanUri(obj, node.remark)
        } catch (_: Throwable) {
            null
        }
    }

    /**
     * Извлекает дедуплицированный список чистых прокси-URI из ответа подписки
     * (поддерживает Base64, Xray JSON, NDJSON, sing-box JSON, вложенные happ://crypt* и v2raytun://crypt/).
     * Возвращает пустой список, если в JSON обнаружена встроенная цепочка (dialerProxy/detour),
     * чтобы AngConfigManager мог сохранить такой профиль как Custom Config без потери цепочки.
     */
    fun extractCleanUrisFromPayload(rawBody: String, skipIfChainedJson: Boolean = true): List<String> {
        val decrypted = decryptEmbeddedCryptBlocks(rawBody)
        if (skipIfChainedJson && looksLikeChainedJson(decrypted)) {
            return emptyList()
        }
        val nodes = parseSubscriptionPayload(decrypted)
        val seen = LinkedHashSet<String>()
        for (node in nodes) {
            val uri = resolveCleanUri(node)?.trim()
            if (!uri.isNullOrEmpty()) {
                val scheme = uri.substringBefore("://", "").lowercase()
                if (scheme in SUPPORTED_SCHEMES) {
                    seen.add(uri)
                }
            }
        }
        return seen.toList()
    }

    /**
     * Расшифровывает встроенные в текст блоки `happ://crypt*` и `v2raytun://crypt/`.
     */
    fun decryptEmbeddedCryptBlocks(rawBody: String): String {
        val matches = EMBEDDED_CRYPT_REGEX.findAll(rawBody).toList()
        if (matches.isEmpty()) return rawBody
        val decryptedBlocks = mutableListOf<String>()
        for (m in matches) {
            val dec = HappCryptResolver.resolve(m.value)
            if (dec.success && !dec.decryptedText.isNullOrBlank()) {
                decryptedBlocks.add(dec.decryptedText.trim())
            }
        }
        return if (decryptedBlocks.isNotEmpty()) decryptedBlocks.joinToString("\n") else rawBody
    }

    private fun looksLikeChainedJson(raw: String): Boolean {
        val t = raw.trim()
        if (!t.startsWith("{") && !t.startsWith("[")) return false
        return t.contains("\"dialerProxy\"") || t.contains("\"detour\"")
    }

    suspend fun fetchSubscription(
        context: Context,
        rawUrl: String,
        customTitle: String? = null,
        overrideUserAgent: String? = null,
        overrideSendHwid: Boolean? = null,
        overrideCustomHwid: String? = null,
        existingId: String? = null
    ): FetchResult = withContext(Dispatchers.IO) {
        val resolved = resolveHappInput(rawUrl)
        when (resolved) {
            is ResolvedHappInput.Error -> {
                return@withContext FetchResult(
                    success = false,
                    errorMessage = resolved.message,
                    diagnosticInfo = resolved.diagnostic
                )
            }
            is ResolvedHappInput.InlinePayload -> {
                val parsedNodes = parseSubscriptionPayload(resolved.payload)
                if (parsedNodes.isEmpty()) {
                    return@withContext FetchResult(
                        success = false,
                        errorMessage = "Ссылка расшифрована, но прокси-конфиги не найдены.",
                        diagnosticInfo = resolved.payload.take(400)
                    )
                }
                val record = HappSubscriptionRecord(
                    id = existingId ?: UUID.randomUUID().toString(),
                    title = customTitle?.takeIf { it.isNotBlank() } ?: resolved.sourceLabel,
                    url = rawUrl.trim(),
                    nodes = parsedNodes.toMutableList(),
                    lastUpdatedAt = System.currentTimeMillis()
                )
                ChainStorageManager.upsertHappSubscription(record)
                runCatching { ChainConfigGenerator.rebuildAllLinkedChains(context) }
                return@withContext FetchResult(true, record = record)
            }
            is ResolvedHappInput.RemoteUrl -> {
                val normalizedUrl = resolved.url
                val primaryUa = resolveUserAgentAlias(
                    overrideUserAgent?.takeIf { it.isNotBlank() }
                        ?: ChainStorageManager.getHappUserAgent().takeIf { it.isNotBlank() }
                        ?: DEFAULT_HAPP_USER_AGENT
                )
                val sendHwid = overrideSendHwid ?: ChainStorageManager.isHappSendHwidEnabled()
                val hwidValue = (overrideCustomHwid ?: ChainStorageManager.getHappCustomHwid())
                    .takeIf { it.isNotBlank() } ?: computeStableDeviceHwid(context)

                val uaChain = buildList {
                    add(primaryUa)
                    for (fb in FALLBACK_USER_AGENTS) {
                        if (none { it.equals(fb, ignoreCase = true) }) add(fb)
                    }
                }

                var firstError: FetchResult? = null
                for ((idx, ua) in uaChain.withIndex()) {
                    val attempt = executeRequest(
                        url = normalizedUrl,
                        userAgent = ua,
                        sendHwid = sendHwid,
                        hwidValue = hwidValue,
                        customTitle = customTitle,
                        overrideCustomHwid = overrideCustomHwid,
                        existingId = existingId
                    )
                    if (attempt.success) {
                        runCatching { ChainConfigGenerator.rebuildAllLinkedChains(context) }
                        return@withContext attempt
                    }
                    if (firstError == null) firstError = attempt
                    if (idx < uaChain.lastIndex) {
                        LogUtil.w(AppConfig.TAG, "HappSub: UA '$ua' failed (${attempt.errorMessage}), trying '${uaChain[idx + 1]}'")
                    }
                }
                return@withContext firstError ?: FetchResult(false, errorMessage = "Не удалось загрузить подписку")
            }
        }
    }

    private fun executeRequest(
        url: String,
        userAgent: String,
        sendHwid: Boolean,
        hwidValue: String,
        customTitle: String?,
        overrideCustomHwid: String?,
        existingId: String?
    ): FetchResult {
        return try {
            val reqBuilder = Request.Builder()
                .url(url)
                .get()
                .header("User-Agent", userAgent)
                .header("Accept", "*/*")

            if (sendHwid) {
                reqBuilder
                    .header("x-hwid", hwidValue)
                    .header("x-device-os", "Android")
                    .header("x-ver-os", Build.VERSION.RELEASE ?: "14")
                    .header("x-device-model", "${Build.MANUFACTURER} ${Build.MODEL}".trim())
                    .header("x-device-locale", Locale.getDefault().language.ifBlank { "en" })
            }

            LogUtil.i(AppConfig.TAG, "HappSub: GET $url (UA=$userAgent, hwid=$sendHwid)")
            httpClient.newCall(reqBuilder.build()).execute().use { response ->
                val code = response.code
                val rawBytes = response.body.bytes()
                val headersMap = mutableMapOf<String, String>()
                for (name in response.headers.names()) {
                    headersMap[name.lowercase()] = response.headers.values(name).joinToString("; ")
                }

                // hpwnr: AES-128-GCM расшифровка тела ответа при наличии ?key=keyNN и заголовка Encrypt-Tag
                val encryptTag = headersMap["encrypt-tag"]
                val effectiveBytes = HappCryptResolver.decryptResponseBody(url, rawBytes, encryptTag)
                val aesDecrypted = !effectiveBytes.contentEquals(rawBytes)
                val rawBody = String(effectiveBytes, Charsets.UTF_8)

                val snippet = rawBody.take(400).replace("\r", "")
                val diag = "HTTP $code | UA: $userAgent | len=${rawBody.length}" +
                    (if (aesDecrypted) " | AES-128-GCM decrypted" else "") + "\n" +
                    "Content-Type: ${headersMap["content-type"] ?: "?"}\n" +
                    "Preview: $snippet"
                LogUtil.i(AppConfig.TAG, "HappSub response: HTTP $code, len=${rawBody.length}, aes=$aesDecrypted, ct=${headersMap["content-type"]}")

                if (!response.isSuccessful) {
                    return FetchResult(
                        success = false,
                        errorMessage = "Сервер вернул HTTP $code (${response.message})",
                        diagnosticInfo = diag
                    )
                }

                // Если тело ответа содержит happ://crypt<N>/... или v2raytun://crypt/... — пробуем расшифровать
                val bodyToParse = decryptEmbeddedCryptBlocks(rawBody)

                val commentMeta = extractCommentMetadata(bodyToParse)
                val parsedNodes = parseSubscriptionPayload(bodyToParse)
                if (parsedNodes.isEmpty()) {
                    val detectedCrypt = EMBEDDED_CRYPT_REGEX.find(rawBody)?.value?.substringBefore("/")
                    val hint = when {
                        detectedCrypt != null ->
                            "Сервер вернул зашифрованный блок $detectedCrypt (нужен ключ или API декриптора в «Crypt / UA»)."
                        rawBody.trimStart().startsWith("<!DOCTYPE", ignoreCase = true) ||
                            rawBody.trimStart().startsWith("<html", ignoreCase = true) ->
                            "Сервер вернул HTML-страницу вместо подписки (возможно, нужен другой User-Agent)."
                        else ->
                            "Подписка загружена (HTTP $code, ${rawBody.length} байт), но ссылки не распознаны."
                    }
                    LogUtil.w(AppConfig.TAG, "HappSub parse empty: $hint")
                    return FetchResult(
                        success = false,
                        errorMessage = hint,
                        diagnosticInfo = diag
                    )
                }

                val headerTitle = decodeHeaderTitle(headersMap["profile-title"] ?: commentMeta["profile-title"])
                val resolvedTitle = customTitle?.takeIf { it.isNotBlank() }
                    ?: headerTitle
                    ?: Uri.parse(url).host
                    ?: "HAPP Подписка"

                val userInfo = parseSubscriptionUserInfo(
                    headersMap["subscription-userinfo"] ?: commentMeta["subscription-userinfo"]
                )
                val interval = (headersMap["profile-update-interval"] ?: commentMeta["profile-update-interval"])
                    ?.trim()?.toIntOrNull() ?: 0
                val announce = decodeHeaderTitle(headersMap["announce"] ?: commentMeta["announce"])

                val record = HappSubscriptionRecord(
                    id = existingId ?: UUID.randomUUID().toString(),
                    title = resolvedTitle,
                    url = url,
                    userAgent = userAgent,
                    sendHwid = sendHwid,
                    customHwid = overrideCustomHwid?.takeIf { it.isNotBlank() },
                    uploadBytes = userInfo.upload,
                    downloadBytes = userInfo.download,
                    totalBytes = userInfo.total,
                    expireTimestamp = userInfo.expire,
                    updateIntervalHours = interval,
                    announce = announce,
                    rawHeaders = headersMap,
                    nodes = parsedNodes.toMutableList(),
                    lastUpdatedAt = System.currentTimeMillis()
                )

                ChainStorageManager.upsertHappSubscription(record)
                LogUtil.i(AppConfig.TAG, "HappSub saved '${record.title}' with ${record.nodes.size} nodes")
                FetchResult(true, record = record, diagnosticInfo = diag)
            }
        } catch (t: Throwable) {
            LogUtil.e(AppConfig.TAG, "HappSub fetch failed", t)
            FetchResult(
                success = false,
                errorMessage = "Ошибка загрузки: ${t.javaClass.simpleName}: ${t.message}",
                diagnosticInfo = t.stackTraceToString().take(500)
            )
        }
    }

    fun parseSubscriptionPayload(rawBody: String): List<HappNodeItem> {
        val trimmed = rawBody.trim()
        if (trimmed.isEmpty()) return emptyList()

        val nonCommentBody = trimmed.lines()
            .filterNot { it.trim().startsWith("#") || it.trim().startsWith("//") }
            .joinToString("\n")
            .trim()

        val candidates = mutableListOf<String>()
        candidates.add(trimmed)
        if (nonCommentBody.isNotEmpty() && nonCommentBody != trimmed) {
            candidates.add(nonCommentBody)
        }
        tryDecodeBase64(nonCommentBody)?.let { candidates.add(it) }
        tryDecodeBase64(trimmed)?.let { candidates.add(it) }

        // 1. Сначала пробуем JSON-подписки целиком или построчно (NDJSON)
        for (text in candidates) {
            val t = text.trim()
            if (t.startsWith("[") || t.startsWith("{")) {
                val jsonNodes = tryParseJsonSubscription(t)
                if (jsonNodes.isNotEmpty()) return jsonNodes
            }
        }

        // 2. Смешанные/обычные списки: строки могут быть URI, base64-строками или JSON-объектами (NDJSON)
        val nodes = mutableListOf<HappNodeItem>()
        val seenKeys = HashSet<String>()
        for (text in candidates) {
            for (line in text.lines()) {
                val clean = line.trim()
                if (clean.isEmpty() || clean.startsWith("#") || clean.startsWith("//")) continue

                if (clean.startsWith("{") || clean.startsWith("[")) {
                    val lineJsonNodes = tryParseJsonSubscription(clean)
                    for (jn in lineJsonNodes) {
                        val dedupKey = jn.extractedUri ?: jn.rawUri
                        if (seenKeys.add(dedupKey)) nodes.add(jn)
                    }
                    continue
                }

                val scheme = clean.substringBefore("://", "").lowercase()
                if (scheme in SUPPORTED_SCHEMES) {
                    if (seenKeys.add(clean)) {
                        nodes.add(parseSingleUri(clean, scheme))
                    }
                    continue
                }

                // Отдельная строка может быть base64-закодированным конфигом/URI
                val decodedLine = tryDecodeBase64(clean)?.trim()
                if (!decodedLine.isNullOrEmpty() && decodedLine != clean) {
                    if (decodedLine.startsWith("{") || decodedLine.startsWith("[")) {
                        for (jn in tryParseJsonSubscription(decodedLine)) {
                            val dedupKey = jn.extractedUri ?: jn.rawUri
                            if (seenKeys.add(dedupKey)) nodes.add(jn)
                        }
                    } else {
                        for (subLine in decodedLine.lines()) {
                            val subClean = subLine.trim()
                            val subScheme = subClean.substringBefore("://", "").lowercase()
                            if (subScheme in SUPPORTED_SCHEMES && seenKeys.add(subClean)) {
                                nodes.add(parseSingleUri(subClean, subScheme))
                            }
                        }
                    }
                }
            }

            if (nodes.isEmpty()) {
                for (match in URI_EXTRACT_REGEX.findAll(text)) {
                    val uri = match.value.trim()
                    val scheme = uri.substringBefore("://", "").lowercase()
                    if (scheme in SUPPORTED_SCHEMES && seenKeys.add(uri)) {
                        nodes.add(parseSingleUri(uri, scheme))
                    }
                }
            }
            if (nodes.isNotEmpty()) return nodes
        }

        return emptyList()
    }

    private fun tryParseJsonSubscription(jsonText: String): List<HappNodeItem> {
        // Сначала пробуем распарсить как единый JSON-документ
        val singleDoc = runCatching { parseJsonElement(JsonParser.parseString(jsonText)) }.getOrNull()
        if (!singleDoc.isNullOrEmpty()) return singleDoc

        // Fallback для NDJSON (по одному JSON-документу на строку, как в hpwnr)
        val multiDoc = mutableListOf<HappNodeItem>()
        val seen = HashSet<String>()
        for ((idx, line) in jsonText.lines().withIndex()) {
            val t = line.trim()
            if (!t.startsWith("{") && !t.startsWith("[")) continue
            val parsed = runCatching { parseJsonElement(JsonParser.parseString(t), idx + 1) }.getOrNull()
            if (!parsed.isNullOrEmpty()) {
                for (item in parsed) {
                    val key = item.extractedUri ?: item.rawUri
                    if (seen.add(key)) multiDoc.add(item)
                }
            }
        }
        return multiDoc
    }

    private fun parseJsonElement(root: JsonElement, docIndex: Int = 1): List<HappNodeItem> {
        val result = mutableListOf<HappNodeItem>()
        when {
            root.isJsonArray -> {
                for ((idx, el) in root.asJsonArray.withIndex()) {
                    if (el.isJsonObject) {
                        result.addAll(parseJsonElement(el, idx + 1))
                    } else if (el.isJsonPrimitive && el.asJsonPrimitive.isString) {
                        val s = el.asString.trim()
                        val scheme = s.substringBefore("://", "").lowercase()
                        if (scheme in SUPPORTED_SCHEMES) result.add(parseSingleUri(s, scheme))
                    }
                }
            }
            root.isJsonObject -> {
                val obj = root.asJsonObject
                val outbounds = obj.getAsJsonArray("outbounds")
                val topServers = obj.getAsJsonArray("servers")

                if (outbounds != null) {
                    val proxyOutbounds = outbounds
                        .mapNotNull { it.takeIf { e -> e.isJsonObject }?.asJsonObject }
                        .filter { ob ->
                            val proto = (ob.str("protocol") ?: ob.str("type") ?: "").lowercase()
                            proto.isNotEmpty() && proto !in UTILITY_OUTBOUND_PROTOCOLS
                        }
                    val hasChaining = proxyOutbounds.any { ob ->
                        !ob.obj("streamSettings")?.obj("sockopt")?.str("dialerProxy").isNullOrBlank() ||
                            !ob.str("detour").isNullOrBlank()
                    }
                    if (hasChaining) {
                        result.add(buildJsonNodeItem(obj, obj.str("remarks") ?: "Xray Chain JSON #$docIndex"))
                    } else if (proxyOutbounds.size > 1) {
                        for ((idx, ob) in proxyOutbounds.withIndex()) {
                            val name = ob.str("remarks")?.takeIf { it.isNotBlank() }
                                ?: ob.str("tag")?.takeIf { it.isNotBlank() && it != "proxy" }
                                ?: obj.str("remarks")?.let { "$it #${idx + 1}" }
                                ?: "Node #${idx + 1}"
                            expandOutboundEndpoints(ob, name, result)
                        }
                    } else if (proxyOutbounds.size == 1) {
                        val singleOb = proxyOutbounds[0]
                        val name = obj.str("remarks")?.takeIf { it.isNotBlank() }
                            ?: singleOb.str("remarks")?.takeIf { it.isNotBlank() }
                            ?: singleOb.str("tag")?.takeIf { it.isNotBlank() && it != "proxy" }
                            ?: "Xray JSON Config #$docIndex"
                        val expanded = expandOutboundIfMultiEndpoint(singleOb, name)
                        if (expanded.size > 1) {
                            result.addAll(expanded)
                        } else {
                            result.add(buildJsonNodeItem(obj, name))
                        }
                    }
                } else if (topServers != null) {
                    val parentRemark = obj.str("remarks")?.takeIf { it.isNotBlank() } ?: "Server"
                    for ((idx, el) in topServers.withIndex()) {
                        val srv = el.takeIf { it.isJsonObject }?.asJsonObject ?: continue
                        val name = srv.str("remarks")?.takeIf { it.isNotBlank() }
                            ?: srv.str("tag")?.takeIf { it.isNotBlank() }
                            ?: "$parentRemark #${idx + 1}"
                        expandOutboundEndpoints(srv, name, result)
                    }
                } else if (obj.has("protocol") || obj.has("type") || isFlatShadowsocks(obj)) {
                    val name = obj.str("remarks")?.takeIf { it.isNotBlank() }
                        ?: obj.str("tag")?.takeIf { it.isNotBlank() && it != "proxy" }
                        ?: "Outbound JSON #$docIndex"
                    expandOutboundEndpoints(obj, name, result)
                }
            }
        }
        return result
    }

    private fun expandOutboundEndpoints(ob: JsonObject, baseRemark: String, out: MutableList<HappNodeItem>) {
        val expanded = expandOutboundIfMultiEndpoint(ob, baseRemark)
        if (expanded.isNotEmpty()) {
            out.addAll(expanded)
        } else {
            out.add(buildJsonNodeItem(ob, baseRemark))
        }
    }

    /**
     * Раскладывает Xray outbound с несколькими `vnext`/`users` или `servers` на отдельные узлы (как в hpwnr).
     */
    private fun expandOutboundIfMultiEndpoint(ob: JsonObject, baseRemark: String): List<HappNodeItem> {
        val proto = (ob.str("protocol") ?: ob.str("type") ?: "").lowercase()
        val settings = ob.obj("settings") ?: return emptyList()

        if (proto == "vless" || proto == "vmess") {
            val vnext = settings.getAsJsonArray("vnext") ?: return emptyList()
            val singles = mutableListOf<JsonObject>()
            for (vnEl in vnext) {
                val vn = vnEl.takeIf { it.isJsonObject }?.asJsonObject ?: continue
                val users = vn.getAsJsonArray("users")
                if (users != null && users.size() > 0) {
                    for (uEl in users) {
                        val oneVn = vn.deepCopy()
                        oneVn.add("users", com.google.gson.JsonArray().apply { add(uEl.deepCopy()) })
                        val oneSettings = settings.deepCopy()
                        oneSettings.add("vnext", com.google.gson.JsonArray().apply { add(oneVn) })
                        val oneOb = ob.deepCopy()
                        oneOb.add("settings", oneSettings)
                        singles.add(oneOb)
                    }
                } else {
                    val oneSettings = settings.deepCopy()
                    oneSettings.add("vnext", com.google.gson.JsonArray().apply { add(vn.deepCopy()) })
                    val oneOb = ob.deepCopy()
                    oneOb.add("settings", oneSettings)
                    singles.add(oneOb)
                }
            }
            if (singles.size <= 1) return emptyList()
            return singles.mapIndexed { idx, single -> buildJsonNodeItem(single, "$baseRemark #${idx + 1}") }
        }

        if (proto == "shadowsocks" || proto == "trojan" || proto == "hysteria2") {
            val servers = settings.getAsJsonArray("servers") ?: return emptyList()
            if (servers.size() <= 1) return emptyList()
            return servers.mapIndexedNotNull { idx, srvEl ->
                if (!srvEl.isJsonObject) return@mapIndexedNotNull null
                val oneSettings = settings.deepCopy()
                oneSettings.add("servers", com.google.gson.JsonArray().apply { add(srvEl.deepCopy()) })
                val oneOb = ob.deepCopy()
                oneOb.add("settings", oneSettings)
                buildJsonNodeItem(oneOb, "$baseRemark #${idx + 1}")
            }
        }
        return emptyList()
    }

    private fun isFlatShadowsocks(obj: JsonObject): Boolean =
        obj.has("server") && obj.has("server_port") && obj.has("password") && obj.has("method")

    private fun buildJsonNodeItem(obj: JsonObject, fallbackName: String): HappNodeItem {
        val remark = obj.str("remarks")?.takeIf { it.isNotBlank() }
            ?: obj.str("tag")?.takeIf { it.isNotBlank() && it != "proxy" }
            ?: fallbackName
        val (proto, host, port) = extractOutboundMeta(obj)
        val prettyJson = prettyGson.toJson(obj)
        val cleanUri = convertJsonConfigToCleanUri(obj, remark)
        val details = linkedMapOf(
            "format" to "JSON",
            "config_link" to if (cleanUri != null) "Available" else "JSON only"
        )
        val routingCount = obj.obj("routing")?.getAsJsonArray("rules")?.size() ?: 0
        if (routingCount > 0) {
            details["source_routing_rules"] = routingCount.toString()
        }
        return HappNodeItem(
            remark = remark,
            protocol = proto,
            host = host,
            port = port,
            rawUri = prettyJson,
            decodedDetails = details,
            extractedUri = cleanUri
        )
    }

    // =========================================================================
    // JSON (Xray-core / Sing-box) -> чистая ссылка (vless://, hysteria2://, ...)
    // Без каких-либо правил routing (.ru, .рф, direct и т.д.)
    // =========================================================================

    fun convertJsonConfigToCleanUri(rootOrOutbound: JsonObject, remarkOverride: String? = null): String? {
        val outbound = findPrimaryProxyOutbound(rootOrOutbound) ?: return null
        val remark = remarkOverride?.takeIf { it.isNotBlank() }
            ?: rootOrOutbound.str("remarks")?.takeIf { it.isNotBlank() }
            ?: outbound.str("remarks")?.takeIf { it.isNotBlank() }
            ?: outbound.str("tag")?.takeIf { it.isNotBlank() && it != "proxy" }
            ?: "Proxy"

        if (isFlatShadowsocks(outbound) && outbound.str("protocol").isNullOrBlank() && outbound.str("type").isNullOrBlank()) {
            return singboxShadowsocksToUri(outbound, remark)
        }

        // Определяем формат: Xray (`protocol`) vs Sing-box (`type` + `server`)
        val xrayProto = outbound.str("protocol")?.lowercase()
        val sbType = outbound.str("type")?.lowercase()

        if (!xrayProto.isNullOrBlank()) {
            return when (xrayProto) {
                "vless" -> xrayVlessToUri(outbound, remark)
                "vmess" -> xrayVmessToUri(outbound, remark)
                "trojan" -> xrayTrojanToUri(outbound, remark)
                "shadowsocks" -> xrayShadowsocksToUri(outbound, remark)
                "hysteria" -> xrayHysteria2ToUri(outbound, remark, requireV2 = true)
                "hysteria2" -> xrayHysteria2ToUri(outbound, remark, requireV2 = false)
                "tuic" -> singboxTuicToUri(outbound, remark)
                "socks" -> xraySocksToUri(outbound, remark)
                "http" -> xrayHttpToUri(outbound, remark)
                "wireguard" -> xrayWireguardToUri(outbound, remark)
                else -> null
            }
        }

        if (!sbType.isNullOrBlank()) {
            return when (sbType) {
                "vless" -> singboxVlessToUri(outbound, remark)
                "vmess" -> singboxVmessToUri(outbound, remark)
                "trojan" -> singboxTrojanToUri(outbound, remark)
                "shadowsocks" -> singboxShadowsocksToUri(outbound, remark)
                "hysteria2" -> singboxHysteria2ToUri(outbound, remark)
                "tuic" -> singboxTuicToUri(outbound, remark)
                else -> null
            }
        }
        return null
    }

    private fun findPrimaryProxyOutbound(root: JsonObject): JsonObject? {
        val outbounds = root.getAsJsonArray("outbounds")
        if (outbounds == null) {
            if (isFlatShadowsocks(root)) return root
            val p = (root.str("protocol") ?: root.str("type") ?: "").lowercase()
            return if (p.isNotEmpty() && p !in UTILITY_OUTBOUND_PROTOCOLS) root else null
        }
        // Сначала ищем tag == "proxy"
        for (el in outbounds) {
            if (!el.isJsonObject) continue
            val ob = el.asJsonObject
            if (ob.str("tag") == "proxy") {
                val p = (ob.str("protocol") ?: ob.str("type") ?: "").lowercase()
                if (p !in UTILITY_OUTBOUND_PROTOCOLS) return ob
            }
        }
        // Иначе первый не-служебный outbound
        for (el in outbounds) {
            if (!el.isJsonObject) continue
            val ob = el.asJsonObject
            val p = (ob.str("protocol") ?: ob.str("type") ?: "").lowercase()
            if (p.isNotEmpty() && p !in UTILITY_OUTBOUND_PROTOCOLS) return ob
        }
        return null
    }

    private fun xrayVlessToUri(ob: JsonObject, remark: String): String? {
        val vnext = ob.obj("settings")?.getAsJsonArray("vnext")?.firstOrNull()?.asJsonObject ?: return null
        val host = vnext.str("address") ?: return null
        val port = vnext.intVal("port") ?: return null
        val user = vnext.getAsJsonArray("users")?.firstOrNull()?.asJsonObject ?: return null
        val uuid = user.str("id") ?: return null

        val params = linkedMapOf<String, String>()
        params["encryption"] = user.str("encryption")?.takeIf { it.isNotBlank() } ?: "none"
        user.str("flow")?.takeIf { it.isNotBlank() }?.let { params["flow"] = it }
        appendXrayStreamParams(ob.obj("streamSettings"), params)

        return "vless://${urlEnc(uuid)}@${formatHost(host)}:$port?${buildQuery(params)}#${urlEnc(remark)}"
    }

    private fun xrayTrojanToUri(ob: JsonObject, remark: String): String? {
        val srv = ob.obj("settings")?.getAsJsonArray("servers")?.firstOrNull()?.asJsonObject ?: return null
        val host = srv.str("address") ?: return null
        val port = srv.intVal("port") ?: return null
        val password = srv.str("password") ?: return null

        val params = linkedMapOf<String, String>()
        appendXrayStreamParams(ob.obj("streamSettings"), params)

        val q = buildQuery(params)
        val qPart = if (q.isNotEmpty()) "?$q" else ""
        return "trojan://${urlEnc(password)}@${formatHost(host)}:$port$qPart#${urlEnc(remark)}"
    }

    private fun xrayVmessToUri(ob: JsonObject, remark: String): String? {
        val vnext = ob.obj("settings")?.getAsJsonArray("vnext")?.firstOrNull()?.asJsonObject ?: return null
        val host = vnext.str("address") ?: return null
        val port = vnext.intVal("port") ?: return null
        val user = vnext.getAsJsonArray("users")?.firstOrNull()?.asJsonObject ?: return null
        val uuid = user.str("id") ?: return null

        val streamParams = linkedMapOf<String, String>()
        appendXrayStreamParams(ob.obj("streamSettings"), streamParams)

        val vmessObj = JsonObject().apply {
            addProperty("v", "2")
            addProperty("ps", remark)
            addProperty("add", host)
            addProperty("port", port.toString())
            addProperty("id", uuid)
            addProperty("aid", (user.intVal("alterId") ?: 0).toString())
            addProperty("scy", user.str("security") ?: "auto")
            addProperty("net", streamParams["type"] ?: "tcp")
            addProperty("type", streamParams["headerType"] ?: streamParams["mode"] ?: "none")
            addProperty("host", streamParams["host"] ?: streamParams["authority"] ?: "")
            addProperty("path", streamParams["path"] ?: streamParams["serviceName"] ?: "")
            addProperty("tls", if (streamParams["security"] == "tls") "tls" else "")
            addProperty("sni", streamParams["sni"] ?: "")
            addProperty("alpn", streamParams["alpn"] ?: "")
            addProperty("fp", streamParams["fp"] ?: "")
        }
        val b64 = HappCryptoPrimitives.base64EncodeStandard(compactGson.toJson(vmessObj).toByteArray(Charsets.UTF_8))
        return "vmess://$b64"
    }

    private fun xrayShadowsocksToUri(ob: JsonObject, remark: String): String? {
        val srv = ob.obj("settings")?.getAsJsonArray("servers")?.firstOrNull()?.asJsonObject ?: return null
        val host = srv.str("address") ?: return null
        val port = srv.intVal("port") ?: return null
        val method = srv.str("method") ?: return null
        val password = srv.str("password") ?: ""
        val creds = HappCryptoPrimitives.base64EncodeStandard("$method:$password".toByteArray(Charsets.UTF_8))
        return "ss://$creds@${formatHost(host)}:$port#${urlEnc(remark)}"
    }

    private fun xrayHysteria2ToUri(ob: JsonObject, remark: String, requireV2: Boolean = false): String? {
        val settings = ob.obj("settings")
        val srv = settings?.getAsJsonArray("servers")?.firstOrNull()?.asJsonObject
        val stream = ob.obj("streamSettings")
        val hySettings = stream?.obj("hysteriaSettings")
        val hy2Settings = stream?.obj("hy2Settings")

        if (requireV2) {
            val version = settings?.intVal("version") ?: hySettings?.intVal("version") ?: 1
            if (version != 2) return null
        }

        val host = settings?.str("address") ?: srv?.str("address") ?: return null
        val port = settings?.intVal("port") ?: srv?.intVal("port") ?: 443
        val auth = hySettings?.str("auth")
            ?: hy2Settings?.str("password")
            ?: settings?.str("auth")
            ?: settings?.str("password")
            ?: srv?.str("password")
            ?: ""

        val params = linkedMapOf<String, String>()
        stream?.obj("tlsSettings")?.let { tls ->
            tls.str("serverName")?.takeIf { it.isNotBlank() }?.let { params["sni"] = it }
            tls.getAsJsonArray("alpn")?.firstOrNull()?.takeIf { it.isJsonPrimitive }
                ?.asString?.takeIf { it.isNotBlank() }?.let { params["alpn"] = it }
            if (tls.boolVal("allowInsecure") == true) params["insecure"] = "1"
            tls.str("pinnedPeerCertSha256")?.takeIf { it.isNotBlank() }?.let { params["pinSHA256"] = it }
        }
        val udpMasks = stream?.obj("finalmask")?.getAsJsonArray("udp")
        if (udpMasks != null) {
            for (el in udpMasks) {
                val m = el.takeIf { it.isJsonObject }?.asJsonObject ?: continue
                val mType = m.str("type")?.lowercase() ?: continue
                if (mType == "salamander") {
                    params["obfs"] = "salamander"
                    m.obj("settings")?.str("password")?.let { params["obfs-password"] = it }
                }
            }
        }
        (hy2Settings?.obj("obfs") ?: settings?.obj("obfs"))?.let { obfs ->
            obfs.str("type")?.takeIf { it.isNotBlank() }?.let { params["obfs"] = it }
            obfs.str("password")?.takeIf { it.isNotBlank() }?.let { params["obfs-password"] = it }
        }
        hySettings?.obj("udphop")?.str("port")?.takeIf { it.isNotBlank() }?.let { params["mport"] = it }

        val q = buildQuery(params)
        val qPart = if (q.isNotEmpty()) "?$q" else ""
        val authPart = if (auth.isNotEmpty()) "${urlEnc(auth)}@" else ""
        return "hysteria2://$authPart${formatHost(host)}:$port/$qPart#${urlEnc(remark)}"
    }

    private fun xraySocksToUri(ob: JsonObject, remark: String): String? {
        val srv = ob.obj("settings")?.getAsJsonArray("servers")?.firstOrNull()?.asJsonObject ?: return null
        val host = srv.str("address") ?: return null
        val port = srv.intVal("port") ?: return null
        val user = srv.getAsJsonArray("users")?.firstOrNull()?.asJsonObject
        val u = user?.str("user")
        val p = user?.str("pass")
        val authPart = if (!u.isNullOrBlank()) {
            val b64 = HappCryptoPrimitives.base64EncodeStandard("$u:${p.orEmpty()}".toByteArray(Charsets.UTF_8))
            "$b64@"
        } else ""
        return "socks://$authPart${formatHost(host)}:$port#${urlEnc(remark)}"
    }

    private fun xrayHttpToUri(ob: JsonObject, remark: String): String? {
        val srv = ob.obj("settings")?.getAsJsonArray("servers")?.firstOrNull()?.asJsonObject ?: return null
        val host = srv.str("address") ?: return null
        val port = srv.intVal("port") ?: return null
        val user = srv.getAsJsonArray("users")?.firstOrNull()?.asJsonObject
        val u = user?.str("user")
        val p = user?.str("pass")
        val authPart = if (!u.isNullOrBlank()) "${urlEnc(u)}:${urlEnc(p.orEmpty())}@" else ""
        return "http://$authPart${formatHost(host)}:$port#${urlEnc(remark)}"
    }

    private fun xrayWireguardToUri(ob: JsonObject, remark: String): String? {
        val s = ob.obj("settings") ?: return null
        val secretKey = s.str("secretKey") ?: return null
        val peer = s.getAsJsonArray("peers")?.firstOrNull()?.asJsonObject ?: return null
        val endpoint = peer.str("endpoint") ?: return null

        val params = linkedMapOf<String, String>()
        peer.str("publicKey")?.let { params["publickey"] = it }
        peer.str("preSharedKey")?.takeIf { it.isNotBlank() }?.let { params["presharedkey"] = it }
        s.getAsJsonArray("address")?.mapNotNull { it.takeIf { e -> e.isJsonPrimitive }?.asString }
            ?.takeIf { it.isNotEmpty() }?.let { params["address"] = it.joinToString(",") }
        s.intVal("mtu")?.let { params["mtu"] = it.toString() }
        s.getAsJsonArray("reserved")?.mapNotNull { it.takeIf { e -> e.isJsonPrimitive }?.asString }
            ?.takeIf { it.isNotEmpty() }?.let { params["reserved"] = it.joinToString(",") }

        return "wireguard://${urlEnc(secretKey)}@$endpoint?${buildQuery(params)}#${urlEnc(remark)}"
    }

    private fun appendXrayStreamParams(stream: JsonObject?, params: LinkedHashMap<String, String>) {
        if (stream == null) return
        val rawNet = stream.str("network")?.lowercase() ?: "tcp"
        val normalizedNet = if (rawNet == "raw") "tcp" else rawNet
        params["type"] = normalizedNet

        val security = stream.str("security")?.lowercase() ?: "none"
        params["security"] = security

        if (security == "reality") {
            stream.obj("realitySettings")?.let { r ->
                r.str("serverName")?.takeIf { it.isNotBlank() }?.let { params["sni"] = it }
                r.str("fingerprint")?.takeIf { it.isNotBlank() }?.let { params["fp"] = it }
                (r.str("publicKey") ?: r.str("password"))?.takeIf { it.isNotBlank() }?.let { params["pbk"] = it }
                r.str("shortId")?.takeIf { it.isNotBlank() }?.let { params["sid"] = it }
                r.str("spiderX")?.takeIf { it.isNotBlank() }?.let { params["spx"] = it }
                r.str("mldsa65Verify")?.takeIf { it.isNotBlank() }?.let { params["pqv"] = it }
            }
        } else if (security == "tls") {
            stream.obj("tlsSettings")?.let { t ->
                t.str("serverName")?.takeIf { it.isNotBlank() }?.let { params["sni"] = it }
                t.str("fingerprint")?.takeIf { it.isNotBlank() }?.let { params["fp"] = it }
                t.getAsJsonArray("alpn")?.mapNotNull { it.takeIf { e -> e.isJsonPrimitive }?.asString }
                    ?.takeIf { it.isNotEmpty() }?.let { params["alpn"] = it.joinToString(",") }
                if (t.boolVal("allowInsecure") == true) params["allowInsecure"] = "1"
                t.str("echConfigList")?.takeIf { it.isNotBlank() }?.let { params["ech"] = it }
                t.str("pinnedPeerCertSha256")?.takeIf { it.isNotBlank() }?.let { params["pcs"] = it }
            }
        }

        when (normalizedNet) {
            "ws" -> stream.obj("wsSettings")?.let { ws ->
                ws.str("path")?.takeIf { it.isNotBlank() }?.let { params["path"] = it }
                val h = ws.str("host") ?: ws.obj("headers")?.let { it.str("Host") ?: it.str("host") }
                h?.takeIf { it.isNotBlank() }?.let { params["host"] = it }
            }
            "grpc" -> stream.obj("grpcSettings")?.let { g ->
                g.str("serviceName")?.takeIf { it.isNotBlank() }?.let { params["serviceName"] = it }
                g.str("authority")?.takeIf { it.isNotBlank() }?.let { params["authority"] = it }
                params["mode"] = if (g.boolVal("multiMode") == true) "multi" else "gun"
            }
            "xhttp", "splithttp" -> (stream.obj("xhttpSettings") ?: stream.obj("splithttpSettings"))?.let { x ->
                x.str("path")?.takeIf { it.isNotBlank() }?.let { params["path"] = it }
                x.str("host")?.takeIf { it.isNotBlank() }?.let { params["host"] = it }
                x.str("mode")?.takeIf { it.isNotBlank() }?.let { params["mode"] = it }
                x.get("extra")?.takeIf { !it.isJsonNull }?.let { params["extra"] = compactGson.toJson(it) }
            }
            "httpupgrade" -> stream.obj("httpupgradeSettings")?.let { hu ->
                hu.str("path")?.takeIf { it.isNotBlank() }?.let { params["path"] = it }
                hu.str("host")?.takeIf { it.isNotBlank() }?.let { params["host"] = it }
            }
            "h2", "http" -> stream.obj("httpSettings")?.let { h2 ->
                h2.str("path")?.takeIf { it.isNotBlank() }?.let { params["path"] = it }
                h2.getAsJsonArray("host")?.mapNotNull { it.takeIf { e -> e.isJsonPrimitive }?.asString }
                    ?.takeIf { it.isNotEmpty() }?.let { params["host"] = it.joinToString(",") }
            }
            "kcp" -> stream.obj("kcpSettings")?.let { kcp ->
                kcp.str("seed")?.takeIf { it.isNotBlank() }?.let { params["seed"] = it }
                kcp.obj("header")?.str("type")?.takeIf { it.isNotBlank() }?.let { params["headerType"] = it }
            }
            "tcp" -> (stream.obj("tcpSettings") ?: stream.obj("rawSettings"))?.obj("header")?.let { hdr ->
                val hType = hdr.str("type")
                if (!hType.isNullOrBlank() && hType != "none") {
                    params["headerType"] = hType
                    hdr.obj("request")?.let { req ->
                        req.getAsJsonArray("path")?.firstOrNull()?.takeIf { it.isJsonPrimitive }
                            ?.asString?.let { params["path"] = it }
                        req.obj("headers")?.getAsJsonArray("Host")?.firstOrNull()?.takeIf { it.isJsonPrimitive }
                            ?.asString?.let { params["host"] = it }
                    }
                }
            }
        }
    }

    // --- Sing-box JSON fallback converters ---

    private fun singboxVlessToUri(ob: JsonObject, remark: String): String? {
        val host = ob.str("server") ?: return null
        val port = ob.intVal("server_port") ?: return null
        val uuid = ob.str("uuid") ?: return null
        val params = linkedMapOf("encryption" to "none")
        ob.str("flow")?.takeIf { it.isNotBlank() }?.let { params["flow"] = it }
        appendSingboxTransportAndTls(ob, params)
        return "vless://${urlEnc(uuid)}@${formatHost(host)}:$port?${buildQuery(params)}#${urlEnc(remark)}"
    }

    private fun singboxTrojanToUri(ob: JsonObject, remark: String): String? {
        val host = ob.str("server") ?: return null
        val port = ob.intVal("server_port") ?: return null
        val password = ob.str("password") ?: return null
        val params = linkedMapOf<String, String>()
        appendSingboxTransportAndTls(ob, params)
        val q = buildQuery(params)
        return "trojan://${urlEnc(password)}@${formatHost(host)}:$port${if (q.isNotEmpty()) "?$q" else ""}#${urlEnc(remark)}"
    }

    private fun singboxVmessToUri(ob: JsonObject, remark: String): String? {
        val host = ob.str("server") ?: return null
        val port = ob.intVal("server_port") ?: return null
        val uuid = ob.str("uuid") ?: return null
        val params = linkedMapOf<String, String>()
        appendSingboxTransportAndTls(ob, params)
        val vmessObj = JsonObject().apply {
            addProperty("v", "2")
            addProperty("ps", remark)
            addProperty("add", host)
            addProperty("port", port.toString())
            addProperty("id", uuid)
            addProperty("aid", (ob.intVal("alter_id") ?: 0).toString())
            addProperty("scy", ob.str("security") ?: "auto")
            addProperty("net", params["type"] ?: "tcp")
            addProperty("type", "none")
            addProperty("host", params["host"] ?: "")
            addProperty("path", params["path"] ?: params["serviceName"] ?: "")
            addProperty("tls", if (params["security"] == "tls") "tls" else "")
            addProperty("sni", params["sni"] ?: "")
            addProperty("alpn", params["alpn"] ?: "")
            addProperty("fp", params["fp"] ?: "")
        }
        val b64 = HappCryptoPrimitives.base64EncodeStandard(compactGson.toJson(vmessObj).toByteArray(Charsets.UTF_8))
        return "vmess://$b64"
    }

    private fun singboxShadowsocksToUri(ob: JsonObject, remark: String): String? {
        val host = ob.str("server") ?: return null
        val port = ob.intVal("server_port") ?: return null
        val method = ob.str("method") ?: return null
        val password = ob.str("password") ?: ""
        val creds = HappCryptoPrimitives.base64EncodeStandard("$method:$password".toByteArray(Charsets.UTF_8))
        return "ss://$creds@${formatHost(host)}:$port#${urlEnc(remark)}"
    }

    private fun singboxHysteria2ToUri(ob: JsonObject, remark: String): String? {
        val host = ob.str("server") ?: return null
        val port = ob.intVal("server_port") ?: 443
        val password = ob.str("password") ?: ""
        val params = linkedMapOf<String, String>()
        ob.obj("tls")?.let { tls ->
            tls.str("server_name")?.takeIf { it.isNotBlank() }?.let { params["sni"] = it }
            if (tls.boolVal("insecure") == true) params["insecure"] = "1"
        }
        ob.obj("obfs")?.let { obfs ->
            obfs.str("type")?.takeIf { it.isNotBlank() }?.let { params["obfs"] = it }
            obfs.str("password")?.takeIf { it.isNotBlank() }?.let { params["obfs-password"] = it }
        }
        val q = buildQuery(params)
        val authPart = if (password.isNotEmpty()) "${urlEnc(password)}@" else ""
        return "hysteria2://$authPart${formatHost(host)}:$port/${if (q.isNotEmpty()) "?$q" else ""}#${urlEnc(remark)}"
    }

    private fun singboxTuicToUri(ob: JsonObject, remark: String): String? {
        val host = ob.str("server") ?: return null
        val port = ob.intVal("server_port") ?: return null
        val uuid = ob.str("uuid") ?: return null
        val password = ob.str("password") ?: ""
        val params = linkedMapOf<String, String>()
        ob.str("congestion_control")?.takeIf { it.isNotBlank() }?.let { params["congestion_control"] = it }
        ob.str("udp_relay_mode")?.takeIf { it.isNotBlank() }?.let { params["udp_relay_mode"] = it }
        ob.obj("tls")?.takeIf { it.boolVal("enabled") == true }?.let { tls ->
            tls.str("server_name")?.takeIf { it.isNotBlank() }?.let { params["sni"] = it }
            tls.getAsJsonArray("alpn")?.firstOrNull()?.takeIf { it.isJsonPrimitive }
                ?.asString?.takeIf { it.isNotBlank() }?.let { params["alpn"] = it }
            if (tls.boolVal("insecure") == true) params["allow_insecure"] = "1"
        }
        val q = buildQuery(params)
        return "tuic://${urlEnc(uuid)}:${urlEnc(password)}@${formatHost(host)}:$port${if (q.isNotEmpty()) "?$q" else ""}#${urlEnc(remark)}"
    }

    private fun appendSingboxTransportAndTls(ob: JsonObject, params: LinkedHashMap<String, String>) {
        val transport = ob.obj("transport")
        val net = transport?.str("type")?.lowercase() ?: "tcp"
        params["type"] = net
        transport?.let { t ->
            t.str("path")?.takeIf { it.isNotBlank() }?.let { params["path"] = it }
            t.str("service_name")?.takeIf { it.isNotBlank() }?.let { params["serviceName"] = it }
            val h = t.str("host") ?: t.obj("headers")?.let { it.str("Host") ?: it.str("host") }
            h?.takeIf { it.isNotBlank() }?.let { params["host"] = it }
        }
        val tls = ob.obj("tls")
        if (tls != null && tls.boolVal("enabled") != false) {
            val reality = tls.obj("reality")
            if (reality != null && reality.boolVal("enabled") != false) {
                params["security"] = "reality"
                reality.str("public_key")?.takeIf { it.isNotBlank() }?.let { params["pbk"] = it }
                reality.str("short_id")?.takeIf { it.isNotBlank() }?.let { params["sid"] = it }
            } else {
                params["security"] = "tls"
                if (tls.boolVal("insecure") == true) params["allowInsecure"] = "1"
            }
            tls.str("server_name")?.takeIf { it.isNotBlank() }?.let { params["sni"] = it }
            tls.obj("utls")?.str("fingerprint")?.takeIf { it.isNotBlank() }?.let { params["fp"] = it }
            tls.getAsJsonArray("alpn")?.mapNotNull { it.takeIf { e -> e.isJsonPrimitive }?.asString }
                ?.takeIf { it.isNotEmpty() }?.let { params["alpn"] = it.joinToString(",") }
        } else {
            params["security"] = "none"
        }
    }

    private fun extractOutboundMeta(root: JsonObject): Triple<String, String, String> {
        val target = findPrimaryProxyOutbound(root) ?: root
        val proto = (target.str("protocol") ?: target.str("type") ?: if (isFlatShadowsocks(target)) "SHADOWSOCKS" else "JSON").uppercase()
        val settings = target.obj("settings")
        val vnext = settings?.getAsJsonArray("vnext")?.firstOrNull()?.takeIf { it.isJsonObject }?.asJsonObject
        val srv = settings?.getAsJsonArray("servers")?.firstOrNull()?.takeIf { it.isJsonObject }?.asJsonObject
        val peer = settings?.getAsJsonArray("peers")?.firstOrNull()?.takeIf { it.isJsonObject }?.asJsonObject
        val host = vnext?.str("address")
            ?: srv?.str("address")
            ?: settings?.str("address")
            ?: peer?.str("endpoint")?.substringBefore(":")
            ?: target.str("server")
            ?: "json"
        val port = vnext?.str("port")
            ?: srv?.str("port")
            ?: settings?.str("port")
            ?: peer?.str("endpoint")?.substringAfter(":", "-")
            ?: target.str("server_port")
            ?: "-"
        return Triple(proto, host, port)
    }

    private fun extractCommentMetadata(body: String): Map<String, String> {
        val map = mutableMapOf<String, String>()
        for (line in body.lines().take(25)) {
            val t = line.trim()
            if (!t.startsWith("#")) continue
            val content = t.removePrefix("#").trim()
            val idx = content.indexOf(':')
            if (idx > 0) {
                val key = content.substring(0, idx).trim().lowercase()
                val value = content.substring(idx + 1).trim()
                if (key.isNotEmpty() && value.isNotEmpty()) map[key] = value
            }
        }
        return map
    }

    fun parseSingleUri(uri: String, scheme: String): HappNodeItem {
        return when (scheme) {
            "vmess" -> parseVmessUri(uri)
            else -> parseStandardProxyUri(uri, scheme)
        }
    }

    private fun parseVmessUri(uri: String): HappNodeItem {
        val details = linkedMapOf("raw_uri" to uri)
        return try {
            val b64 = uri.substringAfter("vmess://").trim()
            val jsonText = tryDecodeBase64(b64) ?: "{}"
            val obj = JsonParser.parseString(jsonText).asJsonObject
            val ps = obj.str("ps") ?: "VMess"
            val add = obj.str("add") ?: "?"
            val port = obj.str("port") ?: "?"
            for ((k, v) in obj.entrySet()) {
                details[k] = if (v.isJsonPrimitive) v.asString else v.toString()
            }
            HappNodeItem(
                remark = ps,
                protocol = "VMESS",
                host = add,
                port = port,
                rawUri = uri,
                decodedDetails = details,
                extractedUri = uri
            )
        } catch (_: Throwable) {
            HappNodeItem(
                remark = "VMess",
                protocol = "VMESS",
                host = "?",
                port = "?",
                rawUri = uri,
                decodedDetails = details,
                extractedUri = uri
            )
        }
    }

    private fun parseStandardProxyUri(uri: String, scheme: String): HappNodeItem {
        val details = linkedMapOf("raw_uri" to uri)
        return try {
            val parsed = Uri.parse(uri)
            val remark = parsed.fragment?.let {
                try { URLDecoder.decode(it, "UTF-8") } catch (_: Throwable) { it }
            }?.takeIf { it.isNotBlank() } ?: "${scheme.uppercase()} ${parsed.host ?: ""}".trim()

            val host = parsed.host ?: "?"
            val port = if (parsed.port > 0) parsed.port.toString() else "?"

            parsed.userInfo?.let { details["userInfo"] = it }
            details["host"] = host
            details["port"] = port
            for (qName in parsed.queryParameterNames) {
                parsed.getQueryParameter(qName)?.let { details[qName] = it }
            }

            HappNodeItem(
                remark = remark,
                protocol = scheme.uppercase(),
                host = host,
                port = port,
                rawUri = uri,
                decodedDetails = details,
                extractedUri = uri
            )
        } catch (_: Throwable) {
            HappNodeItem(
                remark = scheme.uppercase(),
                protocol = scheme.uppercase(),
                host = "?",
                port = "?",
                rawUri = uri,
                decodedDetails = details,
                extractedUri = uri
            )
        }
    }

    private fun tryDecodeBase64(input: String): String? {
        val cleaned = input.replace("\n", "").replace("\r", "").replace(" ", "").trim()
        if (cleaned.length < 8) return null
        val bytes = HappCryptoPrimitives.base64DecodeFlexible(cleaned) ?: return null
        if (bytes.isEmpty()) return null
        return String(bytes, Charsets.UTF_8)
    }

    private fun decodeHeaderTitle(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val trimmed = raw.trim()
        return if (trimmed.startsWith("base64:", ignoreCase = true)) {
            tryDecodeBase64(trimmed.substring(7))?.trim()
        } else {
            try { URLDecoder.decode(trimmed, "UTF-8") } catch (_: Throwable) { trimmed }
        }
    }

    private data class SubUserInfo(
        val upload: Long = 0L,
        val download: Long = 0L,
        val total: Long = 0L,
        val expire: Long = 0L
    )

    private fun parseSubscriptionUserInfo(header: String?): SubUserInfo {
        if (header.isNullOrBlank()) return SubUserInfo()
        var upload = 0L
        var download = 0L
        var total = 0L
        var expire = 0L
        for (part in header.split(";")) {
            val kv = part.trim().split("=")
            if (kv.size == 2) {
                val value = kv[1].trim().toLongOrNull() ?: 0L
                when (kv[0].trim().lowercase()) {
                    "upload" -> upload = value
                    "download" -> download = value
                    "total" -> total = value
                    "expire" -> expire = value
                }
            }
        }
        return SubUserInfo(upload, download, total, expire)
    }

    private fun formatHost(host: String): String =
        if (host.contains(":") && !host.startsWith("[")) "[$host]" else host

    private fun urlEnc(s: String): String =
        URLEncoder.encode(s, "UTF-8").replace("+", "%20")

    private fun buildQuery(params: LinkedHashMap<String, String>): String =
        params.entries.filter { it.value.isNotBlank() }
            .joinToString("&") { (k, v) -> "$k=${urlEnc(v)}" }

    private fun JsonObject.str(key: String): String? {
        val el = get(key) ?: return null
        return if (el.isJsonPrimitive) el.asString else null
    }

    private fun JsonObject.intVal(key: String): Int? {
        val el = get(key) ?: return null
        return if (el.isJsonPrimitive) runCatching { el.asInt }.getOrNull() else null
    }

    private fun JsonObject.boolVal(key: String): Boolean? {
        val el = get(key) ?: return null
        return if (el.isJsonPrimitive) runCatching { el.asBoolean }.getOrNull() else null
    }

    private fun JsonObject.obj(key: String): JsonObject? {
        val el = get(key) ?: return null
        return if (el.isJsonObject) el.asJsonObject else null
    }

    @SuppressLint("HardwareIds")
    fun computeStableDeviceHwid(context: Context): String {
        val androidId = Settings.Secure.getString(
            context.contentResolver,
            Settings.Secure.ANDROID_ID
        ) ?: "v2rayng-chain-device"
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(androidId.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }.take(32)
    }
}