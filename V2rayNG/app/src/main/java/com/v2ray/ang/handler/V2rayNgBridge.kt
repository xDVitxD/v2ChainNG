package com.v2ray.ang.handler

import android.content.Context
import android.net.Uri
import android.util.Log
import com.google.gson.JsonParser
import com.v2ray.ang.AppConfig
import com.v2ray.ang.core.CoreConfigManager
import com.v2ray.ang.dto.HappNodeItem
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.fmt.Hysteria2Fmt
import com.v2ray.ang.fmt.MasqueFmt
import com.v2ray.ang.fmt.ShadowsocksFmt
import com.v2ray.ang.fmt.SocksFmt
import com.v2ray.ang.fmt.TrojanFmt
import com.v2ray.ang.fmt.VlessFmt
import com.v2ray.ang.fmt.VmessFmt
import com.v2ray.ang.fmt.WireguardFmt
import java.net.URLDecoder
import java.util.UUID

/**
 * Single compatibility boundary between Chain Mod / HAPP Inspector and v2rayNG 2.4.x.
 */
object V2rayNgBridge {

    private const val TAG = "V2rayNgBridge"
    const val HAPP_GUID_PREFIX = "happ::"
    private const val EPHEMERAL_SUB_ID = "__chain_ephemeral__"
    private val ephemeralLock = Any()

    data class ProfileSummary(
        val guid: String,
        val remarks: String,
        val configType: String,
        val server: String,
        val serverPort: String
    )

    fun makeHappNodeGuid(subId: String, nodeId: String): String = "$HAPP_GUID_PREFIX$subId::$nodeId"

    fun isHappNodeGuid(guid: String): Boolean = guid.startsWith(HAPP_GUID_PREFIX)

    fun findHappNode(happGuid: String): Pair<String, HappNodeItem>? {
        if (!isHappNodeGuid(happGuid)) return null
        val rest = happGuid.removePrefix(HAPP_GUID_PREFIX)
        val sepIdx = rest.indexOf("::")
        if (sepIdx <= 0) return null
        val subId = rest.substring(0, sepIdx)
        val nodeId = rest.substring(sepIdx + 2)
        val subs = ChainStorageManager.loadHappSubscriptions()
        val sub = subs.firstOrNull { it.id == subId } ?: return null
        val node = sub.nodes.firstOrNull { it.id == nodeId } ?: return null
        return sub.title to node
    }

    fun listProfiles(excludeChainShadows: Boolean = true): List<ProfileSummary> {
        val guids = MmkvManager.decodeAllServerList().distinct()
        val result = ArrayList<ProfileSummary>(guids.size)
        for (guid in guids) {
            val config = MmkvManager.decodeServerConfig(guid) ?: continue
            if (excludeChainShadows && config.remarks.startsWith("[CHAIN] ")) {
                continue
            }
            result.add(
                ProfileSummary(
                    guid = guid,
                    remarks = config.remarks.ifBlank { guid.take(8) },
                    configType = config.configType.name,
                    server = config.server.orEmpty(),
                    serverPort = config.serverPort.orEmpty()
                )
            )
        }
        return result
    }

    fun getProfileSummary(guid: String): ProfileSummary? {
        if (isHappNodeGuid(guid)) {
            val (subTitle, node) = findHappNode(guid) ?: return null
            return ProfileSummary(
                guid = guid,
                remarks = node.remark.ifBlank { guid.take(12) },
                configType = "HAPP ($subTitle) • ${node.protocol}",
                server = node.host,
                serverPort = node.port
            )
        }
        val config = MmkvManager.decodeServerConfig(guid) ?: return null
        return ProfileSummary(
            guid = guid,
            remarks = config.remarks.ifBlank { guid.take(8) },
            configType = config.configType.name,
            server = config.server.orEmpty(),
            serverPort = config.serverPort.orEmpty()
        )
    }

    /**
     * Generates a complete Xray-core JSON config for either a regular v2rayNG profile GUID
     * or a direct HAPP subscription node (`happ::<subId>::<nodeId>`), with fallback URI support.
     */
    fun exportSingleProfileXrayJson(
        context: Context,
        guid: String,
        fallbackUriOrJson: String? = null
    ): String? {
        if (isHappNodeGuid(guid)) {
            val found = findHappNode(guid)
            val payload = found?.second?.let { node ->
                HappSubscriptionManager.resolveCleanUri(node) ?: node.rawUri
            } ?: fallbackUriOrJson
            val remark = found?.second?.remark ?: "HAPP Node"
            return exportRawPayloadToXrayJson(context, payload, remark)
        }

        val regular = try {
            val result = CoreConfigManager.getV2rayConfig(context, guid)
            if (result.status && result.content.isNotBlank()) {
                result.content
            } else {
                Log.w(TAG, "CoreConfigManager failed for guid=$guid: ${result.errorMessage}")
                null
            }
        } catch (t: Throwable) {
            Log.e(TAG, "Error exporting Xray JSON for guid=$guid", t)
            null
        }
        if (!regular.isNullOrBlank()) return regular
        return if (!fallbackUriOrJson.isNullOrBlank()) {
            exportRawPayloadToXrayJson(context, fallbackUriOrJson, "Fallback Node")
        } else {
            null
        }
    }

    /**
     * Compiles a raw proxy URI (vless://, hysteria2://, vmess://, trojan://, ss://, etc.)
     * or custom JSON into full Xray-core JSON without leaving any profile in the user's list.
     */
    fun exportRawPayloadToXrayJson(
        context: Context,
        rawPayload: String?,
        remark: String = "Chain Hop"
    ): String? {
        val text = rawPayload?.trim().orEmpty()
        if (text.isEmpty()) return null

        // Если это JSON — сначала пробуем вытянуть чистую ссылку без правил маршрутизации провайдера
        if (text.startsWith("{")) {
            val cleanUri = try {
                HappSubscriptionManager.convertJsonConfigToCleanUri(
                    JsonParser.parseString(text).asJsonObject,
                    remark
                )
            } catch (_: Throwable) {
                null
            }
            if (!cleanUri.isNullOrBlank()) {
                return compileUriViaEphemeralProfile(context, cleanUri)
            }
            return compileCustomJsonViaEphemeralProfile(context, text, remark)
        }

        return compileUriViaEphemeralProfile(context, text)
    }

    private fun compileUriViaEphemeralProfile(context: Context, uri: String): String? {
        val profile = parseSingleUriToProfile(uri) ?: return null
        profile.subscriptionId = EPHEMERAL_SUB_ID
        return synchronized(ephemeralLock) {
            val tmpGuid = "__chain_tmp_${UUID.randomUUID()}"
            val prevSelected = MmkvManager.getSelectServer()
            try {
                MmkvManager.encodeServerConfig(tmpGuid, profile)
                val res = CoreConfigManager.getV2rayConfig(context, tmpGuid)
                if (res.status && res.content.isNotBlank()) res.content else null
            } catch (t: Throwable) {
                Log.e(TAG, "Failed to compile ephemeral URI profile", t)
                null
            } finally {
                MmkvManager.removeServers(listOf(tmpGuid), EPHEMERAL_SUB_ID)
                if (!prevSelected.isNullOrBlank() && MmkvManager.getSelectServer() != prevSelected) {
                    MmkvManager.setSelectServer(prevSelected)
                }
            }
        }
    }

    private fun compileCustomJsonViaEphemeralProfile(
        context: Context,
        xrayJson: String,
        remark: String
    ): String? {
        return synchronized(ephemeralLock) {
            val tmpGuid = "__chain_tmp_${UUID.randomUUID()}"
            val prevSelected = MmkvManager.getSelectServer()
            try {
                val profile = ProfileItem.create(EConfigType.CUSTOM).apply {
                    this.remarks = remark
                    this.subscriptionId = EPHEMERAL_SUB_ID
                }
                MmkvManager.encodeServerConfig(tmpGuid, profile)
                MmkvManager.encodeServerRaw(tmpGuid, xrayJson)
                val res = CoreConfigManager.getV2rayConfig(context, tmpGuid)
                if (res.status && res.content.isNotBlank()) res.content else xrayJson
            } catch (t: Throwable) {
                Log.e(TAG, "Failed to compile ephemeral custom JSON", t)
                xrayJson
            } finally {
                MmkvManager.removeServers(listOf(tmpGuid), EPHEMERAL_SUB_ID)
                if (!prevSelected.isNullOrBlank() && MmkvManager.getSelectServer() != prevSelected) {
                    MmkvManager.setSelectServer(prevSelected)
                }
            }
        }
    }

    private fun parseSingleUriToProfile(uri: String): ProfileItem? {
        val trimmed = uri.trim()
        return try {
            when {
                trimmed.startsWith(EConfigType.VLESS.protocolScheme, ignoreCase = true) -> VlessFmt.parse(trimmed)
                trimmed.startsWith(EConfigType.VMESS.protocolScheme, ignoreCase = true) -> VmessFmt.parse(trimmed)
                trimmed.startsWith(EConfigType.TROJAN.protocolScheme, ignoreCase = true) -> TrojanFmt.parse(trimmed)
                trimmed.startsWith(EConfigType.SHADOWSOCKS.protocolScheme, ignoreCase = true) -> ShadowsocksFmt.parse(trimmed)
                trimmed.startsWith(EConfigType.HYSTERIA2.protocolScheme, ignoreCase = true) ||
                    trimmed.startsWith(AppConfig.HY2, ignoreCase = true) -> Hysteria2Fmt.parse(trimmed)
                trimmed.startsWith(EConfigType.WIREGUARD.protocolScheme, ignoreCase = true) -> WireguardFmt.parse(trimmed)
                trimmed.startsWith(EConfigType.MASQUE.protocolScheme, ignoreCase = true) -> MasqueFmt.parse(trimmed)
                trimmed.startsWith(EConfigType.SOCKS.protocolScheme, ignoreCase = true) ||
                    trimmed.startsWith(AppConfig.SOCKS4, ignoreCase = true) ||
                    trimmed.startsWith(AppConfig.SOCKS5, ignoreCase = true) -> SocksFmt.parse(trimmed)
                trimmed.startsWith(EConfigType.HTTP.protocolScheme, ignoreCase = true) -> parseHttpUri(trimmed)
                else -> null
            }
        } catch (t: Throwable) {
            Log.w(TAG, "parseSingleUriToProfile failed: ${t.message}")
            null
        }
    }

    private fun parseHttpUri(uri: String): ProfileItem? {
        val parsed = Uri.parse(uri)
        val host = parsed.host ?: return null
        val port = if (parsed.port > 0) parsed.port else 80
        val userInfo = parsed.userInfo
        val user = userInfo?.substringBefore(":")?.let { runCatching { URLDecoder.decode(it, "UTF-8") }.getOrDefault(it) }
        val pass = userInfo?.takeIf { it.contains(":") }?.substringAfter(":")
            ?.let { runCatching { URLDecoder.decode(it, "UTF-8") }.getOrDefault(it) }
        val remark = parsed.fragment?.let { runCatching { URLDecoder.decode(it, "UTF-8") }.getOrDefault(it) }
            ?.takeIf { it.isNotBlank() } ?: "HTTP $host"
        return ProfileItem.create(EConfigType.HTTP).apply {
            this.remarks = remark
            this.server = host
            this.serverPort = port.toString()
            this.username = user
            this.password = pass
        }
    }

    /**
     * Exports a shareable URI (vless://, vmess://, trojan://, ss://, hy2://, wg://, etc.).
     */
    fun exportProfileShareUri(guid: String): String? {
        if (isHappNodeGuid(guid)) {
            val node = findHappNode(guid)?.second ?: return null
            return HappSubscriptionManager.resolveCleanUri(node)
        }
        return try {
            val config = MmkvManager.decodeServerConfig(guid) ?: return null
            val body = when (config.configType) {
                EConfigType.VMESS -> VmessFmt.toUri(config)
                EConfigType.SHADOWSOCKS -> ShadowsocksFmt.toUri(config)
                EConfigType.SOCKS -> SocksFmt.toUri(config)
                EConfigType.VLESS -> VlessFmt.toUri(config)
                EConfigType.TROJAN -> TrojanFmt.toUri(config)
                EConfigType.WIREGUARD -> WireguardFmt.toUri(config)
                EConfigType.HYSTERIA2 -> Hysteria2Fmt.toUri(config)
                EConfigType.MASQUE -> MasqueFmt.toUri(config)
                else -> null
            }
            if (body.isNullOrBlank()) null else config.configType.protocolScheme + body
        } catch (t: Throwable) {
            Log.w(TAG, "Could not export share URI for guid=$guid: ${t.message}")
            null
        }
    }

    fun importProxyUris(rawText: String, subId: String = ""): List<String> {
        val before = MmkvManager.decodeAllServerList().toSet()
        try {
            AngConfigManager.importBatchConfig(rawText, subId, true)
        } catch (t: Throwable) {
            Log.e(TAG, "importBatchConfig failed", t)
        }
        val after = MmkvManager.decodeAllServerList()
        return after.filter { it !in before }.distinct()
    }

    fun importCustomXrayJson(
        remarks: String,
        xrayJson: String,
        existingGuid: String? = null
    ): String? {
        return try {
            val guid = existingGuid?.takeIf { it.isNotBlank() } ?: UUID.randomUUID().toString()
            val config = ProfileItem.create(EConfigType.CUSTOM).apply {
                this.remarks = remarks
                this.description = "Chain Mod Xray JSON"
            }
            val savedGuid = MmkvManager.encodeServerConfig(guid, config)
            MmkvManager.encodeServerRaw(savedGuid, xrayJson)
            savedGuid
        } catch (t: Throwable) {
            Log.e(TAG, "Failed to save custom Xray JSON profile", t)
            null
        }
    }
}