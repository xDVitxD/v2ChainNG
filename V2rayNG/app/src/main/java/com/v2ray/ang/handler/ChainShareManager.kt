package com.v2ray.ang.handler

import android.content.Context
import android.util.Base64
import com.google.gson.Gson
import com.v2ray.ang.dto.ChainItem
import com.v2ray.ang.dto.ChainNode
import com.v2ray.ang.dto.ChainSharePayload
import com.v2ray.ang.dto.SharedChainNode
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream

object ChainShareManager {

    const val SCHEME_PREFIX = "v2chain://"
    private val gson = Gson()

    fun exportToChainUri(context: Context, chain: ChainItem): String {
        val sharedNodes = chain.nodes.map { node ->
            val summary = V2rayNgBridge.getProfileSummary(node.profileGuid)
            val shareUri = V2rayNgBridge.exportProfileShareUri(node.profileGuid) ?: node.fallbackUri
            val rawFallback = if (shareUri.isNullOrBlank()) {
                V2rayNgBridge.exportSingleProfileXrayJson(context, node.profileGuid)
            } else {
                null
            }
            SharedChainNode(
                label = node.customLabel ?: summary?.remarks,
                enabled = node.enabled,
                uri = shareUri,
                rawOutboundJson = rawFallback
            )
        }

        val payload = ChainSharePayload(
            version = 1,
            name = chain.name,
            nodes = sharedNodes
        )

        val jsonBytes = gson.toJson(payload).toByteArray(Charsets.UTF_8)
        val compressed = gzipCompress(jsonBytes)
        val encoded = Base64.encodeToString(
            compressed,
            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
        )
        return SCHEME_PREFIX + encoded
    }

    data class ImportChainResult(
        val success: Boolean,
        val chain: ChainItem? = null,
        val importedProfilesCount: Int = 0,
        val errorMessage: String? = null
    )

    fun importFromChainUri(rawUri: String): ImportChainResult {
        val trimmed = rawUri.trim()
        if (!trimmed.startsWith(SCHEME_PREFIX, ignoreCase = true)) {
            return ImportChainResult(false, errorMessage = "Ссылка должна начинаться с v2chain://")
        }

        return try {
            val encoded = trimmed.substring(SCHEME_PREFIX.length).trim()
            val compressed = Base64.decode(encoded, Base64.URL_SAFE or Base64.NO_WRAP)
            val json = gzipDecompress(compressed).toString(Charsets.UTF_8)
            val payload = gson.fromJson(json, ChainSharePayload::class.java)
                ?: return ImportChainResult(false, errorMessage = "Пустой payload v2chain://")

            val chainNodes = mutableListOf<ChainNode>()
            var importedCount = 0

            for ((idx, shared) in payload.nodes.withIndex()) {
                var guid: String? = null

                if (!shared.uri.isNullOrBlank()) {
                    val created = V2rayNgBridge.importProxyUris(shared.uri)
                    guid = created.firstOrNull()
                    if (guid != null) importedCount++
                }

                if (guid == null && !shared.rawOutboundJson.isNullOrBlank()) {
                    guid = V2rayNgBridge.importCustomXrayJson(
                        remarks = shared.label ?: "${payload.name} #${idx + 1}",
                        xrayJson = shared.rawOutboundJson
                    )
                    if (guid != null) importedCount++
                }

                if (guid != null) {
                    chainNodes.add(
                        ChainNode(
                            profileGuid = guid,
                            enabled = shared.enabled,
                            customLabel = shared.label,
                            fallbackUri = shared.uri
                        )
                    )
                }
            }

            if (chainNodes.isEmpty()) {
                return ImportChainResult(
                    false,
                    errorMessage = "Не удалось импортировать узлы из ссылки v2chain://"
                )
            }

            val chain = ChainItem(
                name = payload.name.ifBlank { "Импортированная цепочка" },
                nodes = chainNodes
            )
            ChainStorageManager.upsertChain(chain)

            ImportChainResult(
                success = true,
                chain = chain,
                importedProfilesCount = importedCount
            )
        } catch (t: Throwable) {
            ImportChainResult(false, errorMessage = "Ошибка декодирования v2chain://: ${t.message}")
        }
    }

    fun importRawInputAsNodes(rawInput: String): Pair<List<ChainNode>, String?> {
        val text = rawInput.trim()
        if (text.isEmpty()) return emptyList<ChainNode>() to "Пустой ввод"

        if (text.startsWith("{") && text.endsWith("}")) {
            val guid = V2rayNgBridge.importCustomXrayJson(
                remarks = "Custom JSON (${System.currentTimeMillis() % 10000})",
                xrayJson = text
            ) ?: return emptyList<ChainNode>() to "Не удалось сохранить JSON-конфиг"
            return listOf(ChainNode(profileGuid = guid, customLabel = "Custom JSON")) to null
        }

        val lines = text.lines().map { it.trim() }.filter { it.contains("://") }
        if (lines.isEmpty()) {
            return emptyList<ChainNode>() to "Не найдено ссылок прокси или валидного JSON"
        }

        val createdNodes = mutableListOf<ChainNode>()
        for (line in lines) {
            val guids = V2rayNgBridge.importProxyUris(line)
            for (g in guids) {
                val summary = V2rayNgBridge.getProfileSummary(g)
                createdNodes.add(
                    ChainNode(
                        profileGuid = g,
                        enabled = true,
                        customLabel = summary?.remarks,
                        fallbackUri = line
                    )
                )
            }
        }

        return if (createdNodes.isNotEmpty()) {
            createdNodes to null
        } else {
            emptyList<ChainNode>() to "v2rayNG не распознал переданные ссылки"
        }
    }

    private fun gzipCompress(data: ByteArray): ByteArray {
        val bos = ByteArrayOutputStream()
        GZIPOutputStream(bos).use { it.write(data) }
        return bos.toByteArray()
    }

    private fun gzipDecompress(data: ByteArray): ByteArray {
        return GZIPInputStream(ByteArrayInputStream(data)).use { it.readBytes() }
    }
}
