package com.v2ray.ang.handler

import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.net.URLDecoder
import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.RulesetItem
import java.util.UUID

object HappRoutingParser {

    data class ParsedHappRouting(
        val name: String,
        val domainStrategy: String?,
        val directSites: List<String>,
        val proxySites: List<String>,
        val blockSites: List<String>,
        val directIps: List<String>,
        val proxyIps: List<String>,
        val blockIps: List<String>,
        val rawJson: String
    ) {
        fun totalRuleEntries(): Int =
            directSites.size + proxySites.size + blockSites.size +
                directIps.size + proxyIps.size + blockIps.size
    }

    private val ROUTING_PREFIX = Regex(
        """^happ://routing/(?:onadd/|add/)?(.+)$""",
        setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)
    )

    fun isHappRoutingLink(raw: String): Boolean =
        ROUTING_PREFIX.matches(raw.trim())

    fun parse(rawInput: String): ParsedHappRouting? {
        val trimmed = rawInput.trim()
        val jsonText = extractJson(trimmed) ?: return null
        val obj = runCatching { JsonParser.parseString(jsonText).asJsonObject }.getOrNull() ?: return null

        val name = obj.optStringCi("Name", "remarks", "title") ?: "HAPP Routing"
        val strategy = obj.optStringCi("DomainStrategy", "domainStrategy")

        val directSites = obj.optStringListCi("DirectSites", "direct_sites", "directDomains")
        val proxySites = obj.optStringListCi("ProxySites", "proxy_sites", "proxyDomains")
        val blockSites = obj.optStringListCi("BlockSites", "block_sites", "blockDomains")
        val directIps = obj.optStringListCi("DirectIp", "DirectIps", "direct_ip", "direct_ips")
        val proxyIps = obj.optStringListCi("ProxyIp", "ProxyIps", "proxy_ip", "proxy_ips")
        val blockIps = obj.optStringListCi("BlockIp", "BlockIps", "block_ip", "block_ips")

        return ParsedHappRouting(
            name = name,
            domainStrategy = strategy,
            directSites = directSites,
            proxySites = proxySites,
            blockSites = blockSites,
            directIps = directIps,
            proxyIps = proxyIps,
            blockIps = blockIps,
            rawJson = jsonText
        )
    }

    private fun extractJson(trimmed: String): String? {
        if (trimmed.startsWith("{")) return trimmed
        val match = ROUTING_PREFIX.matchEntire(trimmed) ?: return null
        val tail = match.groupValues[1].trim()
        val candidates = buildList {
            add(tail)
            runCatching { URLDecoder.decode(tail, "UTF-8") }.getOrNull()?.let { add(it) }
            if (tail.contains("/")) add(tail.substringAfterLast("/"))
        }
        for (cand in candidates) {
            val c = cand.trim()
            if (c.startsWith("{")) return c
            val decoded = HappCryptoPrimitives.base64DecodeFlexible(c)?.let { String(it, Charsets.UTF_8).trim() }
            if (!decoded.isNullOrEmpty() && decoded.startsWith("{")) return decoded
        }
        return null
    }

    private fun JsonObject.findCi(vararg names: String): JsonElement? {
        for ((k, v) in entrySet()) {
            if (names.any { it.equals(k, ignoreCase = true) } && !v.isJsonNull) return v
        }
        return null
    }

    private fun JsonObject.optStringCi(vararg names: String): String? {
        val el = findCi(*names) ?: return null
        return if (el.isJsonPrimitive) el.asString.trim().takeIf { it.isNotEmpty() } else null
    }

    private fun JsonObject.optStringListCi(vararg names: String): List<String> {
        val el = findCi(*names) ?: return emptyList()
        return when {
            el.isJsonArray -> el.asJsonArray
                .mapNotNull { if (it.isJsonPrimitive) it.asString.trim() else null }
                .filter { it.isNotEmpty() }
                .distinct()
            el.isJsonPrimitive -> el.asString
                .split(',', '\n', ';')
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .distinct()
            else -> emptyList()
        }
    }

    data class ImportRoutingResult(
        val success: Boolean,
        val presetName: String = "",
        val addedRulesCount: Int = 0,
        val errorMessage: String? = null
    )

    fun toRulesetItems(parsed: ParsedHappRouting): List<RulesetItem> {
        val list = mutableListOf<RulesetItem>()
        val prefix = "[HAPP: ${parsed.name}]"

        if (parsed.blockSites.isNotEmpty() || parsed.blockIps.isNotEmpty()) {
            list.add(
                RulesetItem(
                    id = UUID.randomUUID().toString(),
                    remarks = "$prefix Block",
                    domain = parsed.blockSites.takeIf { it.isNotEmpty() },
                    ip = parsed.blockIps.takeIf { it.isNotEmpty() },
                    outboundTag = AppConfig.TAG_BLOCKED,
                    enabled = true,
                    locked = false
                )
            )
        }
        if (parsed.directSites.isNotEmpty() || parsed.directIps.isNotEmpty()) {
            list.add(
                RulesetItem(
                    id = UUID.randomUUID().toString(),
                    remarks = "$prefix Direct",
                    domain = parsed.directSites.takeIf { it.isNotEmpty() },
                    ip = parsed.directIps.takeIf { it.isNotEmpty() },
                    outboundTag = AppConfig.TAG_DIRECT,
                    enabled = true,
                    locked = false
                )
            )
        }
        if (parsed.proxySites.isNotEmpty() || parsed.proxyIps.isNotEmpty()) {
            list.add(
                RulesetItem(
                    id = UUID.randomUUID().toString(),
                    remarks = "$prefix Proxy",
                    domain = parsed.proxySites.takeIf { it.isNotEmpty() },
                    ip = parsed.proxyIps.takeIf { it.isNotEmpty() },
                    outboundTag = AppConfig.TAG_PROXY,
                    enabled = true,
                    locked = false
                )
            )
        }
        return list
    }

    fun importIntoV2rayNg(rawInput: String): ImportRoutingResult {
        val parsed = parse(rawInput)
            ?: return ImportRoutingResult(false, errorMessage = "Invalid happ://routing payload")
        val newRules = toRulesetItems(parsed)
        if (newRules.isEmpty()) {
            return ImportRoutingResult(false, presetName = parsed.name, errorMessage = "No routing rules found")
        }

        val existing = MmkvManager.decodeRoutingRulesets()?.toMutableList() ?: mutableListOf()
        // Заменяем ранее импортированные правила с тем же именем HAPP-пресета
        val prefix = "[HAPP: ${parsed.name}]"
        existing.removeAll { it.remarks?.startsWith(prefix) == true }
        existing.addAll(0, newRules)

        val saved = saveRoutingRulesetsCompat(existing)
        if (!saved) {
            return ImportRoutingResult(false, presetName = parsed.name, errorMessage = "Failed to save routing rulesets")
        }
        parsed.domainStrategy?.takeIf { it.isNotBlank() }?.let { strategy ->
            MmkvManager.encodeSettings(AppConfig.PREF_ROUTING_DOMAIN_STRATEGY, strategy)
        }
        SettingsChangeManager.makeRestartService()
        return ImportRoutingResult(true, presetName = parsed.name, addedRulesCount = newRules.size)
    }

    private fun saveRoutingRulesetsCompat(rules: MutableList<RulesetItem>): Boolean {
        return try {
            val methods = MmkvManager::class.java.methods
            val bulk = methods.firstOrNull {
                it.name == "encodeRoutingRulesets" && it.parameterTypes.size == 1
            }
            if (bulk != null) {
                bulk.invoke(MmkvManager, rules)
                return true
            }
            val single = methods.firstOrNull {
                it.name == "encodeRoutingRuleset" && it.parameterTypes.size == 2
            }
            if (single != null) {
                rules.forEachIndexed { idx, item ->
                    single.invoke(MmkvManager, idx, item)
                }
                return true
            }
            false
        } catch (_: Throwable) {
            false
        }
    }
}