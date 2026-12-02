package com.v2ray.ang.handler

import android.content.Context
import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.ChainCompatibilityWarning
import com.v2ray.ang.dto.ChainItem
import com.v2ray.ang.dto.ChainNode
import com.v2ray.ang.util.HttpUtil
import com.v2ray.ang.util.LogUtil

object ChainConfigGenerator {

    data class GenerationResult(
        val success: Boolean,
        val json: String = "",
        val activeHopCount: Int = 0,
        val warnings: List<String> = emptyList(),
        val compatibilityWarnings: List<ChainCompatibilityWarning> = emptyList(),
        val errorMessage: String? = null
    )

    private const val MAX_FAILOVER_BRANCHES = 8
    private const val CHAIN_BALANCER_TAG = "chain-balancer"

    private val prettyGson = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()
    private val compactGson = GsonBuilder().disableHtmlEscaping().create()

    fun generateXrayConfig(
        context: Context,
        chain: ChainItem,
        pretty: Boolean = true
    ): GenerationResult {
        val enabledNodes = chain.enabledNodes()
        if (enabledNodes.isEmpty()) {
            return GenerationResult(
                success = false,
                errorMessage = "В цепочке нет активных узлов. Включите хотя бы один прокси."
            )
        }

        val warnings = mutableListOf<String>()
        val compatibilityWarnings = mutableListOf<ChainCompatibilityWarning>()

        // Для каждого шага собираем список кандидатов: [основной, ...failover]
        val hopCandidates = ArrayList<Pair<ChainNode, List<JsonObject>>>(enabledNodes.size)
        var templateRoot: JsonObject? = null
        val mergedHosts = JsonObject()

        for ((index, node) in enabledNodes.withIndex()) {
            val primaryOb = resolveNodeOutbound(context, node.profileGuid, node.fallbackUri, mergedHosts) { root ->
                if (templateRoot == null) templateRoot = root.deepCopy()
            }
            if (primaryOb == null) {
                warnings.add("Узел #${index + 1} (${node.customLabel ?: node.profileGuid.take(8)}) не найден — пропущен.")
                continue
            }

            val candidates = mutableListOf(primaryOb)
            node.failoverProfileGuids.orEmpty().distinct().forEach { fbGuid ->
                if (fbGuid != node.profileGuid) {
                    val fbOb = resolveNodeOutbound(context, fbGuid, null, mergedHosts) { root ->
                        if (templateRoot == null) templateRoot = root.deepCopy()
                    }
                    if (fbOb != null) {
                        candidates.add(fbOb)
                    } else {
                        warnings.add("Резервный узел ($fbGuid) на шаге #${index + 1} не найден — пропущен.")
                    }
                }
            }
            hopCandidates.add(node to candidates)
        }

        if (hopCandidates.isEmpty() || templateRoot == null) {
            return GenerationResult(
                success = false,
                warnings = warnings,
                errorMessage = "Не удалось собрать ни одного рабочего узла из цепочки."
            )
        }

        val count = hopCandidates.size
        val primarySequence = hopCandidates.map { it.second.first() }
        compatibilityWarnings.addAll(checkSequenceCompatibility(primarySequence))
        compatibilityWarnings.forEach { w ->
            if (w.severity == ChainCompatibilityWarning.Severity.WARNING) {
                warnings.add(w.message)
            }
        }

        val hasAnyFailover = hopCandidates.any { it.second.size > 1 }
        val outboundsArray = JsonArray()
        val entryOutbounds = mutableListOf<JsonObject>()

        if (!hasAnyFailover) {
            // Быстрый линейный путь: chain-hop-0 -> ... -> proxy
            val tagged = buildLinearOutbounds(
                sequence = primarySequence,
                exitTag = "proxy",
                hopPrefix = "chain-hop"
            )
            entryOutbounds.add(tagged[0])
            for (i in (tagged.size - 1) downTo 0) {
                outboundsArray.add(tagged[i])
            }
        } else {
            // Failover-режим через Xray balancer (leastPing) + observatory
            val branches = expandFailoverBranches(hopCandidates.map { it.second }, MAX_FAILOVER_BRANCHES)
            val exitTags = mutableListOf<String>()

            branches.forEachIndexed { branchIdx, branchSeq ->
                val exitTag = "chain-exit-$branchIdx"
                exitTags.add(exitTag)
                val tagged = buildLinearOutbounds(
                    sequence = branchSeq.map { it.deepCopy() },
                    exitTag = exitTag,
                    hopPrefix = "chain-b$branchIdx-hop"
                )
                entryOutbounds.add(tagged[0])
                for (i in (tagged.size - 1) downTo 0) {
                    outboundsArray.add(tagged[i])
                }
            }

            injectFailoverBalancerAndObservatory(templateRoot, exitTags)
        }

        appendUtilityOutbounds(templateRoot, outboundsArray)
        templateRoot.add("outbounds", outboundsArray)
        applyMergedDnsAndEntryRules(templateRoot, mergedHosts, entryOutbounds)

        val output = if (pretty) prettyGson.toJson(templateRoot) else compactGson.toJson(templateRoot)
        LogUtil.i(AppConfig.TAG, "ChainConfigGenerator: built '${chain.name}' hops=$count failover=$hasAnyFailover warnings=${warnings.size}")
        return GenerationResult(
            success = true,
            json = output,
            activeHopCount = count,
            warnings = warnings,
            compatibilityWarnings = compatibilityWarnings
        )
    }

    /**
     * Генерирует префиксный Xray-конфиг `[Hop 0 .. upToActiveIndex]` для пошаговой диагностики (Hop-by-Hop Ping).
     */
    fun generatePrefixXrayConfig(
        context: Context,
        chain: ChainItem,
        upToActiveIndex: Int,
        stripInboundsForSpeedtest: Boolean = false
    ): GenerationResult {
        val active = chain.enabledNodes()
        if (upToActiveIndex !in active.indices) {
            return GenerationResult(false, errorMessage = "Некорректный индекс хопа: $upToActiveIndex")
        }
        val subChain = chain.copy(
            nodes = active.take(upToActiveIndex + 1).map { it.copy(failoverProfileGuids = null) }.toMutableList()
        )
        val res = generateXrayConfig(context, subChain, pretty = false)
        if (!res.success || !stripInboundsForSpeedtest) return res

        return try {
            val root = JsonParser.parseString(res.json).asJsonObject
            root.add("inbounds", JsonArray())
            root.getAsJsonObject("routing")?.add("rules", JsonArray())
            root.remove("dns")
            root.remove("fakedns")
            root.remove("stats")
            root.remove("policy")
            res.copy(json = compactGson.toJson(root))
        } catch (t: Throwable) {
            res
        }
    }

    /**
     * Автоматически пересобирает все сохранённые цепочки, у которых есть привязанный профиль (`linkedProfileGuid`).
     * Вызывается после обновления обычных и HAPP-подписок.
     */
    fun rebuildAllLinkedChains(context: Context): Int {
        val chains = ChainStorageManager.loadChains()
        if (chains.isEmpty()) return 0
        var rebuilt = 0
        for (chain in chains) {
            val linkedGuid = chain.linkedProfileGuid?.takeIf { it.isNotBlank() } ?: continue
            val existingProfile = MmkvManager.decodeServerConfig(linkedGuid) ?: continue
            val res = generateXrayConfig(context, chain, pretty = true)
            if (res.success && res.json.isNotBlank()) {
                val remarks = existingProfile.remarks.ifBlank { "[CHAIN] ${chain.name}" }
                V2rayNgBridge.importCustomXrayJson(
                    remarks = remarks,
                    xrayJson = res.json,
                    existingGuid = linkedGuid
                )
                rebuilt++
            }
        }
        if (rebuilt > 0) {
            LogUtil.i(AppConfig.TAG, "ChainConfigGenerator: auto-rebuilt $rebuilt linked chain profile(s)")
        }
        return rebuilt
    }

    /**
     * Быстрый анализ совместимости активных хопов для отображения предупреждений в редакторе.
     */
    fun analyzeCompatibility(context: Context, chain: ChainItem): List<ChainCompatibilityWarning> {
        val active = chain.enabledNodes()
        if (active.size < 2) return emptyList()
        val outbounds = active.mapNotNull { node ->
            resolveNodeOutbound(context, node.profileGuid, node.fallbackUri, JsonObject()) {}
        }
        return checkSequenceCompatibility(outbounds)
    }

    fun generateLightweightTopologyPreview(
        chain: ChainItem,
        profileLookup: (String) -> V2rayNgBridge.ProfileSummary?
    ): String {
        val active = chain.enabledNodes()
        if (active.isEmpty()) return "{\n  \"outbounds\": []\n}"

        val arr = JsonArray()
        val count = active.size
        for (i in (count - 1) downTo 0) {
            val node = active[i]
            val summary = profileLookup(node.profileGuid)
            val tag = if (i == count - 1) "proxy" else "chain-hop-$i"
            val item = JsonObject().apply {
                addProperty("tag", tag)
                addProperty("protocol", (summary?.configType ?: "proxy").substringAfter("•").trim().lowercase())
                addProperty("_label", node.customLabel ?: summary?.remarks ?: node.profileGuid.take(8))
                val fbCount = node.failoverProfileGuids?.size ?: 0
                if (fbCount > 0) {
                    addProperty("_failover_backups", fbCount)
                }
                if (i > 0) {
                    add("streamSettings", JsonObject().apply {
                        add("sockopt", JsonObject().apply {
                            addProperty("dialerProxy", "chain-hop-${i - 1}")
                            addProperty("domainStrategy", "AsIs")
                        })
                    })
                }
            }
            arr.add(item)
        }
        return prettyGson.toJson(JsonObject().apply {
            addProperty("chain_hops", count)
            add("outbounds", arr)
        })
    }

    // =========================================================================
    // Internal chain wiring, compatibility checks & failover builder
    // =========================================================================

    private fun resolveNodeOutbound(
        context: Context,
        guid: String,
        fallbackUri: String?,
        mergedHosts: JsonObject,
        onTemplate: (JsonObject) -> Unit
    ): JsonObject? {
        val singleJson = V2rayNgBridge.exportSingleProfileXrayJson(context, guid, fallbackUri)
        if (singleJson.isNullOrBlank()) return null
        val parsedRoot = try {
            JsonParser.parseString(singleJson).asJsonObject
        } catch (_: Throwable) {
            return null
        }
        onTemplate(parsedRoot)
        parsedRoot.getAsJsonObject("dns")?.getAsJsonObject("hosts")?.let { hopHosts ->
            for ((k, v) in hopHosts.entrySet()) {
                if (!mergedHosts.has(k)) mergedHosts.add(k, v.deepCopy())
            }
        }
        return extractPrimaryProxyOutbound(parsedRoot)?.deepCopy()
    }

    internal fun buildLinearOutbounds(
        sequence: List<JsonObject>,
        exitTag: String,
        hopPrefix: String
    ): List<JsonObject> {
        val count = sequence.size
        val tagged = ArrayList<JsonObject>(count)
        // Определяем, нужно ли отключить mux на транзитных узлах (если выше есть Vision / Hysteria2 / WireGuard)
        val hasSensitiveUpper = BooleanArray(count)
        var upperNeedsNoMux = false
        for (i in (count - 1) downTo 0) {
            hasSensitiveUpper[i] = upperNeedsNoMux
            if (isMuxIncompatibleUpperHop(sequence[i])) {
                upperNeedsNoMux = true
            }
        }

        for (i in 0 until count) {
            val outbound = sequence[i].deepCopy()
            val tag = if (i == count - 1) exitTag else "$hopPrefix-$i"
            outbound.addProperty("tag", tag)

            if (i == 0) {
                removeDialerProxy(outbound)
            } else {
                setDialerProxy(outbound, "$hopPrefix-${i - 1}")
                clearLocalDomainResolve(outbound)
                stripInnerHopFinalMask(outbound)
            }

            if (i < count - 1 && hasSensitiveUpper[i]) {
                disableMux(outbound)
            }
            tagged.add(outbound)
        }
        return tagged
    }

    internal fun checkSequenceCompatibility(sequence: List<JsonObject>): List<ChainCompatibilityWarning> {
        if (sequence.size < 2) return emptyList()
        val list = mutableListOf<ChainCompatibilityWarning>()
        for (i in 1 until sequence.size) {
            val prev = sequence[i - 1]
            val curr = sequence[i]
            val prevProto = prev.get("protocol")?.asString?.lowercase().orEmpty()
            val prevNet = prev.getAsJsonObject("streamSettings")?.get("network")?.asString?.lowercase().orEmpty()
            val currProto = curr.get("protocol")?.asString?.lowercase().orEmpty()

            val currNeedsUdp = currProto in setOf("wireguard", "hysteria", "hysteria2", "masque")
            if (currNeedsUdp && prevProto == "http") {
                list.add(
                    ChainCompatibilityWarning(
                        hopIndex = i,
                        severity = ChainCompatibilityWarning.Severity.WARNING,
                        message = "Шаг #${i + 1} (${currProto.uppercase()}) использует UDP, но шаг #$i (HTTP) не поддерживает UDP-релей."
                    )
                )
            } else if (currNeedsUdp && prevNet in setOf("ws", "httpupgrade", "h2", "http")) {
                list.add(
                    ChainCompatibilityWarning(
                        hopIndex = i,
                        severity = ChainCompatibilityWarning.Severity.INFO,
                        message = "Шаг #${i + 1} (${currProto.uppercase()}) идёт поверх TCP-транспорта ($prevNet) шага #$i — возможен повышенный джиттер (UDP-over-TCP)."
                    )
                )
            }

            val prevMuxOn = prev.getAsJsonObject("mux")?.get("enabled")?.takeIf { it.isJsonPrimitive }?.asBoolean == true
            if (prevMuxOn && isMuxIncompatibleUpperHop(curr)) {
                list.add(
                    ChainCompatibilityWarning(
                        hopIndex = i - 1,
                        severity = ChainCompatibilityWarning.Severity.INFO,
                        message = "На шаге #$i автоматически отключён Mux для стабильной работы ${currProto.uppercase()} на шаге #${i + 1}."
                    )
                )
            }
        }
        return list
    }

    private fun isMuxIncompatibleUpperHop(outbound: JsonObject): Boolean {
        val proto = outbound.get("protocol")?.asString?.lowercase().orEmpty()
        if (proto in setOf("wireguard", "hysteria", "hysteria2", "masque")) return true
        if (proto == "vless") {
            val settings = outbound.getAsJsonObject("settings")
            val flatFlow = settings?.get("flow")?.takeIf { it.isJsonPrimitive }?.asString.orEmpty()
            val vnextFlow = settings?.getAsJsonArray("vnext")?.firstOrNull()
                ?.takeIf { it.isJsonObject }?.asJsonObject
                ?.getAsJsonArray("users")?.firstOrNull()
                ?.takeIf { it.isJsonObject }?.asJsonObject
                ?.get("flow")?.takeIf { it.isJsonPrimitive }?.asString.orEmpty()
            if (flatFlow.isNotBlank() || vnextFlow.isNotBlank()) return true
        }
        return false
    }

    private fun disableMux(outbound: JsonObject) {
        val mux = outbound.getAsJsonObject("mux") ?: return
        mux.addProperty("enabled", false)
        mux.addProperty("concurrency", -1)
    }

    /**
     * Удаляет глобальный TLS/UDP fragment & noise на внутренних хопах цепочки (i > 0),
     * сохраняя протокольные маски Hysteria2 (`salamander`, `udphop`, `quicParams`) и mKCP.
     */
    private fun stripInnerHopFinalMask(outbound: JsonObject) {
        val stream = outbound.getAsJsonObject("streamSettings") ?: return
        val fm = stream.get("finalmask")?.takeIf { it.isJsonObject }?.asJsonObject ?: return

        fm.getAsJsonArray("tcp")?.let { tcpArr ->
            val kept = JsonArray()
            for (el in tcpArr) {
                val t = el.takeIf { it.isJsonObject }?.asJsonObject?.get("type")?.asString?.lowercase()
                if (t != "fragment") kept.add(el)
            }
            if (kept.size() == 0) fm.remove("tcp") else fm.add("tcp", kept)
        }
        fm.getAsJsonArray("udp")?.let { udpArr ->
            val kept = JsonArray()
            for (el in udpArr) {
                val t = el.takeIf { it.isJsonObject }?.asJsonObject?.get("type")?.asString?.lowercase()
                if (t != "noise") kept.add(el)
            }
            if (kept.size() == 0) fm.remove("udp") else fm.add("udp", kept)
        }
        if (fm.entrySet().isEmpty()) {
            stream.remove("finalmask")
        }
    }

    internal fun expandFailoverBranches(
        perHopCandidates: List<List<JsonObject>>,
        maxBranches: Int
    ): List<List<JsonObject>> {
        var acc: List<List<JsonObject>> = listOf(emptyList())
        for (cands in perHopCandidates) {
            val next = mutableListOf<List<JsonObject>>()
            outer@ for (prefix in acc) {
                for (cand in cands) {
                    next.add(prefix + cand)
                    if (next.size >= maxBranches) break@outer
                }
            }
            acc = next
        }
        return acc
    }

    internal fun injectFailoverBalancerAndObservatory(root: JsonObject, exitTags: List<String>, probeUrlOverride: String? = null) {
        if (exitTags.isEmpty()) return
        val probeUrl = probeUrlOverride
            ?: runCatching { MmkvManager.decodeSettingsString(AppConfig.PREF_DELAY_TEST_URL) }.getOrNull()
                ?.takeIf { it.isNotBlank() }
            ?: AppConfig.DELAY_TEST_URL

        val routing = root.getAsJsonObject("routing")
            ?: JsonObject().also { root.add("routing", it) }

        val balancers = routing.getAsJsonArray("balancers")
            ?: JsonArray().also { routing.add("balancers", it) }
        balancers.add(JsonObject().apply {
            addProperty("tag", CHAIN_BALANCER_TAG)
            add("selector", JsonArray().apply { add("chain-exit-") })
            addProperty("fallbackTag", exitTags.first())
            add("strategy", JsonObject().apply { addProperty("type", "leastPing") })
        })

        // Перенаправляем правила, смотревшие на "proxy", на balancer, плюс добавляем catch-all
        val rules = routing.getAsJsonArray("rules")
            ?: JsonArray().also { routing.add("rules", it) }
        for (el in rules) {
            val rule = el.takeIf { it.isJsonObject }?.asJsonObject ?: continue
            if (rule.get("outboundTag")?.takeIf { it.isJsonPrimitive }?.asString == "proxy") {
                rule.remove("outboundTag")
                rule.addProperty("balancerTag", CHAIN_BALANCER_TAG)
            }
        }
        rules.add(JsonObject().apply {
            addProperty("type", "field")
            addProperty("network", "tcp,udp")
            addProperty("balancerTag", CHAIN_BALANCER_TAG)
        })

        root.add("observatory", JsonObject().apply {
            add("subjectSelector", JsonArray().apply { add("chain-exit-") })
            addProperty("probeUrl", probeUrl)
            addProperty("probeInterval", "1m")
            addProperty("enableConcurrency", true)
        })
    }

    private fun appendUtilityOutbounds(templateRoot: JsonObject, outboundsArray: JsonArray) {
        val existingOutbounds = templateRoot.getAsJsonArray("outbounds")
        var hasDirect = false
        var hasBlock = false
        var hasDnsOut = false
        if (existingOutbounds != null) {
            for (el in existingOutbounds) {
                if (!el.isJsonObject) continue
                val obj = el.asJsonObject
                val tag = obj.get("tag")?.asString ?: ""
                val proto = obj.get("protocol")?.asString ?: ""
                when {
                    tag == "direct" || proto == "freedom" -> if (!hasDirect) {
                        outboundsArray.add(obj.deepCopy())
                        hasDirect = true
                    }
                    tag == "block" || proto == "blackhole" -> if (!hasBlock) {
                        outboundsArray.add(obj.deepCopy())
                        hasBlock = true
                    }
                    tag == "dns-out" || proto == "dns" -> if (!hasDnsOut) {
                        outboundsArray.add(obj.deepCopy())
                        hasDnsOut = true
                    }
                }
            }
        }
        if (!hasDirect) {
            outboundsArray.add(JsonObject().apply {
                addProperty("tag", "direct")
                addProperty("protocol", "freedom")
                add("settings", JsonObject())
            })
        }
        if (!hasBlock) {
            outboundsArray.add(JsonObject().apply {
                addProperty("tag", "block")
                addProperty("protocol", "blackhole")
                add("settings", JsonObject().apply {
                    add("response", JsonObject().apply { addProperty("type", "http") })
                })
            })
        }
    }

    private fun applyMergedDnsAndEntryRules(
        templateRoot: JsonObject,
        mergedHosts: JsonObject,
        entryOutbounds: List<JsonObject>
    ) {
        val dnsObj = templateRoot.getAsJsonObject("dns")
        val targetHosts = dnsObj?.let {
            it.getAsJsonObject("hosts") ?: JsonObject().also { h -> it.add("hosts", h) }
        }
        if (targetHosts != null) {
            for ((k, v) in mergedHosts.entrySet()) {
                if (!targetHosts.has(k)) targetHosts.add(k, v.deepCopy())
            }
        }

        val entryDomains = entryOutbounds.mapNotNull { extractServerAddress(it) }
            .filter { it.isNotBlank() && !isIpAddress(it) }
            .distinct()

        for (entryHost in entryDomains) {
            ensureEntryDomainDirectRule(templateRoot, entryHost)
            if (targetHosts != null && !targetHosts.has(entryHost)) {
                try {
                    val ips = HttpUtil.resolveHostToIP(entryHost, false)
                    if (!ips.isNullOrEmpty()) {
                        if (ips.size == 1) {
                            targetHosts.addProperty(entryHost, ips[0])
                        } else {
                            targetHosts.add(entryHost, JsonArray().apply { ips.forEach { add(it) } })
                        }
                    }
                } catch (t: Throwable) {
                    LogUtil.w(AppConfig.TAG, "ChainConfigGenerator: failed to pre-resolve $entryHost: ${t.message}")
                }
            }
        }
    }

    private fun extractPrimaryProxyOutbound(root: JsonObject): JsonObject? {
        val outbounds = root.getAsJsonArray("outbounds") ?: return null
        for (el in outbounds) {
            if (!el.isJsonObject) continue
            val obj = el.asJsonObject
            if (obj.get("tag")?.asString == "proxy") return obj
        }
        for (el in outbounds) {
            if (!el.isJsonObject) continue
            val obj = el.asJsonObject
            val proto = obj.get("protocol")?.asString?.lowercase() ?: ""
            if (proto !in setOf("freedom", "blackhole", "dns")) return obj
        }
        return outbounds.firstOrNull()?.takeIf { it.isJsonObject }?.asJsonObject
    }

    private fun setDialerProxy(outbound: JsonObject, dialerTag: String) {
        val streamSettings = outbound.getAsJsonObject("streamSettings")
            ?: JsonObject().also { outbound.add("streamSettings", it) }
        val sockopt = streamSettings.getAsJsonObject("sockopt")
            ?: JsonObject().also { streamSettings.add("sockopt", it) }
        sockopt.addProperty("dialerProxy", dialerTag)
    }

    private fun clearLocalDomainResolve(outbound: JsonObject) {
        val streamSettings = outbound.getAsJsonObject("streamSettings") ?: return
        val sockopt = streamSettings.getAsJsonObject("sockopt") ?: return
        sockopt.addProperty("domainStrategy", "AsIs")
        sockopt.remove("happyEyeballs")
    }

    private fun removeDialerProxy(outbound: JsonObject) {
        val streamSettings = outbound.getAsJsonObject("streamSettings") ?: return
        val sockopt = streamSettings.getAsJsonObject("sockopt") ?: return
        sockopt.remove("dialerProxy")
    }

    private fun extractServerAddress(outbound: JsonObject): String? {
        val settings = outbound.getAsJsonObject("settings") ?: return null
        settings.getAsJsonArray("vnext")?.firstOrNull()?.asJsonObject
            ?.get("address")?.asString?.let { return it }
        settings.getAsJsonArray("servers")?.firstOrNull()?.asJsonObject
            ?.get("address")?.asString?.let { return it }
        settings.getAsJsonArray("peers")?.firstOrNull()?.asJsonObject
            ?.get("endpoint")?.asString?.substringBefore(":")?.let { return it }
        settings.get("address")?.asString?.let { return it }
        return null
    }

    private fun isIpAddress(host: String): Boolean {
        val clean = host.trim().removePrefix("[").removeSuffix("]")
        val ipv4 = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
        return ipv4.matches(clean) || clean.contains(":")
    }

    private fun ensureEntryDomainDirectRule(root: JsonObject, domain: String) {
        val routing = root.getAsJsonObject("routing")
            ?: JsonObject().also { root.add("routing", it) }
        val rules = routing.getAsJsonArray("rules")
            ?: JsonArray().also { routing.add("rules", it) }

        val directRule = JsonObject().apply {
            addProperty("type", "field")
            add("domain", JsonArray().apply { add("full:$domain") })
            addProperty("outboundTag", "direct")
        }

        val updated = JsonArray()
        updated.add(directRule)
        for (r in rules) updated.add(r)
        routing.add("rules", updated)
    }
}