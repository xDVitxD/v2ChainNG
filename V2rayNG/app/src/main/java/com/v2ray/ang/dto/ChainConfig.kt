package com.v2ray.ang.dto

import java.util.UUID

data class ChainNode(
    val nodeId: String = UUID.randomUUID().toString(),
    val profileGuid: String,
    var enabled: Boolean = true,
    var customLabel: String? = null,
    var fallbackUri: String? = null,
    /** Резервные профили для этого шага (failover через Xray balancer + observatory leastPing). */
    var failoverProfileGuids: MutableList<String>? = null
)

data class ChainItem(
    val guid: String = UUID.randomUUID().toString(),
    var name: String = "Новая цепочка",
    val nodes: MutableList<ChainNode> = mutableListOf(),
    var linkedProfileGuid: String? = null,
    val createdAt: Long = System.currentTimeMillis(),
    var updatedAt: Long = System.currentTimeMillis()
) {
    fun enabledNodes(): List<ChainNode> = nodes.filter { it.enabled }
}

data class ChainCompatibilityWarning(
    val hopIndex: Int,
    val severity: Severity,
    val message: String
) {
    enum class Severity { INFO, WARNING }
}

data class HopPingResult(
    val hopIndex: Int,
    val label: String,
    val delayMillis: Long,
    val error: String? = null
)

data class ChainSharePayload(
    val version: Int = 1,
    val name: String,
    val nodes: List<SharedChainNode>
)

data class SharedChainNode(
    val label: String?,
    val enabled: Boolean = true,
    val uri: String? = null,
    val rawOutboundJson: String? = null
)

data class HappSubscriptionRecord(
    val id: String = UUID.randomUUID().toString(),
    var title: String,
    var url: String,
    var userAgent: String = "Happ/4.10.1",
    var sendHwid: Boolean = true,
    var customHwid: String? = null,
    var uploadBytes: Long = 0L,
    var downloadBytes: Long = 0L,
    var totalBytes: Long = 0L,
    var expireTimestamp: Long = 0L,
    var updateIntervalHours: Int = 0,
    var announce: String? = null,
    var rawHeaders: Map<String, String> = emptyMap(),
    val nodes: MutableList<HappNodeItem> = mutableListOf(),
    var lastUpdatedAt: Long = System.currentTimeMillis()
)

data class HappNodeItem(
    val id: String = UUID.randomUUID().toString(),
    val remark: String,
    val protocol: String,
    val host: String,
    val port: String,
    val rawUri: String,
    val decodedDetails: Map<String, String> = emptyMap(),
    val extractedUri: String? = null
) {
    fun isJsonSource(): Boolean = rawUri.trimStart().let { it.startsWith("{") || it.startsWith("[") }
}