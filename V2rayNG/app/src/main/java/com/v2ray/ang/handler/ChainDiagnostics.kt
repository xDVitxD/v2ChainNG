package com.v2ray.ang.handler

import android.content.Context
import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.ChainItem
import com.v2ray.ang.dto.HopPingResult
import com.v2ray.ang.util.LogUtil
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

object ChainDiagnostics {

    suspend fun runHopByHopPing(
        context: Context,
        chain: ChainItem,
        onStepResult: (HopPingResult) -> Unit
    ): List<HopPingResult> = withContext(Dispatchers.IO) {
        val active = chain.enabledNodes()
        if (active.isEmpty()) return@withContext emptyList()

        val testUrl = MmkvManager.decodeSettingsString(AppConfig.PREF_DELAY_TEST_URL)
            ?.takeIf { it.isNotBlank() } ?: AppConfig.DELAY_TEST_URL

        val results = mutableListOf<HopPingResult>()
        for (i in active.indices) {
            val node = active[i]
            val summary = V2rayNgBridge.getProfileSummary(node.profileGuid)
            val label = node.customLabel ?: summary?.remarks ?: node.profileGuid.take(8)

            val gen = ChainConfigGenerator.generatePrefixXrayConfig(
                context = context,
                chain = chain,
                upToActiveIndex = i,
                stripInboundsForSpeedtest = true
            )

            val stepResult = if (!gen.success || gen.json.isBlank()) {
                HopPingResult(
                    hopIndex = i,
                    label = label,
                    delayMillis = -1L,
                    error = gen.errorMessage ?: "Config build failed"
                )
            } else {
                val (delay, err) = measureXrayDelay(gen.json, testUrl)
                HopPingResult(
                    hopIndex = i,
                    label = label,
                    delayMillis = delay,
                    error = err
                )
            }
            results.add(stepResult)
            withContext(Dispatchers.Main) { onStepResult(stepResult) }
        }
        results
    }

    private fun measureXrayDelay(configJson: String, testUrl: String): Pair<Long, String?> {
        return try {
            val cls = Class.forName("libv2ray.Libv2ray")
            val method = cls.getMethod("measureOutboundDelay", String::class.java, String::class.java)
            val raw = method.invoke(null, configJson, testUrl)
            val delay = (raw as? Number)?.toLong() ?: -1L
            if (delay >= 0L) delay to null else -1L to "Timeout / unreachable"
        } catch (t: Throwable) {
            val cause = t.cause ?: t
            LogUtil.w(AppConfig.TAG, "ChainDiagnostics: measureOutboundDelay failed: ${cause.message}")
            -1L to (cause.message?.take(120) ?: cause.javaClass.simpleName)
        }
    }
}