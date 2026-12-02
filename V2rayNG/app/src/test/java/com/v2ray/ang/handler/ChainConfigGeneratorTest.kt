package com.v2ray.ang.handler

import com.google.gson.JsonParser
import com.v2ray.ang.dto.ChainCompatibilityWarning
import com.v2ray.ang.dto.ChainItem
import com.v2ray.ang.dto.ChainNode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class ChainConfigGeneratorTest {

    private fun parseObj(json: String) = JsonParser.parseString(json).asJsonObject

    @Test
    fun wiresDialerProxyStripsInnerFragmentAndDisablesMuxUnderVision() {
        val entry = parseObj(
            """
            {
              "tag": "proxy",
              "protocol": "vless",
              "mux": {"enabled": true, "concurrency": 8},
              "settings": {"address": "entry.example.com", "port": 443, "id": "1111"},
              "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "sockopt": {"domainStrategy": "UseIP", "happyEyeballs": {"interleave": 2}},
                "finalmask": {
                  "tcp": [{"type": "fragment", "settings": {"packets": "1-3"}}],
                  "udp": [{"type": "noise", "settings": {"noise": []}}]
                }
              }
            }
            """.trimIndent()
        )

        val middleHy2 = parseObj(
            """
            {
              "tag": "proxy",
              "protocol": "hysteria",
              "settings": {"address": "mid.example.com", "port": 30443, "version": 2},
              "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "sockopt": {"domainStrategy": "UseIP", "happyEyeballs": {"interleave": 2}},
                "finalmask": {
                  "tcp": [{"type": "fragment"}],
                  "udp": [
                    {"type": "noise"},
                    {"type": "salamander", "settings": {"password": "keep-me"}}
                  ]
                }
              }
            }
            """.trimIndent()
        )

        val exitVision = parseObj(
            """
            {
              "tag": "proxy",
              "protocol": "vless",
              "settings": {"address": "exit.example.com", "port": 443, "id": "2222", "flow": "xtls-rprx-vision"},
              "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "sockopt": {"domainStrategy": "UseIP", "happyEyeballs": {"interleave": 2}},
                "finalmask": {
                  "tcp": [{"type": "fragment"}],
                  "udp": [{"type": "noise"}]
                }
              }
            }
            """.trimIndent()
        )

        val built = ChainConfigGenerator.buildLinearOutbounds(
            sequence = listOf(entry, middleHy2, exitVision),
            exitTag = "proxy",
            hopPrefix = "chain-hop"
        )

        assertEquals(3, built.size)

        // Entry hop keeps WAN fragment/noise and has no dialerProxy, but mux is disabled due to upper Vision/Hy2
        val bEntry = built[0]
        assertEquals("chain-hop-0", bEntry.get("tag").asString)
        assertNull(bEntry.getAsJsonObject("streamSettings").getAsJsonObject("sockopt").get("dialerProxy"))
        assertFalse(bEntry.getAsJsonObject("mux").get("enabled").asBoolean)
        assertNotNull(bEntry.getAsJsonObject("streamSettings").get("finalmask"))

        // Middle Hysteria2 hop dials entry, switches domainStrategy=AsIs, strips fragment/noise, keeps salamander
        val bMid = built[1]
        assertEquals("chain-hop-1", bMid.get("tag").asString)
        val midSockopt = bMid.getAsJsonObject("streamSettings").getAsJsonObject("sockopt")
        assertEquals("chain-hop-0", midSockopt.get("dialerProxy").asString)
        assertEquals("AsIs", midSockopt.get("domainStrategy").asString)
        assertNull(midSockopt.get("happyEyeballs"))
        val midFm = bMid.getAsJsonObject("streamSettings").getAsJsonObject("finalmask")
        assertNull(midFm.get("tcp"))
        val midUdp = midFm.getAsJsonArray("udp")
        assertEquals(1, midUdp.size())
        assertEquals("salamander", midUdp[0].asJsonObject.get("type").asString)

        // Exit hop keeps "proxy" tag, dials middle hop, and has empty finalmask removed entirely
        val bExit = built[2]
        assertEquals("proxy", bExit.get("tag").asString)
        val exitSockopt = bExit.getAsJsonObject("streamSettings").getAsJsonObject("sockopt")
        assertEquals("chain-hop-1", exitSockopt.get("dialerProxy").asString)
        assertEquals("AsIs", exitSockopt.get("domainStrategy").asString)
        assertNull(bExit.getAsJsonObject("streamSettings").get("finalmask"))
    }

    @Test
    fun detectsUdpOverHttpIncompatibility() {
        val httpHop = parseObj("""{"protocol":"http","settings":{"address":"1.2.3.4","port":8080}}""")
        val wgHop = parseObj("""{"protocol":"wireguard","settings":{"secretKey":"k","peers":[{"endpoint":"5.6.7.8:51820"}]}}""")

        val warnings = ChainConfigGenerator.checkSequenceCompatibility(listOf(httpHop, wgHop))
        assertTrue(warnings.any { it.severity == ChainCompatibilityWarning.Severity.WARNING && it.hopIndex == 1 })
    }

    @Test
    fun injectsFailoverBalancerAndObservatory() {
        val root = parseObj(
            """
            {
              "routing": {
                "rules": [
                  {"type": "field", "domain": ["geosite:geolocation-!cn"], "outboundTag": "proxy"}
                ]
              }
            }
            """.trimIndent()
        )

        ChainConfigGenerator.injectFailoverBalancerAndObservatory(
            root = root,
            exitTags = listOf("chain-exit-0", "chain-exit-1"),
            probeUrlOverride = "https://www.gstatic.com/generate_204"
        )

        val routing = root.getAsJsonObject("routing")
        val balancers = routing.getAsJsonArray("balancers")
        assertEquals(1, balancers.size())
        assertEquals("chain-balancer", balancers[0].asJsonObject.get("tag").asString)
        assertEquals("leastPing", balancers[0].asJsonObject.getAsJsonObject("strategy").get("type").asString)
        assertEquals("chain-exit-0", balancers[0].asJsonObject.get("fallbackTag").asString)

        val rules = routing.getAsJsonArray("rules")
        assertEquals("chain-balancer", rules[0].asJsonObject.get("balancerTag").asString)
        assertNull(rules[0].asJsonObject.get("outboundTag"))

        val obs = root.getAsJsonObject("observatory")
        assertNotNull(obs)
        assertEquals("https://www.gstatic.com/generate_204", obs.get("probeUrl").asString)
    }

    @Test
    fun generatesLightweightTopologyPreviewWithFailoverMetadata() {
        val chain = ChainItem(
            name = "Demo",
            nodes = mutableListOf(
                ChainNode(profileGuid = "g1", enabled = true, customLabel = "Entry", failoverProfileGuids = mutableListOf("g1-bak")),
                ChainNode(profileGuid = "g2", enabled = false, customLabel = "Disabled"),
                ChainNode(profileGuid = "g3", enabled = true, customLabel = "Exit")
            )
        )
        val preview = ChainConfigGenerator.generateLightweightTopologyPreview(chain) { null }
        val root = parseObj(preview)
        assertEquals(2, root.get("chain_hops").asInt)
        val outbounds = root.getAsJsonArray("outbounds")
        assertEquals("proxy", outbounds[0].asJsonObject.get("tag").asString)
        assertEquals("chain-hop-0", outbounds[0].asJsonObject.getAsJsonObject("streamSettings").getAsJsonObject("sockopt").get("dialerProxy").asString)
        assertEquals(1, outbounds[1].asJsonObject.get("_failover_backups").asInt)
    }
}
