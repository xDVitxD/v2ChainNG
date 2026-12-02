package com.v2ray.ang.handler

import com.v2ray.ang.AppConfig
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class HappRoutingParserTest {

    @Test
    fun parsesBase64HappRoutingLinkIntoRulesetItems() {
        val json = """
            {
              "Name": "Split Preset",
              "DomainStrategy": "IPIfNonMatch",
              "DirectSites": ["geosite:private", "domain:local.lan"],
              "ProxySites": ["geosite:geolocation-!cn"],
              "BlockSites": ["geosite:category-ads-all"],
              "DirectIp": ["geoip:private"]
            }
        """.trimIndent()
        val encoded = HappCryptoPrimitives.base64EncodeStandard(json.toByteArray(Charsets.UTF_8))
        val uri = "happ://routing/onadd/$encoded"

        assertTrue(HappRoutingParser.isHappRoutingLink(uri))
        val parsed = HappRoutingParser.parse(uri)
        assertNotNull(parsed)
        assertEquals("Split Preset", parsed!!.name)
        assertEquals("IPIfNonMatch", parsed.domainStrategy)
        assertEquals(5, parsed.totalRuleEntries())

        val rules = HappRoutingParser.toRulesetItems(parsed)
        assertEquals(3, rules.size)
        assertEquals(AppConfig.TAG_BLOCKED, rules[0].outboundTag)
        assertEquals(AppConfig.TAG_DIRECT, rules[1].outboundTag)
        assertEquals(AppConfig.TAG_PROXY, rules[2].outboundTag)
        assertEquals(listOf("geoip:private"), rules[1].ip)
    }
}
