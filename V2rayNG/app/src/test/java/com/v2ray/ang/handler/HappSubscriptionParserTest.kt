package com.v2ray.ang.handler

import com.google.gson.JsonParser
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class HappSubscriptionParserTest {

    @Test
    fun parsesNdjsonAndExpandsMultiVnextOutbounds() {
        val doc1 = """{"remarks":"Finland","outbounds":[{"tag":"proxy","protocol":"hysteria","settings":{"address":"fi.example.com","port":30443,"version":2},"streamSettings":{"hysteriaSettings":{"version":2,"auth":"sec-fi"},"tlsSettings":{"serverName":"sni.example.com","alpn":["h3"]}}}]}"""
        val doc2 = """{"remarks":"Multi","outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"n1.example.com","port":443,"users":[{"id":"11111111-2222-3333-4444-555555555555"}]},{"address":"n2.example.com","port":443,"users":[{"id":"22222222-3333-4444-5555-666666666666"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"sni2.example.com"}}}]}"""

        val nodes = HappSubscriptionManager.parseSubscriptionPayload("$doc1\n$doc2")
        assertEquals(3, nodes.size)
        assertTrue(nodes[0].extractedUri?.startsWith("hysteria2://sec-fi@fi.example.com:30443/") == true)
        assertTrue(nodes[1].extractedUri?.startsWith("vless://11111111-2222-3333-4444-555555555555@n1.example.com:443") == true)
        assertTrue(nodes[2].extractedUri?.startsWith("vless://22222222-3333-4444-5555-666666666666@n2.example.com:443") == true)
    }

    @Test
    fun convertsVmessSsTuicAndSkipsHysteriaV1() {
        val ssJson = JsonParser.parseString(
            """{"server":"ss.example.com","server_port":8388,"method":"aes-256-gcm","password":"pw","remarks":"SS"}"""
        ).asJsonObject
        val ssUri = HappSubscriptionManager.convertJsonConfigToCleanUri(ssJson)
        assertNotNull(ssUri)
        assertTrue(ssUri!!.startsWith("ss://"))

        val tuicJson = JsonParser.parseString(
            """{"type":"tuic","tag":"TUIC","server":"t.example.com","server_port":443,"uuid":"1111","password":"pw","tls":{"enabled":true,"server_name":"t.example.com","alpn":["h3"]}}"""
        ).asJsonObject
        val tuicUri = HappSubscriptionManager.convertJsonConfigToCleanUri(tuicJson)
        assertNotNull(tuicUri)
        assertTrue(tuicUri!!.startsWith("tuic://1111:pw@t.example.com:443"))

        val hy1Json = JsonParser.parseString(
            """{"protocol":"hysteria","settings":{"address":"old.example.com","port":443,"version":1},"streamSettings":{"hysteriaSettings":{"version":1,"auth":"pw"}}}"""
        ).asJsonObject
        assertNull(HappSubscriptionManager.convertJsonConfigToCleanUri(hy1Json))
    }
}
