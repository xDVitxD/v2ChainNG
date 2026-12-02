package com.v2ray.ang.handler

import com.google.gson.JsonParser
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

class SingboxConfigExporterTest {

    @Test
    fun convertsChainedXrayOutboundsWithDetourAndFlowNormalization() {
        val xrayJson = """
            {
              "outbounds": [
                {
                  "tag": "proxy",
                  "protocol": "vless",
                  "settings": {
                    "vnext": [{
                      "address": "exit.example.com",
                      "port": 443,
                      "users": [{"id": "11111111-2222-3333-4444-555555555555", "flow": "xtls-rprx-vision-udp443"}]
                    }]
                  },
                  "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {"serverName": "yahoo.com", "fingerprint": "chrome", "publicKey": "PUBKEY", "shortId": "a1b2"},
                    "sockopt": {"dialerProxy": "chain-hop-0"}
                  }
                },
                {
                  "tag": "chain-hop-0",
                  "protocol": "hysteria",
                  "settings": {"address": "entry.example.com", "port": 30443, "version": 2},
                  "streamSettings": {
                    "network": "hysteria",
                    "hysteriaSettings": {"version": 2, "auth": "pass123"},
                    "security": "tls",
                    "tlsSettings": {"serverName": "entry.example.com"},
                    "finalmask": {"udp": [{"type": "salamander", "settings": {"password": "obfs-pw"}}]}
                  }
                },
                {"tag": "direct", "protocol": "freedom"}
              ]
            }
        """.trimIndent()

        val sbStr = SingboxConfigExporter.exportXrayJsonToSingboxJson(xrayJson)
        assertNotNull(sbStr)
        val root = JsonParser.parseString(sbStr!!).asJsonObject
        val outbounds = root.getAsJsonArray("outbounds")

        val exitOb = outbounds[0].asJsonObject
        assertEquals("vless", exitOb.get("type").asString)
        assertEquals("proxy", exitOb.get("tag").asString)
        assertEquals("chain-hop-0", exitOb.get("detour").asString)
        assertEquals("xtls-rprx-vision", exitOb.get("flow").asString)
        assertEquals("PUBKEY", exitOb.getAsJsonObject("tls").getAsJsonObject("reality").get("public_key").asString)

        val entryOb = outbounds[1].asJsonObject
        assertEquals("hysteria2", entryOb.get("type").asString)
        assertEquals("pass123", entryOb.get("password").asString)
        assertEquals("obfs-pw", entryOb.getAsJsonObject("obfs").get("password").asString)
    }

    @Test
    fun rejectsUnsupportedXhttpAndHysteriaV1() {
        val xhttpJson = """
            {"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"a.com","port":443,"id":"11111111-2222-3333-4444-555555555555"},"streamSettings":{"network":"xhttp"}}]}
        """.trimIndent()
        assertNull(SingboxConfigExporter.exportXrayJsonToSingboxJson(xhttpJson))

        val hy1Json = """
            {"outbounds":[{"tag":"proxy","protocol":"hysteria","settings":{"address":"a.com","port":443,"version":1},"streamSettings":{"hysteriaSettings":{"version":1,"auth":"pw"}}}]}
        """.trimIndent()
        assertNull(SingboxConfigExporter.exportXrayJsonToSingboxJson(hy1Json))
    }
}
