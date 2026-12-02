package com.v2ray.ang.handler

import android.content.Context
import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.v2ray.ang.dto.ChainItem

object SingboxConfigExporter {

    private val prettyGson = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()

    /**
     * Экспортирует цепочку ChainItem в готовый конфиг sing-box с цепочкой через `detour`.
     */
    fun exportChainToSingboxJson(context: Context, chain: ChainItem): String? {
        val gen = ChainConfigGenerator.generateXrayConfig(context, chain, pretty = false)
        if (!gen.success || gen.json.isBlank()) return null
        return exportXrayJsonToSingboxJson(gen.json)
    }

    /**
     * Конвертирует Xray JSON (или массив Xray JSON) в единый sing-box JSON (аналог hpwnr ConvertOps::SINGBOX).
     */
    fun exportXrayJsonToSingboxJson(xrayJson: String): String? {
        val trimmed = xrayJson.trim()
        if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return null

        val rootEl = runCatching { JsonParser.parseString(trimmed) }.getOrNull() ?: return null
        val xrayOutbounds = mutableListOf<JsonObject>()

        fun collect(el: com.google.gson.JsonElement) {
            when {
                el.isJsonArray -> el.asJsonArray.forEach { collect(it) }
                el.isJsonObject -> {
                    val obj = el.asJsonObject
                    val outs = obj.getAsJsonArray("outbounds")
                    if (outs != null) {
                        outs.forEach { if (it.isJsonObject) xrayOutbounds.add(it.asJsonObject) }
                    } else if (obj.has("protocol")) {
                        xrayOutbounds.add(obj)
                    }
                }
            }
        }
        collect(rootEl)
        if (xrayOutbounds.isEmpty()) return null

        val sbOutbounds = JsonArray()
        val seenTags = HashSet<String>()

        for (ob in xrayOutbounds) {
            val proto = ob.str("protocol")?.lowercase() ?: continue
            if (proto in setOf("freedom", "blackhole", "dns")) continue
            val converted = convertXrayOutbound(ob) ?: continue
            val tag = converted.str("tag")?.takeIf { it.isNotBlank() } ?: "proxy"
            if (seenTags.add(tag)) {
                sbOutbounds.add(converted)
            }
        }
        if (sbOutbounds.size() == 0) return null

        sbOutbounds.add(JsonObject().apply {
            addProperty("type", "direct")
            addProperty("tag", "direct")
        })
        sbOutbounds.add(JsonObject().apply {
            addProperty("type", "block")
            addProperty("tag", "block")
        })

        val result = JsonObject().apply {
            add("log", JsonObject().apply { addProperty("level", "warn") })
            add("inbounds", JsonArray().apply {
                add(JsonObject().apply {
                    addProperty("type", "mixed")
                    addProperty("tag", "mixed-in")
                    addProperty("listen", "127.0.0.1")
                    addProperty("listen_port", 10808)
                })
            })
            add("outbounds", sbOutbounds)
            add("route", JsonObject().apply {
                addProperty("final", if (seenTags.contains("proxy")) "proxy" else sbOutbounds[0].asJsonObject.str("tag") ?: "direct")
                addProperty("auto_detect_interface", true)
            })
        }
        return prettyGson.toJson(result)
    }

    fun normalizeVlessFlowForSingbox(flow: String): String = when (flow.trim().lowercase()) {
        "xtls-rprx-vision", "xtls-rprx-vision-udp443" -> "xtls-rprx-vision"
        else -> ""
    }

    private fun convertXrayOutbound(ob: JsonObject): JsonObject? {
        val proto = ob.str("protocol")?.lowercase() ?: return null
        val tag = ob.str("tag")?.takeIf { it.isNotBlank() } ?: "proxy"
        val stream = ob.obj("streamSettings")
        val detour = stream?.obj("sockopt")?.str("dialerProxy")?.takeIf { it.isNotBlank() }

        val sb = when (proto) {
            "vless" -> buildVless(ob, tag)
            "vmess" -> buildVmess(ob, tag)
            "trojan" -> buildTrojan(ob, tag)
            "shadowsocks" -> buildShadowsocks(ob, tag)
            "hysteria", "hysteria2" -> buildHysteria2(ob, tag)
            "wireguard" -> buildWireguard(ob, tag)
            "socks" -> buildSocksOrHttp(ob, tag, "socks")
            "http" -> buildSocksOrHttp(ob, tag, "http")
            else -> null
        } ?: return null

        if (detour != null) {
            sb.addProperty("detour", detour)
        }
        return sb
    }

    private fun buildVless(ob: JsonObject, tag: String): JsonObject? {
        val s = ob.obj("settings") ?: return null
        val vn = s.getAsJsonArray("vnext")?.firstOrNull()?.takeIf { it.isJsonObject }?.asJsonObject
        val user = vn?.getAsJsonArray("users")?.firstOrNull()?.takeIf { it.isJsonObject }?.asJsonObject

        val server = vn?.str("address") ?: s.str("address") ?: return null
        val port = vn?.intVal("port") ?: s.intVal("port") ?: return null
        val uuid = user?.str("id") ?: s.str("id") ?: return null
        val rawFlow = user?.str("flow") ?: s.str("flow") ?: ""

        val out = JsonObject().apply {
            addProperty("type", "vless")
            addProperty("tag", tag)
            addProperty("server", server)
            addProperty("server_port", port)
            addProperty("uuid", uuid)
            val normFlow = normalizeVlessFlowForSingbox(rawFlow)
            if (normFlow.isNotEmpty()) addProperty("flow", normFlow)
        }
        if (!attachSingboxTransportAndTls(ob.obj("streamSettings"), out)) return null
        return out
    }

    private fun buildVmess(ob: JsonObject, tag: String): JsonObject? {
        val s = ob.obj("settings") ?: return null
        val vn = s.getAsJsonArray("vnext")?.firstOrNull()?.takeIf { it.isJsonObject }?.asJsonObject
        val user = vn?.getAsJsonArray("users")?.firstOrNull()?.takeIf { it.isJsonObject }?.asJsonObject

        val server = vn?.str("address") ?: s.str("address") ?: return null
        val port = vn?.intVal("port") ?: s.intVal("port") ?: return null
        val uuid = user?.str("id") ?: s.str("id") ?: return null

        val out = JsonObject().apply {
            addProperty("type", "vmess")
            addProperty("tag", tag)
            addProperty("server", server)
            addProperty("server_port", port)
            addProperty("uuid", uuid)
            addProperty("security", user?.str("security") ?: s.str("security") ?: "auto")
            addProperty("alter_id", user?.intVal("alterId") ?: 0)
        }
        if (!attachSingboxTransportAndTls(ob.obj("streamSettings"), out)) return null
        return out
    }

    private fun buildTrojan(ob: JsonObject, tag: String): JsonObject? {
        val s = ob.obj("settings") ?: return null
        val srv = s.getAsJsonArray("servers")?.firstOrNull()?.takeIf { it.isJsonObject }?.asJsonObject
        val server = srv?.str("address") ?: s.str("address") ?: return null
        val port = srv?.intVal("port") ?: s.intVal("port") ?: return null
        val password = srv?.str("password") ?: s.str("password") ?: return null

        val out = JsonObject().apply {
            addProperty("type", "trojan")
            addProperty("tag", tag)
            addProperty("server", server)
            addProperty("server_port", port)
            addProperty("password", password)
        }
        if (!attachSingboxTransportAndTls(ob.obj("streamSettings"), out)) return null
        return out
    }

    private fun buildShadowsocks(ob: JsonObject, tag: String): JsonObject? {
        val s = ob.obj("settings") ?: return null
        val srv = s.getAsJsonArray("servers")?.firstOrNull()?.takeIf { it.isJsonObject }?.asJsonObject
        val server = srv?.str("address") ?: s.str("address") ?: return null
        val port = srv?.intVal("port") ?: s.intVal("port") ?: return null
        val method = srv?.str("method") ?: s.str("method") ?: return null
        val password = srv?.str("password") ?: s.str("password") ?: ""

        return JsonObject().apply {
            addProperty("type", "shadowsocks")
            addProperty("tag", tag)
            addProperty("server", server)
            addProperty("server_port", port)
            addProperty("method", method)
            addProperty("password", password)
        }
    }

    private fun buildHysteria2(ob: JsonObject, tag: String): JsonObject? {
        val s = ob.obj("settings") ?: return null
        val srv = s.getAsJsonArray("servers")?.firstOrNull()?.takeIf { it.isJsonObject }?.asJsonObject
        val stream = ob.obj("streamSettings")
        val hy = stream?.obj("hysteriaSettings")
        val hy2 = stream?.obj("hy2Settings")

        if (ob.str("protocol")?.equals("hysteria", ignoreCase = true) == true) {
            val ver = s.intVal("version") ?: hy?.intVal("version") ?: 1
            if (ver != 2) return null
        }

        val server = s.str("address") ?: srv?.str("address") ?: return null
        val port = s.intVal("port") ?: srv?.intVal("port") ?: 443
        val password = hy?.str("auth") ?: hy2?.str("password") ?: s.str("password") ?: srv?.str("password") ?: ""

        val out = JsonObject().apply {
            addProperty("type", "hysteria2")
            addProperty("tag", tag)
            addProperty("server", server)
            addProperty("server_port", port)
            if (password.isNotEmpty()) addProperty("password", password)
        }

        // Salamander obfs
        val udpMasks = stream?.obj("finalmask")?.getAsJsonArray("udp")
        if (udpMasks != null) {
            for (el in udpMasks) {
                val m = el.takeIf { it.isJsonObject }?.asJsonObject ?: continue
                if (m.str("type")?.equals("salamander", ignoreCase = true) == true) {
                    val pw = m.obj("settings")?.str("password")
                    if (!pw.isNullOrBlank()) {
                        out.add("obfs", JsonObject().apply {
                            addProperty("type", "salamander")
                            addProperty("password", pw)
                        })
                    }
                }
            }
        }

        val tls = stream?.obj("tlsSettings")
        out.add("tls", JsonObject().apply {
            addProperty("enabled", true)
            tls?.str("serverName")?.takeIf { it.isNotBlank() }?.let { addProperty("server_name", it) }
            if (tls?.boolVal("allowInsecure") == true) addProperty("insecure", true)
            add("alpn", JsonArray().apply { add("h3") })
        })
        return out
    }

    private fun buildWireguard(ob: JsonObject, tag: String): JsonObject? {
        val s = ob.obj("settings") ?: return null
        val peer = s.getAsJsonArray("peers")?.firstOrNull()?.takeIf { it.isJsonObject }?.asJsonObject ?: return null
        val endpoint = peer.str("endpoint") ?: return null
        val server = endpoint.substringBeforeLast(":").removePrefix("[").removeSuffix("]")
        val port = endpoint.substringAfterLast(":").toIntOrNull() ?: return null
        val secretKey = s.str("secretKey") ?: return null
        val publicKey = peer.str("publicKey") ?: return null

        return JsonObject().apply {
            addProperty("type", "wireguard")
            addProperty("tag", tag)
            addProperty("server", server)
            addProperty("server_port", port)
            addProperty("private_key", secretKey)
            addProperty("peer_public_key", publicKey)
            peer.str("preSharedKey")?.takeIf { it.isNotBlank() }?.let { addProperty("pre_shared_key", it) }
            s.getAsJsonArray("address")?.let { add("local_address", it.deepCopy()) }
            s.intVal("mtu")?.let { addProperty("mtu", it) }
            s.getAsJsonArray("reserved")?.let { add("reserved", it.deepCopy()) }
        }
    }

    private fun buildSocksOrHttp(ob: JsonObject, tag: String, type: String): JsonObject? {
        val s = ob.obj("settings") ?: return null
        val srv = s.getAsJsonArray("servers")?.firstOrNull()?.takeIf { it.isJsonObject }?.asJsonObject
        val user = srv?.getAsJsonArray("users")?.firstOrNull()?.takeIf { it.isJsonObject }?.asJsonObject
        val server = srv?.str("address") ?: s.str("address") ?: return null
        val port = srv?.intVal("port") ?: s.intVal("port") ?: return null
        val username = user?.str("user") ?: s.str("user")
        val password = user?.str("pass") ?: s.str("pass")

        return JsonObject().apply {
            addProperty("type", type)
            addProperty("tag", tag)
            addProperty("server", server)
            addProperty("server_port", port)
            if (!username.isNullOrBlank()) {
                addProperty("username", username)
                addProperty("password", password.orEmpty())
            }
        }
    }

    private fun attachSingboxTransportAndTls(stream: JsonObject?, out: JsonObject): Boolean {
        if (stream == null) return true
        val net = stream.str("network")?.lowercase() ?: "tcp"
        when (net) {
            "tcp", "raw" -> Unit
            "ws" -> stream.obj("wsSettings")?.let { ws ->
                out.add("transport", JsonObject().apply {
                    addProperty("type", "ws")
                    ws.str("path")?.takeIf { it.isNotBlank() }?.let { addProperty("path", it) }
                    val host = ws.str("host")?.takeIf { it.isNotBlank() }
                        ?: ws.obj("headers")?.let { it.str("Host") ?: it.str("host") }
                    if (!host.isNullOrBlank()) {
                        add("headers", JsonObject().apply { addProperty("Host", host) })
                    }
                })
            }
            "httpupgrade" -> stream.obj("httpupgradeSettings")?.let { hu ->
                out.add("transport", JsonObject().apply {
                    addProperty("type", "httpupgrade")
                    hu.str("path")?.takeIf { it.isNotBlank() }?.let { addProperty("path", it) }
                    hu.str("host")?.takeIf { it.isNotBlank() }?.let { addProperty("host", it) }
                })
            }
            "grpc" -> stream.obj("grpcSettings")?.let { g ->
                out.add("transport", JsonObject().apply {
                    addProperty("type", "grpc")
                    g.str("serviceName")?.takeIf { it.isNotBlank() }?.let { addProperty("service_name", it) }
                })
            }
            "h2", "http" -> stream.obj("httpSettings")?.let { h2 ->
                out.add("transport", JsonObject().apply {
                    addProperty("type", "http")
                    h2.str("path")?.takeIf { it.isNotBlank() }?.let { addProperty("path", it) }
                    h2.getAsJsonArray("host")?.let { add("host", it.deepCopy()) }
                })
            }
            // xhttp / kcp / xdrive не имеют нативного аналога в sing-box
            else -> return false
        }

        val security = stream.str("security")?.lowercase() ?: "none"
        if (security == "tls" || security == "reality") {
            val secObj = if (security == "reality") stream.obj("realitySettings") else stream.obj("tlsSettings")
            val tls = JsonObject().apply {
                addProperty("enabled", true)
                secObj?.str("serverName")?.takeIf { it.isNotBlank() }?.let { addProperty("server_name", it) }
                if (security == "tls" && secObj?.boolVal("allowInsecure") == true) {
                    addProperty("insecure", true)
                }
                secObj?.getAsJsonArray("alpn")?.takeIf { it.size() > 0 }?.let { add("alpn", it.deepCopy()) }
                secObj?.str("fingerprint")?.takeIf { it.isNotBlank() }?.let { fp ->
                    add("utls", JsonObject().apply {
                        addProperty("enabled", true)
                        addProperty("fingerprint", fp)
                    })
                }
                if (security == "reality" && secObj != null) {
                    add("reality", JsonObject().apply {
                        addProperty("enabled", true)
                        (secObj.str("publicKey") ?: secObj.str("password"))?.let { addProperty("public_key", it) }
                        secObj.str("shortId")?.let { addProperty("short_id", it) }
                    })
                }
            }
            out.add("tls", tls)
        }
        return true
    }

    private fun JsonObject.str(key: String): String? =
        get(key)?.takeIf { it.isJsonPrimitive }?.asString

    private fun JsonObject.intVal(key: String): Int? =
        get(key)?.takeIf { it.isJsonPrimitive }?.let { runCatching { it.asInt }.getOrNull() }

    private fun JsonObject.boolVal(key: String): Boolean? =
        get(key)?.takeIf { it.isJsonPrimitive }?.let { runCatching { it.asBoolean }.getOrNull() }

    private fun JsonObject.obj(key: String): JsonObject? =
        get(key)?.takeIf { it.isJsonObject }?.asJsonObject
}