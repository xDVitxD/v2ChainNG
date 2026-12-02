package com.v2ray.ang.handler

import com.google.gson.Gson
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.google.gson.reflect.TypeToken
import com.tencent.mmkv.MMKV
import com.v2ray.ang.dto.ChainItem
import com.v2ray.ang.dto.HappNodeItem
import com.v2ray.ang.dto.HappSubscriptionRecord

object ChainStorageManager {

    private const val ID_CHAIN_STORAGE = "V2RAYNG_CHAIN_MOD_STORAGE"
    private const val KEY_CHAIN_LIST = "chain_items_v1"
    private const val KEY_HAPP_SUBS = "happ_subscriptions_v1"

    const val DEFAULT_HAPP_UA = "Happ/4.10.1"

    // Shared settings keys stored inside MmkvManager's SETTING store
    const val PREF_CHAIN_PRO_MODE = "pref_chain_pro_mode"
    const val PREF_CHAIN_LIVE_JSON = "pref_chain_live_json_preview"
    const val PREF_CHAIN_HIDE_EDITOR_BANNER = "pref_chain_hide_editor_banner"
    const val PREF_HAPP_USER_AGENT = "pref_happ_user_agent"
    const val PREF_HAPP_SEND_HWID = "pref_happ_send_hwid"
    const val PREF_HAPP_CUSTOM_HWID = "pref_happ_custom_hwid"
    const val PREF_HAPP_ALLOW_COPY_ALL = "pref_happ_allow_copy_all"
    const val PREF_HAPP_AUTO_UPDATE = "pref_happ_auto_update"

    private val mmkv: MMKV by lazy {
        MMKV.mmkvWithID(ID_CHAIN_STORAGE, MMKV.MULTI_PROCESS_MODE)
    }

    private val gson = Gson()

    // ----- Chains CRUD -----

    fun loadChains(): MutableList<ChainItem> {
        val raw = mmkv.decodeString(KEY_CHAIN_LIST) ?: return mutableListOf()
        return try {
            val type = object : TypeToken<MutableList<ChainItem>>() {}.type
            gson.fromJson<MutableList<ChainItem>>(raw, type) ?: mutableListOf()
        } catch (_: Throwable) {
            mutableListOf()
        }
    }

    fun saveChains(chains: List<ChainItem>) {
        mmkv.encode(KEY_CHAIN_LIST, gson.toJson(chains))
    }

    fun getChain(guid: String): ChainItem? = loadChains().firstOrNull { it.guid == guid }

    fun upsertChain(chain: ChainItem) {
        val list = loadChains()
        chain.updatedAt = System.currentTimeMillis()
        val idx = list.indexOfFirst { it.guid == chain.guid }
        if (idx >= 0) {
            list[idx] = chain
        } else {
            list.add(0, chain)
        }
        saveChains(list)
    }

    fun deleteChain(guid: String) {
        val list = loadChains()
        val removed = list.firstOrNull { it.guid == guid }
        if (list.removeAll { it.guid == guid }) {
            saveChains(list)
            removed?.linkedProfileGuid?.let { linked ->
                try {
                    MmkvManager.removeServer(linked)
                } catch (_: Throwable) {
                }
            }
        }
    }

    // ----- HAPP Subscriptions CRUD -----

    fun loadHappSubscriptions(): MutableList<HappSubscriptionRecord> {
        val raw = mmkv.decodeString(KEY_HAPP_SUBS) ?: return mutableListOf()
        return try {
            val type = object : TypeToken<MutableList<HappSubscriptionRecord>>() {}.type
            gson.fromJson<MutableList<HappSubscriptionRecord>>(raw, type) ?: mutableListOf()
        } catch (_: Throwable) {
            mutableListOf()
        }
    }

    fun saveHappSubscriptions(subs: List<HappSubscriptionRecord>) {
        mmkv.encode(KEY_HAPP_SUBS, gson.toJson(subs))
    }

    fun upsertHappSubscription(record: HappSubscriptionRecord) {
        val list = loadHappSubscriptions()
        val idx = list.indexOfFirst { it.id == record.id || it.url == record.url }
        if (idx >= 0) {
            list[idx] = record
        } else {
            list.add(0, record)
        }
        saveHappSubscriptions(list)
    }

    fun deleteHappSubscription(id: String) {
        val list = loadHappSubscriptions()
        if (list.removeAll { it.id == id }) {
            saveHappSubscriptions(list)
        }
    }

    fun updateHappNode(subId: String, updatedNode: HappNodeItem): HappSubscriptionRecord? {
        val list = loadHappSubscriptions()
        val subIdx = list.indexOfFirst { it.id == subId }
        if (subIdx < 0) return null
        val sub = list[subIdx]
        val nodeIdx = sub.nodes.indexOfFirst { it.id == updatedNode.id }
        if (nodeIdx >= 0) {
            sub.nodes[nodeIdx] = updatedNode
        } else {
            sub.nodes.add(updatedNode)
        }
        saveHappSubscriptions(list)

        val happGuid = V2rayNgBridge.makeHappNodeGuid(subId, updatedNode.id)
        val chains = loadChains()
        var chainsChanged = false
        val newFallback = HappSubscriptionManager.resolveCleanUri(updatedNode) ?: updatedNode.rawUri
        for (chain in chains) {
            for (node in chain.nodes) {
                if (node.profileGuid == happGuid) {
                    node.fallbackUri = newFallback
                    if (node.customLabel.isNullOrBlank()) {
                        node.customLabel = updatedNode.remark
                    }
                    chainsChanged = true
                }
            }
        }
        if (chainsChanged) {
            saveChains(chains)
        }
        return sub
    }

    fun deleteHappNode(subId: String, nodeId: String): HappSubscriptionRecord? {
        val list = loadHappSubscriptions()
        val subIdx = list.indexOfFirst { it.id == subId }
        if (subIdx < 0) return null
        val sub = list[subIdx]
        if (sub.nodes.removeAll { it.id == nodeId }) {
            saveHappSubscriptions(list)
        }
        return sub
    }

    // ----- Backup / Restore (for BackupActivity & WebDavManager) -----

    fun exportChainModBackupJson(): String {
        val root = JsonObject()
        root.addProperty("version", 1)
        root.add("chains", gson.toJsonTree(loadChains()))
        root.add("happSubscriptions", gson.toJsonTree(loadHappSubscriptions()))

        val cryptObj = JsonObject().apply {
            addProperty("remoteDecryptApiUrl", HappCryptResolver.getRemoteDecryptApiUrl())
            val pems = JsonObject()
            for (ver in HappCryptResolver.listConfiguredKeyVersions()) {
                pems.addProperty(ver, HappCryptResolver.getPrivateKeyPem(ver))
            }
            add("pemKeys", pems)
        }
        root.add("happCrypt", cryptObj)

        val prefsObj = JsonObject().apply {
            addProperty(PREF_CHAIN_PRO_MODE, isProModeEnabled())
            addProperty(PREF_CHAIN_LIVE_JSON, isLiveJsonPreviewEnabled())
            addProperty(PREF_CHAIN_HIDE_EDITOR_BANNER, isEditorModeBannerHidden())
            addProperty(PREF_HAPP_USER_AGENT, getHappUserAgent())
            addProperty(PREF_HAPP_SEND_HWID, isHappSendHwidEnabled())
            addProperty(PREF_HAPP_CUSTOM_HWID, getHappCustomHwid())
            addProperty(PREF_HAPP_ALLOW_COPY_ALL, isHappAllowCopyAll())
            addProperty(PREF_HAPP_AUTO_UPDATE, isHappAutoUpdateEnabled())
        }
        root.add("preferences", prefsObj)
        return gson.toJson(root)
    }

    fun importChainModBackupJson(rawJson: String): Boolean {
        return try {
            val root = JsonParser.parseString(rawJson).asJsonObject
            root.get("chains")?.takeIf { it.isJsonArray }?.let { el ->
                val type = object : TypeToken<MutableList<ChainItem>>() {}.type
                val chains = gson.fromJson<MutableList<ChainItem>>(el, type) ?: mutableListOf()
                saveChains(chains)
            }
            root.get("happSubscriptions")?.takeIf { it.isJsonArray }?.let { el ->
                val type = object : TypeToken<MutableList<HappSubscriptionRecord>>() {}.type
                val subs = gson.fromJson<MutableList<HappSubscriptionRecord>>(el, type) ?: mutableListOf()
                saveHappSubscriptions(subs)
            }
            root.getAsJsonObject("happCrypt")?.let { crypt ->
                crypt.get("remoteDecryptApiUrl")?.takeIf { it.isJsonPrimitive }?.asString?.let {
                    HappCryptResolver.setRemoteDecryptApiUrl(it)
                }
                crypt.getAsJsonObject("pemKeys")?.entrySet()?.forEach { (ver, pemEl) ->
                    if (pemEl.isJsonPrimitive) {
                        HappCryptResolver.setPrivateKeyPem(ver, pemEl.asString)
                    }
                }
            }
            root.getAsJsonObject("preferences")?.let { p ->
                p.get(PREF_CHAIN_PRO_MODE)?.takeIf { it.isJsonPrimitive }?.let { setProModeEnabled(it.asBoolean) }
                p.get(PREF_CHAIN_LIVE_JSON)?.takeIf { it.isJsonPrimitive }?.let { setLiveJsonPreviewEnabled(it.asBoolean) }
                p.get(PREF_CHAIN_HIDE_EDITOR_BANNER)?.takeIf { it.isJsonPrimitive }?.let { setEditorModeBannerHidden(it.asBoolean) }
                p.get(PREF_HAPP_USER_AGENT)?.takeIf { it.isJsonPrimitive }?.let { setHappUserAgent(it.asString) }
                p.get(PREF_HAPP_SEND_HWID)?.takeIf { it.isJsonPrimitive }?.let { MmkvManager.encodeSettings(PREF_HAPP_SEND_HWID, it.asBoolean) }
                p.get(PREF_HAPP_CUSTOM_HWID)?.takeIf { it.isJsonPrimitive }?.let { MmkvManager.encodeSettings(PREF_HAPP_CUSTOM_HWID, it.asString) }
                p.get(PREF_HAPP_ALLOW_COPY_ALL)?.takeIf { it.isJsonPrimitive }?.let { MmkvManager.encodeSettings(PREF_HAPP_ALLOW_COPY_ALL, it.asBoolean) }
                p.get(PREF_HAPP_AUTO_UPDATE)?.takeIf { it.isJsonPrimitive }?.let { setHappAutoUpdateEnabled(it.asBoolean) }
            }
            true
        } catch (_: Throwable) {
            false
        }
    }

    // ----- Preferences (shared directly with SettingsActivity) -----

    fun isProModeEnabled(): Boolean =
        MmkvManager.decodeSettingsBool(PREF_CHAIN_PRO_MODE, false)

    fun setProModeEnabled(enabled: Boolean) {
        MmkvManager.encodeSettings(PREF_CHAIN_PRO_MODE, enabled)
    }

    fun isLiveJsonPreviewEnabled(): Boolean =
        MmkvManager.decodeSettingsBool(PREF_CHAIN_LIVE_JSON, true)

    fun setLiveJsonPreviewEnabled(enabled: Boolean) {
        MmkvManager.encodeSettings(PREF_CHAIN_LIVE_JSON, enabled)
    }

    fun isEditorModeBannerHidden(): Boolean =
        MmkvManager.decodeSettingsBool(PREF_CHAIN_HIDE_EDITOR_BANNER, false)

    fun setEditorModeBannerHidden(hidden: Boolean) {
        MmkvManager.encodeSettings(PREF_CHAIN_HIDE_EDITOR_BANNER, hidden)
    }

    fun getHappUserAgent(): String =
        MmkvManager.decodeSettingsString(PREF_HAPP_USER_AGENT, DEFAULT_HAPP_UA)
            ?.takeIf { it.isNotBlank() && it != "Happ/2.0.0/Android" } ?: DEFAULT_HAPP_UA

    fun setHappUserAgent(userAgent: String) {
        val cleaned = userAgent.trim().ifBlank { DEFAULT_HAPP_UA }
        MmkvManager.encodeSettings(PREF_HAPP_USER_AGENT, cleaned)
    }

    fun isHappSendHwidEnabled(): Boolean =
        MmkvManager.decodeSettingsBool(PREF_HAPP_SEND_HWID, true)

    fun getHappCustomHwid(): String =
        MmkvManager.decodeSettingsString(PREF_HAPP_CUSTOM_HWID, "") ?: ""

    fun isHappAllowCopyAll(): Boolean =
        MmkvManager.decodeSettingsBool(PREF_HAPP_ALLOW_COPY_ALL, true)

    fun isHappAutoUpdateEnabled(): Boolean =
        MmkvManager.decodeSettingsBool(PREF_HAPP_AUTO_UPDATE, true)

    fun setHappAutoUpdateEnabled(enabled: Boolean) {
        MmkvManager.encodeSettings(PREF_HAPP_AUTO_UPDATE, enabled)
    }
}