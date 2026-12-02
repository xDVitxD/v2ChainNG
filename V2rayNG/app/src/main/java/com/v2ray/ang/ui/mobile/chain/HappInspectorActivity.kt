package com.v2ray.ang.ui.mobile.chain

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.v2ray.ang.R
import com.v2ray.ang.dto.ChainItem
import com.v2ray.ang.dto.ChainNode
import com.v2ray.ang.dto.HappNodeItem
import com.v2ray.ang.dto.HappSubscriptionRecord
import com.v2ray.ang.extension.toast
import com.v2ray.ang.handler.ChainStorageManager
import com.v2ray.ang.handler.HappCryptResolver
import com.v2ray.ang.handler.HappRoutingParser
import com.v2ray.ang.handler.HappSubscriptionManager
import com.v2ray.ang.handler.SingboxConfigExporter
import com.v2ray.ang.handler.SubscriptionUpdater
import com.v2ray.ang.handler.V2rayNgBridge
import com.v2ray.ang.ui.mobile.base.BaseComponentActivity
import com.v2ray.ang.ui.mobile.compose.AppTopBar
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class HappInspectorActivity : BaseComponentActivity() {

    companion object {
        const val EXTRA_INITIAL_URL = "extra_initial_happ_url"
    }

    private val initialUrl by lazy {
        intent.getStringExtra(EXTRA_INITIAL_URL) ?: intent.dataString
    }

    @Composable
    override fun ScreenContent() {
        HappInspectorScreen(
            prefillUrl = initialUrl,
            onBackClick = { finish() }
        )
    }
}

@Composable
private fun HappInspectorScreen(
    prefillUrl: String?,
    onBackClick: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var subs by remember { mutableStateOf(ChainStorageManager.loadHappSubscriptions().toList()) }
    var currentSub by remember { mutableStateOf(subs.firstOrNull()) }
    var isLoading by remember { mutableStateOf(false) }
    var searchQuery by rememberSaveable { mutableStateOf("") }
    var infoExpanded by rememberSaveable { mutableStateOf(false) }
    var lastErrorBanner by remember { mutableStateOf<String?>(null) }

    val selectedNodeIds = remember { mutableStateListOf<String>() }
    var showAddDialog by remember { mutableStateOf(!prefillUrl.isNullOrBlank()) }
    var showSwitcherDialog by remember { mutableStateOf(false) }
    var showCryptSettingsDialog by remember { mutableStateOf(false) }
    var showEncryptDialog by remember { mutableStateOf(false) }
    var inspectedNode by remember { mutableStateOf<HappNodeItem?>(null) }

    fun copyToClipboard(label: String, text: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
    }

    fun selectSub(record: HappSubscriptionRecord?) {
        currentSub = record
        selectedNodeIds.clear()
        infoExpanded = false
    }

    fun resolveImportPayload(node: HappNodeItem): Pair<String, Boolean> {
        val configUri = HappSubscriptionManager.resolveCleanUri(node)
        return if (!configUri.isNullOrBlank()) {
            configUri to true
        } else {
            HappSubscriptionManager.formatJsonIfNeeded(node.rawUri) to false
        }
    }

    fun refreshCurrent() {
        val sub = currentSub ?: return
        if (isLoading) return
        scope.launch {
            isLoading = true
            val res = HappSubscriptionManager.fetchSubscription(
                context = context,
                rawUrl = sub.url,
                customTitle = sub.title,
                overrideUserAgent = sub.userAgent,
                overrideSendHwid = sub.sendHwid,
                overrideCustomHwid = sub.customHwid,
                existingId = sub.id
            )
            isLoading = false
            if (res.success && res.record != null) {
                lastErrorBanner = null
                subs = ChainStorageManager.loadHappSubscriptions().toList()
                selectSub(res.record)
                SubscriptionUpdater.syncHappSubscriptions(context, forceReschedule = true)
                context.toast(context.getString(R.string.happ_updated_toast, res.record.nodes.size))
            } else {
                lastErrorBanner = buildString {
                    append(res.errorMessage ?: context.getString(R.string.happ_update_error))
                    if (!res.diagnosticInfo.isNullOrBlank()) {
                        append("\n\n").append(res.diagnosticInfo)
                    }
                }
                context.toast(res.errorMessage ?: context.getString(R.string.happ_update_error))
            }
        }
    }

    val displayedNodes = remember(currentSub, searchQuery) {
        val list = currentSub?.nodes.orEmpty()
        if (searchQuery.isBlank()) list
        else list.filter {
            it.remark.contains(searchQuery, ignoreCase = true) ||
                it.host.contains(searchQuery, ignoreCase = true) ||
                it.protocol.contains(searchQuery, ignoreCase = true)
        }
    }

    Scaffold(
        contentWindowInsets = WindowInsets(0),
        topBar = {
            AppTopBar(
                title = stringResource(R.string.title_pref_happ_category),
                onBackClick = onBackClick,
                isLoading = isLoading,
                actions = {
                    if (currentSub != null) {
                        IconButton(
                            onClick = { refreshCurrent() },
                            enabled = !isLoading
                        ) {
                            Icon(
                                painter = painterResource(R.drawable.ic_refresh_24dp),
                                contentDescription = null
                            )
                        }
                    }
                    IconButton(onClick = { showAddDialog = true }) {
                        Icon(
                            painter = painterResource(R.drawable.ic_add_24dp),
                            contentDescription = stringResource(R.string.happ_add_sub_title)
                        )
                    }
                }
            )
        },
        bottomBar = {
            if (selectedNodeIds.isNotEmpty() && currentSub != null) {
                Surface(
                    tonalElevation = 3.dp,
                    shadowElevation = 6.dp,
                    modifier = Modifier
                        .fillMaxWidth()
                        .navigationBarsPadding()
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = stringResource(R.string.happ_selected_count, selectedNodeIds.size),
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(onClick = { selectedNodeIds.clear() }) {
                            Text(stringResource(R.string.chain_btn_reset), fontSize = 12.sp)
                        }
                        Button(onClick = {
val sub = currentSub ?: return@Button
                            val byId = sub.nodes.associateBy { it.id }
                            val picked = selectedNodeIds.mapNotNull { byId[it] }
                            val chainNodes = picked.map { node ->
                                val configUri = HappSubscriptionManager.resolveCleanUri(node)
                                ChainNode(
                                    profileGuid = V2rayNgBridge.makeHappNodeGuid(sub.id, node.id),
                                    enabled = true,
                                    customLabel = node.remark,
                                    fallbackUri = configUri ?: node.rawUri
                                )
                            }
                            if (chainNodes.isEmpty()) return@Button
                            val chain = ChainItem(
                                name = "${sub.title} (${chainNodes.size} hops)",
                                nodes = chainNodes.toMutableList()
                            )
                            ChainStorageManager.upsertChain(chain)
                            selectedNodeIds.clear()
                            context.startActivity(
                                Intent(context, ChainEditorActivity::class.java)
                                    .putExtra(ChainEditorActivity.EXTRA_CHAIN_GUID, chain.guid)
                            )
                        }) {
                            Text(stringResource(R.string.happ_build_chain_btn), fontSize = 12.sp)
                        }
                    }
                }
            }
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .imePadding()
        ) {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(
                    start = 12.dp,
                    end = 12.dp,
                    top = 8.dp,
                    bottom = if (selectedNodeIds.isNotEmpty()) 16.dp else 28.dp
                ),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                item(key = "happ_sub_header") {
                    val sub = currentSub
                    Surface(
                        color = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.55f),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        if (sub == null) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(14.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = stringResource(R.string.happ_empty_subs_hint),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSecondaryContainer,
                                    modifier = Modifier.weight(1f)
                                )
                            }
                        } else {
                            val usedGb = (sub.uploadBytes + sub.downloadBytes) / (1024.0 * 1024.0 * 1024.0)
                            val totalGb = sub.totalBytes / (1024.0 * 1024.0 * 1024.0)
                            val expireStr = if (sub.expireTimestamp > 0) {
                                SimpleDateFormat("dd.MM.yyyy", Locale.getDefault())
                                    .format(Date(sub.expireTimestamp * 1000L))
                            } else "∞"
                            val trafficStr = if (sub.totalBytes > 0) {
                                String.format(Locale.US, "%.1f/%.1f GB", usedGb, totalGb)
                            } else stringResource(R.string.happ_traffic_unlimited)

                            val nowSec = System.currentTimeMillis() / 1000L
                            val isExpiringSoon = sub.expireTimestamp > 0 && (sub.expireTimestamp - nowSec) < 3 * 86400L
                            val isTrafficLow = sub.totalBytes > 0 && (sub.uploadBytes + sub.downloadBytes).toDouble() / sub.totalBytes > 0.9
                            val alertSuffix = when {
                                isExpiringSoon && isTrafficLow -> "  •  ⚠ <3d & >90%"
                                isExpiringSoon -> "  •  ⚠ <3d"
                                isTrafficLow -> "  •  ⚠ >90%"
                                else -> ""
                            }
                            val hasNotice = !sub.announce.isNullOrBlank() && !infoExpanded
                            val noticeSuffix = if (hasNotice) "  •  " + stringResource(R.string.happ_has_announce) else ""
                            val hwidStatus = stringResource(if (sub.sendHwid) R.string.happ_status_on else R.string.happ_status_off)

                            Column(modifier = Modifier.fillMaxWidth()) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable { infoExpanded = !infoExpanded }
                                        .padding(horizontal = 12.dp, vertical = 10.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Row(verticalAlignment = Alignment.CenterVertically) {
                                            Text(
                                                text = sub.title,
                                                style = MaterialTheme.typography.titleSmall,
                                                fontWeight = FontWeight.Bold,
                                                color = MaterialTheme.colorScheme.onSecondaryContainer,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                                modifier = Modifier.weight(1f, fill = false)
                                            )
                                            Spacer(Modifier.width(6.dp))
                                            Surface(
                                                shape = RoundedCornerShape(6.dp),
                                                color = MaterialTheme.colorScheme.primaryContainer
                                            ) {
                                                Text(
                                                    text = stringResource(R.string.happ_servers_badge, sub.nodes.size),
                                                    style = MaterialTheme.typography.labelSmall,
                                                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                                )
                                            }
                                        }
                                        Spacer(Modifier.height(2.dp))
                                        Text(
                                            text = stringResource(R.string.happ_header_summary, trafficStr, expireStr) +
                                                noticeSuffix + alertSuffix,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = if (isExpiringSoon || isTrafficLow) {
                                                MaterialTheme.colorScheme.error
                                            } else {
                                                MaterialTheme.colorScheme.onSecondaryContainer.copy(alpha = 0.85f)
                                            },
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                    Icon(
                                        painter = painterResource(R.drawable.ic_expand_more_24dp),
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.onSecondaryContainer,
                                        modifier = Modifier
                                            .size(24.dp)
                                            .rotate(if (infoExpanded) 180f else 0f)
                                    )
                                }

                                AnimatedVisibility(visible = infoExpanded) {
                                    Column(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(start = 12.dp, end = 12.dp, bottom = 10.dp),
                                        verticalArrangement = Arrangement.spacedBy(4.dp)
                                    ) {
                                        HorizontalDivider(
                                            color = MaterialTheme.colorScheme.onSecondaryContainer.copy(alpha = 0.15f)
                                        )
                                        Spacer(Modifier.height(2.dp))
                                        SelectionContainer {
                                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                                if (!sub.announce.isNullOrBlank()) {
                                                    Text(
                                                        text = sub.announce!!,
                                                        style = MaterialTheme.typography.bodySmall,
                                                        color = MaterialTheme.colorScheme.onSecondaryContainer
                                                    )
                                                }
                                                Text(
                                                    text = "URL: ${sub.url}",
                                                    fontFamily = FontFamily.Monospace,
                                                    fontSize = 10.sp,
                                                    color = MaterialTheme.colorScheme.onSecondaryContainer.copy(alpha = 0.8f)
                                                )
                                                Text(
                                                    text = "UA: ${sub.userAgent}  •  HWID: $hwidStatus",
                                                    fontFamily = FontFamily.Monospace,
                                                    fontSize = 10.sp,
                                                    color = MaterialTheme.colorScheme.onSecondaryContainer.copy(alpha = 0.75f)
                                                )
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if (lastErrorBanner != null) {
                    item(key = "happ_error_banner") {
                        Surface(
                            color = MaterialTheme.colorScheme.errorContainer,
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Column(modifier = Modifier.padding(10.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = stringResource(R.string.happ_load_error),
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = FontWeight.Bold,
                                        color = MaterialTheme.colorScheme.onErrorContainer,
                                        modifier = Modifier.weight(1f)
                                    )
                                    TextButton(onClick = { lastErrorBanner = null }) {
                                        Text(stringResource(R.string.happ_hide_btn), fontSize = 11.sp)
                                    }
                                }
                                SelectionContainer {
                                    Text(
                                        text = lastErrorBanner!!,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onErrorContainer,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.sp
                                    )
                                }
                            }
                        }
                    }
                }

                item(key = "happ_actions_row") {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        OutlinedButton(onClick = { showSwitcherDialog = true }) {
                            Text(stringResource(R.string.happ_subs_btn, subs.size), fontSize = 12.sp)
                        }
                        OutlinedButton(onClick = { showCryptSettingsDialog = true }) {
                            val keyCnt = HappCryptResolver.listConfiguredKeyVersions().size
                            val hasApi = HappCryptResolver.getRemoteDecryptApiUrl().isNotBlank()
                            val badge = when {
                                keyCnt > 0 && hasApi -> " ($keyCnt+API)"
                                keyCnt > 0 -> " ($keyCnt)"
                                hasApi -> " (API)"
                                else -> ""
                            }
                            Text("Crypt / UA$badge", fontSize = 12.sp)
                        }
                        OutlinedButton(onClick = { showEncryptDialog = true }) {
                            Text(stringResource(R.string.happ_encrypt_btn), fontSize = 12.sp)
                        }
                        OutlinedButton(
                            enabled = !currentSub?.nodes.isNullOrEmpty(),
                            onClick = {
                                val sub = currentSub ?: return@OutlinedButton
                                val links = sub.nodes.map { resolveImportPayload(it).first }
                                copyToClipboard("HAPP Links (${sub.title})", links.joinToString("\n"))
                                context.toast(context.getString(R.string.happ_copied_links_toast, links.size))
                            }
                        ) {
                            Text(stringResource(R.string.happ_copy_all_btn), fontSize = 12.sp)
                        }
                        OutlinedButton(
                            enabled = !currentSub?.nodes.isNullOrEmpty(),
                            onClick = {
                                val sub = currentSub ?: return@OutlinedButton
                                var imported = 0
                                for (node in sub.nodes) {
                                    val (payload, isConfigUri) = resolveImportPayload(node)
                                    if (isConfigUri) {
                                        imported += V2rayNgBridge.importProxyUris(payload).size
                                    } else {
                                        if (V2rayNgBridge.importCustomXrayJson(node.remark, payload) != null) imported++
                                    }
                                }
                                context.toast(context.getString(R.string.happ_imported_profiles_toast, imported))
                            }
                        ) {
                            Text(stringResource(R.string.happ_import_to_profiles_btn), fontSize = 12.sp)
                        }
                        OutlinedButton(
                            enabled = displayedNodes.isNotEmpty(),
                            onClick = {
                                if (selectedNodeIds.size == displayedNodes.size) {
                                    selectedNodeIds.clear()
                                } else {
                                    selectedNodeIds.clear()
                                    selectedNodeIds.addAll(displayedNodes.map { it.id })
                                }
                            }
                        ) {
                            Text(
                                stringResource(
                                    if (selectedNodeIds.size == displayedNodes.size && displayedNodes.isNotEmpty())
                                        R.string.happ_deselect_all_btn else R.string.happ_select_all_btn
                                ),
                                fontSize = 12.sp
                            )
                        }
                    }
                }

                if (currentSub != null) {
                    item(key = "happ_search_field") {
                        OutlinedTextField(
                            value = searchQuery,
                            onValueChange = { searchQuery = it },
                            placeholder = {
                                Text(stringResource(R.string.happ_search_servers_hint, currentSub?.nodes?.size ?: 0))
                            },
                            singleLine = true,
                            leadingIcon = {
                                Icon(
                                    painter = painterResource(R.drawable.ic_search_24dp),
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp)
                                )
                            },
                            trailingIcon = {
                                if (searchQuery.isNotEmpty()) {
                                    TextButton(onClick = { searchQuery = "" }) {
                                        Text("×", fontSize = 16.sp)
                                    }
                                }
                            },
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                }

                if (isLoading && displayedNodes.isEmpty()) {
                    item(key = "happ_loading") {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 48.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            CircularProgressIndicator()
                        }
                    }
                } else {
                    items(displayedNodes, key = { it.id }) { node ->
                        val isSelected = node.id in selectedNodeIds
                        val configUri = remember(node.id, node.extractedUri, node.rawUri) {
                            HappSubscriptionManager.resolveCleanUri(node)
                        }
                        val previewText = configUri ?: node.rawUri.replace("\n", " ")

                        Surface(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { inspectedNode = node },
                            shape = RoundedCornerShape(10.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerLow
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 6.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Checkbox(
                                    checked = isSelected,
                                    onCheckedChange = { checked ->
                                        if (checked) {
                                            if (node.id !in selectedNodeIds) selectedNodeIds.add(node.id)
                                        } else {
                                            selectedNodeIds.remove(node.id)
                                        }
                                    }
                                )
                                Column(
                                    modifier = Modifier
                                        .weight(1f)
                                        .padding(horizontal = 4.dp)
                                ) {
                                    Text(
                                        text = node.remark,
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.SemiBold,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    val badge = when {
                                        node.isJsonSource() && configUri != null -> "JSON → URI"
                                        node.isJsonSource() -> "JSON"
                                        else -> "URI"
                                    }
                                    Text(
                                        text = "${node.protocol}  •  ${node.host}:${node.port}  •  $badge",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        text = previewText,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 10.sp,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                IconButton(
                                    onClick = {
                                        val (payload, isConfigUri) = resolveImportPayload(node)
                                        copyToClipboard(node.remark, payload)
                                        context.toast(
                                            if (isConfigUri) context.getString(R.string.happ_config_link_copied, node.remark)
                                            else context.getString(R.string.happ_json_copied, node.remark)
                                        )
                                    },
                                    modifier = Modifier.size(36.dp)
                                ) {
                                    Icon(
                                        painter = painterResource(R.drawable.ic_copy),
                                        contentDescription = stringResource(R.string.chain_btn_copy),
                                        modifier = Modifier.size(18.dp)
                                    )
                                }
                                IconButton(
                                    onClick = {
                                        val (payload, isConfigUri) = resolveImportPayload(node)
                                        val ok = if (isConfigUri) {
                                            V2rayNgBridge.importProxyUris(payload).isNotEmpty()
                                        } else {
                                            V2rayNgBridge.importCustomXrayJson(node.remark, payload) != null
                                        }
                                        context.toast(
                                            when {
                                                ok && isConfigUri -> context.getString(R.string.happ_link_imported_toast, node.remark)
                                                ok -> context.getString(R.string.happ_json_imported_toast, node.remark)
                                                else -> context.getString(R.string.toast_failure)
                                            }
                                        )
                                    },
                                    modifier = Modifier.size(36.dp)
                                ) {
                                    Icon(
                                        painter = painterResource(R.drawable.ic_add_24dp),
                                        contentDescription = stringResource(R.string.chain_btn_import),
                                        modifier = Modifier.size(20.dp)
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showAddDialog) {
        var urlInput by remember { mutableStateOf(prefillUrl.orEmpty()) }
        var titleInput by remember { mutableStateOf("") }
        var sendHwid by remember { mutableStateOf(ChainStorageManager.isHappSendHwidEnabled()) }

        AlertDialog(
            onDismissRequest = { showAddDialog = false },
            title = { Text(stringResource(R.string.happ_add_sub_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = urlInput,
                        onValueChange = { urlInput = it },
                        label = { Text("https://..., happ://..., v2raytun://..., incy://...") },
                        minLines = 2,
                        maxLines = 4,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = titleInput,
                        onValueChange = { titleInput = it },
                        label = { Text(stringResource(R.string.happ_title_optional)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { sendHwid = !sendHwid }
                    ) {
                        Checkbox(checked = sendHwid, onCheckedChange = { sendHwid = it })
                        Text(
                            text = stringResource(R.string.happ_send_hwid_checkbox),
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val targetUrl = urlInput.trim()
                    val customTitle = titleInput.trim().ifBlank { null }
                    if (HappRoutingParser.isHappRoutingLink(targetUrl)) {
                        showAddDialog = false
                        val rRes = HappRoutingParser.importIntoV2rayNg(targetUrl)
                        context.toast(
                            if (rRes.success) context.getString(R.string.happ_routing_imported_toast, rRes.presetName, rRes.addedRulesCount)
                            else (rRes.errorMessage ?: context.getString(R.string.toast_failure))
                        )
                        return@TextButton
                    }
                    showAddDialog = false
                    scope.launch {
                        isLoading = true
                        val res = HappSubscriptionManager.fetchSubscription(
                            context = context,
                            rawUrl = targetUrl,
                            customTitle = customTitle,
                            overrideSendHwid = sendHwid
                        )
                        isLoading = false
                        if (res.success && res.record != null) {
                            lastErrorBanner = null
                            subs = ChainStorageManager.loadHappSubscriptions().toList()
                            selectSub(res.record)
                            SubscriptionUpdater.syncHappSubscriptions(context, forceReschedule = true)
                            context.toast(context.getString(R.string.happ_loaded_nodes_toast, res.record.nodes.size))
                        } else {
                            lastErrorBanner = buildString {
                                append(res.errorMessage ?: context.getString(R.string.happ_load_error))
                                if (!res.diagnosticInfo.isNullOrBlank()) {
                                    append("\n\n").append(res.diagnosticInfo)
                                }
                            }
                            context.toast(res.errorMessage ?: context.getString(R.string.happ_load_error))
                        }
                    }
                }) { Text(stringResource(R.string.happ_load_btn)) }
            },
            dismissButton = {
                TextButton(onClick = { showAddDialog = false }) {
                    Text(stringResource(R.string.chain_btn_cancel))
                }
            }
        )
    }

    if (showSwitcherDialog) {
        AlertDialog(
            onDismissRequest = { showSwitcherDialog = false },
            title = { Text(stringResource(R.string.happ_saved_subs_title)) },
            text = {
                if (subs.isEmpty()) {
                    Text(stringResource(R.string.happ_saved_subs_empty))
                } else {
                    LazyColumn(modifier = Modifier.heightIn(max = 300.dp)) {
                        items(subs, key = { it.id }) { sub ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        selectSub(sub)
                                        showSwitcherDialog = false
                                    }
                                    .padding(vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(sub.title, fontWeight = FontWeight.SemiBold)
                                    Text(
                                        "${sub.nodes.size} • ${sub.url}",
                                        style = MaterialTheme.typography.bodySmall,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                IconButton(onClick = {
                                    ChainStorageManager.deleteHappSubscription(sub.id)
                                    subs = ChainStorageManager.loadHappSubscriptions().toList()
                                    if (currentSub?.id == sub.id) {
                                        selectSub(subs.firstOrNull())
                                    }
                                }) {
                                    Icon(
                                        painter = painterResource(R.drawable.ic_delete_24dp),
                                        contentDescription = stringResource(R.string.chain_btn_delete),
                                        tint = MaterialTheme.colorScheme.error
                                    )
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showSwitcherDialog = false }) {
                    Text(stringResource(R.string.chain_btn_close))
                }
            }
        )
    }

    inspectedNode?.let { node ->
        val configUri = remember(node.id, node.extractedUri, node.rawUri) {
            HappSubscriptionManager.resolveCleanUri(node)
        }
        val prettyRaw = remember(node.id, node.rawUri) {
            HappSubscriptionManager.formatJsonIfNeeded(node.rawUri)
        }
        val labelName = stringResource(R.string.happ_node_detail_name, node.remark)
        val labelProto = stringResource(R.string.happ_node_detail_protocol, node.protocol)
        val labelServer = stringResource(R.string.happ_node_detail_server, node.host, node.port)
        val headerLink = stringResource(R.string.happ_config_link)
        val headerParams = stringResource(R.string.happ_parameters)
        val headerJson = stringResource(R.string.happ_source_json)

        val detailsText = remember(node.id, configUri, prettyRaw, labelName, headerLink, headerParams, headerJson) {
            buildString {
                append(labelName).append("\n")
                append(labelProto).append("\n")
                append(labelServer).append("\n")
                if (!configUri.isNullOrBlank()) {
                    append("\n=== ").append(headerLink).append(" ===\n")
                    append(configUri).append("\n")
                }
                if (node.decodedDetails.isNotEmpty()) {
                    append("\n=== ").append(headerParams).append(" ===\n")
                    for ((k, v) in node.decodedDetails) {
                        if (k != "raw_uri") append("$k = $v\n")
                    }
                }
                if (node.isJsonSource()) {
                    append("\n=== ").append(headerJson).append(" ===\n")
                    append(prettyRaw)
                }
            }
        }
        AlertDialog(
            onDismissRequest = { inspectedNode = null },
            title = { Text(node.remark, maxLines = 2, overflow = TextOverflow.Ellipsis) },
            text = {
                Column(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        if (!configUri.isNullOrBlank()) {
                            OutlinedButton(onClick = {
                                val created = V2rayNgBridge.importProxyUris(configUri)
                                context.toast(
                                    if (created.isNotEmpty()) context.getString(R.string.happ_link_imported_toast, node.remark)
                                    else context.getString(R.string.toast_failure)
                                )
                            }) { Text(stringResource(R.string.happ_import_link_btn), fontSize = 11.sp) }
                        }
                        if (node.isJsonSource()) {
                            OutlinedButton(onClick = {
                                copyToClipboard("${node.remark} JSON", prettyRaw)
                                context.toast(context.getString(R.string.happ_json_copied, node.remark))
                            }) { Text(stringResource(R.string.happ_copy_json_btn), fontSize = 11.sp) }

                            OutlinedButton(onClick = {
                                val sb = SingboxConfigExporter.exportXrayJsonToSingboxJson(node.rawUri)
                                if (sb != null) {
                                    copyToClipboard("${node.remark} Sing-box", sb)
                                    context.toast(context.getString(R.string.chain_singbox_copied))
                                } else {
                                    context.toast(context.getString(R.string.chain_singbox_unsupported))
                                }
                            }) { Text("Sing-box", fontSize = 11.sp) }
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    SelectionContainer {
                        Text(
                            text = detailsText,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            lineHeight = 14.sp,
                            modifier = Modifier
                                .heightIn(max = 360.dp)
                                .verticalScroll(rememberScrollState())
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val toCopy = configUri ?: prettyRaw
                    copyToClipboard(node.remark, toCopy)
                    context.toast(
                        if (configUri != null) context.getString(R.string.happ_config_link_copied, node.remark)
                        else context.getString(R.string.happ_json_copied, node.remark)
                    )
                    inspectedNode = null
                }) {
                    Text(stringResource(if (configUri != null) R.string.happ_copy_link_btn else R.string.chain_btn_copy))
                }
            },
            dismissButton = {
                TextButton(onClick = { inspectedNode = null }) {
                    Text(stringResource(R.string.chain_btn_close))
                }
            }
        )
    }

    if (showCryptSettingsDialog) {
        var remoteApi by remember { mutableStateOf(HappCryptResolver.getRemoteDecryptApiUrl()) }
        var selectedVersion by remember { mutableStateOf("crypt5") }
        var customVersion by remember { mutableStateOf("") }
        val effectiveVersion = customVersion.trim().ifBlank { selectedVersion }.lowercase()
        var pemInput by remember(effectiveVersion) {
            mutableStateOf(HappCryptResolver.getPrivateKeyPem(effectiveVersion))
        }
        var defaultUa by remember { mutableStateOf(ChainStorageManager.getHappUserAgent()) }
        var autoUpdateHapp by remember { mutableStateOf(ChainStorageManager.isHappAutoUpdateEnabled()) }
        val configuredVersions = remember(showCryptSettingsDialog, pemInput) {
            HappCryptResolver.listConfiguredKeyVersions()
        }

        AlertDialog(
            onDismissRequest = { showCryptSettingsDialog = false },
            title = { Text(stringResource(R.string.happ_crypt_settings_title)) },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 420.dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = stringResource(R.string.happ_default_ua_label),
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold
                    )
                    OutlinedTextField(
                        value = defaultUa,
                        onValueChange = { defaultUa = it },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        listOf(
                            "Happ/4.10.1",
                            "INCY/3.9.9",
                            "v2raytun/android",
                            "v2rayNG/2.4.3",
                            "sing-box/1.11.0"
                        ).forEach { preset ->
                            OutlinedButton(onClick = { defaultUa = preset }) {
                                Text(preset.substringBefore("/"), fontSize = 11.sp)
                            }
                        }
                    }

                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { autoUpdateHapp = !autoUpdateHapp }
                    ) {
                        Checkbox(checked = autoUpdateHapp, onCheckedChange = { autoUpdateHapp = it })
                        Text(
                            text = stringResource(R.string.title_pref_happ_auto_update),
                            style = MaterialTheme.typography.bodySmall
                        )
                    }

                    HorizontalDivider()

                    Text(
                        text = stringResource(R.string.happ_remote_api_title),
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold
                    )
                    OutlinedTextField(
                        value = remoteApi,
                        onValueChange = { remoteApi = it },
                        label = { Text(stringResource(R.string.happ_remote_api_hint)) },
                        placeholder = { Text("http://192.168.1.10:8080/decrypt") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )

                    HorizontalDivider()

                    Text(
                        text = stringResource(R.string.happ_local_rsa_title),
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold
                    )
                    if (configuredVersions.isNotEmpty()) {
                        Text(
                            text = stringResource(R.string.happ_loaded_keys_label, configuredVersions.joinToString(", ")),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        HappCryptResolver.KNOWN_VERSIONS.forEach { ver ->
                            val isSel = effectiveVersion == ver
                            if (isSel) {
                                Button(onClick = {
                                    customVersion = ""
                                    selectedVersion = ver
                                }) { Text(ver, fontSize = 11.sp) }
                            } else {
                                OutlinedButton(onClick = {
                                    customVersion = ""
                                    selectedVersion = ver
                                }) { Text(ver, fontSize = 11.sp) }
                            }
                        }
                    }
                    OutlinedTextField(
                        value = customVersion,
                        onValueChange = { customVersion = it },
                        label = { Text(stringResource(R.string.happ_custom_version_hint)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = pemInput,
                        onValueChange = { pemInput = it },
                        label = { Text(stringResource(R.string.happ_pem_key_hint, effectiveVersion)) },
                        placeholder = { Text("-----BEGIN PRIVATE KEY-----...") },
                        minLines = 3,
                        maxLines = 5,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    ChainStorageManager.setHappUserAgent(defaultUa.trim().ifBlank { ChainStorageManager.DEFAULT_HAPP_UA })
                    ChainStorageManager.setHappAutoUpdateEnabled(autoUpdateHapp)
                    HappCryptResolver.setRemoteDecryptApiUrl(remoteApi)
                    HappCryptResolver.setPrivateKeyPem(effectiveVersion, pemInput)
                    SubscriptionUpdater.syncHappSubscriptions(context, forceReschedule = true)
                    showCryptSettingsDialog = false
                    context.toast(context.getString(R.string.happ_crypt_settings_saved))
                }) { Text(stringResource(R.string.chain_btn_save)) }
            },
            dismissButton = {
                TextButton(onClick = { showCryptSettingsDialog = false }) {
                    Text(stringResource(R.string.chain_btn_cancel))
                }
            }
        )
    }

    if (showEncryptDialog) {
        var inputText by remember { mutableStateOf(currentSub?.url.orEmpty()) }
        var targetFormat by remember { mutableStateOf("crypt5") }
        var outputText by remember { mutableStateOf("") }
        var statusMsg by remember { mutableStateOf<String?>(null) }

        val formats = listOf(
            "crypt5", "crypt5old", "crypt4", "crypt3", "crypt2", "crypt",
            "v2:crypt3", "v2:crypt4", "v2:key3"
        )

        AlertDialog(
            onDismissRequest = { showEncryptDialog = false },
            title = { Text(stringResource(R.string.happ_encrypt_title)) },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 420.dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = inputText,
                        onValueChange = { inputText = it },
                        label = { Text("https://... / happ://... / v2raytun://...") },
                        minLines = 2,
                        maxLines = 4,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        formats.forEach { fmt ->
                            if (fmt == targetFormat) {
                                Button(onClick = { targetFormat = fmt }) { Text(fmt, fontSize = 10.sp) }
                            } else {
                                OutlinedButton(onClick = { targetFormat = fmt }) { Text(fmt, fontSize = 10.sp) }
                            }
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = {
                                val res = when (targetFormat) {
                                    "crypt5" -> HappCryptResolver.encryptHapp(HappCryptResolver.HappMode.CRYPT5, inputText, crypt5Salted = true)
                                    "crypt5old" -> HappCryptResolver.encryptHapp(HappCryptResolver.HappMode.CRYPT5, inputText, crypt5Salted = false)
                                    "crypt4" -> HappCryptResolver.encryptHapp(HappCryptResolver.HappMode.CRYPT4, inputText)
                                    "crypt3" -> HappCryptResolver.encryptHapp(HappCryptResolver.HappMode.CRYPT3, inputText)
                                    "crypt2" -> HappCryptResolver.encryptHapp(HappCryptResolver.HappMode.CRYPT2, inputText)
                                    "crypt" -> HappCryptResolver.encryptHapp(HappCryptResolver.HappMode.CRYPT, inputText)
                                    else -> HappCryptResolver.encryptV2(targetFormat.removePrefix("v2:"), inputText)
                                }
                                res.onSuccess {
                                    outputText = it
                                    statusMsg = "OK ($targetFormat, ${it.length} chars)"
                                }.onFailure {
                                    statusMsg = it.message ?: "Encrypt error"
                                }
                            },
                            modifier = Modifier.weight(1f)
                        ) { Text(stringResource(R.string.happ_encrypt_btn), fontSize = 12.sp) }

                        OutlinedButton(
                            onClick = {
                                val info = HappCryptResolver.inspect(inputText)
                                val dec = HappCryptResolver.decryptBuiltIn(inputText)
                                if (dec.success && !dec.decryptedText.isNullOrBlank()) {
                                    outputText = dec.decryptedText
                                    statusMsg = "${info.kind} (${dec.method})"
                                } else {
                                    val unwrapped = HappCryptResolver.unwrapLink(inputText)
                                    outputText = unwrapped
                                    statusMsg = if (unwrapped != inputText.trim()) {
                                        "Unwrapped (${info.kind})"
                                    } else {
                                        dec.errorMessage ?: info.kind
                                    }
                                }
                            },
                            modifier = Modifier.weight(1f)
                        ) { Text(stringResource(R.string.happ_decrypt_btn), fontSize = 12.sp) }
                    }
                    if (!statusMsg.isNullOrBlank()) {
                        Text(
                            text = statusMsg!!,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                    if (outputText.isNotBlank()) {
                        SelectionContainer {
                            Text(
                                text = outputText,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.sp,
                                lineHeight = 13.sp,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(max = 160.dp)
                                    .verticalScroll(rememberScrollState())
                            )
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = outputText.isNotBlank(),
                    onClick = {
                        copyToClipboard("HAPP Link", outputText)
                        context.toast("✓")
                    }
                ) { Text(stringResource(R.string.chain_btn_copy)) }
            },
            dismissButton = {
                TextButton(onClick = { showEncryptDialog = false }) {
                    Text(stringResource(R.string.chain_btn_close))
                }
            }
        )
    }
}
