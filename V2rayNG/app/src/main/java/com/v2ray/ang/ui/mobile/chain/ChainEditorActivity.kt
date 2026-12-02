package com.v2ray.ang.ui.mobile.chain

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Bundle
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.foundation.background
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
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.v2ray.ang.R
import com.v2ray.ang.dto.ChainCompatibilityWarning
import com.v2ray.ang.dto.ChainItem
import com.v2ray.ang.dto.ChainNode
import com.v2ray.ang.dto.HopPingResult
import com.v2ray.ang.extension.moveItem
import com.v2ray.ang.extension.toast
import com.v2ray.ang.handler.ChainConfigGenerator
import com.v2ray.ang.handler.ChainDiagnostics
import com.v2ray.ang.handler.ChainShareManager
import com.v2ray.ang.handler.ChainStorageManager
import com.v2ray.ang.handler.HappSubscriptionManager
import com.v2ray.ang.handler.SingboxConfigExporter
import com.v2ray.ang.handler.V2rayNgBridge
import com.v2ray.ang.ui.mobile.base.BaseComponentActivity
import com.v2ray.ang.ui.mobile.compose.AppTopBar
import com.v2ray.ang.ui.mobile.compose.reorderableDragHandle
import com.v2ray.ang.ui.mobile.compose.verticalScrollbar
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import sh.calvin.reorderable.ReorderableItem
import sh.calvin.reorderable.rememberReorderableLazyListState
import java.util.UUID

class ChainEditorActivity : BaseComponentActivity() {

    companion object {
        const val EXTRA_CHAIN_GUID = "extra_chain_guid"
    }

    private val chainGuid by lazy { intent.getStringExtra(EXTRA_CHAIN_GUID) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
    }

    @Composable
    override fun ScreenContent() {
        val initialChain = remember(chainGuid) {
            chainGuid?.let { ChainStorageManager.getChain(it) } ?: ChainItem()
        }
        ChainEditorScreen(
            initialChain = initialChain,
            onBackClick = { finish() }
        )
    }
}

private data class PickerNodeSelection(
    val guid: String,
    val label: String,
    val fallbackUri: String? = null
)

@Composable
private fun ChainEditorScreen(
    initialChain: ChainItem,
    onBackClick: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var chainName by remember { mutableStateOf(initialChain.name) }
    val nodes = remember { mutableStateListOf<ChainNode>().apply { addAll(initialChain.nodes) } }
    var proMode by remember { mutableStateOf(ChainStorageManager.isProModeEnabled()) }
    val showLiveJson = proMode && ChainStorageManager.isLiveJsonPreviewEnabled()

    var liveJsonPreview by remember { mutableStateOf("") }
    var showProfilePicker by remember { mutableStateOf(false) }
    var showUriImportDialog by remember { mutableStateOf(false) }

    var compatibilityWarnings by remember { mutableStateOf<List<ChainCompatibilityWarning>>(emptyList()) }
    var showHopPingDialog by remember { mutableStateOf(false) }
    var isHopPinging by remember { mutableStateOf(false) }
    val hopPingResults = remember { mutableStateListOf<HopPingResult>() }
    var failoverEditNodeIndex by remember { mutableStateOf<Int?>(null) }

    val summaryCache = remember { mutableMapOf<String, V2rayNgBridge.ProfileSummary?>() }
    fun lookupSummary(guid: String): V2rayNgBridge.ProfileSummary? =
        summaryCache.getOrPut(guid) { V2rayNgBridge.getProfileSummary(guid) }

    fun currentChainSnapshot(): ChainItem = initialChain.copy(
        name = chainName.trim().ifBlank { "Chain" },
        nodes = nodes.toMutableList()
    )

    fun persist() {
        ChainStorageManager.upsertChain(currentChainSnapshot())
    }

    fun copyToClipboard(label: String, text: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
    }

    LaunchedEffect(nodes.toList()) {
        delay(200)
        val snap = currentChainSnapshot()
        compatibilityWarnings = withContext(Dispatchers.Default) {
            ChainConfigGenerator.analyzeCompatibility(context, snap)
        }
    }

    LaunchedEffect(nodes.toList(), proMode, showLiveJson) {
        if (!showLiveJson) return@LaunchedEffect
        delay(120)
        val snap = currentChainSnapshot()
        val text = withContext(Dispatchers.Default) {
            ChainConfigGenerator.generateLightweightTopologyPreview(snap) { lookupSummary(it) }
        }
        liveJsonPreview = if (text.length > 16_000) {
            text.take(16_000) + context.getString(R.string.chain_preview_truncated)
        } else {
            text
        }
    }

    val lazyListState = rememberLazyListState()
    val reorderableState = rememberReorderableLazyListState(lazyListState) { from, to ->
        val fromIdx = nodes.indexOfFirst { it.nodeId == from.key }
        val toIdx = nodes.indexOfFirst { it.nodeId == to.key }
        if (fromIdx != -1 && toIdx != -1 && nodes.moveItem(fromIdx, toIdx)) {
            persist()
        }
    }

    val activeCount = nodes.count { it.enabled }

    Scaffold(
        contentWindowInsets = WindowInsets(0),
        topBar = {
            AppTopBar(
                title = stringResource(if (proMode) R.string.chain_editor_title_pro else R.string.chain_editor_title),
                onBackClick = {
                    persist()
                    onBackClick()
                },
                actions = {
                    IconButton(
                        onClick = {
                            if (nodes.none { it.enabled }) {
                                context.toast(context.getString(R.string.chain_no_active_nodes))
                                return@IconButton
                            }
                            hopPingResults.clear()
                            showHopPingDialog = true
                            isHopPinging = true
                            scope.launch {
                                ChainDiagnostics.runHopByHopPing(context, currentChainSnapshot()) { step ->
                                    hopPingResults.add(step)
                                }
                                isHopPinging = false
                            }
                        }
                    ) {
                        Icon(
                            painter = painterResource(R.drawable.ic_stopwatch_24dp),
                            contentDescription = stringResource(R.string.chain_hop_ping_title)
                        )
                    }
                    FilterChip(
                        selected = proMode,
                        onClick = {
                            proMode = !proMode
                            ChainStorageManager.setProModeEnabled(proMode)
                        },
                        label = { Text("PRO", fontSize = 11.sp) },
                        modifier = Modifier.padding(end = 4.dp)
                    )
                    IconButton(onClick = {
                        persist()
                        context.toast(context.getString(R.string.chain_saved_toast))
                        onBackClick()
                    }) {
                        Icon(
                            painter = painterResource(R.drawable.ic_fab_check),
                            contentDescription = stringResource(R.string.chain_btn_save)
                        )
                    }
                }
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .imePadding()
                .navigationBarsPadding()
        ) {
            OutlinedTextField(
                value = chainName,
                onValueChange = {
                    chainName = it
                    persist()
                },
                label = { Text(stringResource(R.string.chain_name_label)) },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 6.dp)
            )

            Text(
                text = stringResource(R.string.chain_status_route, activeCount, nodes.size, activeCount),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 2.dp)
            )

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Button(
                    onClick = { showProfilePicker = true },
                    modifier = Modifier.weight(1f)
                ) {
                    Text(stringResource(R.string.chain_add_from_profiles), maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
                OutlinedButton(
                    onClick = { showUriImportDialog = true },
                    modifier = Modifier.weight(1f)
                ) {
                    Text(stringResource(R.string.chain_add_link_json), maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }

            if (proMode) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState())
                        .padding(horizontal = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    TextButton(onClick = {
                        val reversed = nodes.reversed()
                        nodes.clear()
                        nodes.addAll(reversed)
                        persist()
                    }) { Text(stringResource(R.string.chain_pro_reverse), fontSize = 12.sp) }

                    TextButton(onClick = {
                        for (i in nodes.indices) nodes[i] = nodes[i].copy(enabled = true)
                        persist()
                    }) { Text(stringResource(R.string.chain_pro_enable_all), fontSize = 12.sp) }

                    TextButton(onClick = {
                        for (i in nodes.indices) nodes[i] = nodes[i].copy(enabled = false)
                        persist()
                    }) { Text(stringResource(R.string.chain_pro_disable_all), fontSize = 12.sp) }

                    TextButton(onClick = {
                        nodes.removeAll { !it.enabled }
                        persist()
                    }) { Text(stringResource(R.string.chain_pro_remove_disabled), fontSize = 12.sp) }

                    TextButton(onClick = {
                        val dup = nodes.map { it.copy(nodeId = UUID.randomUUID().toString()) }
                        nodes.addAll(dup)
                        persist()
                    }) { Text(stringResource(R.string.chain_pro_duplicate), fontSize = 12.sp) }
                }
            }

            if (compatibilityWarnings.isNotEmpty()) {
                Surface(
                    color = MaterialTheme.colorScheme.tertiaryContainer.copy(alpha = 0.7f),
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 4.dp)
                ) {
                    Column(
                        modifier = Modifier.padding(8.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        for (w in compatibilityWarnings.take(3)) {
                            Text(
                                text = (if (w.severity == ChainCompatibilityWarning.Severity.WARNING) "⚠ " else "ℹ ") + w.message,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onTertiaryContainer,
                                fontSize = 11.sp
                            )
                        }
                    }
                }
            }

            val roleOnly = stringResource(R.string.chain_role_only)
            val roleEntry = stringResource(R.string.chain_role_entry)
            val roleExit = stringResource(R.string.chain_role_exit)
            val roleTransit = stringResource(R.string.chain_role_transit)

            LazyColumn(
                state = lazyListState,
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .verticalScrollbar(lazyListState),
                verticalArrangement = Arrangement.spacedBy(if (proMode) 2.dp else 6.dp)
            ) {
                itemsIndexed(nodes, key = { _, n -> n.nodeId }) { index, node ->
                    val summary = lookupSummary(node.profileGuid)
                    val fbCount = node.failoverProfileGuids?.size ?: 0
                    val roleLabel = when {
                        nodes.size == 1 -> roleOnly
                        index == 0 -> roleEntry
                        index == nodes.lastIndex -> roleExit
                        else -> roleTransit
                    }

                    ReorderableItem(reorderableState, key = node.nodeId) { isDragging ->
                        val elevation by animateDpAsState(if (isDragging) 6.dp else 0.dp)
                        if (proMode) {
                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 8.dp)
                                    .alpha(if (node.enabled) 1f else 0.45f),
                                shape = RoundedCornerShape(6.dp),
                                color = MaterialTheme.colorScheme.surfaceContainerLow,
                                shadowElevation = elevation
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 6.dp, vertical = 3.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Box(
                                        modifier = Modifier
                                            .then(with(this@ReorderableItem) { reorderableDragHandle() })
                                            .padding(4.dp)
                                    ) {
                                        Icon(
                                            painter = painterResource(R.drawable.ic_menu_24dp),
                                            contentDescription = null,
                                            modifier = Modifier.size(18.dp),
                                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                    Text(
                                        text = "#%03d".format(index + 1),
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.sp,
                                        fontWeight = FontWeight.Bold,
                                        modifier = Modifier.width(40.dp)
                                    )
                                    Surface(
                                        shape = RoundedCornerShape(4.dp),
                                        color = MaterialTheme.colorScheme.primaryContainer
                                    ) {
                                        Text(
                                            text = roleLabel,
                                            fontSize = 9.sp,
                                            fontWeight = FontWeight.Bold,
                                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                                            modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp)
                                        )
                                    }
                                    Spacer(Modifier.width(6.dp))
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = node.customLabel ?: summary?.remarks ?: node.profileGuid.take(8),
                                            fontSize = 12.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        Text(
                                            text = if (summary != null) {
                                                "${summary.configType} • ${summary.server}:${summary.serverPort}"
                                            } else {
                                                "GUID: ${node.profileGuid.take(12)}"
                                            },
                                            fontFamily = FontFamily.Monospace,
                                            fontSize = 10.sp,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                    TextButton(
                                        onClick = { failoverEditNodeIndex = index },
                                        contentPadding = PaddingValues(horizontal = 4.dp, vertical = 0.dp)
                                    ) {
                                        Text(
                                            text = if (fbCount > 0) "FB+$fbCount" else "+FB",
                                            fontSize = 10.sp,
                                            fontWeight = FontWeight.Bold
                                        )
                                    }
                                    Switch(
                                        checked = node.enabled,
                                        onCheckedChange = { checked ->
                                            nodes[index] = node.copy(enabled = checked)
                                            persist()
                                        },
                                        modifier = Modifier.scale(0.75f)
                                    )
                                    IconButton(
                                        onClick = {
                                            nodes.removeAt(index)
                                            persist()
                                        },
                                        modifier = Modifier.size(30.dp)
                                    ) {
                                        Icon(
                                            painter = painterResource(R.drawable.ic_delete_24dp),
                                            contentDescription = stringResource(R.string.chain_btn_delete),
                                            modifier = Modifier.size(16.dp)
                                        )
                                    }
                                }
                            }
                        } else {
                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 12.dp)
                                    .alpha(if (node.enabled) 1f else 0.45f),
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.surfaceContainerLow,
                                shadowElevation = elevation
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 8.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Box(
                                        modifier = Modifier
                                            .then(with(this@ReorderableItem) { reorderableDragHandle() })
                                            .padding(6.dp)
                                    ) {
                                        Icon(
                                            painter = painterResource(R.drawable.ic_menu_24dp),
                                            contentDescription = null,
                                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                    Column(
                                        modifier = Modifier
                                            .weight(1f)
                                            .padding(horizontal = 6.dp)
                                    ) {
                                        Row(verticalAlignment = Alignment.CenterVertically) {
                                            Text(
                                                text = "${index + 1}.",
                                                style = MaterialTheme.typography.labelLarge,
                                                fontWeight = FontWeight.Bold
                                            )
                                            Spacer(Modifier.width(6.dp))
                                            Surface(
                                                shape = RoundedCornerShape(5.dp),
                                                color = MaterialTheme.colorScheme.primaryContainer
                                            ) {
                                                Text(
                                                    text = roleLabel,
                                                    style = MaterialTheme.typography.labelSmall,
                                                    fontWeight = FontWeight.Bold,
                                                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                                )
                                            }
                                        }
                                        Spacer(Modifier.height(2.dp))
                                        Text(
                                            text = node.customLabel ?: summary?.remarks ?: node.profileGuid.take(8),
                                            style = MaterialTheme.typography.bodyMedium,
                                            fontWeight = FontWeight.SemiBold,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        Text(
                                            text = if (summary != null) {
                                                "${summary.configType} • ${summary.server}:${summary.serverPort}"
                                            } else {
                                                "GUID: ${node.profileGuid.take(12)}"
                                            },
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                    TextButton(
                                        onClick = { failoverEditNodeIndex = index },
                                        contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp)
                                    ) {
                                        Text(
                                            text = if (fbCount > 0) "FB+$fbCount" else "+FB",
                                            fontSize = 11.sp,
                                            fontWeight = FontWeight.Bold
                                        )
                                    }
                                    Switch(
                                        checked = node.enabled,
                                        onCheckedChange = { checked ->
                                            nodes[index] = node.copy(enabled = checked)
                                            persist()
                                        }
                                    )
                                    IconButton(
                                        onClick = {
                                            nodes.removeAt(index)
                                            persist()
                                        },
                                        modifier = Modifier.size(36.dp)
                                    ) {
                                        Icon(
                                            painter = painterResource(R.drawable.ic_delete_24dp),
                                            contentDescription = stringResource(R.string.chain_btn_delete),
                                            modifier = Modifier.size(20.dp)
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if (showLiveJson) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(145.dp)
                        .background(Color(0xFF0F172A))
                        .padding(8.dp)
                ) {
                    Text(
                        text = "LIVE XRAY-CORE JSON (sockopt.dialerProxy)",
                        color = Color(0xFF60A5FA),
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Spacer(Modifier.height(4.dp))
                    SelectionContainer {
                        Text(
                            text = liveJsonPreview,
                            color = Color(0xFFE2E8F0),
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp,
                            lineHeight = 13.sp,
                            modifier = Modifier
                                .fillMaxSize()
                                .verticalScroll(rememberScrollState())
                        )
                    }
                }
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Button(
                    onClick = {
                        scope.launch {
                            val res = withContext(Dispatchers.Default) {
                                ChainConfigGenerator.generateXrayConfig(context, currentChainSnapshot(), pretty = true)
                            }
                            if (!res.success) {
                                context.toast(res.errorMessage ?: context.getString(R.string.chain_export_error))
                                return@launch
                            }
                            copyToClipboard("V2RayNG Chain JSON", res.json)
                            context.toast(context.getString(R.string.chain_xray_json_copied, res.activeHopCount))
                        }
                    },
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 8.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Xray JSON", fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }

                OutlinedButton(
                    onClick = {
                        scope.launch {
                            val sbJson = withContext(Dispatchers.Default) {
                                SingboxConfigExporter.exportChainToSingboxJson(context, currentChainSnapshot())
                            }
                            if (sbJson.isNullOrBlank()) {
                                context.toast(context.getString(R.string.chain_singbox_unsupported))
                                return@launch
                            }
                            copyToClipboard("Sing-box Chain JSON", sbJson)
                            context.toast(context.getString(R.string.chain_singbox_copied))
                        }
                    },
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 8.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Sing-box", fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }

                OutlinedButton(
                    onClick = {
                        scope.launch {
                            val link = withContext(Dispatchers.Default) {
                                ChainShareManager.exportToChainUri(context, currentChainSnapshot())
                            }
                            copyToClipboard("v2chain URI", link)
                            context.toast(context.getString(R.string.chain_uri_copied, link.length))
                        }
                    },
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 8.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Text("v2chain://", fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }
        }
    }

    if (showProfilePicker) {
        val allProfiles = remember { V2rayNgBridge.listProfiles(excludeChainShadows = true) }
        val allHappSubs = remember { ChainStorageManager.loadHappSubscriptions().filter { it.nodes.isNotEmpty() } }
        var query by remember { mutableStateOf("") }
        val selectedItems = remember { mutableStateListOf<PickerNodeSelection>() }
        val collapsedSubIds = remember { mutableStateMapOf<String, Boolean>() }

        val filteredProfiles = remember(query, allProfiles) {
            if (query.isBlank()) allProfiles
            else allProfiles.filter {
                it.remarks.contains(query, ignoreCase = true) ||
                    it.server.contains(query, ignoreCase = true) ||
                    it.configType.contains(query, ignoreCase = true)
            }
        }

        val filteredHappGroups = remember(query, allHappSubs) {
            allHappSubs.mapNotNull { sub ->
                val subMatches = query.isNotBlank() && sub.title.contains(query, ignoreCase = true)
                val matchingNodes = if (query.isBlank() || subMatches) {
                    sub.nodes
                } else {
                    sub.nodes.filter { n ->
                        n.remark.contains(query, ignoreCase = true) ||
                            n.host.contains(query, ignoreCase = true) ||
                            n.protocol.contains(query, ignoreCase = true)
                    }
                }
                if (matchingNodes.isNotEmpty()) sub to matchingNodes else null
            }
        }

        fun toggleSelection(item: PickerNodeSelection) {
            val idx = selectedItems.indexOfFirst { it.guid == item.guid }
            if (idx >= 0) selectedItems.removeAt(idx) else selectedItems.add(item)
        }

        AlertDialog(
            onDismissRequest = { showProfilePicker = false },
            title = { Text(stringResource(R.string.chain_picker_title, selectedItems.size)) },
            text = {
                Column(modifier = Modifier.fillMaxWidth()) {
                    OutlinedTextField(
                        value = query,
                        onValueChange = { query = it },
                        label = { Text(stringResource(R.string.chain_picker_search)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(8.dp))

                    if (filteredProfiles.isEmpty() && filteredHappGroups.isEmpty()) {
                        Text(
                            stringResource(R.string.chain_picker_empty),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        LazyColumn(modifier = Modifier.heightIn(max = 380.dp)) {
                            if (filteredProfiles.isNotEmpty()) {
                                item(key = "header_regular_profiles") {
                                    Text(
                                        text = stringResource(R.string.chain_picker_section_regular, filteredProfiles.size),
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = FontWeight.Bold,
                                        color = MaterialTheme.colorScheme.primary,
                                        modifier = Modifier.padding(top = 4.dp, bottom = 4.dp)
                                    )
                                }
                                items(filteredProfiles, key = { "reg_${it.guid}" }) { profile ->
                                    val checked = selectedItems.any { it.guid == profile.guid }
                                    val itemObj = PickerNodeSelection(
                                        guid = profile.guid,
                                        label = profile.remarks
                                    )
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clickable { toggleSelection(itemObj) }
                                            .padding(vertical = 4.dp),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Checkbox(
                                            checked = checked,
                                            onCheckedChange = { toggleSelection(itemObj) }
                                        )
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                text = profile.remarks,
                                                style = MaterialTheme.typography.bodyMedium,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                            Text(
                                                text = "${profile.configType} • ${profile.server}:${profile.serverPort}",
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                        }
                                    }
                                }
                            }

                            if (filteredHappGroups.isNotEmpty()) {
                                item(key = "header_happ_section") {
                                    Column(modifier = Modifier.fillMaxWidth()) {
                                        if (filteredProfiles.isNotEmpty()) {
                                            Spacer(Modifier.height(8.dp))
                                            HorizontalDivider()
                                            Spacer(Modifier.height(8.dp))
                                        }
                                        Text(
                                            text = stringResource(R.string.chain_picker_section_happ),
                                            style = MaterialTheme.typography.labelMedium,
                                            fontWeight = FontWeight.Bold,
                                            color = MaterialTheme.colorScheme.tertiary,
                                            modifier = Modifier.padding(bottom = 4.dp)
                                        )
                                    }
                                }

                                for ((sub, subNodes) in filteredHappGroups) {
                                    val isCollapsed = collapsedSubIds[sub.id] == true && query.isBlank()

                                    item(key = "happ_sub_hdr_${sub.id}") {
                                        Surface(
                                            color = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.65f),
                                            shape = RoundedCornerShape(8.dp),
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(vertical = 4.dp)
                                                .clickable {
                                                    collapsedSubIds[sub.id] = !(collapsedSubIds[sub.id] ?: false)
                                                }
                                        ) {
                                            Row(
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .padding(horizontal = 10.dp, vertical = 6.dp),
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Text(
                                                    text = sub.title,
                                                    style = MaterialTheme.typography.labelLarge,
                                                    fontWeight = FontWeight.SemiBold,
                                                    color = MaterialTheme.colorScheme.onSecondaryContainer,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                    modifier = Modifier.weight(1f)
                                                )
                                                Text(
                                                    text = "${subNodes.size}",
                                                    style = MaterialTheme.typography.labelSmall,
                                                    color = MaterialTheme.colorScheme.onSecondaryContainer.copy(alpha = 0.8f),
                                                    modifier = Modifier.padding(horizontal = 6.dp)
                                                )
                                                Icon(
                                                    painter = painterResource(R.drawable.ic_expand_more_24dp),
                                                    contentDescription = null,
                                                    tint = MaterialTheme.colorScheme.onSecondaryContainer,
                                                    modifier = Modifier
                                                        .size(18.dp)
                                                        .rotate(if (isCollapsed) 0f else 180f)
                                                )
                                            }
                                        }
                                    }

                                    if (!isCollapsed) {
                                        items(subNodes, key = { "happ_${sub.id}_${it.id}" }) { hNode ->
                                            val happGuid = V2rayNgBridge.makeHappNodeGuid(sub.id, hNode.id)
                                            val checked = selectedItems.any { it.guid == happGuid }
                                            val itemObj = PickerNodeSelection(
                                                guid = happGuid,
                                                label = hNode.remark,
                                                fallbackUri = HappSubscriptionManager.resolveCleanUri(hNode) ?: hNode.rawUri
                                            )
                                            Row(
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .clickable { toggleSelection(itemObj) }
                                                    .padding(start = 6.dp, top = 3.dp, bottom = 3.dp),
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Checkbox(
                                                    checked = checked,
                                                    onCheckedChange = { toggleSelection(itemObj) }
                                                )
                                                Column(modifier = Modifier.weight(1f)) {
                                                    Text(
                                                        text = hNode.remark,
                                                        style = MaterialTheme.typography.bodyMedium,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis
                                                    )
                                                    Text(
                                                        text = "${hNode.protocol} • ${hNode.host}:${hNode.port}",
                                                        style = MaterialTheme.typography.bodySmall,
                                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val count = selectedItems.size
                    for (sel in selectedItems) {
                        nodes.add(
                            ChainNode(
                                profileGuid = sel.guid,
                                enabled = true,
                                customLabel = sel.label,
                                fallbackUri = sel.fallbackUri
                            )
                        )
                    }
                    showProfilePicker = false
                    if (count > 0) {
                        persist()
                        context.toast(context.getString(R.string.chain_nodes_added_toast, count))
                    }
                }) { Text(stringResource(R.string.chain_btn_add)) }
            },
            dismissButton = {
                TextButton(onClick = { showProfilePicker = false }) {
                    Text(stringResource(R.string.chain_btn_cancel))
                }
            }
        )
    }

    if (showUriImportDialog) {
        var rawInput by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showUriImportDialog = false },
            title = { Text(stringResource(R.string.chain_add_raw_title)) },
            text = {
                OutlinedTextField(
                    value = rawInput,
                    onValueChange = { rawInput = it },
                    label = { Text(stringResource(R.string.chain_add_raw_hint)) },
                    minLines = 4,
                    maxLines = 8,
                    modifier = Modifier.fillMaxWidth()
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    val (created, err) = ChainShareManager.importRawInputAsNodes(rawInput)
                    showUriImportDialog = false
                    if (err != null) {
                        context.toast(err)
                    } else {
                        nodes.addAll(created)
                        persist()
                        context.toast(context.getString(R.string.chain_nodes_added_toast, created.size))
                    }
                }) { Text(stringResource(R.string.chain_btn_import)) }
            },
            dismissButton = {
                TextButton(onClick = { showUriImportDialog = false }) {
                    Text(stringResource(R.string.chain_btn_cancel))
                }
            }
        )
    }

    if (showHopPingDialog) {
        AlertDialog(
            onDismissRequest = { if (!isHopPinging) showHopPingDialog = false },
            title = { Text(stringResource(R.string.chain_hop_ping_title)) },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 320.dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    for (r in hopPingResults) {
                        val statusText = if (r.delayMillis >= 0) "${r.delayMillis} ms" else (r.error ?: "FAIL")
                        val statusColor = if (r.delayMillis >= 0) {
                            MaterialTheme.colorScheme.primary
                        } else {
                            MaterialTheme.colorScheme.error
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "#${r.hopIndex + 1} ${r.label}",
                                style = MaterialTheme.typography.bodySmall,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = statusText,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                color = statusColor
                            )
                        }
                    }
                    if (isHopPinging) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.padding(top = 4.dp)
                        ) {
                            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                            Text(
                                stringResource(R.string.chain_hop_ping_running),
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = !isHopPinging,
                    onClick = { showHopPingDialog = false }
                ) { Text(stringResource(R.string.chain_btn_close)) }
            }
        )
    }

    failoverEditNodeIndex?.let { editIdx ->
        val targetNode = nodes.getOrNull(editIdx)
        if (targetNode == null) {
            failoverEditNodeIndex = null
        } else {
            val allProfiles = remember { V2rayNgBridge.listProfiles(excludeChainShadows = true) }
            val chosen = remember(editIdx) {
                mutableStateListOf<String>().apply { addAll(targetNode.failoverProfileGuids.orEmpty()) }
            }
            AlertDialog(
                onDismissRequest = { failoverEditNodeIndex = null },
                title = { Text(stringResource(R.string.chain_failover_title, editIdx + 1)) },
                text = {
                    Column(modifier = Modifier.fillMaxWidth()) {
                        Text(
                            text = stringResource(R.string.chain_failover_desc),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(Modifier.height(8.dp))
                        LazyColumn(modifier = Modifier.heightIn(max = 300.dp)) {
                            items(allProfiles.filter { it.guid != targetNode.profileGuid }, key = { it.guid }) { prof ->
                                val isChecked = prof.guid in chosen
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable {
                                            if (isChecked) chosen.remove(prof.guid) else chosen.add(prof.guid)
                                        }
                                        .padding(vertical = 4.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Checkbox(
                                        checked = isChecked,
                                        onCheckedChange = {
                                            if (it) {
                                                if (prof.guid !in chosen) chosen.add(prof.guid)
                                            } else {
                                                chosen.remove(prof.guid)
                                            }
                                        }
                                    )
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(prof.remarks, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                        Text(
                                            "${prof.configType} • ${prof.server}:${prof.serverPort}",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                }
                            }
                        }
                    }
                },
                confirmButton = {
                    TextButton(onClick = {
                        nodes[editIdx] = targetNode.copy(
                            failoverProfileGuids = chosen.toMutableList().takeIf { it.isNotEmpty() }
                        )
                        persist()
                        failoverEditNodeIndex = null
                    }) { Text(stringResource(R.string.chain_btn_save)) }
                },
                dismissButton = {
                    TextButton(onClick = { failoverEditNodeIndex = null }) {
                        Text(stringResource(R.string.chain_btn_cancel))
                    }
                }
            )
        }
    }
}
