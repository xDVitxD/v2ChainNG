package com.v2ray.ang.ui.mobile.chain

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.v2ray.ang.R
import com.v2ray.ang.dto.ChainItem
import com.v2ray.ang.extension.toast
import com.v2ray.ang.handler.ChainConfigGenerator
import com.v2ray.ang.handler.ChainShareManager
import com.v2ray.ang.handler.ChainStorageManager
import com.v2ray.ang.handler.V2rayNgBridge
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun ChainsTabContent(
    bottomBarHeight: Dp,
    onProfilesChanged: () -> Unit,
    onRunChainProfile: (String) -> Unit
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()

    var chains by remember { mutableStateOf(ChainStorageManager.loadChains().toList()) }
    var isProMode by remember { mutableStateOf(ChainStorageManager.isProModeEnabled()) }
    var isBannerHidden by remember { mutableStateOf(ChainStorageManager.isEditorModeBannerHidden()) }
    var showCreateDialog by remember { mutableStateOf(false) }
    var showImportDialog by remember { mutableStateOf(false) }
    var deleteTarget by remember { mutableStateOf<ChainItem?>(null) }

    fun reload() {
        chains = ChainStorageManager.loadChains().toList()
        isProMode = ChainStorageManager.isProModeEnabled()
        isBannerHidden = ChainStorageManager.isEditorModeBannerHidden()
    }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                reload()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    fun copyText(label: String, content: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, content))
    }

    Box(modifier = Modifier.fillMaxSize()) {
        Column(modifier = Modifier.fillMaxSize()) {
            // Dismissible mode status banner
            if (!isBannerHidden) {
                Surface(
                    color = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.55f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 14.dp, end = 4.dp, top = 4.dp, bottom = 4.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = if (isProMode) {
                                stringResource(R.string.chain_banner_pro)
                            } else {
                                stringResource(R.string.chain_banner_classic)
                            },
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSecondaryContainer,
                            modifier = Modifier
                                .weight(1f)
                                .padding(vertical = 4.dp)
                        )
                        IconButton(
                            onClick = {
                                isBannerHidden = true
                                ChainStorageManager.setEditorModeBannerHidden(true)
                            },
                            modifier = Modifier.size(32.dp)
                        ) {
                            Text(
                                text = "✕",
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onSecondaryContainer
                            )
                        }
                    }
                }
            }

            // Quick action row
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = { showImportDialog = true },
                    modifier = Modifier.weight(1f)
                ) {
                    Text(
                        stringResource(R.string.chain_import_uri_btn),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                OutlinedButton(
                    onClick = {
                        context.startActivity(Intent(context, HappInspectorActivity::class.java))
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Text(
                        stringResource(R.string.title_pref_happ_category),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            if (chains.isEmpty()) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(bottom = bottomBarHeight),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = stringResource(R.string.chain_empty_hint),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(24.dp)
                    )
                }
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(
                        start = 12.dp,
                        end = 12.dp,
                        top = 4.dp,
                        bottom = bottomBarHeight + 76.dp
                    ),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    items(chains, key = { it.guid }) { chain ->
                        ChainCardItem(
                            chain = chain,
                            onEdit = {
                                context.startActivity(
                                    Intent(context, ChainEditorActivity::class.java)
                                        .putExtra(ChainEditorActivity.EXTRA_CHAIN_GUID, chain.guid)
                                )
                            },
                            onRun = {
                                scope.launch {
                                    val res = withContext(Dispatchers.Default) {
                                        ChainConfigGenerator.generateXrayConfig(context, chain, pretty = false)
                                    }
                                    if (!res.success) {
                                        context.toast(res.errorMessage ?: context.getString(R.string.toast_failure))
                                        return@launch
                                    }
                                    val savedGuid = V2rayNgBridge.importCustomXrayJson(
                                        remarks = "[CHAIN] ${chain.name} (${res.activeHopCount} hops)",
                                        xrayJson = res.json,
                                        existingGuid = chain.linkedProfileGuid
                                    )
                                    if (savedGuid == null) {
                                        context.toast(context.getString(R.string.toast_failure))
                                        return@launch
                                    }
                                    chain.linkedProfileGuid = savedGuid
                                    ChainStorageManager.upsertChain(chain)
                                    reload()
                                    onRunChainProfile(savedGuid)
                                    context.toast("${chain.name} (${res.activeHopCount} hops)")
                                }
                            },
                            onExportJson = {
                                scope.launch {
                                    val res = withContext(Dispatchers.Default) {
                                        ChainConfigGenerator.generateXrayConfig(context, chain, pretty = true)
                                    }
                                    if (!res.success) {
                                        context.toast(res.errorMessage ?: context.getString(R.string.toast_failure))
                                        return@launch
                                    }
                                    copyText("V2RayNG Xray JSON", res.json)
                                    context.toast("Xray JSON (${res.activeHopCount} hops) ✓")
                                }
                            },
                            onShareLink = {
                                scope.launch {
                                    val link = withContext(Dispatchers.Default) {
                                        ChainShareManager.exportToChainUri(context, chain)
                                    }
                                    copyText("v2chain URI", link)
                                    context.toast("v2chain:// (${link.length}) ✓")
                                }
                            },
                            onDelete = { deleteTarget = chain }
                        )
                    }
                }
            }
        }

        FloatingActionButton(
            onClick = { showCreateDialog = true },
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(end = 16.dp, bottom = bottomBarHeight + 12.dp)
        ) {
            Icon(
                painter = painterResource(R.drawable.ic_add_24dp),
                contentDescription = stringResource(R.string.chain_create_title)
            )
        }
    }

    if (showCreateDialog) {
        var newName by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showCreateDialog = false },
            title = { Text(stringResource(R.string.chain_create_title)) },
            text = {
                OutlinedTextField(
                    value = newName,
                    onValueChange = { newName = it },
                    label = { Text(stringResource(R.string.chain_name_label)) },
                    placeholder = { Text("Entry → Exit") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    val finalName = newName.trim().ifBlank { "Chain #${chains.size + 1}" }
                    val created = ChainItem(name = finalName)
                    ChainStorageManager.upsertChain(created)
                    showCreateDialog = false
                    reload()
                    context.startActivity(
                        Intent(context, ChainEditorActivity::class.java)
                            .putExtra(ChainEditorActivity.EXTRA_CHAIN_GUID, created.guid)
                    )
                }) { Text(stringResource(R.string.chain_btn_create)) }
            },
            dismissButton = {
                TextButton(onClick = { showCreateDialog = false }) {
                    Text(stringResource(R.string.chain_btn_cancel))
                }
            }
        )
    }

    if (showImportDialog) {
        var rawLink by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showImportDialog = false },
            title = { Text(stringResource(R.string.chain_import_uri_btn)) },
            text = {
                OutlinedTextField(
                    value = rawLink,
                    onValueChange = { rawLink = it },
                    label = { Text("v2chain://...") },
                    minLines = 3,
                    maxLines = 6,
                    modifier = Modifier.fillMaxWidth()
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    val linkToImport = rawLink
                    showImportDialog = false
                    scope.launch {
                        val res = withContext(Dispatchers.IO) {
                            ChainShareManager.importFromChainUri(linkToImport)
                        }
                        if (res.success && res.chain != null) {
                            reload()
                            onProfilesChanged()
                            context.toast("${res.chain.name} (${res.importedProfilesCount})")
                        } else {
                            context.toast(res.errorMessage ?: context.getString(R.string.toast_failure))
                        }
                    }
                }) { Text(stringResource(R.string.chain_btn_import)) }
            },
            dismissButton = {
                TextButton(onClick = { showImportDialog = false }) {
                    Text(stringResource(R.string.chain_btn_cancel))
                }
            }
        )
    }

    deleteTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { deleteTarget = null },
            title = { Text(stringResource(R.string.chain_delete_title)) },
            text = {
                Text(stringResource(R.string.chain_delete_message, target.name))
            },
            confirmButton = {
                TextButton(onClick = {
                    ChainStorageManager.deleteChain(target.guid)
                    deleteTarget = null
                    reload()
                    onProfilesChanged()
                }) { Text(stringResource(R.string.chain_btn_delete)) }
            },
            dismissButton = {
                TextButton(onClick = { deleteTarget = null }) {
                    Text(stringResource(R.string.chain_btn_cancel))
                }
            }
        )
    }
}

@Composable
private fun ChainCardItem(
    chain: ChainItem,
    onEdit: () -> Unit,
    onRun: () -> Unit,
    onExportJson: () -> Unit,
    onShareLink: () -> Unit,
    onDelete: () -> Unit
) {
    val active = chain.enabledNodes()
    val noActiveStr = stringResource(R.string.chain_no_active_nodes)
    val routeSummary = remember(chain.updatedAt, chain.nodes.size, noActiveStr) {
        if (active.isEmpty()) {
            noActiveStr
        } else {
            fun labelOf(idx: Int): String {
                val n = active[idx]
                return n.customLabel
                    ?: V2rayNgBridge.getProfileSummary(n.profileGuid)?.remarks
                    ?: n.profileGuid.take(8)
            }
            when (active.size) {
                1 -> labelOf(0)
                2 -> "${labelOf(0)}  →  ${labelOf(1)}"
                3 -> "${labelOf(0)}  →  ${labelOf(1)}  →  ${labelOf(2)}"
                else -> "${labelOf(0)}  →  [+${active.size - 2}]  →  ${labelOf(active.lastIndex)}"
            }
        }
    }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onEdit),
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        tonalElevation = 1.dp
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = chain.name,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Spacer(Modifier.width(8.dp))
                Surface(
                    shape = RoundedCornerShape(6.dp),
                    color = MaterialTheme.colorScheme.primaryContainer
                ) {
                    Text(
                        text = "${active.size}/${chain.nodes.size}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onPrimaryContainer,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                    )
                }
            }

            Spacer(Modifier.height(6.dp))
            Text(
                text = routeSummary,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )

            Spacer(Modifier.height(6.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically
            ) {
                IconButton(onClick = onRun, modifier = Modifier.size(38.dp)) {
                    Icon(
                        painter = painterResource(R.drawable.ic_play_24dp),
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary
                    )
                }
                IconButton(onClick = onExportJson, modifier = Modifier.size(38.dp)) {
                    Icon(
                        painter = painterResource(R.drawable.ic_save_24dp),
                        contentDescription = null
                    )
                }
                IconButton(onClick = onShareLink, modifier = Modifier.size(38.dp)) {
                    Icon(
                        painter = painterResource(R.drawable.ic_share_24dp),
                        contentDescription = null
                    )
                }
                IconButton(onClick = onDelete, modifier = Modifier.size(38.dp)) {
                    Icon(
                        painter = painterResource(R.drawable.ic_delete_24dp),
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.error
                    )
                }
            }
        }
    }
}