package com.magicalane.android.ui.screens

import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.CloudSync
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.magicalane.android.core.CaCertificate
import com.magicalane.android.core.NativeCore
import com.magicalane.android.core.Profile
import com.magicalane.android.ui.components.EmptyStateCard
import com.magicalane.android.ui.components.StatusPill
import com.magicalane.android.ui.components.formatRelativeTime
import com.magicalane.android.ui.components.generateQrBitmap
import com.magicalane.android.ui.theme.BrandAmber
import com.magicalane.android.ui.theme.BrandEmerald

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProfilesScreen(
    profiles: List<Profile>,
    certs: List<CaCertificate>,
    activeProfileId: String?,
    isSyncing: Boolean,
    onSelectProfile: (Profile) -> Unit,
    onSyncAll: () -> Unit,
    onSyncOne: (Profile) -> Unit,
    onEditProfile: (Profile) -> Unit,
    onDeleteProfile: (Profile) -> Unit,
    onExportBundle: (Profile) -> Unit,
    onShareQrUri: (Profile) -> String?,
    onAttachCa: (Profile) -> Unit,
    onOpenQrScanner: () -> Unit,
    onImportFile: () -> Unit,
    onImportClipboard: () -> Unit,
    onAddSubscription: (name: String, url: String, auth: String, viaProxy: Boolean) -> Unit,
    onCreateManual: () -> Unit,
    onImportCertFile: () -> Unit,
    onDeleteCert: (CaCertificate) -> Unit,
) {
    var showAddSheet by remember { mutableStateOf(false) }
    var showUrlDialog by remember { mutableStateOf(false) }
    var showCertSheet by remember { mutableStateOf(false) }
    var qrShareProfile by remember { mutableStateOf<Pair<Profile, String?>?>(null) }

    Scaffold(
        containerColor = Color.Transparent,
        contentWindowInsets = WindowInsets(0),
        topBar = {
            TopAppBar(
                title = { Text("Profiles", fontWeight = FontWeight.Bold) },
                actions = {
                    IconButton(onClick = { showCertSheet = true }) {
                        Icon(Icons.Rounded.Security, contentDescription = "CA Certificates")
                    }
                    IconButton(onClick = onSyncAll, enabled = !isSyncing) {
                        Icon(Icons.Rounded.Sync, contentDescription = "Sync All")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = Color.Transparent),
                windowInsets = WindowInsets(0),
            )
        },
        floatingActionButton = {
            ExtendedFloatingActionButton(
                onClick = { showAddSheet = true },
                icon = { Icon(Icons.Rounded.Add, contentDescription = null) },
                text = { Text("Import") },
            )
        },
    ) { padding ->
        PullToRefreshBox(
            isRefreshing = isSyncing,
            onRefresh = onSyncAll,
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 6.dp, bottom = 96.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                if (profiles.isEmpty()) {
                    item {
                        EmptyStateCard(
                            icon = Icons.Rounded.CloudSync,
                            title = "No profiles yet",
                            subtitle = "On your computer, run:\nmagicalane --config client.toml --share\nthen scan the QR code here.",
                            action = {
                                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                    Button(onClick = onOpenQrScanner) {
                                        Icon(Icons.Rounded.QrCodeScanner, contentDescription = null, modifier = Modifier.size(18.dp))
                                        Spacer(Modifier.width(6.dp))
                                        Text("Scan QR")
                                    }
                                    TextButton(onClick = onCreateManual) {
                                        Text("Create")
                                    }
                                }
                            },
                        )
                    }
                } else {
                    items(profiles, key = { it.id }) { profile ->
                        val v = remember(profile.toml) { NativeCore.validateConfig(profile.toml) }
                        val isActive = profile.id == activeProfileId
                        val primary = v.servers.firstOrNull()
                        val caMissing = v.servers.any { it.caMissing }

                        Surface(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onSelectProfile(profile) },
                            shape = MaterialTheme.shapes.large,
                            color = if (isActive) {
                                MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.55f)
                            } else {
                                MaterialTheme.colorScheme.surfaceContainerLow
                            },
                            tonalElevation = if (isActive) 3.dp else 1.dp,
                        ) {
                            Column(modifier = Modifier.padding(16.dp)) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Row(
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                                        ) {
                                            Text(
                                                profile.name,
                                                style = MaterialTheme.typography.titleMedium,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                            if (isActive) {
                                                Icon(
                                                    Icons.Rounded.CheckCircle,
                                                    contentDescription = "Active",
                                                    tint = BrandEmerald,
                                                    modifier = Modifier.size(18.dp),
                                                )
                                            }
                                        }
                                        Spacer(Modifier.height(3.dp))
                                        Text(
                                            if (primary != null) "${primary.host}:${primary.port}" else (v.error ?: "Invalid TOML"),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                    if (primary != null) {
                                        StatusPill(
                                            text = primary.protocol.uppercase(),
                                            dotColor = MaterialTheme.colorScheme.primary,
                                        )
                                    }
                                }

                                Spacer(Modifier.height(8.dp))
                                Row(
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    val srvLabel = if (v.servers.size == 1) "1 server" else "${v.servers.size} servers"
                                    val ruleLabel = if (v.rulesCount == 1) "1 rule" else "${v.rulesCount} rules"
                                    val dnsLabel = if (v.dnsMode == "fakeip") "Fake-IP" else v.dnsMode
                                    Text(
                                        "$srvLabel • $ruleLabel • DNS: $dnsLabel",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                if (!profile.sourceUrl.isNullOrBlank()) {
                                    Spacer(Modifier.height(4.dp))
                                    Text(
                                        profile.lastSyncError?.let { "Sync error: $it" }
                                            ?: "Synced ${formatRelativeTime(profile.lastSyncedAt)}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = if (profile.lastSyncError != null) {
                                            MaterialTheme.colorScheme.error
                                        } else {
                                            MaterialTheme.colorScheme.secondary
                                        },
                                    )
                                }

                                if (caMissing) {
                                    Spacer(Modifier.height(8.dp))
                                    Surface(
                                        shape = MaterialTheme.shapes.small,
                                        color = BrandAmber.copy(alpha = 0.16f),
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Row(
                                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                        ) {
                                            Icon(Icons.Rounded.WarningAmber, contentDescription = null, tint = BrandAmber, modifier = Modifier.size(16.dp))
                                            Spacer(Modifier.width(6.dp))
                                            Text(
                                                "CA cert file missing",
                                                style = MaterialTheme.typography.labelSmall,
                                                modifier = Modifier.weight(1f),
                                            )
                                            TextButton(onClick = { onAttachCa(profile) }) {
                                                Text("Attach CA")
                                            }
                                        }
                                    }
                                }

                                Spacer(Modifier.height(6.dp))
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.End,
                                ) {
                                    if (!profile.sourceUrl.isNullOrBlank()) {
                                        IconButton(onClick = { onSyncOne(profile) }) {
                                            Icon(Icons.Rounded.Sync, contentDescription = "Sync", modifier = Modifier.size(20.dp))
                                        }
                                    }
                                    IconButton(onClick = { qrShareProfile = profile to onShareQrUri(profile) }) {
                                        Icon(Icons.Rounded.QrCode2, contentDescription = "Share QR", modifier = Modifier.size(20.dp))
                                    }
                                    IconButton(onClick = { onExportBundle(profile) }) {
                                        Icon(Icons.Rounded.Share, contentDescription = "Export .mgl", modifier = Modifier.size(20.dp))
                                    }
                                    IconButton(onClick = { onEditProfile(profile) }) {
                                        Icon(Icons.Rounded.Edit, contentDescription = "Edit", modifier = Modifier.size(20.dp))
                                    }
                                    IconButton(onClick = { onDeleteProfile(profile) }) {
                                        Icon(Icons.Rounded.DeleteOutline, contentDescription = "Delete", modifier = Modifier.size(20.dp))
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showAddSheet) {
        ModalBottomSheet(onDismissRequest = { showAddSheet = false }) {
            Column(modifier = Modifier.padding(bottom = 24.dp)) {
                Text(
                    "Import or Sync Config",
                    style = MaterialTheme.typography.titleLarge,
                    modifier = Modifier.padding(horizontal = 24.dp, vertical = 8.dp),
                )
                ListItem(
                    headlineContent = { Text("Scan QR Code") },
                    supportingContent = { Text("Pair with `magicalane --config client.toml --share`") },
                    leadingContent = { Icon(Icons.Rounded.QrCodeScanner, contentDescription = null) },
                    modifier = Modifier.clickable {
                        showAddSheet = false
                        onOpenQrScanner()
                    },
                )
                ListItem(
                    headlineContent = { Text("Add Remote Sync URL") },
                    supportingContent = { Text("Auto-sync .mgl or .toml over HTTPS or Tailscale") },
                    leadingContent = { Icon(Icons.Rounded.Link, contentDescription = null) },
                    modifier = Modifier.clickable {
                        showAddSheet = false
                        showUrlDialog = true
                    },
                )
                ListItem(
                    headlineContent = { Text("Import File") },
                    supportingContent = { Text("Open .mgl bundle, .toml config, or .pem CA cert") },
                    leadingContent = { Icon(Icons.Rounded.FileOpen, contentDescription = null) },
                    modifier = Modifier.clickable {
                        showAddSheet = false
                        onImportFile()
                    },
                )
                ListItem(
                    headlineContent = { Text("Paste from Clipboard") },
                    supportingContent = { Text("magicalane:// link, URL, or raw TOML") },
                    leadingContent = { Icon(Icons.Rounded.ContentPaste, contentDescription = null) },
                    modifier = Modifier.clickable {
                        showAddSheet = false
                        onImportClipboard()
                    },
                )
                ListItem(
                    headlineContent = { Text("Create Manually") },
                    supportingContent = { Text("Visual form or raw TOML editor") },
                    leadingContent = { Icon(Icons.Rounded.Add, contentDescription = null) },
                    modifier = Modifier.clickable {
                        showAddSheet = false
                        onCreateManual()
                    },
                )
            }
        }
    }

    if (showUrlDialog) {
        var name by remember { mutableStateOf("") }
        var url by remember { mutableStateOf("") }
        var auth by remember { mutableStateOf("") }
        var viaProxy by remember { mutableStateOf(false) }
        AlertDialog(
            onDismissRequest = { showUrlDialog = false },
            title = { Text("Remote Sync URL") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text("Profile Name (optional)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = url,
                        onValueChange = { url = it },
                        label = { Text("HTTPS / Tailscale URL") },
                        placeholder = { Text("https://.../profile.mgl") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = auth,
                        onValueChange = { auth = it },
                        label = { Text("Auth Header / Bearer Token (optional)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text("Sync via local proxy", style = MaterialTheme.typography.bodyMedium)
                        Switch(checked = viaProxy, onCheckedChange = { viaProxy = it })
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        showUrlDialog = false
                        onAddSubscription(name, url.trim(), auth.trim(), viaProxy)
                    },
                    enabled = url.isNotBlank(),
                ) { Text("Sync") }
            },
            dismissButton = {
                TextButton(onClick = { showUrlDialog = false }) { Text("Cancel") }
            },
        )
    }

    if (showCertSheet) {
        ModalBottomSheet(onDismissRequest = { showCertSheet = false }) {
            Column(modifier = Modifier.padding(bottom = 24.dp)) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 24.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text("CA Certificate Store", style = MaterialTheme.typography.titleLarge)
                    TextButton(onClick = onImportCertFile) {
                        Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                        Text("Import")
                    }
                }
                if (certs.isEmpty()) {
                    Text(
                        "No stored CA certificates. Bundled .mgl imports automatically register their CA here so future plain .toml configs heal paths automatically.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(horizontal = 24.dp, vertical = 16.dp),
                    )
                } else {
                    certs.forEach { c ->
                        ListItem(
                            headlineContent = { Text(c.name) },
                            supportingContent = { Text(c.filePath, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                            leadingContent = { Icon(Icons.Rounded.Security, contentDescription = null) },
                            trailingContent = {
                                IconButton(onClick = { onDeleteCert(c) }) {
                                    Icon(Icons.Rounded.DeleteOutline, contentDescription = "Remove")
                                }
                            },
                        )
                    }
                }
            }
        }
    }

    qrShareProfile?.let { (profile, uri) ->
        val bmp = remember(uri) { uri?.let { generateQrBitmap(it, 600) } }
        AlertDialog(
            onDismissRequest = { qrShareProfile = null },
            title = { Text("Share ${profile.name}") },
            text = {
                Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
                    if (bmp != null) {
                        Surface(shape = MaterialTheme.shapes.medium, color = Color.White, modifier = Modifier.padding(8.dp)) {
                            Image(bitmap = bmp, contentDescription = "Profile QR Code", modifier = Modifier.size(220.dp).padding(8.dp))
                        }
                        Spacer(Modifier.height(8.dp))
                        Text("Scan from another Magicalane device.", style = MaterialTheme.typography.bodySmall)
                    } else {
                        Box(modifier = Modifier.padding(vertical = 12.dp)) {
                            Text(
                                "This profile (with bundled certs/lists) is too large for an offline QR code. Export as a .mgl bundle file instead.",
                                style = MaterialTheme.typography.bodyMedium,
                            )
                        }
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    qrShareProfile = null
                    onExportBundle(profile)
                }) { Text("Export .mgl") }
            },
            dismissButton = {
                TextButton(onClick = { qrShareProfile = null }) { Text("Close") }
            },
        )
    }
}
