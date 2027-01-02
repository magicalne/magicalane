package com.magicalane.android.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import androidx.browser.customtabs.CustomTabsIntent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.automirrored.rounded.Login
import androidx.compose.material.icons.automirrored.rounded.Logout
import androidx.compose.material.icons.rounded.NetworkPing
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.magicalane.android.core.TailscaleStatus
import com.magicalane.android.data.AppSettings
import com.magicalane.android.tailscale.TailscaleBridge
import com.magicalane.android.ui.components.SectionHeader
import com.magicalane.android.ui.components.StatusPill
import com.magicalane.android.ui.theme.BrandAmber
import com.magicalane.android.ui.theme.BrandCyan
import com.magicalane.android.ui.theme.BrandEmerald
import com.magicalane.android.ui.theme.BrandRose
import com.magicalane.android.vpn.isTailscaleLoginError
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal fun resolveTailscaleStatusLabel(status: TailscaleStatus, starting: Boolean): String = when {
    status.running -> "Running"
    status.authUrl.isNotBlank() -> "Needs Login"
    isTailscaleLoginError(status) -> "Auth Error"
    status.backendState == "Error" -> "Error"
    starting || status.backendState == "Starting" || (status.backendState == "NoState" && status.socksPort != 0) -> "Connecting"
    else -> status.backendState.ifBlank { "Stopped" }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TailscaleScreen(
    settings: AppSettings,
    status: TailscaleStatus,
    starting: Boolean,
    onToggleEnabled: (Boolean) -> Unit,
    onUpdateConfig: (hostname: String, authKey: String, controlUrl: String, magicDns: Boolean, acceptSubnets: Boolean, proxyFallback: Boolean) -> Unit,
    onConnectNow: (hostname: String, authKey: String, controlUrl: String) -> Unit,
    onStopNow: () -> Unit,
    onLogout: () -> Unit,
    onRefresh: () -> Unit,
    onMessage: (String) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var showAdvanced by remember { mutableStateOf(settings.tailscaleControlUrl.isNotBlank() || settings.tailscaleAuthKey.isNotBlank()) }
    var hostname by remember(settings.tailscaleHostname) { mutableStateOf(settings.tailscaleHostname) }
    var authKey by remember(settings.tailscaleAuthKey) { mutableStateOf(settings.tailscaleAuthKey) }
    var controlUrl by remember(settings.tailscaleControlUrl) { mutableStateOf(settings.tailscaleControlUrl) }
    var query by remember { mutableStateOf("") }
    val pingResults = remember { mutableStateMapOf<String, String>() }

    val filteredPeers = remember(status.peers, query) {
        val q = query.trim().lowercase()
        if (q.isEmpty()) status.peers.sortedByDescending { it.online }
        else status.peers.filter {
            it.hostName.lowercase().contains(q) ||
                it.dnsName.lowercase().contains(q) ||
                it.ips.any { ip -> ip.contains(q) }
        }.sortedByDescending { it.online }
    }

    val loginError = isTailscaleLoginError(status)
    val pillText = resolveTailscaleStatusLabel(status, starting)
    val pillColor = when (pillText) {
        "Running" -> BrandEmerald
        "Needs Login" -> BrandAmber
        "Connecting" -> BrandCyan
        "Auth Error", "Error" -> BrandRose
        else -> MaterialTheme.colorScheme.outline
    }

    fun copy(label: String, value: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, value))
        onMessage("Copied $value")
    }

    Column(modifier = Modifier.fillMaxSize()) {
        TopAppBar(
            title = { Text("Tailscale", fontWeight = FontWeight.Bold) },
            actions = {
                StatusPill(text = pillText, dotColor = pillColor)
                IconButton(onClick = onRefresh) {
                    Icon(Icons.Rounded.Refresh, contentDescription = "Refresh")
                }
            },
            colors = TopAppBarDefaults.topAppBarColors(containerColor = Color.Transparent),
            windowInsets = WindowInsets(0),
        )

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // Enable & Coexistence Card
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = MaterialTheme.shapes.large,
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Box(
                                modifier = Modifier
                                    .size(42.dp)
                                    .clip(RoundedCornerShape(14.dp))
                                    .background(MaterialTheme.colorScheme.tertiaryContainer),
                                contentAlignment = Alignment.Center,
                            ) {
                                Icon(Icons.Rounded.Hub, contentDescription = null, tint = MaterialTheme.colorScheme.onTertiaryContainer)
                            }
                            Spacer(Modifier.width(12.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text("Built-in Tailscale (tsnet)", style = MaterialTheme.typography.titleMedium)
                                Text(
                                    "Runs inside Magicalane's single VPN so your tailnet and proxy stay connected together.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            Switch(
                                checked = settings.tailscaleEnabled,
                                onCheckedChange = onToggleEnabled,
                            )
                        }

                        if (!status.error.isNullOrBlank()) {
                            Surface(
                                shape = MaterialTheme.shapes.small,
                                color = MaterialTheme.colorScheme.errorContainer,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    status.error,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onErrorContainer,
                                    modifier = Modifier.padding(10.dp),
                                )
                            }
                        }

                        if (status.health.isNotEmpty()) {
                            Surface(
                                shape = MaterialTheme.shapes.small,
                                color = if (loginError) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.tertiaryContainer,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    status.health.forEach { warning ->
                                        Text(
                                            warning,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = if (loginError) MaterialTheme.colorScheme.onErrorContainer else MaterialTheme.colorScheme.onTertiaryContainer,
                                        )
                                    }
                                }
                            }
                        }

                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                            if (status.authUrl.isNotBlank()) {
                                Button(
                                    onClick = {
                                        runCatching {
                                            CustomTabsIntent.Builder().build().launchUrl(context, Uri.parse(status.authUrl))
                                        }.onFailure {
                                            copy("Auth URL", status.authUrl)
                                        }
                                    },
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Icon(Icons.AutoMirrored.Rounded.Login, contentDescription = null, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("Sign in with Tailscale")
                                }
                                OutlinedButton(onClick = onLogout) {
                                    Icon(Icons.AutoMirrored.Rounded.Logout, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text("Logout")
                                }
                            } else if (status.running || status.socksPort != 0) {
                                OutlinedButton(onClick = onStopNow, modifier = Modifier.weight(1f)) {
                                    Text("Stop Tailscale")
                                }
                                OutlinedButton(onClick = onLogout, modifier = Modifier.weight(1f)) {
                                    Icon(Icons.AutoMirrored.Rounded.Logout, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text("Logout")
                                }
                            } else {
                                FilledTonalButton(
                                    onClick = {
                                        onUpdateConfig(
                                            hostname,
                                            authKey,
                                            controlUrl,
                                            settings.tailscaleMagicDns,
                                            settings.tailscaleAcceptSubnets,
                                            settings.tailscaleProxyFallback,
                                        )
                                        onConnectNow(hostname.trim(), authKey.trim(), controlUrl.trim())
                                    },
                                    enabled = !starting,
                                    modifier = Modifier.weight(1f),
                                ) {
                                    if (starting) {
                                        CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                                        Spacer(Modifier.width(8.dp))
                                    }
                                    Text(if (starting) "Starting…" else "Connect Tailnet")
                                }
                            }
                        }
                    }
                }
            }

            // Self Identity Card
            if (status.running && status.selfIps.isNotEmpty()) {
                item {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = MaterialTheme.shapes.large,
                        color = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.45f),
                    ) {
                        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(
                                status.tailnetName.ifBlank { "Connected Tailnet" },
                                style = MaterialTheme.typography.titleMedium,
                            )
                            if (status.selfDnsName.isNotBlank()) {
                                Text(status.selfDnsName, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            status.selfIps.forEach { ip ->
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(MaterialTheme.shapes.small)
                                        .clickable { copy("Tailscale IP", ip) }
                                        .padding(vertical = 4.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(ip, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                                    Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy IP", modifier = Modifier.size(16.dp))
                                }
                            }
                            if (status.acceptedSubnets.isNotEmpty()) {
                                Text(
                                    "Subnets: ${status.acceptedSubnets.joinToString(", ")}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            }

            // Options & Advanced (Headscale / Auth Key)
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = MaterialTheme.shapes.large,
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text("Accept Subnet Routes", style = MaterialTheme.typography.titleSmall)
                                Text("Route advertised LAN CIDRs via tailnet", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            Switch(
                                checked = settings.tailscaleAcceptSubnets,
                                onCheckedChange = {
                                    onUpdateConfig(hostname, authKey, controlUrl, settings.tailscaleMagicDns, it, settings.tailscaleProxyFallback)
                                },
                            )
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text("Tailnet via Proxy Server (Fallback)", style = MaterialTheme.typography.titleSmall)
                                Text("Route 100.64/10 & *.ts.net via Magicalane server when tsnet is off", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            Switch(
                                checked = settings.tailscaleProxyFallback,
                                onCheckedChange = {
                                    onUpdateConfig(hostname, authKey, controlUrl, settings.tailscaleMagicDns, settings.tailscaleAcceptSubnets, it)
                                },
                            )
                        }

                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { showAdvanced = !showAdvanced }
                                .padding(top = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text("Advanced (Pre-Auth Key / Headscale)", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
                            Icon(
                                if (showAdvanced) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                            )
                        }

                        AnimatedVisibility(visible = showAdvanced) {
                            Column(verticalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.padding(top = 8.dp)) {
                                OutlinedTextField(
                                    value = hostname,
                                    onValueChange = { hostname = it },
                                    label = { Text("Device Hostname") },
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                OutlinedTextField(
                                    value = authKey,
                                    onValueChange = { authKey = it },
                                    label = { Text("Pre-Auth Key (optional)") },
                                    visualTransformation = PasswordVisualTransformation(),
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                OutlinedTextField(
                                    value = controlUrl,
                                    onValueChange = { controlUrl = it },
                                    label = { Text("Custom Control URL (Headscale)") },
                                    placeholder = { Text("https://headscale.example.com") },
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                TextButton(onClick = {
                                    onUpdateConfig(hostname, authKey, controlUrl, settings.tailscaleMagicDns, settings.tailscaleAcceptSubnets, settings.tailscaleProxyFallback)
                                    onMessage("Tailscale settings saved")
                                }) {
                                    Text("Save Settings")
                                }
                            }
                        }
                    }
                }
            }

            // Peer List
            item {
                SectionHeader("Peers (${status.peers.size})")
                if (status.peers.size > 4) {
                    OutlinedTextField(
                        value = query,
                        onValueChange = { query = it },
                        leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                        placeholder = { Text("Search devices or IPs") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp),
                    )
                }
            }

            if (filteredPeers.isEmpty()) {
                item {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = MaterialTheme.shapes.medium,
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                    ) {
                        Text(
                            if (status.running) "No peers match your filter." else "Connect to Tailscale to see devices on your tailnet.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(16.dp),
                        )
                    }
                }
            } else {
                items(filteredPeers, key = { it.id.ifBlank { it.hostName } }) { peer ->
                    val primaryIp = peer.ips.firstOrNull().orEmpty()
                    val pingText = pingResults[primaryIp]
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = MaterialTheme.shapes.medium,
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                    ) {
                        Row(
                            modifier = Modifier.padding(14.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(9.dp)
                                    .clip(CircleShape)
                                    .background(if (peer.online) BrandEmerald else MaterialTheme.colorScheme.outline),
                            )
                            Spacer(Modifier.width(10.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(peer.hostName.ifBlank { peer.dnsName }, style = MaterialTheme.typography.titleSmall)
                                Text(
                                    buildString {
                                        append(primaryIp)
                                        if (peer.os.isNotBlank()) append(" • ${peer.os}")
                                        if (pingText != null) append(" • $pingText")
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                if (peer.subnets.isNotEmpty()) {
                                    Text(
                                        "Routes: ${peer.subnets.joinToString(", ")}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.secondary,
                                    )
                                }
                            }
                            if (primaryIp.isNotBlank()) {
                                IconButton(onClick = { copy("Peer IP", primaryIp) }) {
                                    Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy", modifier = Modifier.size(18.dp))
                                }
                                IconButton(onClick = {
                                    pingResults[primaryIp] = "pinging…"
                                    scope.launch {
                                        val res = withContext(Dispatchers.IO) { TailscaleBridge.pingPeer(primaryIp) }
                                        pingResults[primaryIp] = if (res.ok) "${res.latencyMs} ms" else "fail"
                                    }
                                }) {
                                    Icon(Icons.Rounded.NetworkPing, contentDescription = "Ping", modifier = Modifier.size(18.dp))
                                }
                            }
                        }
                    }
                }
            }

            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}
