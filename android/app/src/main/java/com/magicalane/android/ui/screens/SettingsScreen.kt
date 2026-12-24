package com.magicalane.android.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.NetworkCheck
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.magicalane.android.BuildConfig
import com.magicalane.android.core.NativeCore
import com.magicalane.android.core.SelfTestResponse
import com.magicalane.android.core.ThemeMode
import com.magicalane.android.data.AppSettings
import com.magicalane.android.tailscale.TailscaleBridge
import com.magicalane.android.ui.components.SectionHeader
import com.magicalane.android.ui.components.StatusPill
import com.magicalane.android.ui.theme.BrandEmerald
import com.magicalane.android.ui.theme.BrandRose
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    settings: AppSettings,
    socksPort: Int,
    onUpdatePort: (Int) -> Unit,
    onToggleAllowLan: (Boolean) -> Unit,
    onToggleIpv6: (Boolean) -> Unit,
    onUpdateMtu: (Int) -> Unit,
    onToggleDropDot853: (Boolean) -> Unit,
    onToggleAutoReconnect: (Boolean) -> Unit,
    onToggleStartOnBoot: (Boolean) -> Unit,
    onSelectTheme: (ThemeMode) -> Unit,
    onToggleDynamicColor: (Boolean) -> Unit,
    onSelectSyncHours: (Int) -> Unit,
    onOpenAppProxy: () -> Unit,
    onOpenLogs: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var portDialog by remember { mutableStateOf(false) }
    var mtuDialog by remember { mutableStateOf(false) }
    var testing by remember { mutableStateOf(false) }
    var selfTestResult by remember { mutableStateOf<SelfTestResponse?>(null) }

    Column(modifier = Modifier.fillMaxSize()) {
        TopAppBar(
            title = { Text("Settings", fontWeight = FontWeight.Bold) },
            colors = TopAppBarDefaults.topAppBarColors(containerColor = Color.Transparent),
            windowInsets = WindowInsets(0),
        )

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item { SectionHeader("VPN & Proxy") }
            item {
                SettingsCard {
                    SettingsNavRow(
                        icon = Icons.Rounded.Apps,
                        title = "App Split Tunneling",
                        subtitle = "${settings.appProxyMode.label} (${settings.selectedAppPackages.size} selected)",
                        onClick = onOpenAppProxy,
                    )
                    SettingsToggleRow("IPv6 Routing", "Capture and tunnel IPv6 traffic", settings.enableIpv6, onToggleIpv6)
                    SettingsToggleRow("Block Private DNS (:853)", "Prevent DoT bypass in Fake-IP mode", settings.dropDot853, onToggleDropDot853)
                    SettingsToggleRow("Allow LAN (Proxy Mode)", "Bind 0.0.0.0 instead of 127.0.0.1", settings.allowLan, onToggleAllowLan)
                    SettingsValueRow("Local SOCKS5/HTTP Port", "${settings.localSocksPort}") { portDialog = true }
                    SettingsValueRow("TUN MTU", "${settings.mtu}") { mtuDialog = true }
                    SettingsToggleRow("Auto-reconnect", "Restore tunnel after transient drops", settings.autoReconnect, onToggleAutoReconnect)
                    SettingsToggleRow("Start on Boot", "Reconnect active profile after reboot", settings.startOnBoot, onToggleStartOnBoot)
                }
            }

            item { SectionHeader("Config Sync") }
            item {
                SettingsCard {
                    Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Background Auto-Sync Interval", style = MaterialTheme.typography.titleSmall)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            listOf(0 to "Off", 6 to "6h", 12 to "12h", 24 to "24h").forEach { (h, label) ->
                                FilterChip(
                                    selected = settings.autoSyncIntervalHours == h,
                                    onClick = { onSelectSyncHours(h) },
                                    label = { Text(label) },
                                )
                            }
                        }
                    }
                }
            }

            item { SectionHeader("Appearance") }
            item {
                SettingsCard {
                    Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Theme", style = MaterialTheme.typography.titleSmall)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            ThemeMode.entries.forEach { tm ->
                                FilterChip(
                                    selected = settings.themeMode == tm,
                                    onClick = { onSelectTheme(tm) },
                                    label = { Text(tm.label) },
                                )
                            }
                        }
                    }
                    SettingsToggleRow("Material You Dynamic Color", "Match wallpaper palette on Android 12+", settings.dynamicColor, onToggleDynamicColor)
                }
            }

            item { SectionHeader("Diagnostics") }
            item {
                SettingsCard {
                    SettingsNavRow(
                        icon = Icons.Rounded.Terminal,
                        title = "Logs & Events",
                        subtitle = "Live Rust core, VPN, and sync logs",
                        onClick = onOpenLogs,
                    )
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable(enabled = !testing && socksPort > 0) {
                                testing = true
                                selfTestResult = null
                                scope.launch {
                                    val res = withContext(Dispatchers.IO) {
                                        NativeCore.runSelfTest(socksPort, "http://www.gstatic.com/generate_204")
                                    }
                                    selfTestResult = res
                                    testing = false
                                }
                            }
                            .padding(horizontal = 16.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Icon(Icons.Rounded.NetworkCheck, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Connectivity Self-Test", style = MaterialTheme.typography.titleSmall)
                            Text(
                                when {
                                    socksPort <= 0 -> "Connect first to test tunnel path"
                                    testing -> "Running probe via :$socksPort…"
                                    selfTestResult?.ok == true -> "OK • ${selfTestResult?.latencyMs} ms"
                                    selfTestResult != null -> "Failed: ${selfTestResult?.error}"
                                    else -> "Check HTTP reachability through tunnel"
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        if (testing) CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                    }
                }
            }

            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = MaterialTheme.shapes.large,
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Magicalane v${BuildConfig.VERSION_NAME}", style = MaterialTheme.typography.titleSmall)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            StatusPill(
                                text = if (NativeCore.isLoaded) "Rust Core OK" else "Core Missing",
                                dotColor = if (NativeCore.isLoaded) BrandEmerald else BrandRose,
                            )
                            StatusPill(
                                text = if (TailscaleBridge.isLoaded) "Tailscale tsnet OK" else "tsnet Missing",
                                dotColor = if (TailscaleBridge.isLoaded) BrandEmerald else BrandRose,
                            )
                        }
                    }
                }
            }

            item { Spacer(Modifier.height(16.dp)) }
        }
    }

    if (portDialog) {
        var text by remember { mutableStateOf(settings.localSocksPort.toString()) }
        AlertDialog(
            onDismissRequest = { portDialog = false },
            title = { Text("Local SOCKS5/HTTP Port") },
            text = {
                OutlinedTextField(
                    value = text,
                    onValueChange = { text = it.filter { c -> c.isDigit() } },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                Button(onClick = {
                    text.toIntOrNull()?.let { onUpdatePort(it.coerceIn(1024, 65535)) }
                    portDialog = false
                }) { Text("Save") }
            },
            dismissButton = { TextButton(onClick = { portDialog = false }) { Text("Cancel") } },
        )
    }

    if (mtuDialog) {
        var text by remember { mutableStateOf(settings.mtu.toString()) }
        AlertDialog(
            onDismissRequest = { mtuDialog = false },
            title = { Text("TUN MTU") },
            text = {
                OutlinedTextField(
                    value = text,
                    onValueChange = { text = it.filter { c -> c.isDigit() } },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                Button(onClick = {
                    text.toIntOrNull()?.let { onUpdateMtu(it.coerceIn(1280, 9000)) }
                    mtuDialog = false
                }) { Text("Save") }
            },
            dismissButton = { TextButton(onClick = { mtuDialog = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun SettingsCard(content: @Composable () -> Unit) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surfaceContainerLow,
    ) {
        Column(modifier = Modifier.padding(vertical = 4.dp)) { content() }
    }
}

@Composable
private fun SettingsToggleRow(title: String, subtitle: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onChange(!checked) }
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

@Composable
private fun SettingsValueRow(title: String, value: String, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(title, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
        Text(value, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.primary)
        Icon(Icons.Rounded.ChevronRight, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun SettingsNavRow(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    title: String,
    subtitle: String,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Icon(Icons.Rounded.ChevronRight, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
