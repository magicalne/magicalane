package com.magicalane.android.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Save
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.magicalane.android.core.NativeCore
import com.magicalane.android.core.Profile
import com.magicalane.android.ui.theme.BrandEmerald

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProfileEditorScreen(
    existing: Profile?,
    initialToml: String,
    onBack: () -> Unit,
    onSave: (name: String, toml: String, sourceUrl: String?, authHeader: String?, syncViaProxy: Boolean) -> Unit,
) {
    var selectedTab by remember { mutableIntStateOf(0) }
    var name by remember { mutableStateOf(existing?.name ?: "My Server") }
    var tomlText by remember { mutableStateOf(existing?.toml ?: initialToml) }
    var sourceUrl by remember { mutableStateOf(existing?.sourceUrl ?: "") }
    var authHeader by remember { mutableStateOf(existing?.authHeader ?: "") }
    var syncViaProxy by remember { mutableStateOf(existing?.syncViaProxy ?: false) }

    // Visual form mirrors (parsed best-effort from TOML, synced back on save/edit)
    var host by remember { mutableStateOf(extractRegex(tomlText, """proxy\s*=\s*\{[^}]*host\s*=\s*"([^"]+)"""") ?: "") }
    var port by remember { mutableStateOf(extractRegex(tomlText, """proxy\s*=\s*\{[^}]*port\s*=\s*(\d+)""") ?: "4433") }
    var protocol by remember { mutableStateOf(extractRegex(tomlText, """proxy\s*=\s*\{[^}]*protocol\s*=\s*"([^"]+)"""") ?: "quic") }
    var password by remember { mutableStateOf(extractRegex(tomlText, """(?m)^password\s*=\s*"([^"]*)"""") ?: "change-me") }
    var socksPort by remember { mutableStateOf(extractRegex(tomlText, """socks5_port\s*=\s*(\d+)""") ?: "1080") }
    var dnsMode by remember { mutableStateOf(extractRegex(tomlText, """dns_mode\s*=\s*"([^"]+)"""") ?: "fakeip") }
    var congestion by remember { mutableStateOf(extractRegex(tomlText, """congestion\s*=\s*"([^"]+)"""") ?: "bbr") }

    val validation = remember(tomlText) { NativeCore.validateConfig(tomlText) }

    fun applyVisualToToml() {
        tomlText = applyVisualEditsToToml(
            tomlText = tomlText,
            password = password,
            host = host,
            port = port,
            protocol = protocol,
            socksPort = socksPort,
            dnsMode = dnsMode,
            congestion = congestion,
        )
    }

    LaunchedEffect(selectedTab) {
        if (selectedTab == 1) {
            applyVisualToToml()
        } else {
            extractRegex(tomlText, """proxy\s*=\s*\{[^}]*host\s*=\s*"([^"]+)"""")?.let { host = it }
            extractRegex(tomlText, """proxy\s*=\s*\{[^}]*port\s*=\s*(\d+)""")?.let { port = it }
            extractRegex(tomlText, """proxy\s*=\s*\{[^}]*protocol\s*=\s*"([^"]+)"""")?.let { protocol = it }
            extractRegex(tomlText, """(?m)^password\s*=\s*"([^"]*)"""")?.let { password = it }
            extractRegex(tomlText, """socks5_port\s*=\s*(\d+)""")?.let { socksPort = it }
            extractRegex(tomlText, """dns_mode\s*=\s*"([^"]+)"""")?.let { dnsMode = it }
            extractRegex(tomlText, """congestion\s*=\s*"([^"]+)"""")?.let { congestion = it }
        }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                title = { Text(if (existing == null) "New Profile" else "Edit Profile", fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
                    }
                },
                actions = {
                    IconButton(
                        onClick = {
                            if (selectedTab == 0) applyVisualToToml()
                            onSave(
                                name.trim().ifBlank { "Profile" },
                                tomlText,
                                sourceUrl.trim().ifBlank { null },
                                authHeader.trim().ifBlank { null },
                                syncViaProxy,
                            )
                        },
                        enabled = validation.ok,
                    ) {
                        Icon(Icons.Rounded.Save, contentDescription = "Save")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = Color.Transparent),
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            TabRow(selectedTabIndex = selectedTab) {
                Tab(selected = selectedTab == 0, onClick = { selectedTab = 0 }, text = { Text("Visual") })
                Tab(selected = selectedTab == 1, onClick = { selectedTab = 1 }, text = { Text("Raw TOML") })
            }

            Column(
                modifier = Modifier
                    .weight(1f)
                    .verticalScroll(rememberScrollState())
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("Profile Name") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )

                if (selectedTab == 0) {
                    OutlinedTextField(
                        value = host,
                        onValueChange = { host = it; applyVisualToToml() },
                        label = { Text("Server Host / IP") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedTextField(
                            value = port,
                            onValueChange = { port = it.filter { c -> c.isDigit() }; applyVisualToToml() },
                            label = { Text("Port") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedTextField(
                            value = socksPort,
                            onValueChange = { socksPort = it.filter { c -> c.isDigit() }; applyVisualToToml() },
                            label = { Text("Local SOCKS5") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it; applyVisualToToml() },
                        label = { Text("Tunnel Password") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )

                    Text("Transport Protocol", style = MaterialTheme.typography.titleSmall)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf("quic", "kcp", "tcp").forEach { proto ->
                            FilterChip(
                                selected = protocol.equals(proto, true),
                                onClick = { protocol = proto; applyVisualToToml() },
                                label = { Text(proto.uppercase()) },
                            )
                        }
                    }

                    Text("DNS Mode", style = MaterialTheme.typography.titleSmall)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf("fakeip", "tunnel").forEach { dm ->
                            FilterChip(
                                selected = dnsMode.equals(dm, true),
                                onClick = { dnsMode = dm; applyVisualToToml() },
                                label = { Text(if (dm == "fakeip") "Fake-IP (Fast)" else "Tunnel DNS") },
                            )
                        }
                    }

                    if (protocol.equals("quic", true)) {
                        Text("QUIC Congestion Control", style = MaterialTheme.typography.titleSmall)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            listOf("bbr", "cubic", "new-reno").forEach { cc ->
                                FilterChip(
                                    selected = congestion.equals(cc, true),
                                    onClick = { congestion = cc; applyVisualToToml() },
                                    label = { Text(cc.uppercase()) },
                                )
                            }
                        }
                    }

                    Spacer(Modifier.height(4.dp))
                    Text("Remote Sync (Optional)", style = MaterialTheme.typography.titleSmall)
                    OutlinedTextField(
                        value = sourceUrl,
                        onValueChange = { sourceUrl = it },
                        label = { Text("Subscription URL") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = authHeader,
                        onValueChange = { authHeader = it },
                        label = { Text("Auth Header / Bearer Token") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text("Sync via local proxy", style = MaterialTheme.typography.bodyMedium)
                        Switch(checked = syncViaProxy, onCheckedChange = { syncViaProxy = it })
                    }
                } else {
                    OutlinedTextField(
                        value = tomlText,
                        onValueChange = { tomlText = it },
                        label = { Text("client.toml (keep kind = { Client = { ... } } inline)") },
                        textStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 12.sp, lineHeight = 17.sp),
                        minLines = 14,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                // Live Rust validator feedback card
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = MaterialTheme.shapes.medium,
                    color = if (validation.ok) {
                        BrandEmerald.copy(alpha = 0.14f)
                    } else {
                        MaterialTheme.colorScheme.errorContainer
                    },
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(
                            if (validation.ok) Icons.Rounded.CheckCircle else Icons.Rounded.ErrorOutline,
                            contentDescription = null,
                            tint = if (validation.ok) BrandEmerald else MaterialTheme.colorScheme.error,
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                if (validation.ok) {
                                    "Valid config • ${validation.servers.size} server(s), ${validation.rulesCount} rule(s)"
                                } else {
                                    validation.error ?: "Invalid TOML"
                                },
                                style = MaterialTheme.typography.bodySmall,
                            )
                            validation.warnings.forEach { w ->
                                Text(w, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }

                Button(
                    onClick = {
                        if (selectedTab == 0) applyVisualToToml()
                        onSave(
                            name.trim().ifBlank { "Profile" },
                            tomlText,
                            sourceUrl.trim().ifBlank { null },
                            authHeader.trim().ifBlank { null },
                            syncViaProxy,
                        )
                    },
                    enabled = validation.ok,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(Icons.Rounded.Check, contentDescription = null)
                    Spacer(Modifier.width(6.dp))
                    Text("Save Profile")
                }
            }
        }
    }
}

internal fun applyVisualEditsToToml(
    tomlText: String,
    password: String,
    host: String,
    port: String,
    protocol: String,
    socksPort: String,
    dnsMode: String,
    congestion: String,
): String {
    var updated = tomlText
    updated = replaceGroup1Prefix(updated, """(?m)^(password\s*=\s*)"(?:\\.|[^"\\])*"""", "\"${tomlEscape(password)}\"")
    updated = replaceInProxy(updated, "host", "\"${tomlEscape(host.trim())}\"")
    updated = replaceInProxy(updated, "port", port.filter { it.isDigit() }.ifBlank { "4433" })
    updated = replaceInProxy(updated, "protocol", "\"${tomlEscape(protocol)}\"")
    updated = replaceGroup1Prefix(updated, """(socks5_port\s*=\s*)\d+""", socksPort.filter { it.isDigit() }.ifBlank { "1080" })
    updated = replaceGroup1Prefix(updated, """(dns_mode\s*=\s*)"[^"]+"""", "\"${tomlEscape(dnsMode)}\"")
    updated = replaceGroup1Prefix(updated, """(congestion\s*=\s*)"[^"]+"""", "\"${tomlEscape(congestion)}\"")
    return updated
}

private fun tomlEscape(raw: String): String =
    raw.replace("\\", "\\\\").replace("\"", "\\\"")

private fun extractRegex(text: String, pattern: String): String? =
    Regex(pattern).find(text)?.groupValues?.getOrNull(1)

private fun replaceGroup1Prefix(text: String, pattern: String, valueLiteral: String): String {
    val match = Regex(pattern).find(text) ?: return text
    return text.replaceRange(match.range, match.groupValues[1] + valueLiteral)
}

private fun replaceInProxy(text: String, field: String, valueLiteral: String): String {
    val fieldRe = Regex("""(proxy\s*=\s*\{[^}]*\b$field\s*=\s*)("(?:\\.|[^"\\])*"|\d+)""")
    val fieldMatch = fieldRe.find(text)
    if (fieldMatch != null) {
        return text.replaceRange(fieldMatch.range, fieldMatch.groupValues[1] + valueLiteral)
    }
    val proxyRe = Regex("""(proxy\s*=\s*\{)([^}]*)(\})""")
    val match = proxyRe.find(text) ?: return text
    return text.replaceRange(
        match.range,
        "${match.groupValues[1]}${match.groupValues[2].trimEnd()}, $field = $valueLiteral ${match.groupValues[3]}",
    )
}
