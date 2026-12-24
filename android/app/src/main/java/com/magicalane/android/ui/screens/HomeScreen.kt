package com.magicalane.android.ui.screens

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ArrowDownward
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.magicalane.android.core.ConnectionMode
import com.magicalane.android.core.Profile
import com.magicalane.android.core.RoutingOverride
import com.magicalane.android.data.AppSettings
import com.magicalane.android.ui.components.MetricCard
import com.magicalane.android.ui.components.SectionHeader
import com.magicalane.android.ui.components.StatusPill
import com.magicalane.android.ui.components.formatUptime
import com.magicalane.android.ui.theme.BrandAmber
import com.magicalane.android.ui.theme.BrandCyan
import com.magicalane.android.ui.theme.BrandEmerald
import com.magicalane.android.ui.theme.BrandIndigo
import com.magicalane.android.ui.theme.BrandRose
import com.magicalane.android.ui.theme.BrandViolet
import com.magicalane.android.vpn.NetworkUtils
import com.magicalane.android.vpn.RuntimeState
import com.magicalane.android.vpn.TunnelPhase

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(
    settings: AppSettings,
    runtime: RuntimeState,
    activeProfile: Profile?,
    onToggleConnection: () -> Unit,
    onSelectMode: (ConnectionMode) -> Unit,
    onSelectRoutingOverride: (RoutingOverride) -> Unit,
    onOpenProfiles: () -> Unit,
    onOpenTailscale: () -> Unit,
    onProbeNow: () -> Unit,
) {
    val isConnected = runtime.phase == TunnelPhase.CONNECTED
    val isConnecting = runtime.phase == TunnelPhase.CONNECTING || runtime.phase == TunnelPhase.STOPPING
    val isError = runtime.phase == TunnelPhase.ERROR

    Column(modifier = Modifier.fillMaxSize()) {
        TopAppBar(
            title = {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Box(
                        modifier = Modifier
                            .size(30.dp)
                            .clip(RoundedCornerShape(9.dp))
                            .background(Brush.linearGradient(listOf(BrandCyan, BrandIndigo, BrandViolet))),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text("M", color = Color.White, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleMedium)
                    }
                    Text("Magicalane", fontWeight = FontWeight.Bold)
                }
            },
            actions = {
                StatusPill(
                    text = if (settings.connectionMode == ConnectionMode.VPN) "VPN Mode" else "Proxy Mode",
                    dotColor = if (isConnected) BrandEmerald else MaterialTheme.colorScheme.outline,
                )
                Spacer(Modifier.width(12.dp))
            },
            colors = TopAppBarDefaults.topAppBarColors(containerColor = Color.Transparent),
            windowInsets = WindowInsets(0),
        )

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            // Hero Connection Card
            item {
                HeroConnectCard(
                    phase = runtime.phase,
                    activeProfile = activeProfile,
                    uptimeSecs = runtime.stats.uptimeSecs,
                    activeRelays = runtime.stats.activeRelays,
                    socksPort = runtime.stats.socksPort.takeIf { it > 0 } ?: settings.localSocksPort,
                    mode = settings.connectionMode,
                    error = runtime.error,
                    onToggle = onToggleConnection,
                    onSelectProfile = onOpenProfiles,
                    onSelectMode = onSelectMode,
                )
            }

            // Live Throughput Tiles
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    MetricCard(
                        label = "Upload",
                        value = NetworkUtils.formatRate(runtime.txSpeedBytes),
                        subValue = "Total ${NetworkUtils.formatBytes(runtime.stats.txBytes)}",
                        icon = Icons.Rounded.ArrowUpward,
                        tint = BrandCyan,
                        modifier = Modifier.weight(1f),
                    )
                    MetricCard(
                        label = "Download",
                        value = NetworkUtils.formatRate(runtime.rxSpeedBytes),
                        subValue = "Total ${NetworkUtils.formatBytes(runtime.stats.rxBytes)}",
                        icon = Icons.Rounded.ArrowDownward,
                        tint = BrandViolet,
                        modifier = Modifier.weight(1f),
                    )
                }
            }

            // Routing Mode Quick Chips
            item {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    SectionHeader("Routing Mode")
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        RoutingOverride.entries.forEach { ov ->
                            FilterChip(
                                selected = settings.routingOverride == ov,
                                onClick = { onSelectRoutingOverride(ov) },
                                label = { Text(ov.label) },
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }
                }
            }

            // Tailscale Quick Status Card
            item {
                val ts = runtime.tailscale
                val (badgeText, badgeColor, subtitle) = when {
                    ts.running -> Triple(
                        "Connected",
                        BrandEmerald,
                        ts.selfIps.firstOrNull() ?: ts.selfDnsName.ifBlank { "Tailnet ready" },
                    )
                    ts.authUrl.isNotBlank() -> Triple(
                        "Sign In",
                        BrandAmber,
                        "Tap to finish Tailscale authentication",
                    )
                    settings.tailscaleEnabled && runtime.tailscaleStarting -> Triple(
                        "Connecting",
                        BrandCyan,
                        "Joining tailnet inside VPN…",
                    )
                    settings.tailscaleProxyFallback -> Triple(
                        "Via Server",
                        BrandIndigo,
                        "100.64.0.0/10 & *.ts.net routed through proxy",
                    )
                    settings.tailscaleEnabled -> Triple(
                        "Ready",
                        BrandCyan,
                        "Built-in Tailscale enabled for VPN",
                    )
                    else -> Triple(
                        "Off",
                        MaterialTheme.colorScheme.outline,
                        "Enable built-in Tailscale to keep tailnet active",
                    )
                }
                Surface(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(MaterialTheme.shapes.large)
                        .clickable(onClick = onOpenTailscale),
                    shape = MaterialTheme.shapes.large,
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                ) {
                    Row(
                        modifier = Modifier.padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Box(
                            modifier = Modifier
                                .size(42.dp)
                                .clip(RoundedCornerShape(14.dp))
                                .background(MaterialTheme.colorScheme.tertiaryContainer),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                Icons.Rounded.Hub,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onTertiaryContainer,
                            )
                        }
                        Spacer(Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text("Tailscale", style = MaterialTheme.typography.titleMedium)
                                StatusPill(text = badgeText, dotColor = badgeColor)
                            }
                            Spacer(Modifier.height(2.dp))
                            Text(
                                subtitle,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Icon(
                            Icons.Rounded.ChevronRight,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }

            // Server Pool & Health
            item {
                val pool = runtime.stats.pool
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    SectionHeader(
                        title = "Server Pool",
                        action = {
                            if (isConnected) {
                                TextButton(onClick = onProbeNow) {
                                    Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text("Probe")
                                }
                            }
                        },
                    )
                    if (pool == null || pool.servers.isEmpty()) {
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = MaterialTheme.shapes.large,
                            color = MaterialTheme.colorScheme.surfaceContainerLow,
                        ) {
                            Row(
                                modifier = Modifier.padding(16.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                Icon(Icons.Rounded.Dns, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                                Text(
                                    if (isConnecting) "Connecting to server pool…" else "Connect to view live server health & latency.",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    } else {
                        pool.servers.forEach { s ->
                            Surface(
                                modifier = Modifier.fillMaxWidth(),
                                shape = MaterialTheme.shapes.medium,
                                color = MaterialTheme.colorScheme.surfaceContainerLow,
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Box(
                                        modifier = Modifier
                                            .size(9.dp)
                                            .clip(CircleShape)
                                            .background(if (s.alive) BrandEmerald else BrandRose),
                                    )
                                    Spacer(Modifier.width(10.dp))
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(s.name, style = MaterialTheme.typography.titleSmall)
                                        Text(
                                            s.protocol.uppercase(),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                    StatusPill(
                                        text = s.latency_ms?.let { "${it} ms" } ?: if (s.alive) "Alive" else "Down",
                                        dotColor = if (s.alive) BrandEmerald else BrandRose,
                                    )
                                }
                            }
                        }
                        pool.groups.forEach { g ->
                            Surface(
                                modifier = Modifier.fillMaxWidth(),
                                shape = MaterialTheme.shapes.medium,
                                color = MaterialTheme.colorScheme.surfaceContainer,
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    Icon(Icons.Rounded.Speed, contentDescription = null, modifier = Modifier.size(18.dp), tint = MaterialTheme.colorScheme.primary)
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text("${g.name} (${g.gtype})", style = MaterialTheme.typography.labelLarge)
                                        Text(
                                            "Active: ${g.chosen ?: g.members.firstOrNull() ?: "—"}",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }

            item { Spacer(Modifier.height(12.dp)) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun HeroConnectCard(
    phase: TunnelPhase,
    activeProfile: Profile?,
    uptimeSecs: Long,
    activeRelays: Int,
    socksPort: Int,
    mode: ConnectionMode,
    error: String?,
    onToggle: () -> Unit,
    onSelectProfile: () -> Unit,
    onSelectMode: (ConnectionMode) -> Unit,
) {
    val isConnected = phase == TunnelPhase.CONNECTED
    val isBusy = phase == TunnelPhase.CONNECTING || phase == TunnelPhase.STOPPING
    val accent by animateColorAsState(
        targetValue = when (phase) {
            TunnelPhase.CONNECTED -> BrandEmerald
            TunnelPhase.CONNECTING, TunnelPhase.STOPPING -> BrandCyan
            TunnelPhase.ERROR -> BrandRose
            TunnelPhase.DISCONNECTED -> MaterialTheme.colorScheme.primary
        },
        animationSpec = tween(400),
        label = "accent",
    )

    val steadyScale by animateFloatAsState(
        targetValue = if (isConnected) 1.16f else 1f,
        animationSpec = tween(400),
        label = "steadyScale",
    )
    val pulseScale = if (isBusy) {
        val inf = rememberInfiniteTransition(label = "pulse")
        val v by inf.animateFloat(
            initialValue = 1f,
            targetValue = 1.18f,
            animationSpec = infiniteRepeatable(
                animation = tween(1600, easing = LinearEasing),
                repeatMode = RepeatMode.Reverse,
            ),
            label = "pulseScale",
        )
        v
    } else {
        steadyScale
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(28.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        tonalElevation = 2.dp,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(
                    Brush.verticalGradient(
                        listOf(
                            accent.copy(alpha = if (isConnected) 0.16f else 0.08f),
                            Color.Transparent,
                        ),
                    ),
                )
                .padding(20.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            // Segmented mode switch
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                ConnectionMode.entries.forEachIndexed { idx, m ->
                    SegmentedButton(
                        selected = mode == m,
                        onClick = { onSelectMode(m) },
                        shape = SegmentedButtonDefaults.itemShape(idx, ConnectionMode.entries.size),
                        enabled = !isConnected && !isBusy,
                        colors = SegmentedButtonDefaults.colors(
                            disabledActiveContainerColor = MaterialTheme.colorScheme.secondaryContainer,
                            disabledActiveContentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                            disabledInactiveContentColor = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f),
                        ),
                    ) {
                        Text(m.label)
                    }
                }
            }

            Spacer(Modifier.height(22.dp))

            // Animated power button
            Box(contentAlignment = Alignment.Center, modifier = Modifier.size(138.dp)) {
                Box(
                    modifier = Modifier
                        .size(116.dp)
                        .scale(pulseScale)
                        .clip(CircleShape)
                        .background(accent.copy(alpha = if (isConnected || isBusy) 0.18f else 0.08f)),
                )
                Surface(
                    modifier = Modifier
                        .size(100.dp)
                        .clip(CircleShape)
                        .clickable(enabled = !isBusy, onClick = onToggle),
                    shape = CircleShape,
                    color = accent,
                    shadowElevation = if (isConnected) 8.dp else 4.dp,
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        if (isBusy) {
                            CircularProgressIndicator(
                                color = Color.White,
                                strokeWidth = 3.dp,
                                modifier = Modifier.size(34.dp),
                            )
                        } else {
                            Icon(
                                Icons.Rounded.PowerSettingsNew,
                                contentDescription = if (isConnected) "Disconnect" else "Connect",
                                tint = Color.White,
                                modifier = Modifier.size(44.dp),
                            )
                        }
                    }
                }
            }

            Spacer(Modifier.height(14.dp))
            Text(
                when (phase) {
                    TunnelPhase.CONNECTED -> "Connected"
                    TunnelPhase.CONNECTING -> "Connecting…"
                    TunnelPhase.STOPPING -> "Disconnecting…"
                    TunnelPhase.ERROR -> "Connection Error"
                    TunnelPhase.DISCONNECTED -> "Disconnected"
                },
                style = MaterialTheme.typography.headlineSmall,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(Modifier.height(4.dp))
            Text(
                when {
                    isConnected && mode == ConnectionMode.VPN ->
                        "Uptime ${formatUptime(uptimeSecs)} • $activeRelays relays • SOCKS :$socksPort"
                    isConnected ->
                        "SOCKS5 / HTTP listening on :$socksPort • ${formatUptime(uptimeSecs)}"
                    activeProfile != null -> "Tap to start ${mode.label}"
                    else -> "Import a profile to get started"
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            if (!error.isNullOrBlank()) {
                Spacer(Modifier.height(12.dp))
                Surface(
                    shape = MaterialTheme.shapes.medium,
                    color = MaterialTheme.colorScheme.errorContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(
                            Icons.Rounded.ErrorOutline,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onErrorContainer,
                            modifier = Modifier.size(18.dp),
                        )
                        Text(
                            error,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                        )
                    }
                }
            }

            Spacer(Modifier.height(14.dp))
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(MaterialTheme.shapes.medium)
                    .clickable(onClick = onSelectProfile),
                shape = MaterialTheme.shapes.medium,
                color = MaterialTheme.colorScheme.surfaceContainerHigh,
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        Icons.Rounded.VpnKey,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(
                        activeProfile?.name ?: "Select or import a profile",
                        style = MaterialTheme.typography.labelLarge,
                        modifier = Modifier.weight(1f),
                    )
                    Icon(
                        Icons.Rounded.ChevronRight,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}
