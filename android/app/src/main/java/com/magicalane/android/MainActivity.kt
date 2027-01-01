package com.magicalane.android

import android.Manifest
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.FolderCopy
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.ui.unit.dp
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.magicalane.android.core.ConnectionMode
import com.magicalane.android.core.NativeCore
import com.magicalane.android.core.Profile
import com.magicalane.android.data.AppSettings
import com.magicalane.android.data.ConfigSyncWorker
import com.magicalane.android.data.ProfileRepository
import com.magicalane.android.ui.screens.AppProxyScreen
import com.magicalane.android.ui.screens.HomeScreen
import com.magicalane.android.ui.screens.LogsScreen
import com.magicalane.android.ui.screens.ProfileEditorScreen
import com.magicalane.android.ui.screens.ProfilesScreen
import com.magicalane.android.ui.screens.QrScannerScreen
import com.magicalane.android.ui.screens.SettingsScreen
import com.magicalane.android.ui.screens.TailscaleScreen
import com.magicalane.android.ui.theme.MagicalaneTheme
import com.magicalane.android.vpn.MagicalaneProxyService
import com.magicalane.android.vpn.MagicalaneVpnService
import com.magicalane.android.vpn.TunnelPhase
import com.magicalane.android.vpn.VpnStateManager
import kotlinx.coroutines.launch
import java.io.File
import java.util.UUID

private sealed class Tab(val route: String, val label: String, val icon: ImageVector) {
    data object Home : Tab("home", "Home", Icons.Rounded.Home)
    data object Profiles : Tab("profiles", "Profiles", Icons.Rounded.FolderCopy)
    data object Tailscale : Tab("tailscale", "Tailscale", Icons.Rounded.Hub)
    data object Settings : Tab("settings", "Settings", Icons.Rounded.Settings)
}

class MainActivity : ComponentActivity() {
    private var pendingImportUri by mutableStateOf<Uri?>(null)
    private var pendingSharedText by mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        installSplashScreen()
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        captureIntent(intent)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
                PackageManager.PERMISSION_GRANTED
            ) {
                requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 100)
            }
        }

        val app = application as MagicalaneApp
        setContent {
            val settings by app.settingsRepository.settings.collectAsState(initial = AppSettings())
            MagicalaneTheme(themeMode = settings.themeMode, dynamicColor = settings.dynamicColor) {
                MagicalaneRoot(
                    app = app,
                    settings = settings,
                    pendingUri = pendingImportUri,
                    pendingText = pendingSharedText,
                    onConsumePending = {
                        pendingImportUri = null
                        pendingSharedText = null
                    },
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        captureIntent(intent)
    }

    private fun captureIntent(intent: Intent?) {
        if (intent == null) return
        when (intent.action) {
            Intent.ACTION_VIEW -> intent.data?.let { pendingImportUri = it }
            Intent.ACTION_SEND -> {
                val uri = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(Intent.EXTRA_STREAM)
                }
                if (uri != null) {
                    pendingImportUri = uri
                } else {
                    intent.getStringExtra(Intent.EXTRA_TEXT)?.let { pendingSharedText = it }
                }
            }
        }
    }
}

@Composable
private fun MagicalaneRoot(
    app: MagicalaneApp,
    settings: AppSettings,
    pendingUri: Uri?,
    pendingText: String?,
    onConsumePending: () -> Unit,
) {
    val nav = rememberNavController()
    val scope = rememberCoroutineScope()
    val snackbar = remember { SnackbarHostState() }
    val profiles by app.profileRepository.profiles.collectAsState()
    val certs by app.profileRepository.certs.collectAsState()
    val runtime by VpnStateManager.state.collectAsState()
    var isSyncing by remember { mutableStateOf(false) }
    var editingProfile by remember { mutableStateOf<Profile?>(null) }
    var attachCaProfile by remember { mutableStateOf<Profile?>(null) }
    var pendingExternalUri by remember { mutableStateOf<Uri?>(null) }
    var pendingExternalText by remember { mutableStateOf<String?>(null) }

    val activeProfile = remember(profiles, settings.activeProfileId) {
        profiles.firstOrNull { it.id == settings.activeProfileId } ?: profiles.firstOrNull()
    }

    fun showMsg(msg: String) {
        scope.launch { snackbar.showSnackbar(msg) }
    }

    fun navigateToTab(tab: Tab) {
        if (nav.currentDestination?.route == tab.route) return
        if (tab == Tab.Home) {
            if (!nav.popBackStack(Tab.Home.route, inclusive = false)) {
                nav.navigate(Tab.Home.route) {
                    popUpTo(nav.graph.findStartDestination().id) { inclusive = false }
                    launchSingleTop = true
                }
            }
        } else {
            nav.navigate(tab.route) {
                popUpTo(nav.graph.findStartDestination().id) { saveState = true }
                launchSingleTop = true
                restoreState = true
            }
        }
    }

    fun startConnection() {
        val target = activeProfile
        if (target == null) {
            showMsg("Import or create a profile first.")
            navigateToTab(Tab.Profiles)
            return
        }
        val svcIntent = if (settings.connectionMode == ConnectionMode.VPN) {
            Intent(app, MagicalaneVpnService::class.java).apply {
                action = MagicalaneVpnService.ACTION_START
                putExtra(MagicalaneVpnService.EXTRA_PROFILE_ID, target.id)
            }
        } else {
            Intent(app, MagicalaneProxyService::class.java).apply {
                action = MagicalaneProxyService.ACTION_START
                putExtra(MagicalaneProxyService.EXTRA_PROFILE_ID, target.id)
            }
        }
        ContextCompat.startForegroundService(app, svcIntent)
    }

    suspend fun activateProfile(profile: Profile) {
        app.settingsRepository.setActiveProfile(profile.id)
        app.profileRepository.applyTailscaleFromToml(profile.toml, app.settingsRepository)
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { res ->
        if (res.resultCode == android.app.Activity.RESULT_OK) {
            startConnection()
        } else {
            showMsg("VPN permission denied")
        }
    }

    val fileImportLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            scope.launch {
                val out = app.profileRepository.importFromUri(uri)
                when {
                    out.ok && out.profile != null -> {
                        activateProfile(out.profile)
                        showMsg("Imported ${out.profile.name}")
                    }
                    out.ok && out.certificate != null -> showMsg("Added CA cert ${out.certificate.name}")
                    else -> showMsg("Import failed: ${out.error}")
                }
            }
        }
    }

    val certAttachLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        val p = attachCaProfile
        attachCaProfile = null
        if (uri != null && p != null) {
            scope.launch {
                val bytes = app.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                if (bytes != null) {
                    val cname = uri.lastPathSegment?.substringAfterLast('/') ?: "ca.pem"
                    val out = app.profileRepository.attachCaToProfile(p.id, cname, bytes)
                    if (out.ok) showMsg("Attached CA cert to ${p.name}") else showMsg(out.error ?: "Failed")
                }
            }
        }
    }

    val certImportLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            scope.launch {
                val bytes = app.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                if (bytes != null) {
                    val cname = uri.lastPathSegment?.substringAfterLast('/') ?: "ca.pem"
                    app.profileRepository.addCertificate(cname, bytes)
                    showMsg("Added CA certificate")
                }
            }
        }
    }

    LaunchedEffect(pendingUri, pendingText) {
        if (pendingUri != null) {
            pendingExternalUri = pendingUri
            pendingExternalText = null
            onConsumePending()
        } else if (!pendingText.isNullOrBlank()) {
            pendingExternalUri = null
            pendingExternalText = pendingText
            onConsumePending()
        }
    }

    if (pendingExternalUri != null || pendingExternalText != null) {
        val extUri = pendingExternalUri
        val extText = pendingExternalText
        val rawDesc = extUri?.toString() ?: extText.orEmpty()
        val isHttp = rawDesc.contains("http://", ignoreCase = true)
        val isSubscribe = rawDesc.startsWith("magicalane://subscribe?", ignoreCase = true)
        AlertDialog(
            onDismissRequest = {
                pendingExternalUri = null
                pendingExternalText = null
            },
            title = { Text(if (extUri != null) "Import from link?" else "Import shared config?") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "Only import profiles from sources you trust. Importing will save this configuration and switch your active profile.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Text(
                        rawDesc.take(240) + if (rawDesc.length > 240) "…" else "",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (isHttp) {
                        Text(
                            "Warning: This URL uses unencrypted HTTP.",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                    if (isSubscribe) {
                        Text(
                            "Warning: This registers a recurring background sync URL.",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    val u = extUri
                    val t = extText
                    pendingExternalUri = null
                    pendingExternalText = null
                    scope.launch {
                        val out = if (u != null) {
                            app.profileRepository.importFromUri(u)
                        } else {
                            app.profileRepository.importFromText(t.orEmpty())
                        }
                        when {
                            out.ok && out.profile != null -> {
                                activateProfile(out.profile)
                                showMsg("Imported ${out.profile.name}")
                            }
                            out.ok && out.certificate != null -> showMsg("Added CA cert ${out.certificate.name}")
                            else -> showMsg("Import failed: ${out.error}")
                        }
                    }
                }) {
                    Text("Import")
                }
            },
            dismissButton = {
                TextButton(onClick = {
                    pendingExternalUri = null
                    pendingExternalText = null
                }) {
                    Text("Cancel")
                }
            },
        )
    }

    val tabs = listOf(Tab.Home, Tab.Profiles, Tab.Tailscale, Tab.Settings)
    val navBack by nav.currentBackStackEntryAsState()
    val currentRoute = navBack?.destination?.route
    val showBottomBar = currentRoute in tabs.map { it.route }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbar) },
        bottomBar = {
            if (showBottomBar) {
                NavigationBar {
                    tabs.forEach { tab ->
                        NavigationBarItem(
                            modifier = Modifier.testTag("nav_${tab.route}"),
                            selected = currentRoute == tab.route,
                            onClick = { navigateToTab(tab) },
                            icon = { Icon(tab.icon, contentDescription = tab.label) },
                            label = { Text(tab.label) },
                        )
                    }
                }
            }
        },
    ) { padding ->
        Box(modifier = Modifier.padding(padding)) {
            NavHost(navController = nav, startDestination = Tab.Home.route) {
                composable(Tab.Home.route) {
                    HomeScreen(
                        settings = settings,
                        runtime = runtime,
                        activeProfile = activeProfile,
                        onToggleConnection = {
                            if (runtime.phase == TunnelPhase.CONNECTED || runtime.phase == TunnelPhase.CONNECTING) {
                                VpnStateManager.requestStop(app)
                            } else if (settings.connectionMode == ConnectionMode.VPN) {
                                val prep = VpnService.prepare(app)
                                if (prep != null) vpnPermissionLauncher.launch(prep) else startConnection()
                            } else {
                                startConnection()
                            }
                        },
                        onSelectMode = { m -> scope.launch { app.settingsRepository.setConnectionMode(m) } },
                        onSelectRoutingOverride = { ov ->
                            scope.launch { app.settingsRepository.setRoutingOverride(ov) }
                            VpnStateManager.setRoutingOverride(ov)
                        },
                        onOpenProfiles = { navigateToTab(Tab.Profiles) },
                        onOpenTailscale = { navigateToTab(Tab.Tailscale) },
                        onProbeNow = {
                            NativeCore.probeNow()
                            showMsg("Probing servers…")
                        },
                    )
                }

                composable(Tab.Profiles.route) {
                    ProfilesScreen(
                        profiles = profiles,
                        certs = certs,
                        activeProfileId = activeProfile?.id,
                        isSyncing = isSyncing,
                        onSelectProfile = { p ->
                            scope.launch { activateProfile(p) }
                            showMsg("Selected ${p.name}")
                        },
                        onSyncAll = {
                            scope.launch {
                                isSyncing = true
                                val n = app.profileRepository.syncAll(
                                    localProxyPort = runtime.stats.socksPort.takeIf { it > 0 },
                                    settings = app.settingsRepository,
                                    activeProfileId = activeProfile?.id,
                                )
                                isSyncing = false
                                showMsg("Synced $n profile(s)")
                            }
                        },
                        onSyncOne = { p ->
                            scope.launch {
                                isSyncing = true
                                val out = app.profileRepository.syncProfile(p.id, runtime.stats.socksPort.takeIf { it > 0 })
                                if (out.ok && !out.unchanged && out.profile != null && out.profile.id == activeProfile?.id) {
                                    app.profileRepository.applyTailscaleFromToml(out.profile.toml, app.settingsRepository)
                                }
                                isSyncing = false
                                showMsg(if (out.ok) "Synced ${p.name}" else "Sync failed: ${out.error}")
                            }
                        },
                        onEditProfile = { p ->
                            editingProfile = p
                            nav.navigate("editor")
                        },
                        onDeleteProfile = { p ->
                            app.profileRepository.deleteProfile(p.id)
                            showMsg("Deleted ${p.name}")
                        },
                        onExportBundle = { p ->
                            val bytes = app.profileRepository.exportBundleBytes(p)
                            if (bytes.isNotEmpty()) {
                                val dir = File(app.cacheDir, "shared").apply { mkdirs() }
                                val outFile = File(dir, "${p.name.replace(Regex("[^a-zA-Z0-9._-]"), "_")}.mgl")
                                outFile.writeBytes(bytes)
                                val uri = FileProvider.getUriForFile(app, "${app.packageName}.fileprovider", outFile)
                                val share = Intent(Intent.ACTION_SEND).apply {
                                    type = "application/gzip"
                                    putExtra(Intent.EXTRA_STREAM, uri)
                                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                }
                                app.startActivity(Intent.createChooser(share, "Share .mgl bundle").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                            } else {
                                showMsg("Export failed")
                            }
                        },
                        onShareQrUri = { p -> app.profileRepository.exportShareUri(p) },
                        onAttachCa = { p ->
                            attachCaProfile = p
                            certAttachLauncher.launch(arrayOf("*/*"))
                        },
                        onOpenQrScanner = { nav.navigate("scanner") },
                        onImportFile = { fileImportLauncher.launch(arrayOf("*/*")) },
                        onImportClipboard = {
                            val cm = app.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            val text = cm.primaryClip?.getItemAt(0)?.text?.toString().orEmpty()
                            scope.launch {
                                val out = app.profileRepository.importFromText(text)
                                if (out.ok && out.profile != null) {
                                    activateProfile(out.profile)
                                    showMsg("Imported ${out.profile.name}")
                                } else if (out.ok && out.certificate != null) {
                                    showMsg("Added CA cert")
                                } else {
                                    showMsg(out.error ?: "Clipboard import failed")
                                }
                            }
                        },
                        onAddSubscription = { name, url, auth, viaProxy ->
                            scope.launch {
                                isSyncing = true
                                val proxyPort = if (viaProxy) runtime.stats.socksPort.takeIf { it > 0 } else null
                                val out = app.profileRepository.fetchAndImportUrl(
                                    url = url,
                                    nameHint = name.ifBlank { null },
                                    persistSubscription = true,
                                    authHeader = auth.ifBlank { null },
                                    proxyPort = proxyPort,
                                )
                                isSyncing = false
                                if (out.ok && out.profile != null) {
                                    val updated = out.profile.copy(syncViaProxy = viaProxy)
                                    app.profileRepository.addOrUpdateProfile(updated)
                                    activateProfile(updated)
                                    showMsg("Synced ${updated.name}")
                                } else {
                                    showMsg("Sync failed: ${out.error}")
                                }
                            }
                        },
                        onCreateManual = {
                            editingProfile = null
                            nav.navigate("editor")
                        },
                        onImportCertFile = { certImportLauncher.launch(arrayOf("*/*")) },
                        onDeleteCert = { c ->
                            app.profileRepository.deleteCertificate(c.id)
                            showMsg("Removed ${c.name}")
                        },
                    )
                }

                composable("editor") {
                    ProfileEditorScreen(
                        existing = editingProfile,
                        initialToml = ProfileRepository.starterTemplate(),
                        onBack = { nav.popBackStack() },
                        onSave = { name, toml, sourceUrl, authHeader, viaProxy ->
                            val ex = editingProfile
                            val id = ex?.id ?: UUID.randomUUID().toString()
                            val dir = ex?.dataDir ?: File(app.filesDir, "profiles/$id").apply { mkdirs() }.absolutePath
                            val profile = Profile(
                                id = id,
                                name = name,
                                toml = toml,
                                sourceUrl = sourceUrl,
                                authHeader = authHeader,
                                syncViaProxy = viaProxy,
                                dataDir = dir,
                                etag = ex?.etag,
                                lastSyncedAt = ex?.lastSyncedAt,
                            )
                            app.profileRepository.addOrUpdateProfile(profile)
                            scope.launch { activateProfile(profile) }
                            showMsg("Saved ${profile.name}")
                            nav.popBackStack()
                        },
                    )
                }

                composable("scanner") {
                    QrScannerScreen(
                        onBack = { nav.popBackStack() },
                        onResult = { scanned ->
                            nav.popBackStack()
                            scope.launch {
                                val out = app.profileRepository.importFromText(scanned)
                                if (out.ok && out.profile != null) {
                                    activateProfile(out.profile)
                                    showMsg("Imported ${out.profile.name}")
                                } else {
                                    showMsg("QR import failed: ${out.error}")
                                }
                            }
                        },
                        onError = ::showMsg,
                    )
                }

                composable(Tab.Tailscale.route) {
                    TailscaleScreen(
                        settings = settings,
                        status = runtime.tailscale,
                        starting = runtime.tailscaleStarting,
                        onToggleEnabled = { enabled ->
                            scope.launch {
                                app.settingsRepository.updateTailscale(enabled = enabled)
                                if (enabled) {
                                    VpnStateManager.startTailscale(
                                        context = app,
                                        hostname = settings.tailscaleHostname,
                                        authKey = settings.tailscaleAuthKey,
                                        controlUrl = settings.tailscaleControlUrl,
                                        acceptSubnets = settings.tailscaleAcceptSubnets,
                                        routeViaProxyFallback = settings.tailscaleProxyFallback,
                                    )
                                } else {
                                    VpnStateManager.stopTailscale(settings.tailscaleProxyFallback)
                                }
                            }
                        },
                        onUpdateConfig = { host, key, ctrl, dns, subnets, fb ->
                            scope.launch {
                                app.settingsRepository.updateTailscale(
                                    hostname = host,
                                    authKey = key,
                                    controlUrl = ctrl,
                                    magicDns = dns,
                                    acceptSubnets = subnets,
                                    proxyFallback = fb,
                                )
                                VpnStateManager.pushTailscaleToCore(runtime.tailscale, fb)
                            }
                        },
                        onConnectNow = { host, key, ctrl ->
                            scope.launch {
                                app.settingsRepository.updateTailscale(
                                    enabled = true,
                                    hostname = host,
                                    authKey = key,
                                    controlUrl = ctrl,
                                )
                            }
                            VpnStateManager.startTailscale(
                                context = app,
                                hostname = host,
                                authKey = key,
                                controlUrl = ctrl,
                                acceptSubnets = settings.tailscaleAcceptSubnets,
                                routeViaProxyFallback = settings.tailscaleProxyFallback,
                            )
                        },
                        onStopNow = { VpnStateManager.stopTailscale(settings.tailscaleProxyFallback) },
                        onLogout = { VpnStateManager.logoutTailscale(settings.tailscaleProxyFallback) },
                        onRefresh = { VpnStateManager.refreshTailscaleStatus(settings.tailscaleProxyFallback, app) },
                        onMessage = ::showMsg,
                    )
                }

                composable(Tab.Settings.route) {
                    SettingsScreen(
                        settings = settings,
                        socksPort = runtime.stats.socksPort,
                        onUpdatePort = { scope.launch { app.settingsRepository.setLocalSocksPort(it) } },
                        onToggleAllowLan = { scope.launch { app.settingsRepository.setAllowLan(it) } },
                        onToggleIpv6 = { scope.launch { app.settingsRepository.setEnableIpv6(it) } },
                        onUpdateMtu = { scope.launch { app.settingsRepository.setMtu(it) } },
                        onToggleDropDot853 = { scope.launch { app.settingsRepository.setDropDot853(it) } },
                        onToggleAutoReconnect = { scope.launch { app.settingsRepository.setAutoReconnect(it) } },
                        onToggleStartOnBoot = { scope.launch { app.settingsRepository.setStartOnBoot(it) } },
                        onSelectTheme = { scope.launch { app.settingsRepository.setThemeMode(it) } },
                        onToggleDynamicColor = { scope.launch { app.settingsRepository.setDynamicColor(it) } },
                        onSelectSyncHours = {
                            scope.launch {
                                app.settingsRepository.setAutoSyncHours(it)
                                ConfigSyncWorker.schedule(app, it)
                            }
                        },
                        onOpenAppProxy = { nav.navigate("apps") },
                        onOpenLogs = { nav.navigate("logs") },
                    )
                }

                composable("apps") {
                    AppProxyScreen(
                        mode = settings.appProxyMode,
                        selectedPackages = settings.selectedAppPackages,
                        onUpdate = { m, pkgs -> scope.launch { app.settingsRepository.setAppProxy(m, pkgs) } },
                        onBack = { nav.popBackStack() },
                    )
                }

                composable("logs") {
                    LogsScreen(onBack = { nav.popBackStack() }, onMessage = ::showMsg)
                }
            }
        }
    }
}
