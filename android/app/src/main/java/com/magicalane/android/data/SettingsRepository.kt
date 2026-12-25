package com.magicalane.android.data

import android.content.Context
import android.os.Build
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.magicalane.android.core.AppProxyMode
import com.magicalane.android.core.ConnectionMode
import com.magicalane.android.core.RoutingOverride
import com.magicalane.android.core.ThemeMode
import com.magicalane.android.core.ValidateTailscale
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

private val Context.settingsStore by preferencesDataStore("magicalane_settings")

data class AppSettings(
    val activeProfileId: String? = null,
    val connectionMode: ConnectionMode = ConnectionMode.VPN,
    val routingOverride: RoutingOverride = RoutingOverride.RULES,
    val localSocksPort: Int = 1080,
    val allowLan: Boolean = false,
    val enableIpv6: Boolean = true,
    val mtu: Int = 1500,
    val dropDot853: Boolean = true,
    val autoReconnect: Boolean = true,
    val startOnBoot: Boolean = false,
    val appProxyMode: AppProxyMode = AppProxyMode.BLOCKLIST,
    val selectedAppPackages: Set<String> = emptySet(),
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    val dynamicColor: Boolean = true,
    val autoSyncIntervalHours: Int = 12,
    val tailscaleEnabled: Boolean = false,
    val tailscaleHostname: String = defaultHostname(),
    val tailscaleAuthKey: String = "",
    val tailscaleControlUrl: String = "",
    val tailscaleMagicDns: Boolean = true,
    val tailscaleAcceptSubnets: Boolean = true,
    val tailscaleProxyFallback: Boolean = false,
)

private fun defaultHostname(): String {
    val raw = Build.MODEL.lowercase().replace(Regex("[^a-z0-9-]"), "-").trim('-')
    return if (raw.isBlank()) "magicalane-android" else "magicalane-${raw.take(24)}"
}

class SettingsRepository(private val context: Context) {
    private object Keys {
        val ACTIVE_PROFILE_ID = stringPreferencesKey("active_profile_id")
        val CONNECTION_MODE = stringPreferencesKey("connection_mode")
        val ROUTING_OVERRIDE = intPreferencesKey("routing_override")
        val LOCAL_SOCKS_PORT = intPreferencesKey("local_socks_port")
        val ALLOW_LAN = booleanPreferencesKey("allow_lan")
        val ENABLE_IPV6 = booleanPreferencesKey("enable_ipv6")
        val MTU = intPreferencesKey("mtu")
        val DROP_DOT_853 = booleanPreferencesKey("drop_dot_853")
        val AUTO_RECONNECT = booleanPreferencesKey("auto_reconnect")
        val START_ON_BOOT = booleanPreferencesKey("start_on_boot")
        val APP_PROXY_MODE = stringPreferencesKey("app_proxy_mode")
        val SELECTED_APPS = stringSetPreferencesKey("selected_apps")
        val THEME_MODE = stringPreferencesKey("theme_mode")
        val DYNAMIC_COLOR = booleanPreferencesKey("dynamic_color")
        val AUTO_SYNC_HOURS = intPreferencesKey("auto_sync_hours")
        val TS_ENABLED = booleanPreferencesKey("ts_enabled")
        val TS_HOSTNAME = stringPreferencesKey("ts_hostname")
        val TS_AUTH_KEY = stringPreferencesKey("ts_auth_key")
        val TS_CONTROL_URL = stringPreferencesKey("ts_control_url")
        val TS_MAGIC_DNS = booleanPreferencesKey("ts_magic_dns")
        val TS_ACCEPT_SUBNETS = booleanPreferencesKey("ts_accept_subnets")
        val TS_PROXY_FALLBACK = booleanPreferencesKey("ts_proxy_fallback")
    }

    val settings: Flow<AppSettings> = context.settingsStore.data.map { p ->
        AppSettings(
            activeProfileId = p[Keys.ACTIVE_PROFILE_ID],
            connectionMode = ConnectionMode.entries.firstOrNull { it.id == p[Keys.CONNECTION_MODE] }
                ?: ConnectionMode.VPN,
            routingOverride = RoutingOverride.entries.firstOrNull { it.code == p[Keys.ROUTING_OVERRIDE] }
                ?: RoutingOverride.RULES,
            localSocksPort = p[Keys.LOCAL_SOCKS_PORT] ?: 1080,
            allowLan = p[Keys.ALLOW_LAN] ?: false,
            enableIpv6 = p[Keys.ENABLE_IPV6] ?: true,
            mtu = p[Keys.MTU] ?: 1500,
            dropDot853 = p[Keys.DROP_DOT_853] ?: true,
            autoReconnect = p[Keys.AUTO_RECONNECT] ?: true,
            startOnBoot = p[Keys.START_ON_BOOT] ?: false,
            appProxyMode = AppProxyMode.entries.firstOrNull { it.id == p[Keys.APP_PROXY_MODE] }
                ?: AppProxyMode.BLOCKLIST,
            selectedAppPackages = p[Keys.SELECTED_APPS] ?: emptySet(),
            themeMode = ThemeMode.entries.firstOrNull { it.id == p[Keys.THEME_MODE] }
                ?: ThemeMode.SYSTEM,
            dynamicColor = p[Keys.DYNAMIC_COLOR] ?: true,
            autoSyncIntervalHours = p[Keys.AUTO_SYNC_HOURS] ?: 12,
            tailscaleEnabled = p[Keys.TS_ENABLED] ?: false,
            tailscaleHostname = p[Keys.TS_HOSTNAME] ?: defaultHostname(),
            tailscaleAuthKey = p[Keys.TS_AUTH_KEY] ?: "",
            tailscaleControlUrl = p[Keys.TS_CONTROL_URL] ?: "",
            tailscaleMagicDns = p[Keys.TS_MAGIC_DNS] ?: true,
            tailscaleAcceptSubnets = p[Keys.TS_ACCEPT_SUBNETS] ?: true,
            tailscaleProxyFallback = p[Keys.TS_PROXY_FALLBACK] ?: false,
        )
    }

    suspend fun current(): AppSettings = settings.first()

    suspend fun setActiveProfile(id: String?) {
        context.settingsStore.edit { p ->
            if (id == null) p.remove(Keys.ACTIVE_PROFILE_ID) else p[Keys.ACTIVE_PROFILE_ID] = id
        }
    }

    suspend fun setConnectionMode(mode: ConnectionMode) {
        context.settingsStore.edit { it[Keys.CONNECTION_MODE] = mode.id }
    }

    suspend fun setRoutingOverride(mode: RoutingOverride) {
        context.settingsStore.edit { it[Keys.ROUTING_OVERRIDE] = mode.code }
    }

    suspend fun setLocalSocksPort(port: Int) {
        context.settingsStore.edit { it[Keys.LOCAL_SOCKS_PORT] = port.coerceIn(1024, 65535) }
    }

    suspend fun setAllowLan(allow: Boolean) {
        context.settingsStore.edit { it[Keys.ALLOW_LAN] = allow }
    }

    suspend fun setEnableIpv6(enabled: Boolean) {
        context.settingsStore.edit { it[Keys.ENABLE_IPV6] = enabled }
    }

    suspend fun setMtu(mtu: Int) {
        context.settingsStore.edit { it[Keys.MTU] = mtu.coerceIn(1280, 9000) }
    }

    suspend fun setDropDot853(drop: Boolean) {
        context.settingsStore.edit { it[Keys.DROP_DOT_853] = drop }
    }

    suspend fun setAutoReconnect(enabled: Boolean) {
        context.settingsStore.edit { it[Keys.AUTO_RECONNECT] = enabled }
    }

    suspend fun setStartOnBoot(enabled: Boolean) {
        context.settingsStore.edit { it[Keys.START_ON_BOOT] = enabled }
    }

    suspend fun setAppProxy(mode: AppProxyMode, packages: Set<String>) {
        context.settingsStore.edit {
            it[Keys.APP_PROXY_MODE] = mode.id
            it[Keys.SELECTED_APPS] = packages
        }
    }

    suspend fun setThemeMode(mode: ThemeMode) {
        context.settingsStore.edit { it[Keys.THEME_MODE] = mode.id }
    }

    suspend fun setDynamicColor(enabled: Boolean) {
        context.settingsStore.edit { it[Keys.DYNAMIC_COLOR] = enabled }
    }

    suspend fun setAutoSyncHours(hours: Int) {
        context.settingsStore.edit { it[Keys.AUTO_SYNC_HOURS] = hours }
    }

    suspend fun updateTailscale(
        enabled: Boolean? = null,
        hostname: String? = null,
        authKey: String? = null,
        controlUrl: String? = null,
        magicDns: Boolean? = null,
        acceptSubnets: Boolean? = null,
        proxyFallback: Boolean? = null,
    ) {
        context.settingsStore.edit { p ->
            enabled?.let { p[Keys.TS_ENABLED] = it }
            hostname?.let { p[Keys.TS_HOSTNAME] = it.trim() }
            authKey?.let { p[Keys.TS_AUTH_KEY] = it.trim() }
            controlUrl?.let { p[Keys.TS_CONTROL_URL] = it.trim() }
            magicDns?.let { p[Keys.TS_MAGIC_DNS] = it }
            acceptSubnets?.let { p[Keys.TS_ACCEPT_SUBNETS] = it }
            proxyFallback?.let { p[Keys.TS_PROXY_FALLBACK] = it }
        }
    }

    /** Apply optional `[tailscale]` settings from an imported/synced client TOML profile. */
    suspend fun applyProfileTailscale(ts: ValidateTailscale) {
        val merged = mergeProfileTailscale(current(), ts)
        updateTailscale(
            enabled = merged.tailscaleEnabled,
            hostname = merged.tailscaleHostname,
            authKey = merged.tailscaleAuthKey,
            controlUrl = merged.tailscaleControlUrl,
            magicDns = merged.tailscaleMagicDns,
            acceptSubnets = merged.tailscaleAcceptSubnets,
            proxyFallback = merged.tailscaleProxyFallback,
        )
    }

    companion object {
        /**
         * Pure merge rule for applying `[tailscale]` from TOML:
         * - Omitted (`null`) fields keep existing values.
         * - Blank `authKey`/`hostname` keep existing values.
         * - Explicit `controlUrl = ""` clears any prior Headscale URL.
         */
        fun mergeProfileTailscale(current: AppSettings, ts: ValidateTailscale): AppSettings = current.copy(
            tailscaleEnabled = ts.enabled ?: current.tailscaleEnabled,
            tailscaleHostname = ts.hostname?.trim()?.takeIf { it.isNotEmpty() } ?: current.tailscaleHostname,
            tailscaleAuthKey = ts.authKey?.trim()?.takeIf { it.isNotEmpty() } ?: current.tailscaleAuthKey,
            tailscaleControlUrl = ts.controlUrl?.trim() ?: current.tailscaleControlUrl,
            tailscaleMagicDns = ts.magicDns ?: current.tailscaleMagicDns,
            tailscaleAcceptSubnets = ts.acceptSubnets ?: current.tailscaleAcceptSubnets,
            tailscaleProxyFallback = ts.proxyFallback ?: current.tailscaleProxyFallback,
        )
    }
}
