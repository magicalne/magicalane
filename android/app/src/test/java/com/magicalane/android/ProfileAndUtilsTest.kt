package com.magicalane.android

import com.magicalane.android.core.StartResponse
import com.magicalane.android.core.TailscaleStatus
import com.magicalane.android.core.ValidateResponse
import com.magicalane.android.core.ValidateTailscale
import com.magicalane.android.data.AppSettings
import com.magicalane.android.data.ProfileRepository
import com.magicalane.android.data.SettingsRepository
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import com.magicalane.android.ui.screens.applyVisualEditsToToml
import com.magicalane.android.ui.screens.mergeLogLines
import com.magicalane.android.ui.screens.resolveTailscaleStatusLabel
import com.magicalane.android.vpn.InterfaceSnapshot
import com.magicalane.android.vpn.NetworkUtils
import com.magicalane.android.vpn.TailscaleLaunchConfig
import com.magicalane.android.vpn.isTailscaleLoginError
import com.magicalane.android.vpn.shouldKeepExistingTailscale
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.IOException
import java.net.SocketException

class ProfileAndUtilsTest {
    @Test
    fun queryParamDecodesUrls() {
        val uri = "magicalane://fetch?url=http%3A%2F%2F192.168.1.2%3A9999%2Fabc%2Fprofile.mgl"
        assertEquals(
            "http://192.168.1.2:9999/abc/profile.mgl",
            ProfileRepository.queryParam(uri, "url"),
        )
    }

    @Test
    fun starterTemplateContainsInlineKind() {
        val t = ProfileRepository.starterTemplate("example.com", 4433, "pw")
        assertTrue(t.contains("kind = { Client = {"))
        assertTrue(t.contains("host = \"example.com\""))
    }

    @Test
    fun byteFormattingScalesCleanly() {
        assertEquals("512 B", NetworkUtils.formatBytes(512))
        assertEquals("1.0 KB", NetworkUtils.formatBytes(1024))
        assertEquals("2.0 MB", NetworkUtils.formatBytes(2 * 1024 * 1024))
    }

    @Test
    fun readBoundedBytesAcceptsWithinLimit() {
        val data = ByteArray(1024) { it.toByte() }
        val read = ProfileRepository.readBoundedBytes(ByteArrayInputStream(data), 1024)
        assertEquals(1024, read.size)
    }

    @Test(expected = IOException::class)
    fun readBoundedBytesRejectsOversizedInput() {
        val data = ByteArray(2048) { 0x42 }
        ProfileRepository.readBoundedBytes(ByteArrayInputStream(data), 1024)
    }

    @Test
    fun visualEditorHandlesDollarAndBackslashWithoutCrashing() {
        val starter = ProfileRepository.starterTemplate("example.com", 4433, "oldpw")
        val updated = applyVisualEditsToToml(
            tomlText = starter,
            password = "p\$w\\1\"\$2",
            host = "host\$1\\test",
            port = "8443",
            protocol = "quic",
            socksPort = "1081",
            dnsMode = "fakeip",
            congestion = "bbr",
        )
        assertTrue(updated.contains("password = \"p\$w\\\\1\\\"\$2\""))
        assertTrue(updated.contains("host = \"host\$1\\\\test\""))
        assertTrue(updated.contains("port = 8443"))
    }

    @Test
    fun validateResponseParsesOptionalTailscaleBlock() {
        val withTs = """
            {
              "ok": true,
              "servers": [],
              "groups": [],
              "rulesCount": 1,
              "dnsMode": "fakeip",
              "mode": "tun",
              "socks5Port": 1080,
              "warnings": [],
              "tailscale": {
                "enabled": true,
                "controlUrl": "https://headscale.example.com",
                "authKey": "hskey-test",
                "magicDns": true,
                "acceptSubnets": true
              }
            }
        """.trimIndent()
        val json = Json {
            ignoreUnknownKeys = true
            isLenient = true
            encodeDefaults = true
            coerceInputValues = true
        }
        val parsed = json.decodeFromString<ValidateResponse>(withTs)
        assertTrue(parsed.ok)
        assertEquals(true, parsed.tailscale?.enabled)
        assertEquals("https://headscale.example.com", parsed.tailscale?.controlUrl)
        assertEquals("hskey-test", parsed.tailscale?.authKey)
        assertEquals(null, parsed.tailscale?.hostname)
        assertEquals(true, parsed.tailscale?.magicDns)
        assertEquals(true, parsed.tailscale?.acceptSubnets)

        val withoutTs = """{"ok":true,"servers":[],"groups":[],"rulesCount":0,"dnsMode":"fakeip","mode":"tun","socks5Port":1080,"warnings":[]}"""
        val parsedNoTs = json.decodeFromString<ValidateResponse>(withoutTs)
        assertEquals(null, parsedNoTs.tailscale)
    }

    @Test
    fun mergeProfileTailscalePreservesBlankAuthKeyAndHostnameAndClearsExplicitEmptyControlUrl() {
        val current = AppSettings(
            tailscaleEnabled = true,
            tailscaleHostname = "pixel-9",
            tailscaleAuthKey = "hskey-existing",
            tailscaleControlUrl = "https://hs.example.com",
            tailscaleMagicDns = true,
            tailscaleAcceptSubnets = true,
            tailscaleProxyFallback = false,
        )
        val merged = SettingsRepository.mergeProfileTailscale(
            current,
            ValidateTailscale(
                enabled = false,
                controlUrl = "",
                authKey = "   ",
                hostname = "",
                acceptSubnets = false,
            ),
        )
        assertEquals(false, merged.tailscaleEnabled)
        assertEquals("pixel-9", merged.tailscaleHostname)
        assertEquals("hskey-existing", merged.tailscaleAuthKey)
        assertEquals("", merged.tailscaleControlUrl)
        assertEquals(true, merged.tailscaleMagicDns)
        assertEquals(false, merged.tailscaleAcceptSubnets)
        assertEquals(false, merged.tailscaleProxyFallback)
    }

    @Test
    fun collectInterfacesSafelyIsolatesSocketException() {
        val collected = NetworkUtils.collectInterfacesSafely(
            sequenceOf(
                { throw SocketException("Permission denied on rmnet_ipa0") },
                { InterfaceSnapshot(name = "rmnet_data1", index = 12, mtu = 1460, isDefault = true, addrs = listOf("10.10.10.2/24")) },
                { null },
                { InterfaceSnapshot(name = "v4-rmnet_data1", index = 13, mtu = 1432, addrs = listOf("192.0.0.4/32")) },
            ),
        )
        assertEquals(2, collected.size)
        assertEquals("rmnet_data1", collected[0].name)
        assertEquals("v4-rmnet_data1", collected[1].name)
    }

    @Test
    fun serializeInterfacesJsonFiltersMergesAndGuaranteesLoopback() {
        val raw = NetworkUtils.serializeInterfacesJson(
            listOf(
                InterfaceSnapshot(name = "rmnet_data1", index = 12, mtu = 1460, up = true, isDefault = true, addrs = listOf("10.10.10.2/24")),
                InterfaceSnapshot(name = "rmnet_data1", index = 0, mtu = 1500, up = false, isDefault = false, addrs = listOf("2409:8900::1/64")),
                InterfaceSnapshot(name = "v4-rmnet_data1", index = 13, mtu = 1432, up = true, addrs = listOf("192.0.0.4/32")),
                InterfaceSnapshot(name = "tun0", index = 99, mtu = 1500, up = true, addrs = listOf("198.18.255.254/32")),
                InterfaceSnapshot(name = "dummy0", index = 5, mtu = 1500, up = true, addrs = listOf("10.0.0.1/32")),
                InterfaceSnapshot(name = "r_rmnet_data0", index = 7, mtu = 1500, up = true, addrs = listOf("10.0.0.2/32")),
            ),
        )
        val arr = Json.parseToJsonElement(raw).jsonArray
        val byName = arr.associateBy { it.jsonObject["name"]!!.jsonPrimitive.content }
        assertTrue("rmnet_data1" in byName)
        assertTrue("v4-rmnet_data1" in byName)
        assertTrue("lo" in byName)
        assertFalse("tun0" in byName)
        assertFalse("dummy0" in byName)
        assertFalse("r_rmnet_data0" in byName)

        val rmnet = byName["rmnet_data1"]!!.jsonObject
        assertEquals("true", rmnet["default"]?.jsonPrimitive?.content)
        assertEquals("true", rmnet["up"]?.jsonPrimitive?.content)
        assertEquals("1460", rmnet["mtu"]?.jsonPrimitive?.content)
        assertEquals(
            listOf("10.10.10.2/24", "2409:8900::1/64"),
            rmnet["addrs"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
    }

    @Test
    fun startResponseAndTailscaleStatusDecodeNewFields() {
        val json = Json {
            ignoreUnknownKeys = true
            isLenient = true
            encodeDefaults = true
            coerceInputValues = true
        }
        val start = json.decodeFromString<StartResponse>(
            """{"ok":true,"socksPort":1080,"socksUser":"mgl","socksPass":"pw123","serverIps":["1.2.3.4"]}""",
        )
        assertEquals(1080, start.socksPort)
        assertEquals("mgl", start.socksUser)
        assertEquals("pw123", start.socksPass)

        val st = json.decodeFromString<TailscaleStatus>(
            """{"backendState":"NoState","running":false,"health":["control unreachable","dns degraded"]}""",
        )
        assertEquals("NoState", st.backendState)
        assertEquals(listOf("control unreachable", "dns degraded"), st.health)
    }

    @Test
    fun mergeLogLinesOrdersChronologicallyAndFilters() {
        val rustLogs = listOf(
            "[10:00:01] [INFO] core: starting tunnel",
            "[10:00:03] [ERROR] core: dial failed",
        )
        val tsLogs = listOf(
            "[10:00:02] [WARN] tsnet: control retry",
            "[10:00:04] [INFO] tsnet: state Running",
        )
        val all = mergeLogLines(rustLogs, tsLogs, "ALL")
        assertEquals(
            listOf(
                "[10:00:01] [INFO] core: starting tunnel",
                "[10:00:02] [WARN] tsnet: control retry",
                "[10:00:03] [ERROR] core: dial failed",
                "[10:00:04] [INFO] tsnet: state Running",
            ),
            all,
        )
        assertEquals(
            listOf(
                "[10:00:02] [WARN] tsnet: control retry",
                "[10:00:04] [INFO] tsnet: state Running",
            ),
            mergeLogLines(rustLogs, tsLogs, "TSNET"),
        )
        assertEquals(
            listOf(
                "[10:00:02] [WARN] tsnet: control retry",
                "[10:00:03] [ERROR] core: dial failed",
            ),
            mergeLogLines(rustLogs, tsLogs, "WARN"),
        )
        assertEquals(
            listOf("[10:00:03] [ERROR] core: dial failed"),
            mergeLogLines(rustLogs, tsLogs, "ERROR"),
        )
    }

    @Test
    fun resolveTailscaleStatusLabelSurfacesAuthErrors() {
        val loginErr = TailscaleStatus(
            backendState = "NoState",
            running = false,
            socksPort = 44841,
            health = listOf("You are logged out. The last login error was: invalid pre auth key"),
        )
        assertTrue(isTailscaleLoginError(loginErr))
        assertEquals("Auth Error", resolveTailscaleStatusLabel(loginErr, starting = false))
        assertEquals("Auth Error", resolveTailscaleStatusLabel(loginErr, starting = true))

        val warmingUp = TailscaleStatus(
            backendState = "NoState",
            running = false,
            socksPort = 44841,
            health = listOf("Tailscale is starting. Please wait."),
        )
        assertFalse(isTailscaleLoginError(warmingUp))
        assertEquals("Connecting", resolveTailscaleStatusLabel(warmingUp, starting = false))

        assertEquals("Running", resolveTailscaleStatusLabel(TailscaleStatus(backendState = "Running", running = true, socksPort = 44841), starting = false))
        assertEquals("Needs Login", resolveTailscaleStatusLabel(TailscaleStatus(backendState = "NeedsLogin", authUrl = "https://login.example", socksPort = 44841), starting = false))
        assertEquals("Error", resolveTailscaleStatusLabel(TailscaleStatus(backendState = "Error", error = "boom"), starting = false))
        assertEquals("Stopped", resolveTailscaleStatusLabel(TailscaleStatus(backendState = "Stopped"), starting = false))
    }

    @Test
    fun shouldKeepExistingTailscaleChecksPortsConfigAndHealth() {
        val cfg = TailscaleLaunchConfig(hostname = "pixel-9", controlUrl = "https://hs.example.com", acceptSubnets = true)
        val running = TailscaleStatus(backendState = "Running", running = true, socksPort = 44841)
        val connecting = TailscaleStatus(backendState = "NoState", running = false, socksPort = 44841)
        val authErr = TailscaleStatus(
            backendState = "NoState",
            running = false,
            socksPort = 44841,
            health = listOf("You are logged out. The last login error was: invalid pre auth key"),
        )

        assertTrue(shouldKeepExistingTailscale(running, cfg, cfg))
        assertTrue(shouldKeepExistingTailscale(connecting, cfg, cfg))
        assertFalse(shouldKeepExistingTailscale(authErr, cfg, cfg))
        assertFalse(shouldKeepExistingTailscale(running.copy(socksPort = 0), cfg, cfg))
        assertFalse(shouldKeepExistingTailscale(running, null, cfg))
        assertFalse(shouldKeepExistingTailscale(running, cfg, cfg.copy(controlUrl = "https://other.example.com")))
        assertFalse(shouldKeepExistingTailscale(running, cfg, cfg.copy(acceptSubnets = false)))
        assertFalse(shouldKeepExistingTailscale(TailscaleStatus(backendState = "Stopped", socksPort = 44841), cfg, cfg))
    }
}
