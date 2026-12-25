package com.magicalane.android

import com.magicalane.android.core.ValidateResponse
import com.magicalane.android.core.ValidateTailscale
import com.magicalane.android.data.AppSettings
import com.magicalane.android.data.ProfileRepository
import com.magicalane.android.data.SettingsRepository
import kotlinx.serialization.json.Json
import com.magicalane.android.ui.screens.applyVisualEditsToToml
import com.magicalane.android.vpn.NetworkUtils
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.IOException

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
}
