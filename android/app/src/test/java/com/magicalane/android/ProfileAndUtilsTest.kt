package com.magicalane.android

import com.magicalane.android.data.ProfileRepository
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
}
