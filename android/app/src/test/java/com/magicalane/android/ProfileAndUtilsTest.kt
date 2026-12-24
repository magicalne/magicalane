package com.magicalane.android

import com.magicalane.android.data.ProfileRepository
import com.magicalane.android.vpn.NetworkUtils
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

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
}
