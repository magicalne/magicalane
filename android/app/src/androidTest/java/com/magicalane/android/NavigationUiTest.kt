package com.magicalane.android

import android.Manifest
import android.os.Build
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.printToString
import androidx.test.rule.GrantPermissionRule
import org.junit.Rule
import org.junit.Test

class NavigationUiTest {
    @get:Rule(order = 0)
    val permissionRule: GrantPermissionRule = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        GrantPermissionRule.grant(Manifest.permission.POST_NOTIFICATIONS)
    } else {
        GrantPermissionRule.grant()
    }

    @get:Rule(order = 1)
    val rule = createAndroidComposeRule<MainActivity>()

    private fun waitForText(text: String) {
        try {
            rule.waitUntil(timeoutMillis = 10_000) {
                rule.onAllNodes(hasText(text), useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()
            }
            rule.onNode(hasText(text), useUnmergedTree = true).assertIsDisplayed()
        } catch (t: Throwable) {
            throw AssertionError(
                "Missing '$text'. Semantics tree:\n${rule.onRoot(useUnmergedTree = true).printToString()}",
                t,
            )
        }
    }

    @Test
    fun bottomTabsNavigateSmoothly() {
        waitForText("Magicalane")
        waitForText("Disconnected")

        rule.onNodeWithTag("nav_profiles").performClick()
        waitForText("Import")

        rule.onNodeWithTag("nav_tailscale").performClick()
        waitForText("Built-in Tailscale (tsnet)")

        rule.onNodeWithTag("nav_settings").performClick()
        waitForText("VPN & Proxy")

        rule.onNodeWithTag("nav_home").performClick()
        waitForText("Routing Mode")
    }
}
