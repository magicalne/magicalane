package com.magicalane.android.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.magicalane.android.core.NativeCore
import com.magicalane.android.tailscale.TailscaleBridge
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val LOG_TIME_RE = Regex("""^\[(\d{2}:\d{2}:\d{2})]""")

internal fun mergeLogLines(
    rustLogs: List<String>,
    tsLogs: List<String>,
    filter: String = "ALL",
): List<String> {
    data class Entry(val timeKey: String, val seq: Int, val line: String)
    val merged = ArrayList<Entry>(rustLogs.size + tsLogs.size)
    var seq = 0
    for (line in rustLogs) {
        val t = LOG_TIME_RE.find(line)?.groupValues?.get(1) ?: ""
        merged.add(Entry(t, seq++, line))
    }
    for (line in tsLogs) {
        val t = LOG_TIME_RE.find(line)?.groupValues?.get(1) ?: ""
        merged.add(Entry(t, seq++, line))
    }
    merged.sortWith(
        compareBy<Entry> { if (it.timeKey.isEmpty()) 1 else 0 }
            .thenBy { it.timeKey }
            .thenBy { it.seq },
    )
    val lines = merged.map { it.line }
    return when (filter) {
        "TSNET" -> lines.filter { it.contains(" tsnet:") }
        "INFO" -> lines.filter { it.contains("[INFO]") }
        "WARN" -> lines.filter { it.contains("[WARN]") || it.contains("[ERROR]") }
        "ERROR" -> lines.filter { it.contains("[ERROR]") }
        else -> lines
    }
}

private suspend fun fetchMergedLogs(): Pair<List<String>, List<String>> =
    withContext(Dispatchers.IO) {
        NativeCore.getLogs(400) to TailscaleBridge.getLogs(300)
    }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LogsScreen(onBack: () -> Unit, onMessage: (String) -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var rawRustLogs by remember { mutableStateOf<List<String>>(emptyList()) }
    var rawTsLogs by remember { mutableStateOf<List<String>>(emptyList()) }
    var filter by remember { mutableStateOf("ALL") }

    LaunchedEffect(Unit) {
        while (true) {
            val (rust, ts) = fetchMergedLogs()
            rawRustLogs = rust
            rawTsLogs = ts
            delay(1500)
        }
    }

    val allLogs = remember(rawRustLogs, rawTsLogs) {
        mergeLogLines(rawRustLogs, rawTsLogs, "ALL")
    }
    val shown = remember(rawRustLogs, rawTsLogs, filter) {
        mergeLogLines(rawRustLogs, rawTsLogs, filter).asReversed()
    }

    Scaffold(
        contentWindowInsets = WindowInsets(0),
        topBar = {
            TopAppBar(
                windowInsets = WindowInsets(0),
                title = { Text("Logs", fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
                    }
                },
                actions = {
                    IconButton(onClick = {
                        scope.launch {
                            val (rust, ts) = fetchMergedLogs()
                            rawRustLogs = rust
                            rawTsLogs = ts
                        }
                    }) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "Refresh")
                    }
                    IconButton(onClick = {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        cm.setPrimaryClip(ClipData.newPlainText("Magicalane Logs", allLogs.joinToString("\n")))
                        onMessage("Copied ${allLogs.size} log lines")
                    }) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy Logs")
                    }
                },
            )
        },
    ) { padding ->
        Column(modifier = Modifier.fillMaxSize().padding(padding)) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                listOf("ALL", "TSNET", "INFO", "WARN", "ERROR").forEach { lvl ->
                    FilterChip(
                        selected = filter == lvl,
                        onClick = { filter = lvl },
                        label = { Text(lvl) },
                    )
                }
            }
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(16.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                if (shown.isEmpty()) {
                    item {
                        Text(
                            "No log entries yet.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                } else {
                    items(shown) { line ->
                        val color = when {
                            line.contains("[ERROR]") -> MaterialTheme.colorScheme.error
                            line.contains("[WARN]") -> MaterialTheme.colorScheme.tertiary
                            else -> MaterialTheme.colorScheme.onSurface
                        }
                        Text(
                            line,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            lineHeight = 15.sp,
                            color = color,
                        )
                    }
                }
            }
        }
    }
}
