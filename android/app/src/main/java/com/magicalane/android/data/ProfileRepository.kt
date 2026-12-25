package com.magicalane.android.data

import android.content.Context
import android.net.Uri
import android.util.Base64
import com.magicalane.android.core.CaCertificate
import com.magicalane.android.core.NativeCore
import com.magicalane.android.core.Profile
import com.magicalane.android.core.ValidateResponse
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URLDecoder
import java.util.UUID
import java.util.concurrent.TimeUnit

data class ImportOutcome(
    val ok: Boolean,
    val profile: Profile? = null,
    val certificate: CaCertificate? = null,
    val warnings: List<String> = emptyList(),
    val error: String? = null,
    val unchanged: Boolean = false,
)

class ProfileRepository(private val context: Context) {
    private val profilesDir = File(context.filesDir, "profiles").apply { mkdirs() }
    private val certsDir = File(context.filesDir, "ca_certs").apply { mkdirs() }
    private val profilesIndex = File(context.filesDir, "profiles.json")
    private val certsIndex = File(context.filesDir, "ca_certs.json")

    private val _profiles = MutableStateFlow<List<Profile>>(emptyList())
    val profiles: StateFlow<List<Profile>> = _profiles.asStateFlow()

    private val _certs = MutableStateFlow<List<CaCertificate>>(emptyList())
    val certs: StateFlow<List<CaCertificate>> = _certs.asStateFlow()

    init {
        load()
    }

    private fun load() {
        runCatching {
            if (profilesIndex.exists()) {
                _profiles.value = NativeCore.json.decodeFromString(profilesIndex.readText())
            }
        }
        runCatching {
            if (certsIndex.exists()) {
                _certs.value = NativeCore.json.decodeFromString(certsIndex.readText())
            }
        }
    }

    private fun saveProfiles(list: List<Profile>) {
        _profiles.value = list
        profilesIndex.writeText(NativeCore.json.encodeToString(list))
    }

    private fun saveCerts(list: List<CaCertificate>) {
        _certs.value = list
        certsIndex.writeText(NativeCore.json.encodeToString(list))
    }

    fun getById(id: String?): Profile? = _profiles.value.firstOrNull { it.id == id }

    fun ensureDefaultProfile(): Profile? = _profiles.value.firstOrNull()

    fun addOrUpdateProfile(profile: Profile) {
        val current = _profiles.value.toMutableList()
        val idx = current.indexOfFirst { it.id == profile.id }
        if (idx >= 0) current[idx] = profile else current.add(0, profile)
        saveProfiles(current)
    }

    fun deleteProfile(id: String) {
        val target = getById(id)
        if (target != null) {
            runCatching { File(target.dataDir).deleteRecursively() }
        }
        saveProfiles(_profiles.value.filterNot { it.id == id })
    }

    fun addCertificate(name: String, pemBytes: ByteArray): CaCertificate {
        val id = UUID.randomUUID().toString()
        val safeName = sanitizeFilename(name, "ca.pem")
        val file = File(certsDir, "${id.take(8)}-$safeName")
        file.writeBytes(pemBytes)
        val cert = CaCertificate(id = id, name = safeName, filePath = file.absolutePath)
        saveCerts(listOf(cert) + _certs.value)
        return cert
    }

    fun deleteCertificate(id: String) {
        val target = _certs.value.firstOrNull { it.id == id }
        if (target != null) {
            runCatching { File(target.filePath).delete() }
        }
        saveCerts(_certs.value.filterNot { it.id == id })
    }

    /** Attach a CA cert PEM to an existing profile (replaces missing `ca_path` entries). */
    fun attachCaToProfile(profileId: String, certName: String, pemBytes: ByteArray): ImportOutcome {
        val profile = getById(profileId) ?: return ImportOutcome(ok = false, error = "Profile not found")
        val certDir = File(profile.dataDir, "certs").apply { mkdirs() }
        val targetFile = File(certDir, sanitizeFilename(certName, "ca.pem"))
        targetFile.writeBytes(pemBytes)
        val updatedToml = replaceMissingCaPaths(profile.toml, targetFile.absolutePath)
        val check = NativeCore.validateConfig(updatedToml)
        if (!check.ok) {
            return ImportOutcome(ok = false, error = check.error ?: "Invalid config after CA attach")
        }
        val updated = profile.copy(toml = updatedToml, updatedAt = System.currentTimeMillis())
        addOrUpdateProfile(updated)
        return ImportOutcome(ok = true, profile = updated, warnings = check.warnings)
    }

    /** Heal missing desktop `ca_path` lines using matching entries in the CA Certificate Store. */
    private fun healDesktopPaths(toml: String): String {
        var out = toml
        val caRegex = Regex("""ca_path\s*=\s*"([^"]+)"""")
        caRegex.findAll(toml).toList().forEach { match ->
            val rawPath = match.groupValues[1]
            if (rawPath.startsWith("@bundle/")) return@forEach
            if (File(rawPath).exists()) return@forEach
            val baseName = File(rawPath).name
            val stored = _certs.value.firstOrNull {
                it.name.equals(baseName, ignoreCase = true) ||
                    it.name.endsWith("-$baseName", ignoreCase = true)
            }
            if (stored != null && File(stored.filePath).exists()) {
                out = out.replace(match.value, """ca_path = "${stored.filePath}"""")
            }
        }
        return out
    }

    private fun replaceMissingCaPaths(toml: String, newPath: String): String {
        val caRegex = Regex("""ca_path\s*=\s*"([^"]+)"""")
        return caRegex.replace(toml) { m ->
            val old = m.groupValues[1]
            if (File(old).exists()) m.value else """ca_path = "$newPath""""
        }
    }

    suspend fun importBundleBytes(bytes: ByteArray, fallbackName: String = "Imported"): ImportOutcome =
        withContext(Dispatchers.IO) {
            val id = UUID.randomUUID().toString()
            val dir = File(profilesDir, id).apply { mkdirs() }
            val unpacked = NativeCore.unpackBundle(bytes, dir.absolutePath)
            if (!unpacked.ok) {
                dir.deleteRecursively()
                return@withContext ImportOutcome(
                    ok = false,
                    error = unpacked.error ?: "Failed to unpack .mgl bundle",
                )
            }
            // Register bundled certs in the CA store for reuse across plain TOML imports.
            unpacked.certsWritten.forEach { cp ->
                val f = File(cp)
                if (f.exists() && _certs.value.none { it.name == f.name }) {
                    runCatching { addCertificate(f.name, f.readBytes()) }
                }
            }
            val profile = Profile(
                id = id,
                name = unpacked.name.ifBlank { fallbackName },
                toml = healDesktopPaths(unpacked.toml),
                dataDir = dir.absolutePath,
            )
            addOrUpdateProfile(profile)
            ImportOutcome(ok = true, profile = profile, warnings = unpacked.warnings)
        }

    suspend fun importRawToml(name: String, rawToml: String): ImportOutcome =
        withContext(Dispatchers.IO) {
            val healed = healDesktopPaths(rawToml.trim())
            val validation = NativeCore.validateConfig(healed)
            if (!validation.ok) {
                return@withContext ImportOutcome(
                    ok = false,
                    error = validation.error ?: "Invalid Magicalane TOML config",
                )
            }
            val id = UUID.randomUUID().toString()
            val dir = File(profilesDir, id).apply { mkdirs() }
            val profile = Profile(
                id = id,
                name = name.trim().ifBlank { "Profile ${(_profiles.value.size + 1)}" },
                toml = healed,
                dataDir = dir.absolutePath,
            )
            addOrUpdateProfile(profile)
            ImportOutcome(ok = true, profile = profile, warnings = validation.warnings)
        }

    /** Smart importer supporting `magicalane://fetch`, `magicalane://import`, `magicalane://subscribe`, HTTP(S) URLs, and raw TOML. */
    suspend fun importFromText(input: String, nameHint: String? = null): ImportOutcome =
        withContext(Dispatchers.IO) {
            val trimmed = input.trim()
            if (trimmed.isEmpty()) {
                return@withContext ImportOutcome(ok = false, error = "Empty input")
            }
            when {
                trimmed.startsWith("magicalane://import?") -> {
                    val b64 = queryParam(trimmed, "b")
                        ?: return@withContext ImportOutcome(ok = false, error = "Missing b= parameter")
                    val raw = runCatching {
                        Base64.decode(b64, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
                    }.getOrElse {
                        runCatching { Base64.decode(b64, Base64.DEFAULT) }
                            .getOrElse { return@withContext ImportOutcome(ok = false, error = "Invalid base64 bundle") }
                    }
                    importBundleBytes(raw, nameHint ?: "QR Bundle")
                }
                trimmed.startsWith("magicalane://fetch?") -> {
                    val url = queryParam(trimmed, "url")
                        ?: return@withContext ImportOutcome(ok = false, error = "Missing url= parameter")
                    fetchAndImportUrl(url, nameHint, persistSubscription = false, authHeader = null, proxyPort = null)
                }
                trimmed.startsWith("magicalane://subscribe?") -> {
                    val url = queryParam(trimmed, "url")
                        ?: return@withContext ImportOutcome(ok = false, error = "Missing url= parameter")
                    val name = queryParam(trimmed, "name") ?: nameHint
                    val auth = queryParam(trimmed, "auth")
                    fetchAndImportUrl(url, name, persistSubscription = true, authHeader = auth, proxyPort = null)
                }
                trimmed.startsWith("http://") || trimmed.startsWith("https://") -> {
                    fetchAndImportUrl(trimmed, nameHint, persistSubscription = true, authHeader = null, proxyPort = null)
                }
                trimmed.startsWith("-----BEGIN CERTIFICATE-----") -> {
                    val cert = addCertificate(nameHint ?: "imported-ca.pem", trimmed.toByteArray())
                    ImportOutcome(ok = true, certificate = cert)
                }
                else -> importRawToml(nameHint ?: "Pasted Profile", trimmed)
            }
        }

    suspend fun importFromUri(uri: Uri): ImportOutcome = withContext(Dispatchers.IO) {
        val scheme = uri.scheme?.lowercase()
        if (scheme == "magicalane" || scheme == "http" || scheme == "https") {
            return@withContext importFromText(uri.toString())
        }
        val bytes = runCatching {
            context.contentResolver.openInputStream(uri)?.use { readBoundedBytes(it) }
        }.getOrElse {
            return@withContext ImportOutcome(ok = false, error = it.message ?: "Could not read file")
        } ?: return@withContext ImportOutcome(ok = false, error = "Could not read file")

        val displayName = uri.lastPathSegment?.substringAfterLast('/')?.substringAfterLast(':') ?: "imported"
        when {
            displayName.endsWith(".pem", true) ||
                displayName.endsWith(".crt", true) ||
                bytes.take(27).toByteArray().decodeToString().startsWith("-----BEGIN CERTIFICATE") -> {
                val cert = addCertificate(displayName, bytes)
                ImportOutcome(ok = true, certificate = cert)
            }
            bytes.size >= 2 && bytes[0] == 0x1f.toByte() && bytes[1] == 0x8b.toByte() ||
                displayName.endsWith(".mgl", true) ||
                bytes.decodeToString().trimStart().startsWith("{\"version\"") -> {
                importBundleBytes(bytes, displayName.removeSuffix(".mgl"))
            }
            else -> {
                importRawToml(displayName.removeSuffix(".toml"), bytes.decodeToString())
            }
        }
    }

    suspend fun fetchAndImportUrl(
        url: String,
        nameHint: String? = null,
        persistSubscription: Boolean = true,
        authHeader: String? = null,
        proxyPort: Int? = null,
    ): ImportOutcome = withContext(Dispatchers.IO) {
        val client = buildHttpClient(proxyPort)
        val reqBuilder = Request.Builder().url(url).get()
        if (!authHeader.isNullOrBlank()) {
            val value = if (authHeader.contains(' ')) authHeader else "Bearer $authHeader"
            reqBuilder.header("Authorization", value)
        }
        val resp = runCatching { client.newCall(reqBuilder.build()).execute() }.getOrElse {
            return@withContext ImportOutcome(ok = false, error = "Download failed: ${it.message}")
        }
        resp.use { r ->
            if (!r.isSuccessful) {
                return@withContext ImportOutcome(ok = false, error = "HTTP ${r.code}: ${r.message}")
            }
            if (r.body?.contentLength()?.let { it > MAX_IMPORT_BYTES } == true) {
                return@withContext ImportOutcome(ok = false, error = "Response exceeds 8 MB limit")
            }
            val bytes = runCatching {
                r.body?.byteStream()?.use { readBoundedBytes(it) }
            }.getOrElse {
                return@withContext ImportOutcome(ok = false, error = it.message ?: "Response too large")
            } ?: return@withContext ImportOutcome(ok = false, error = "Empty response")
            val etag = r.header("ETag")
            val derivedName = nameHint?.takeIf { it.isNotBlank() }
                ?: url.substringAfterLast('/').substringBefore('?').removeSuffix(".mgl").removeSuffix(".toml")
                    .ifBlank { "Synced Profile" }
            val isMgl = (bytes.size >= 2 && bytes[0] == 0x1f.toByte() && bytes[1] == 0x8b.toByte()) ||
                url.substringBefore('?').endsWith(".mgl", true) ||
                r.header("Content-Type")?.contains("gzip", true) == true ||
                bytes.decodeToString().trimStart().startsWith("{\"version\"")

            val outcome = if (isMgl) {
                importBundleBytes(bytes, derivedName)
            } else {
                importRawToml(derivedName, bytes.decodeToString())
            }
            if (outcome.ok && outcome.profile != null && persistSubscription) {
                val p = outcome.profile.copy(
                    sourceUrl = url,
                    authHeader = authHeader?.takeIf { it.isNotBlank() },
                    etag = etag,
                    lastSyncedAt = System.currentTimeMillis(),
                )
                addOrUpdateProfile(p)
                return@withContext outcome.copy(profile = p)
            }
            outcome
        }
    }

    suspend fun syncProfile(profileId: String, localProxyPort: Int? = null): ImportOutcome =
        withContext(Dispatchers.IO) {
            val profile = getById(profileId) ?: return@withContext ImportOutcome(ok = false, error = "Profile not found")
            val url = profile.sourceUrl ?: return@withContext ImportOutcome(ok = false, error = "No sync URL configured")
            val client = buildHttpClient(if (profile.syncViaProxy) localProxyPort else null)
            val req = Request.Builder().url(url).get().apply {
                profile.authHeader?.takeIf { it.isNotBlank() }?.let { h ->
                    header("Authorization", if (h.contains(' ')) h else "Bearer $h")
                }
                profile.etag?.takeIf { it.isNotBlank() }?.let { header("If-None-Match", it) }
            }.build()
            val resp = runCatching { client.newCall(req).execute() }.getOrElse {
                val updated = profile.copy(lastSyncError = it.message ?: "Network error")
                addOrUpdateProfile(updated)
                return@withContext ImportOutcome(ok = false, error = updated.lastSyncError)
            }
            resp.use { r ->
                if (r.code == 304) {
                    val updated = profile.copy(lastSyncedAt = System.currentTimeMillis(), lastSyncError = null)
                    addOrUpdateProfile(updated)
                    return@withContext ImportOutcome(ok = true, profile = updated, unchanged = true)
                }
                if (!r.isSuccessful) {
                    val msg = "HTTP ${r.code}: ${r.message}"
                    addOrUpdateProfile(profile.copy(lastSyncError = msg))
                    return@withContext ImportOutcome(ok = false, error = msg)
                }
                if (r.body?.contentLength()?.let { it > MAX_IMPORT_BYTES } == true) {
                    val msg = "Response exceeds 8 MB limit"
                    addOrUpdateProfile(profile.copy(lastSyncError = msg))
                    return@withContext ImportOutcome(ok = false, error = msg)
                }
                val bytes = runCatching {
                    r.body?.byteStream()?.use { readBoundedBytes(it) }
                }.getOrElse {
                    val msg = it.message ?: "Response too large"
                    addOrUpdateProfile(profile.copy(lastSyncError = msg))
                    return@withContext ImportOutcome(ok = false, error = msg)
                } ?: return@withContext ImportOutcome(ok = false, error = "Empty body")
                val isMgl = (bytes.size >= 2 && bytes[0] == 0x1f.toByte() && bytes[1] == 0x8b.toByte()) ||
                    url.substringBefore('?').endsWith(".mgl", true) ||
                    bytes.decodeToString().trimStart().startsWith("{\"version\"")

                val newToml: String
                val warnings: List<String>
                if (isMgl) {
                    val unpacked = NativeCore.unpackBundle(bytes, profile.dataDir)
                    if (!unpacked.ok) {
                        val err = unpacked.error ?: "Invalid bundle"
                        addOrUpdateProfile(profile.copy(lastSyncError = err))
                        return@withContext ImportOutcome(ok = false, error = err)
                    }
                    newToml = healDesktopPaths(unpacked.toml)
                    warnings = unpacked.warnings
                } else {
                    newToml = healDesktopPaths(bytes.decodeToString())
                    val v = NativeCore.validateConfig(newToml)
                    if (!v.ok) {
                        val err = v.error ?: "Config validation failed"
                        addOrUpdateProfile(profile.copy(lastSyncError = err))
                        return@withContext ImportOutcome(ok = false, error = err)
                    }
                    warnings = v.warnings
                }
                val isUnchanged = newToml == profile.toml
                val updated = profile.copy(
                    toml = newToml,
                    etag = r.header("ETag") ?: profile.etag,
                    lastSyncedAt = System.currentTimeMillis(),
                    lastSyncError = null,
                    updatedAt = if (isUnchanged) profile.updatedAt else System.currentTimeMillis(),
                )
                addOrUpdateProfile(updated)
                ImportOutcome(ok = true, profile = updated, warnings = warnings, unchanged = isUnchanged)
            }
        }

    /** Apply optional `[tailscale]` settings declared in `toml` if valid and present. */
    suspend fun applyTailscaleFromToml(toml: String, settings: SettingsRepository): Boolean =
        withContext(Dispatchers.IO) {
            val v = NativeCore.validateConfig(toml)
            if (v.ok && v.tailscale != null) {
                settings.applyProfileTailscale(v.tailscale)
                true
            } else {
                false
            }
        }

    suspend fun syncAll(
        localProxyPort: Int? = null,
        settings: SettingsRepository? = null,
        activeProfileId: String? = null,
    ): Int {
        var synced = 0
        for (p in _profiles.value) {
            if (!p.sourceUrl.isNullOrBlank()) {
                val res = syncProfile(p.id, localProxyPort)
                if (res.ok) {
                    synced++
                    if (settings != null && p.id == activeProfileId && !res.unchanged && res.profile != null) {
                        applyTailscaleFromToml(res.profile.toml, settings)
                    }
                }
            }
        }
        return synced
    }

    fun exportBundleBytes(profile: Profile): ByteArray =
        NativeCore.packBundle(profile.name, profile.toml, profile.dataDir)

    fun exportShareUri(profile: Profile): String? {
        val bytes = exportBundleBytes(profile)
        if (bytes.isEmpty() || bytes.size > 1800) return null
        val b64 = Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        return "magicalane://import?b=$b64"
    }

    fun validate(tomlText: String): ValidateResponse = NativeCore.validateConfig(tomlText)

    private fun buildHttpClient(proxyPort: Int?): OkHttpClient {
        val b = OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .followRedirects(true)
        if (proxyPort != null && proxyPort > 0) {
            b.proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", proxyPort)))
        }
        return b.build()
    }

    private fun sanitizeFilename(raw: String, fallback: String): String {
        val clean = File(raw).name.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        return if (clean.isBlank() || clean == "." || clean == "..") fallback else clean
    }

    internal companion object {
        const val MAX_IMPORT_BYTES = 8 * 1024 * 1024

        fun readBoundedBytes(stream: InputStream, maxBytes: Int = MAX_IMPORT_BYTES): ByteArray {
            val out = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            var total = 0
            while (true) {
                val n = stream.read(buf)
                if (n < 0) break
                total += n
                if (total > maxBytes) {
                    throw IOException("Input exceeds ${maxBytes / (1024 * 1024)} MB limit")
                }
                out.write(buf, 0, n)
            }
            return out.toByteArray()
        }

        fun queryParam(uri: String, key: String): String? {
            val q = uri.substringAfter('?', "")
            if (q.isEmpty()) return null
            for (part in q.split('&')) {
                val k = part.substringBefore('=', "")
                if (k == key) {
                    val v = part.substringAfter('=', "")
                    return runCatching { URLDecoder.decode(v, "UTF-8") }.getOrDefault(v)
                }
            }
            return null
        }

        fun starterTemplate(host: String = "my-server.example.com", port: Int = 4433, password: String = "change-me"): String =
            """
            password = "$password"
            bandwidth = 65536
            verbose = false
            kind = { Client = { proxy = { host = "$host", port = $port, protocol = "quic" }, socks5_port = 1080, tproxy = { mode = "tun", tcp_port = 0, udp_port = 0, dns_port = 0, dns_mode = "fakeip" }, routing = { default = "proxy", aaaa = "auto", fakeip_filter = ["stun.*.*", "*.ntp.org", "localhost", "connectivitycheck.gstatic.com"], rule = [ { domain_suffix = ["cn", "baidu.com", "qq.com"], action = "direct" }, { ip_cidr = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"], action = "direct" } ] } } }

            [tuning.quic]
            congestion = "bbr"
            idle_timeout = 60
            keep_alive = 15
            """.trimIndent()
    }
}
