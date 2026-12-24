package com.magicalane.android.core

import android.util.Log
import kotlinx.serialization.json.Json

object NativeCore {
    private const val TAG = "NativeCore"

    @Volatile
    var isLoaded: Boolean = false
        private set

    init {
        try {
            System.loadLibrary("magicalane_android")
            isLoaded = true
        } catch (t: UnsatisfiedLinkError) {
            Log.e(TAG, "Failed to load libmagicalane_android.so", t)
            isLoaded = false
        }
    }

    val json = Json {
        ignoreUnknownKeys = true
        isLenient = true
        encodeDefaults = true
        coerceInputValues = true
    }

    external fun nativeInit(filesDir: String)
    external fun nativeValidateConfig(tomlText: String): String
    external fun nativeUnpackBundle(bytes: ByteArray, destDir: String): String
    external fun nativePackBundle(name: String, tomlText: String, baseDir: String): ByteArray
    external fun nativeStartVpn(
        tunFd: Int,
        tomlText: String,
        dataDir: String,
        routingOverride: Int,
        dropDot853: Boolean,
        mtu: Int,
        dnsServers: Array<String>,
    ): String

    external fun nativeStartLocalProxy(
        tomlText: String,
        dataDir: String,
        socksPortOverride: Int,
        allowLanOverride: Boolean,
        routingOverride: Int,
        dnsServers: Array<String>,
    ): String

    external fun nativeStop(): Boolean
    external fun nativeUpdateNetwork(dnsServers: Array<String>, resetConnections: Boolean)
    external fun nativeUpdateTailscale(
        socksPort: Int,
        udpPort: Int,
        dnsPort: Int,
        subnetsJson: String,
        magicDnsSuffix: String,
        peerHostsJson: String,
        routeViaProxyFallback: Boolean,
        bridgeToken: String,
    )

    external fun nativeSetRoutingOverride(overrideMode: Int)
    external fun nativeGetStatsJson(): String
    external fun nativeGetLogsJson(limit: Int): String
    external fun nativeProbeNow()
    external fun nativeRunSelfTest(socksPort: Int, targetUrl: String): String

    fun initSafe(filesDir: String) {
        if (!isLoaded) return
        nativeInit(filesDir)
    }

    fun validateConfig(tomlText: String): ValidateResponse {
        if (!isLoaded) {
            return ValidateResponse(ok = false, error = "Native core library unavailable")
        }
        return runCatching {
            json.decodeFromString<ValidateResponse>(nativeValidateConfig(tomlText))
        }.getOrElse {
            ValidateResponse(ok = false, error = it.message ?: "Validation failed")
        }
    }

    fun unpackBundle(bytes: ByteArray, destDir: String): UnpackResponse {
        if (!isLoaded) {
            return UnpackResponse(ok = false, error = "Native core library unavailable")
        }
        return runCatching {
            json.decodeFromString<UnpackResponse>(nativeUnpackBundle(bytes, destDir))
        }.getOrElse {
            UnpackResponse(ok = false, error = it.message ?: "Bundle unpack failed")
        }
    }

    fun packBundle(name: String, tomlText: String, baseDir: String): ByteArray {
        if (!isLoaded) return ByteArray(0)
        return runCatching { nativePackBundle(name, tomlText, baseDir) }.getOrDefault(ByteArray(0))
    }

    fun startVpn(
        tunFd: Int,
        tomlText: String,
        dataDir: String,
        routingOverride: RoutingOverride,
        dropDot853: Boolean,
        mtu: Int,
        dnsServers: List<String>,
    ): StartResponse {
        if (!isLoaded) {
            return StartResponse(ok = false, error = "Native core library unavailable")
        }
        return runCatching {
            json.decodeFromString<StartResponse>(
                nativeStartVpn(
                    tunFd,
                    tomlText,
                    dataDir,
                    routingOverride.code,
                    dropDot853,
                    mtu,
                    dnsServers.toTypedArray(),
                ),
            )
        }.getOrElse {
            StartResponse(ok = false, error = it.message ?: "Failed to start VPN core")
        }
    }

    fun startLocalProxy(
        tomlText: String,
        dataDir: String,
        socksPortOverride: Int,
        allowLanOverride: Boolean,
        routingOverride: RoutingOverride,
        dnsServers: List<String>,
    ): StartResponse {
        if (!isLoaded) {
            return StartResponse(ok = false, error = "Native core library unavailable")
        }
        return runCatching {
            json.decodeFromString<StartResponse>(
                nativeStartLocalProxy(
                    tomlText,
                    dataDir,
                    socksPortOverride,
                    allowLanOverride,
                    routingOverride.code,
                    dnsServers.toTypedArray(),
                ),
            )
        }.getOrElse {
            StartResponse(ok = false, error = it.message ?: "Failed to start local proxy")
        }
    }

    fun stop() {
        if (!isLoaded) return
        runCatching { nativeStop() }
    }

    fun updateNetwork(dnsServers: List<String>, resetConnections: Boolean = false) {
        if (!isLoaded) return
        runCatching { nativeUpdateNetwork(dnsServers.toTypedArray(), resetConnections) }
    }

    fun updateTailscale(
        socksPort: Int,
        udpPort: Int,
        dnsPort: Int,
        subnetsJson: String,
        magicDnsSuffix: String,
        peerHostsJson: String,
        routeViaProxyFallback: Boolean,
        bridgeToken: String = "",
    ) {
        if (!isLoaded) return
        runCatching {
            nativeUpdateTailscale(
                socksPort,
                udpPort,
                dnsPort,
                subnetsJson,
                magicDnsSuffix,
                peerHostsJson,
                routeViaProxyFallback,
                bridgeToken,
            )
        }
    }

    fun setRoutingOverride(mode: RoutingOverride) {
        if (!isLoaded) return
        runCatching { nativeSetRoutingOverride(mode.code) }
    }

    fun getStats(): CoreStats {
        if (!isLoaded) return CoreStats()
        return runCatching {
            json.decodeFromString<CoreStats>(nativeGetStatsJson())
        }.getOrDefault(CoreStats())
    }

    fun getLogs(limit: Int = 300): List<String> {
        if (!isLoaded) return emptyList()
        return runCatching {
            json.decodeFromString<List<String>>(nativeGetLogsJson(limit))
        }.getOrDefault(emptyList())
    }

    fun probeNow() {
        if (!isLoaded) return
        runCatching { nativeProbeNow() }
    }

    fun runSelfTest(socksPort: Int, targetUrl: String): SelfTestResponse {
        if (!isLoaded) {
            return SelfTestResponse(ok = false, error = "Native core library unavailable")
        }
        return runCatching {
            json.decodeFromString<SelfTestResponse>(nativeRunSelfTest(socksPort, targetUrl))
        }.getOrElse {
            SelfTestResponse(ok = false, error = it.message ?: "Self-test error")
        }
    }
}
