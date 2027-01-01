package com.magicalane.android.tailscale

import android.util.Log
import com.magicalane.android.core.NativeCore
import com.magicalane.android.core.TailscalePingResponse
import com.magicalane.android.core.TailscaleStartResponse
import com.magicalane.android.core.TailscaleStatus

object TailscaleBridge {
    private const val TAG = "TailscaleBridge"

    @Volatile
    var isLoaded: Boolean = false
        private set

    init {
        try {
            System.loadLibrary("tsnet")
            isLoaded = true
        } catch (t: UnsatisfiedLinkError) {
            Log.e(TAG, "Failed to load libtsnet.so", t)
            isLoaded = false
        }
    }

    external fun nativeInitEnv(stateDir: String, cacheDir: String)

    external fun nativeStart(
        stateDir: String,
        cacheDir: String,
        hostname: String,
        authKey: String,
        controlUrl: String,
        acceptSubnets: Boolean,
    ): String

    external fun nativeStop(): Boolean
    external fun nativeLogout(): Boolean
    external fun nativeGetStatusJson(): String
    external fun nativeUpdateInterfaces(interfacesJson: String)
    external fun nativeSetUpstreamProxy(port: Int, user: String, pass: String)
    external fun nativeGetLogsJson(limit: Int): String
    external fun nativePingPeer(ip: String): String

    fun initEnv(stateDir: String, cacheDir: String) {
        if (!isLoaded) return
        runCatching { nativeInitEnv(stateDir, cacheDir) }
    }

    fun start(
        stateDir: String,
        cacheDir: String,
        hostname: String,
        authKey: String,
        controlUrl: String,
        acceptSubnets: Boolean,
    ): TailscaleStartResponse {
        if (!isLoaded) {
            return TailscaleStartResponse(ok = false, error = "Tailscale engine library unavailable")
        }
        return runCatching {
            NativeCore.json.decodeFromString<TailscaleStartResponse>(
                nativeStart(stateDir, cacheDir, hostname, authKey, controlUrl, acceptSubnets),
            )
        }.getOrElse {
            TailscaleStartResponse(ok = false, error = it.message ?: "Tailscale start failed")
        }
    }

    fun stop() {
        if (!isLoaded) return
        runCatching { nativeStop() }
    }

    fun logout() {
        if (!isLoaded) return
        runCatching { nativeLogout() }
    }

    fun getStatus(): TailscaleStatus {
        if (!isLoaded) return TailscaleStatus(backendState = "Unavailable")
        return runCatching {
            NativeCore.json.decodeFromString<TailscaleStatus>(nativeGetStatusJson())
        }.getOrElse {
            TailscaleStatus(backendState = "Error", error = it.message)
        }
    }

    fun updateInterfaces(interfacesJson: String) {
        if (!isLoaded) return
        runCatching { nativeUpdateInterfaces(interfacesJson) }
    }

    fun setUpstreamProxy(port: Int, user: String = "", pass: String = "") {
        if (!isLoaded) return
        runCatching { nativeSetUpstreamProxy(port, user, pass) }
    }

    fun getLogs(limit: Int = 200): List<String> {
        if (!isLoaded) return emptyList()
        return runCatching {
            NativeCore.json.decodeFromString<List<String>>(nativeGetLogsJson(limit))
        }.getOrElse { emptyList() }
    }

    fun pingPeer(ip: String): TailscalePingResponse {
        if (!isLoaded) return TailscalePingResponse(ok = false, error = "Unavailable")
        return runCatching {
            NativeCore.json.decodeFromString<TailscalePingResponse>(nativePingPeer(ip))
        }.getOrElse {
            TailscalePingResponse(ok = false, error = it.message ?: "Ping failed")
        }
    }
}
