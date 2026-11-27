package com.ollie.redteam.network

import android.content.Context
import android.net.wifi.WifiManager
import android.os.Build
import androidx.annotation.RequiresApi
import com.ollie.redteam.crypto.CryptoModule
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.net.InetAddress
import java.net.NetworkInterface
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

@Serializable
data class ScanTarget(
    val cidr: String,
    val ports: List<Int> = listOf(21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017),
    val timeoutMs: Int = 2000,
    val maxConcurrent: Int = 100,
    val synScan: Boolean = false,
    val udpScan: Boolean = false,
    val serviceDetect: Boolean = true,
    val osFingerprint: Boolean = false,
    val bannerGrab: Boolean = true
)

@Serializable
data class HostResult(
    val ip: String,
    val hostname: String,
    val up: Boolean,
    val ports: List<PortResult>,
    val osGuess: String,
    val rttMs: Long
)

@Serializable
data class PortResult(
    val port: Int,
    val open: Boolean,
    val service: String,
    val banner: String,
    val version: String
)

@Serializable
data class ScanProgress(
    val percent: Float,
    val currentTarget: String,
    val hostsFound: Int,
    val portsOpen: Int
)

class NetworkModule private constructor(context: Context) {
    private val crypto = CryptoModule.getInstance()
    private val scannerHandle = AtomicLong(0)
    private val running = AtomicBoolean(false)
    private val _progress = MutableStateFlow<ScanProgress?>(null)
    val progress = _progress.asStateFlow()

    companion object {
        @Volatile private var INSTANCE: NetworkModule? = null
        fun getInstance(context: Context): NetworkModule = INSTANCE ?: synchronized(this) {
            INSTANCE ?: NetworkModule(context.applicationContext).also { INSTANCE = it }
        }
    }

    init {
        System.loadLibrary("scanner")
    }

    external fun nativeInit(configJson: String): Boolean
    external fun nativeScan(progressCallback: Long, hostCallback: Long, completeCallback: Long)
    external fun nativeCancel()
    external fun nativeIsRunning(): Boolean

    fun scan(target: ScanTarget, onProgress: (ScanProgress) -> Unit, onHost: (HostResult) -> Unit, onComplete: (List<HostResult>) -> Unit) {
        if (running.getAndSet(true)) return

        CoroutineScope(Dispatchers.IO).launch {
            val configJson = Json.encodeToString(target)
            val success = nativeInit(configJson)
            if (!success) {
                running.set(false)
                onComplete(emptyList())
                return@launch
            }

            val progressHandle = nativeCreateProgressCallback { percent, currentTarget ->
                val prog = ScanProgress(percent, currentTarget, 0, 0)
                _progress.value = prog
                onProgress(prog)
            }

            val hostHandle = nativeCreateHostCallback { hostJson ->
                val host = Json.decodeFromString<HostResult>(hostJson)
                onHost(host)
            }

            val completeHandle = nativeCreateCompleteCallback { resultsJson ->
                val results = Json.decodeFromString<List<HostResult>>(resultsJson)
                running.set(false)
                _progress.value = null
                onComplete(results)
            }

            nativeScan(progressHandle, hostHandle, completeHandle)
        }
    }

    fun cancel() {
        nativeCancel()
        running.set(false)
    }

    fun isScanning(): Boolean = nativeIsRunning()

    @RequiresApi(Build.VERSION_CODES.Q)
    fun getLocalInterfaces(): List<NetworkInterface> {
        val interfaces = mutableListOf<NetworkInterface>()
        NetworkInterface.networkInterfaces.asSequence()
            .filter { it.isUp && !it.isLoopback }
            .forEach { interfaces.add(it) }
        return interfaces
    }

    fun getWifiIp(context: Context): String? {
        val wifiManager = context.getSystemService(Context.WIFI_SERVICE) as WifiManager
        val ip = wifiManager.connectionInfo.ipAddress
        return if (ip != 0) InetAddress.getByAddress(ip.toByteArray()).hostAddress else null
    }

    private external fun nativeCreateProgressCallback(callback: (Float, String) -> Unit): Long
    private external fun nativeCreateHostCallback(callback: (String) -> Unit): Long
    private external fun nativeCreateCompleteCallback(callback: (String) -> Unit): Long
}