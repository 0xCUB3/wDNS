package app.wdns.android

import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Process
import android.system.OsConstants
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

/** Which app sent a lookup, and apps' names. */
object Apps {
    lateinit var context: Context
    private val connectivity by lazy { context.getSystemService(ConnectivityManager::class.java) }
    private val packages = ConcurrentHashMap<Int, String>()
    private val labels = ConcurrentHashMap<String, String>()

    /**
     * The package behind a UDP lookup to the VPN's DNS address. Android's
     * resolver sends lookups from a socket it gives the asking app's uid,
     * and a VPN may ask who owns its own connections.
     */
    fun owner(src: ByteArray, sport: Int, dst: ByteArray, dport: Int): String {
        val uid = try {
            connectivity.getConnectionOwnerUid(
                OsConstants.IPPROTO_UDP,
                InetSocketAddress(InetAddress.getByAddress(src), sport),
                InetSocketAddress(InetAddress.getByAddress(dst), dport),
            )
        } catch (e: Exception) {
            Process.INVALID_UID
        }
        if (uid < 0) return ""
        return packages.getOrPut(uid) { packageOf(uid) }
    }

    private fun packageOf(uid: Int): String = when (uid) {
        Process.ROOT_UID -> "root"
        Process.SYSTEM_UID -> "android"
        else -> context.packageManager.getPackagesForUid(uid)?.minOrNull() ?: ""
    }

    /** The name people know an app by. */
    fun label(packageName: String): String {
        if (packageName.isEmpty()) return "Unknown app"
        return labels.getOrPut(packageName) {
            try {
                val pm = context.packageManager
                pm.getApplicationInfo(packageName, 0).loadLabel(pm).toString()
            } catch (e: PackageManager.NameNotFoundException) {
                packageName
            }
        }
    }
}
