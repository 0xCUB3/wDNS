package app.wdns.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.util.Log
import kotlinx.coroutines.flow.MutableStateFlow

/**
 * A VPN that carries only DNS: the interface's one route is its own DNS
 * address, so apps' lookups arrive here and everything else goes around
 * it. wDNS itself is left out of the VPN, so its own lookups, list
 * downloads and encrypted DNS go straight to the network.
 */
class DnsVpnService : VpnService() {
    private var network: ConnectivityManager.NetworkCallback? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP) {
            stopTunnel()
            stopSelf()
            return START_NOT_STICKY
        }
        promoteToForeground()
        // From the app, from always-on VPN at startup, or a restart.
        if (!startTunnel()) stopSelf()
        return START_STICKY
    }

    private fun promoteToForeground() {
        val nm = getSystemService(NotificationManager::class.java)
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Protection status", NotificationManager.IMPORTANCE_MIN).apply {
                    setShowBadge(false)
                }
            )
        }
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val notification = Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(getString(R.string.app_name))
            .setContentText("Local DNS protection is active")
            .setContentIntent(open)
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun startTunnel(): Boolean {
        if (running.value) return true
        // Turning on means protection on, even if a settings file said off.
        Native.edit("enabled", "", 1)
        val tunnel = try {
            Builder()
                .setSession(getString(R.string.app_name))
                .addAddress(LOCAL_V4, 32).addRoute(DNS_V4, 32).addDnsServer(DNS_V4)
                .addAddress(LOCAL_V6, 128).addRoute(DNS_V6, 128).addDnsServer(DNS_V6)
                .addDisallowedApplication(packageName)
                .setMtu(MTU)
                .setConfigureIntent(
                    PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
                )
                .establish()
        } catch (e: Exception) {
            Log.e("wDNS", "establish", e)
            null
        } ?: return false
        setUnderlyingNetworks(null)
        watchNetwork()
        Native.start(tunnel.detachFd())
        running.value = true
        alwaysOn.value = isAlwaysOn
        PauseTile.refresh(this)
        return true
    }

    /**
     * The network underneath (wDNS's own default network, since it's left
     * out of the VPN): keeps metered state accurate and updates system DNS.
     */
    private fun watchNetwork() {
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                setUnderlyingNetworks(arrayOf(network))
            }
            override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
                setUnderlyingNetworks(arrayOf(network))
                val servers = properties.dnsServers.mapNotNull { it.hostAddress?.substringBefore('%') }
                Native.setSystemDns(servers.joinToString(","))
            }
            override fun onLost(network: Network) {
                setUnderlyingNetworks(null)
            }
        }
        getSystemService(ConnectivityManager::class.java).registerDefaultNetworkCallback(callback)
        network = callback
    }

    private fun stopTunnel() {
        Native.stop()
        network?.let { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it) }
        network = null
        running.value = false
        alwaysOn.value = false
        stopForeground(STOP_FOREGROUND_REMOVE)
        PauseTile.refresh(this)
    }

    override fun onRevoke() {
        // Another VPN took over, or the user turned this one off in Settings.
        stopTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    companion object {
        const val STOP = "app.wdns.android.STOP"
        const val CHANNEL_ID = "wdns_vpn"
        const val NOTIFICATION_ID = 1
        const val LOCAL_V4 = "10.111.222.1"
        const val DNS_V4 = "10.111.222.3"
        const val LOCAL_V6 = "fd00:6f:de::1"
        const val DNS_V6 = "fd00:6f:de::3"
        const val MTU = 8192

        /** Whether the VPN is up in this process. */
        val running = MutableStateFlow(false)
        val alwaysOn = MutableStateFlow(false)

        /** Needs VpnService.prepare to have been accepted. */
        fun start(context: Context) {
            context.startForegroundService(Intent(context, DnsVpnService::class.java))
        }

        fun stop(context: Context) {
            context.startService(Intent(context, DnsVpnService::class.java).setAction(STOP))
        }
    }
}
