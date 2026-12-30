package app.wdns.android

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/** Quick Settings: pause for 15 minutes, or resume. Opens the app when off. */
class PauseTile : TileService() {
    override fun onStartListening() = update()

    override fun onClick() {
        val state = State.load()
        when {
            !DnsVpnService.running.value -> {
                if (VpnService.prepare(this) == null) {
                    DnsVpnService.start(this)
                } else {
                    openApp()
                }
            }
            state.paused -> Native.edit("resume", "", 0)
            else -> Native.edit("pause", "", 15)
        }
        update()
    }

    private fun update() {
        val tile = qsTile ?: return
        val state = State.load()
        val (active, subtitle) = when {
            !DnsVpnService.running.value -> false to "Off"
            state.paused -> false to "Paused"
            else -> true to "Protected"
        }
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.subtitle = subtitle
        tile.updateTile()
    }

    private fun openApp() {
        val intent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE))
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }

    companion object {
        fun refresh(context: Context) {
            requestListeningState(context, ComponentName(context, PauseTile::class.java))
        }
    }
}
