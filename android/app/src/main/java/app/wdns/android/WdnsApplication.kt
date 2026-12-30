package app.wdns.android

import android.app.Application
import android.util.Log

class WdnsApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        Apps.context = this
        val error = Native.open(filesDir.path)
        if (error.isNotEmpty()) Log.e("wDNS", "open: $error")
    }
}
