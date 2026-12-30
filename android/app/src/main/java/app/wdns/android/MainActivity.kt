package app.wdns.android

import android.app.Activity
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.automirrored.outlined.List
import androidx.compose.material.icons.outlined.Menu
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        // Debug builds can open a tab directly: adb shell am start -n ... --es tab rules
        val start = Tab.entries.indexOfFirst { it.name.equals(intent.getStringExtra("tab"), true) }.coerceAtLeast(0)
        setContent { Theme { App(start) } }
    }
}

/** The app's state, refreshed while it's on screen. */
class Store(private val activity: Activity, private val scope: CoroutineScope) {
    var state by mutableStateOf(State.load())
    var lookups by mutableStateOf(emptyList<Lookup>())
    var message by mutableStateOf<String?>(null)
    var privateDnsHost by mutableStateOf<String?>(null)
    val strictPrivateDns: Boolean get() = privateDnsHost != null

    suspend fun refresh(tab: Tab) = withContext(Dispatchers.IO) {
        val state = State.load()
        val recentCount = when (tab) {
            Tab.Activity -> 500
            Tab.Home -> 25
            else -> 0
        }
        val fetchedLookups = if (recentCount > 0) Lookup.recent(recentCount) else null
        val connectivity = activity.getSystemService(ConnectivityManager::class.java)
        // wDNS is left out of its VPN, so its active network is the one underneath.
        val dnsHost = connectivity.getLinkProperties(connectivity.activeNetwork)?.privateDnsServerName
        withContext(Dispatchers.Main) {
            this@Store.state = state
            if (fetchedLookups != null) this@Store.lookups = fetchedLookups
            privateDnsHost = dnsHost
        }
    }

    /** One settings change off the Main thread; shows the error if there is one. */
    fun edit(op: String, arg: String = "", number: Long = 0, onResult: ((Boolean) -> Unit)? = null): Boolean {
        scope.launch(Dispatchers.IO) {
            val error = Native.edit(op, arg, number)
            val next = State.load()
            PauseTile.refresh(activity)
            withContext(Dispatchers.Main) {
                message = error.ifEmpty { null }?.replaceFirstChar { it.uppercase() }?.let { "$it." }
                state = next
                onResult?.invoke(error.isEmpty())
            }
        }
        return true
    }
}

enum class Tab(val label: String) { Home("Home"), Activity("Activity"), Rules("Rules"), Lists("Lists"), Settings("Settings") }

@Composable
fun App(start: Int) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val store = remember { Store(context as Activity, scope) }
    var tab by rememberSaveable { mutableIntStateOf(start) }
    val running by DnsVpnService.running.collectAsState()
    val consent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == Activity.RESULT_OK) DnsVpnService.start(context)
    }
    val turnOn = {
        val ask = VpnService.prepare(context)
        if (ask != null) consent.launch(ask) else DnsVpnService.start(context)
    }
    val lifecycleOwner = LocalLifecycleOwner.current
    LaunchedEffect(lifecycleOwner, tab) {
        lifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                store.refresh(Tab.entries[tab])
                delay(2000)
            }
        }
    }
    Scaffold(bottomBar = {
        NavigationBar {
            Tab.entries.forEachIndexed { i, t ->
                NavigationBarItem(
                    selected = tab == i,
                    onClick = { tab = i },
                    icon = { Icon(t.icon, contentDescription = null) },
                    label = { Text(t.label) },
                )
            }
        }
    }) { padding ->
        Box(Modifier.padding(padding)) {
            when (Tab.entries[tab]) {
                Tab.Home -> HomeScreen(store, running, turnOn) { DnsVpnService.stop(context) }
                Tab.Activity -> ActivityScreen(store)
                Tab.Rules -> RulesScreen(store)
                Tab.Lists -> ListsScreen(store)
                Tab.Settings -> SettingsScreen(store)
            }
        }
    }
}

private val Tab.icon
    get() = when (this) {
        Tab.Home -> Icons.Outlined.Home
        Tab.Activity -> Icons.AutoMirrored.Outlined.List
        Tab.Rules -> Icons.Outlined.Edit
        Tab.Lists -> Icons.Outlined.Menu
        Tab.Settings -> Icons.Outlined.Settings
    }

/** The system's colors, and no bold anywhere, like the Mac and iPhone apps. */
@Composable
fun Theme(content: @Composable () -> Unit) {
    val context = LocalContext.current
    val dark = isSystemInDarkTheme()
    val colors = when {
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && dark -> dynamicDarkColorScheme(context)
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> dynamicLightColorScheme(context)
        dark -> darkColorScheme()
        else -> lightColorScheme()
    }
    val t = Typography()
    fun TextStyle.plain() = copy(fontWeight = FontWeight.Normal)
    val typography = Typography(
        displayLarge = t.displayLarge.plain(), displayMedium = t.displayMedium.plain(), displaySmall = t.displaySmall.plain(),
        headlineLarge = t.headlineLarge.plain(), headlineMedium = t.headlineMedium.plain(), headlineSmall = t.headlineSmall.plain(),
        titleLarge = t.titleLarge.plain(), titleMedium = t.titleMedium.plain(), titleSmall = t.titleSmall.plain(),
        bodyLarge = t.bodyLarge.plain(), bodyMedium = t.bodyMedium.plain(), bodySmall = t.bodySmall.plain(),
        labelLarge = t.labelLarge.plain(), labelMedium = t.labelMedium.plain(), labelSmall = t.labelSmall.plain(),
    )
    MaterialTheme(colorScheme = colors, typography = typography, content = content)
}
