package app.wdns.android

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp

@Composable
fun SettingsScreen(store: Store) {
    val s = store.state
    val context = LocalContext.current
    val ownAddress = if (s.resolver in listOf("custom", "tls", "plain")) {
        if (s.resolver == "tls") "tls://${s.resolverAddress}" else s.resolverAddress
    } else ""
    var address by remember(ownAddress) { mutableStateOf(ownAddress) }
    LazyColumn {
        item { ScreenTitle("Settings") }

        header("DNS server")
        for ((choice, label, detail) in listOf(
            Triple("cloudflare", "Cloudflare", "Encrypted, 1.1.1.1"),
            Triple("quad9", "Quad9", "Encrypted, 9.9.9.9; also blocks known malware"),
            Triple("system", "Your network's DNS", "Not encrypted"),
        )) {
            item(key = choice) {
                ItemRow(label, detail, Modifier.clickable { store.edit("resolver", choice) }) {
                    RadioButton(selected = s.resolver == choice, onClick = { store.edit("resolver", choice) })
                }
            }
        }
        item {
            ItemRow("Another server", "An https:// address, tls://host or an IP address") {
                RadioButton(selected = ownAddress.isNotEmpty(), onClick = null)
            }
            Column(Modifier.padding(horizontal = 16.dp)) {
                OutlinedTextField(address, { address = it }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                    label = { Text("https://dns.example/dns-query") })
            }
            Buttons {
                OutlinedButton(enabled = address.isNotBlank() && address != ownAddress, onClick = { store.edit("resolver", address.trim()) }) {
                    Text("Use this server")
                }
            }
            Message(store)
        }

        header("Starting with your phone")
        item {
            val isAlwaysOn by DnsVpnService.alwaysOn.collectAsState()
            if (isAlwaysOn) {
                ItemRow("Always-on VPN", "Active, starts automatically with your phone")
            }
        }
        footnote("To start wDNS when your phone starts and keep it on, turn on Always-on VPN for wDNS in Android's VPN settings.")
        item {
            Buttons {
                OutlinedButton(onClick = { context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) }) { Text("Open VPN settings") }
            }
        }
        footnote("Android's Private DNS, when set to a provider, takes lookups away from wDNS. Keep it on Automatic or Off.")

        header("Activity")
        item {
            ToggleRow(
                "Log every lookup",
                "Activity shows allowed lookups too, not just blocks. The log stays on this phone.",
                s.logLookups,
            ) { store.edit("logLookups", number = if (it) 1 else 0) }
        }

        header("About")
        footnote("wDNS ${versionName(context)} filters the names apps look up, on this phone. It runs as a VPN that carries only DNS: the rest of your traffic doesn't go through it, and nothing leaves the phone except lookups to the DNS server you chose.")
    }
}

private fun versionName(context: android.content.Context): String =
    context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: ""
