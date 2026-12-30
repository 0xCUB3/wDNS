package app.wdns.android

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp

@Composable
fun HomeScreen(store: Store, running: Boolean, turnOn: () -> Unit, turnOff: () -> Unit) {
    val s = store.state
    val context = LocalContext.current
    LazyColumn {
        item {
            Column(Modifier.padding(start = 16.dp, end = 16.dp, top = 32.dp, bottom = 8.dp)) {
                Text(
                    when {
                        !running -> "Off"
                        s.paused -> "Paused until ${time(s.pausedUntil)}"
                        else -> "Protected"
                    },
                    style = MaterialTheme.typography.displaySmall,
                )
                Text(
                    when (s.blockedToday) {
                        0 -> "Nothing blocked today"
                        1 -> "1 lookup blocked today"
                        else -> "${s.blockedToday} lookups blocked today"
                    },
                    style = MaterialTheme.typography.bodyLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        if (!running && s.blockedDomains == 0L) {
            footnote("wDNS uses a local DNS-only VPN on your phone: no traffic is sent to a VPN server, and nothing leaves your phone except lookups to the DNS server you choose.")
        }
        if (running && s.blockedDomains == 0L && s.selectedLists.isNotEmpty()) {
            footnote("Downloading block lists… blocking begins automatically as soon as the first list finishes.")
        }
        if (store.strictPrivateDns) {
            val host = store.privateDnsHost ?: "a custom provider"
            if (host.endsWith(".d.wdns.app", ignoreCase = true) || host.equals("d.wdns.app", ignoreCase = true)) {
                footnote("Private DNS is set to wDNS Everywhere ($host), which filters lookups directly on Android instead of through this app's local VPN. Keep Private DNS on to use Everywhere, or set it to Automatic or Off to filter locally here.")
            } else {
                footnote("Private DNS is set to $host in Android settings, which bypasses wDNS. Open Settings > Network & internet > Private DNS and set it to Automatic or Off.")
            }
            item {
                Buttons {
                    OutlinedButton(onClick = { context.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS)) }) {
                        Text("Open network settings")
                    }
                }
            }
        }
        if (running && s.resolverDegraded) {
            footnote("Your DNS server isn't answering. Lookups fail until it does.")
        }
        item {
            when {
                !running -> Buttons { Button(onClick = turnOn) { Text("Turn on") } }
                s.paused -> Buttons {
                    Button(onClick = { store.edit("resume") }) { Text("Resume") }
                    OutlinedButton(onClick = turnOff) { Text("Turn off") }
                }
                else -> Column {
                    Buttons {
                        for ((label, minutes) in listOf("Pause 5 min" to 5L, "15 min" to 15L, "1 hour" to 60L)) {
                            OutlinedButton(onClick = { store.edit("pause", number = minutes) }) { Text(label) }
                        }
                    }
                    Buttons { TextButton(onClick = turnOff) { Text("Turn off") } }
                }
            }
        }
        item { Message(store) }

        header("Modes")
        if (s.modes.isEmpty()) footnote("A mode blocks sites you choose while it's on, such as social media while you work.")
        items(s.modes, key = { it.id }) { mode ->
            ItemRow(mode.name, mode.domains.joinToString(", ")) {
                TextButton(onClick = { store.edit("removeMode", mode.name) }) { Text("Remove") }
                Switch(checked = mode.on, onCheckedChange = { on ->
                    if (on) store.edit("modeOn", mode.name, 0) else store.edit("modeOff", mode.name)
                })
            }
        }
        item { AddMode(store) }

        val recent = store.lookups.filter { it.blocked }.take(5)
        if (recent.isNotEmpty()) {
            header("Recently blocked")
            items(recent, key = { it.seq }) { item ->
                RecentBlockRow(store, item)
            }
        }
    }
}

@Composable
private fun RecentBlockRow(store: Store, lookup: Lookup) {
    var menu by remember { mutableStateOf(false) }
    Box {
        ItemRow(
            lookup.name,
            "${Apps.label(lookup.app)} · ${time(lookup.time.toLong())}",
            Modifier.clickable { menu = true },
        )
        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
            DropdownMenuItem(text = { Text("Allow for 1 hour") }, onClick = {
                menu = false
                store.edit("allowFor", lookup.name, 3600)
            })
            DropdownMenuItem(text = { Text("Always allow") }, onClick = {
                menu = false
                store.edit("allow", lookup.name)
            })
        }
    }
}

@Composable
private fun AddMode(store: Store) {
    var name by remember { mutableStateOf("") }
    var domains by remember { mutableStateOf("") }
    Column(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
        OutlinedTextField(name, { name = it }, label = { Text("New mode") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(domains, { domains = it }, label = { Text("Sites it blocks, such as reddit.com") }, modifier = Modifier.fillMaxWidth())
        TextButton(
            enabled = name.isNotBlank() && domains.isNotBlank(),
            onClick = {
                store.edit("addMode", "${name.trim()}\n${domains.replace(',', ' ')}") { ok ->
                    if (ok) {
                        name = ""
                        domains = ""
                    }
                }
            },
        ) { Text("Add mode") }
    }
}
