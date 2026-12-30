package app.wdns.android

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

@Composable
fun ActivityScreen(store: Store) {
    var search by remember { mutableStateOf("") }
    var blockedOnly by remember { mutableStateOf(false) }
    val q = search.trim().lowercase()
    val shown = remember(store.lookups, q, blockedOnly) {
        store.lookups.filter {
            (!blockedOnly || it.blocked) &&
                (q.isEmpty() || it.name.contains(q) || Apps.label(it.app).lowercase().contains(q))
        }
    }
    LazyColumn {
        item { ScreenTitle("Activity") }
        item {
            Column(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
                OutlinedTextField(
                    search, { search = it },
                    label = { Text("Search domain or app") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 6.dp)) {
                    FilterChip(selected = !blockedOnly, onClick = { blockedOnly = false }, label = { Text("All") })
                    FilterChip(selected = blockedOnly, onClick = { blockedOnly = true }, label = { Text("Blocked only") })
                }
            }
        }
        item { Message(store) }
        if (shown.isEmpty()) {
            footnote(
                if (store.lookups.isEmpty()) {
                    if (store.state.logLookups) "No lookups yet." else "Nothing blocked yet. Turn on Log every lookup in Settings to see allowed lookups too."
                } else {
                    "No matching lookups."
                }
            )
        }
        items(shown, key = { it.seq }) { LookupRow(store, it) }
    }
}

@Composable
private fun LookupRow(store: Store, lookup: Lookup) {
    var menu by remember { mutableStateOf(false) }
    Box {
        ItemRow(
            lookup.name,
            "${Apps.label(lookup.app)} · ${time(lookup.time.toLong())} · ${lookup.result}",
            Modifier.clickable { menu = true },
        )
        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
            val mode = lookup.modeName
            val choices = when {
                mode != null -> listOf("Turn off $mode" to { store.edit("modeOff", mode) })
                lookup.blocked -> listOf(
                    "Allow" to { store.edit("allow", lookup.name) },
                    "Allow for an hour" to { store.edit("allowFor", lookup.name, 3600) },
                )
                else -> listOf("Block" to { store.edit("block", lookup.name) })
            }
            for ((label, action) in choices) {
                DropdownMenuItem(text = { Text(label) }, onClick = { menu = false; action() })
            }
        }
    }
}
