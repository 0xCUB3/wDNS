package app.wdns.android

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

@Composable
fun RulesScreen(store: Store) {
    val s = store.state
    var domain by remember { mutableStateOf("") }
    LazyColumn {
        item { ScreenTitle("Rules") }
        item {
            Column(Modifier.padding(horizontal = 16.dp)) {
                OutlinedTextField(domain, { domain = it }, label = { Text("Domain, such as example.com") },
                    singleLine = true, modifier = Modifier.fillMaxWidth())
            }
            val cleanHost = { raw: String ->
                raw.trim()
                    .removePrefix("https://").removePrefix("http://")
                    .removePrefix("HTTPS://").removePrefix("HTTP://")
                    .substringBefore('/').substringBefore('?').substringBefore('#').substringBefore(':')
            }
            Buttons {
                OutlinedButton(enabled = domain.isNotBlank(), onClick = {
                    store.edit("block", cleanHost(domain)) { ok -> if (ok) domain = "" }
                }) { Text("Block") }
                OutlinedButton(enabled = domain.isNotBlank(), onClick = {
                    store.edit("allow", cleanHost(domain)) { ok -> if (ok) domain = "" }
                }) { Text("Allow") }
            }
            Message(store)
        }
        footnote("A rule covers the domain and its subdomains, in every app.")

        header("Blocked")
        if (s.blocked.isEmpty()) footnote("Nothing blocked by you.")
        items(s.blocked, key = { "b-$it" }) { RuleRow(store, it) }

        header("Allowed")
        if (s.allowed.isEmpty()) footnote("Nothing allowed by you.")
        items(s.allowed, key = { "a-$it" }) { RuleRow(store, it) }

        if (s.allowedUntil.isNotEmpty()) {
            header("Allowed for a while")
            items(s.allowedUntil.entries.sortedBy { it.value }, key = { "t-${it.key}" }) { (name, until) ->
                ItemRow(name, "Until ${time(until)}") {
                    TextButton(onClick = { store.edit("endAllowFor", name) }) { Text("End") }
                }
            }
        }
    }
}

@Composable
private fun RuleRow(store: Store, name: String) {
    ItemRow(name) { TextButton(onClick = { store.edit("unblock", name) }) { Text("Remove") } }
}
