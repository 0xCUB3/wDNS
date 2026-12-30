package app.wdns.android

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun ListsScreen(store: Store) {
    val context = LocalContext.current
    val catalog = remember { CatalogList.load(context) }
    var license by remember { mutableStateOf<Pair<String, String>?>(null) }
    license?.let { (title, id) ->
        BackHandler { license = null }
        LicenseText(title, id) { license = null }
        return
    }
    val s = store.state
    val scope = rememberCoroutineScope()
    var updating by remember { mutableStateOf(false) }
    var url by remember { mutableStateOf("") }
    LazyColumn {
        item { ScreenTitle("Lists") }
        footnote(
            if (s.blockedDomains > 0) "${"%,d".format(s.blockedDomains)} domains on your lists. Lists update every day."
            else "Your lists download when wDNS is on."
        )
        s.listError?.let { footnote("Updating failed: $it") }
        items(catalog, key = { it.id }) { list ->
            val updated = s.listsUpdated[list.id]?.let { " · updated ${date(it)}" } ?: ""
            val title = if (list.recommended) "${list.name}, recommended" else list.name
            ToggleRow(title, "${list.maintainer} · ${list.license}$updated", list.id in s.selectedLists) { on ->
                store.edit(if (on) "addList" else "removeList", list.id)
            }
        }
        header("Your lists")
        val knownCustom = s.customLists.map { it.id }.toSet()
        items(s.customLists, key = { it.id }) { list ->
            val updated = s.listsUpdated[list.id]?.let { " · updated ${date(it)}" } ?: " · downloads when wDNS is on"
            ItemRow(list.host, "${list.url}$updated") {
                TextButton(onClick = { store.edit("removeList", list.id) }) { Text("Remove") }
            }
        }
        val orphanCustom = s.selectedLists.filter { id -> catalog.none { it.id == id } && id !in knownCustom }
        items(orphanCustom, key = { it }) { id ->
            ItemRow(id) { TextButton(onClick = { store.edit("removeList", id) }) { Text("Remove") } }
        }
        item {
            val trimmed = url.trim()
            Column(Modifier.padding(horizontal = 16.dp)) {
                OutlinedTextField(
                    url,
                    { url = it },
                    label = { Text("Another list's https address") },
                    placeholder = { Text("https://example.com/hosts.txt") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            Buttons {
                OutlinedButton(enabled = trimmed.startsWith("https://") && trimmed.length > 10, onClick = {
                    store.edit("addList", trimmed) { ok -> if (ok) url = "" }
                }) {
                    Text("Add list")
                }
                OutlinedButton(enabled = !updating, onClick = {
                    updating = true
                    scope.launch {
                        val error = withContext(Dispatchers.IO) { Native.updateLists() }
                        store.message = error.ifEmpty { null }
                        updating = false
                    }
                }) { Text(if (updating) "Updating…" else "Update now") }
            }
            Message(store)
        }
        footnote("Hosts files, plain domain lists, dnsmasq and adblock-style lists. Lines DNS can't enforce, like paths or cosmetic rules, are skipped.")

        header("Credits")
        val maintainers = catalog.groupBy { it.maintainer }
        for ((maintainer, lists) in maintainers) {
            item(key = "credit-$maintainer") {
                val first = lists.first()
                ItemRow(
                    maintainer,
                    "${lists.joinToString(", ") { it.name }} · ${first.license}",
                    Modifier.clickable { license = maintainer to first.license },
                )
            }
        }
        footnote("Lists are used under their licenses and credited to their maintainers. Filters built from them carry the same licenses.")
        item {
            ItemRow("wDNS", "Free software under the AGPL 3.0", Modifier.clickable { license = "wDNS" to "AGPL-3.0" })
        }
    }
}

@Composable
private fun LicenseText(title: String, license: String, close: () -> Unit) {
    val context = LocalContext.current
    val uri = LocalUriHandler.current
    val text = remember(license) { CatalogList.licenseText(context, license) }
    val homepage = remember(title) { CatalogList.load(context).firstOrNull { it.maintainer == title }?.homepage }
    Column(Modifier.verticalScroll(rememberScrollState())) {
        TextButton(onClick = close, modifier = Modifier.padding(8.dp)) { Text("Back") }
        ScreenTitle("$title · $license")
        homepage?.let { TextButton(onClick = { uri.openUri(it) }, modifier = Modifier.padding(horizontal = 8.dp)) { Text("$title website") } }
        Text(text, style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace), modifier = Modifier.padding(16.dp))
    }
}
