package app.wdns.android

import android.content.Context
import android.net.Uri
import org.json.JSONArray
import org.json.JSONObject

data class Mode(val id: String, val name: String, val domains: List<String>, val on: Boolean)

data class CustomList(val id: String, val url: String) {
    val host: String get() = Uri.parse(url).host?.takeIf { it.isNotBlank() } ?: url
}

/** What the screens show, from Native.state(). */
data class State(
    val paused: Boolean = false,
    val pausedUntil: Long = 0,
    /** cloudflare, quad9, system, custom (https://), tls or plain. */
    val resolver: String = "cloudflare",
    val resolverAddress: String = "",
    val selectedLists: List<String> = emptyList(),
    val customLists: List<CustomList> = emptyList(),
    val blocked: List<String> = emptyList(),
    val allowed: List<String> = emptyList(),
    val allowedUntil: Map<String, Long> = emptyMap(),
    val modes: List<Mode> = emptyList(),
    val logLookups: Boolean = false,
    val blockedToday: Int = 0,
    val blockedDomains: Long = 0,
    /** List id to when it was downloaded (Unix seconds). */
    val listsUpdated: Map<String, Long> = emptyMap(),
    val resolverDegraded: Boolean = false,
    val listError: String? = null,
) {
    companion object {
        fun load(): State = try {
            parse(JSONObject(Native.state()))
        } catch (e: Exception) {
            State()
        }

        private fun parse(json: JSONObject): State {
            val s = json.getJSONObject("settings")
            val status = json.getJSONObject("status")
            val modesOn = json.getJSONArray("modesOn").strings().toSet()
            val resolver = s.getJSONObject("resolver")
            val kind = resolver.keys().next()
            val now = System.currentTimeMillis() / 1000
            val until = s.getJSONObject("allowedUntil")
            return State(
                paused = status.getBoolean("paused"),
                pausedUntil = s.getLong("pausedUntil"),
                resolver = kind,
                resolverAddress = resolver.getJSONObject(kind).optString("_0"),
                selectedLists = s.getJSONArray("selectedLists").strings(),
                customLists = s.optJSONArray("customLists")?.objects()?.map {
                    CustomList(it.getString("id"), it.getString("url"))
                } ?: emptyList(),
                blocked = s.getJSONArray("blocked").strings(),
                allowed = s.getJSONArray("allowed").strings(),
                allowedUntil = until.keys().asSequence().associateWith { until.getLong(it) }.filterValues { it > now },
                modes = s.getJSONArray("modes").objects().map {
                    val id = it.getString("id")
                    Mode(id, it.getString("name"), it.getJSONArray("domains").strings(), id in modesOn)
                },
                logLookups = s.getBoolean("logLookups"),
                blockedToday = json.getInt("blockedToday"),
                blockedDomains = status.getLong("blocked_domains"),
                listsUpdated = status.getJSONArray("lists").objects().associate { it.getString("id") to it.getLong("updated") },
                resolverDegraded = status.getBoolean("resolver_degraded"),
                listError = status.optString("error").takeIf { it.isNotEmpty() && it != "null" },
            )
        }
    }
}

/** One lookup in the log, the same fields as the Mac's LookupEvent. */
data class Lookup(val seq: Long, val time: Double, val name: String, val app: String, val verdict: Int, val reason: String?) {
    val blocked get() = verdict >= 16

    /** Why it was blocked in plain words, when it wasn't simply a list (LookupEvent.reasonText). */
    val reasonText: String?
        get() {
            val r = reason ?: return null
            val kind = r.substringBefore(':')
            val detail = r.substringAfter(':', "")
            return when (kind) {
                "cname" -> "Hidden tracker: secretly points to $detail"
                "rebinding" -> "A public site pointing at your own network"
                "bypass" -> if (detail == "firefox") "Kept Firefox on wDNS instead of its own DNS"
                else "Kept this app on wDNS instead of its own encrypted DNS"
                "mode" -> "$detail mode is on"
                else -> null
            }
        }

    /** A mode's block can't be allowed, only the mode turned off. */
    val modeName: String? get() = reason?.takeIf { it.startsWith("mode:") }?.removePrefix("mode:")

    val result: String
        get() = reasonText ?: when (verdict) {
            18 -> "Blocked by a list"
            17 -> "Blocked by you"
            16 -> "Blocked for this app"
            2 -> "Allowed, paused"
            5, 4 -> "Allowed by you"
            3 -> "App always allowed"
            6 -> "Kept working on purpose"
            7 -> "Allowed by a list"
            else -> "Allowed"
        }

    companion object {
        fun recent(count: Int): List<Lookup> = try {
            JSONArray(Native.recent(count)).objects().mapIndexed { idx, it ->
                val seq = it.optLong("seq", 0L).let { s -> if (s > 0L) s else idx.toLong() + 1L }
                Lookup(seq, it.getDouble("time"), it.getString("name"), it.getString("app"), it.getInt("verdict"),
                    it.optString("reason").takeIf { r -> r.isNotEmpty() })
            }.reversed()
        } catch (e: Exception) {
            emptyList()
        }
    }
}

/** A list from catalog/dns-lists.json, as every app shows it. */
data class CatalogList(
    val id: String, val name: String, val maintainer: String, val license: String,
    val homepage: String, val recommended: Boolean,
) {
    companion object {
        fun load(context: Context): List<CatalogList> {
            val text = context.assets.open("dns-lists.json").bufferedReader().readText()
            return JSONObject(text).getJSONArray("lists").objects().map {
                CatalogList(it.getString("id"), it.getString("name"), it.optString("maintainer"),
                    it.optString("license"), it.optString("homepage"), it.optBoolean("recommended"))
            }
        }

        fun licenseText(context: Context, license: String): String = try {
            context.assets.open("licenses/$license.txt").bufferedReader().readText()
        } catch (e: Exception) {
            "The license text is missing from this build."
        }
    }
}

fun JSONArray.strings(): List<String> = (0 until length()).map { getString(it) }
fun JSONArray.objects(): List<JSONObject> = (0 until length()).map { getJSONObject(it) }
