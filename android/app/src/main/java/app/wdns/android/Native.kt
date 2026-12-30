package app.wdns.android

/** The Rust library (core/android): wdns-daemon's filter and networking. */
object Native {
    init {
        System.loadLibrary("wdns_android")
    }

    /** Opens the service in [dir]. Returns an error, or "". */
    @JvmStatic external fun open(dir: String): String

    /** Answers the VPN interface [fd], which Rust now owns and closes. */
    @JvmStatic external fun start(fd: Int)

    @JvmStatic external fun stop()

    /** The network's DNS servers, comma separated. */
    @JvmStatic external fun setSystemDns(servers: String)

    /** JSON: settings, status, modesOn, blockedToday. */
    @JvmStatic external fun state(): String

    /** JSON: the latest [count] lookups, oldest first. */
    @JvmStatic external fun recent(count: Int): String

    /** Downloads every selected list now. Returns an error, or "". */
    @JvmStatic external fun updateLists(): String

    /** One settings change by name (core/android/src/lib.rs apply). Returns an error, or "". */
    @JvmStatic external fun edit(op: String, arg: String, number: Long): String

    /** Called from Rust for each lookup: the package that sent it, or "". */
    @JvmStatic
    fun appFor(src: ByteArray, sport: Int, dst: ByteArray, dport: Int): String = Apps.owner(src, sport, dst, dport)
}
