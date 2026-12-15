package com.detectany.collectors.instrumentprobe

/**
 * C9 纯分析逻辑（2026-11-16 对抗加固配套抽取，主机单测覆盖——properties 教训：可测性内建）。
 * 判据全部来自 P8 受控改名实验取证（docs/REGRESSION.md 2026-11-16 节）。
 */
object C9Analyzer {

    /** 外部路径前缀：untrusted_app 被 SELinux 物理禁止加载的可执行文件位置。 */
    val EXTERNAL_PREFIXES = listOf("/data/local/", "/sdcard/", "/storage/")

    /** 无名匿名 RWX 簇覆盖度。hit 判据：≥2 处或 ≥16KB（实测 gadget 5 簇 ~92KB；干净 0）。 */
    data class RwxCoverage(val regions: Int, val bytes: Long) {
        val hit: Boolean get() = regions >= 2 || bytes >= 16 * 1024
    }

    /** maps 行 → 无名匿名 rwxp 簇统计（带路径/命名区[...]不计）。 */
    fun anonRwxCoverage(mapsLines: List<String>): RwxCoverage {
        var regions = 0
        var bytes = 0L
        for (line in mapsLines) {
            if (!line.contains("rwxp")) continue
            val path = line.trim().substringAfterLast(' ', "")
            if (path.startsWith("/") || path.startsWith("[")) continue
            regions++
            bytes += line.split(Regex("\\s+"))[0].split("-").let {
                (it.getOrNull(1)?.toLongOrNull(16) ?: 0L) - (it.getOrNull(0)?.toLongOrNull(16) ?: 0L)
            }
        }
        return RwxCoverage(regions, bytes)
    }

    /** 可执行外部路径映射：返回命中的 path（一条即证），无则 null。 */
    fun externalExecMapping(mapsLines: List<String>, prefixes: List<String> = EXTERNAL_PREFIXES): String? {
        for (line in mapsLines) {
            val perms = line.split(Regex("\\s+")).getOrNull(1) ?: continue
            if (!perms.contains('x')) continue
            val path = line.trim().substringAfterLast(' ', "")
            if (prefixes.any { path.startsWith(it) }) return path
        }
        return null
    }

    /** GLib 运行时指纹：gmain 与 gdbus 线程共存。 */
    fun hasGlibPair(threadComms: List<String>): Boolean =
        threadComms.any { it == "gmain" } && threadComms.any { it == "gdbus" }

    /** Frida 默认监听端口。 */
    const val FRIDA_DEFAULT_PORT = 27042

    /** D-Bus 握手候选端口上限（单端口等待的上限由 [dbusPortTimeoutMs] 的预算平摊决定）。 */
    const val MAX_DBUS_PROBE_PORTS = 20

    /** D-Bus 握手阶段的总等待预算（毫秒），见 [dbusPortTimeoutMs]。 */
    const val DBUS_PROBE_BUDGET_MS = 100

    /** 单个候选端口的等待下限（毫秒）——平摊前的原值（每端口 5ms 连接 + 5ms 读）。 */
    const val DBUS_MIN_PORT_TIMEOUT_MS = 5

    /**
     * D-Bus 握手候选端口（calibration #7）：默认端口恒在首位，其后是 /proc/net/tcp 里系统级的
     * LISTEN 端口（≥1024），总量上限 [MAX_DBUS_PROBE_PORTS]。默认端口排首位是因为上限截断——
     * 监听端口多的设备上排末位会被截掉，最该探的端口反而探不到（2026-12-15 审计返修）。
     * [procNetTcp] 为文件全部行（含表头）。
     */
    fun dbusCandidatePorts(procNetTcp: List<String>): List<Int> {
        val listening = procNetTcp.drop(1).mapNotNull { line ->
            val fields = line.trim().split(Regex("\\s+"))
            if (fields.size <= 3 || fields[3] != "0A") return@mapNotNull null // 仅 TCP_LISTEN
            fields[1].split(":").getOrNull(1)?.toIntOrNull(16)
        }
        return (listOf(FRIDA_DEFAULT_PORT) + listening)
            .filter { it in 1024..65535 }
            .distinct()
            .take(MAX_DBUS_PROBE_PORTS)
    }

    /**
     * 单个候选端口的连接 / 读超时（毫秒）：[budgetMs] 平摊到 [candidates] 个端口，
     * 下限 [DBUS_MIN_PORT_TIMEOUT_MS]。
     *
     * 等待只花在「端口开着但没应答」的连接上——关着的端口在回环上即刻 ECONNREFUSED，
     * D-Bus 服务端读到握手行就应答。所以预算要防的只是静默监听：现代设备（API 28+）候选
     * 只有默认端口，整份预算都归它；候选多时（root / 旧版本的端口枚举）平摊到每个端口。
     * 平摊后一轮扫描的总等待上限是 max(预算, 下限 × 候选数)：候选满额时逐端口仍是最初的 5ms，
     * 任何候选数下总等待都不超过预算与「最初的 20 端口 × 5ms」中的较大者。
     */
    fun dbusPortTimeoutMs(budgetMs: Int, candidates: Int): Int =
        if (candidates <= 0) budgetMs else (budgetMs / candidates).coerceAtLeast(DBUS_MIN_PORT_TIMEOUT_MS)

    /** D-Bus 认证的标准机制名（协议层固定）。 */
    private val KNOWN_DBUS_MECHANISMS = setOf("EXTERNAL", "DBUS_COOKIE_SHA1", "ANONYMOUS")

    private val DBUS_REJECTED_LINE = Regex("^REJECTED(?: [A-Z0-9_]+)+\r\n")

    /**
     * D-Bus 认证服务端对裸 `AUTH` 的应答判据（2026-12-15 按源码取证收紧）。
     *
     * 应答必须是一整行 `REJECTED <机制1> <机制2> …\r\n`，且至少列出一个标准机制名：
     * - frida-server（GLib 时代的 ≤16.x、Efni 时代的 17.x）都把入站连接交给 GDBus 的认证状态机，
     *   对裸 AUTH 回「REJECTED + 受支持机制名列表 + CRLF」（frida-forks/glib 的 `gio/gdbusauth.c`，
     *   SERVER_STATE_WAITING_FOR_AUTH 分支；Efni 固定该分支于 c0b58a6）；
     * - 机制名属于协议层，改名壳改不动——改了自家客户端就连不上。
     * 原判据是「前 64 字节里含 EXTERNAL / ANONYMOUS 子串」：任何恰好带这些大写词的文本都会命中。
     *
     * 命中只说明端口上有 D-Bus 认证服务端。Android 上没有系统级 D-Bus，回环 TCP 上出现它基本就是
     * frida-server 一族——强指示而非独占指纹，故定 B。
     */
    fun isDBusAuthServerReply(reply: String): Boolean {
        if (!DBUS_REJECTED_LINE.containsMatchIn(reply)) return false
        return reply.substringAfter("REJECTED ").substringBefore("\r\n").split(' ').any { it in KNOWN_DBUS_MECHANISMS }
    }
}
