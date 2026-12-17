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

    /**
     * D-Bus 握手阶段的总等待预算（毫秒），见 [dbusPortTimeoutMs]。2026-12-17 由 100 提到 300，留头寸：两段式判据
     * （握手补空行 → 400 → `/ws` 升级）要两步都等到应答，而设备忙时应答有长尾——干净模拟器上经 adb forward 实测，
     * 负载回落中有 262ms 的离群值。不是修某次已证实的漏报：当天观察到的漏报都是扫描撞引擎 10s 截止、C9 整体被置
     * Blocked，与读预算无关。端口关着时预算一分不花（回环即刻 ECONNREFUSED），调大的代价只落在 27042 上有监听的
     * 设备：有 frida 时 C9 多等一个预算，静默监听时最多两份（见 InstrumentProbeCollector）。
     */
    const val DBUS_PROBE_BUDGET_MS = 300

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
     * 等待只花在「端口开着但没应答」的连接上——关着的端口在回环上即刻 ECONNREFUSED，旧式 D-Bus 服务端
     * 读到握手行就应答。所以预算要防的是静默监听，以及现代端点：真实 frida-server 对裸握手不应答，
     * 第一段的读恒等满预算，补发空行后才回 400。现代设备（API 28+）候选只有默认端口，整份预算都归它；
     * 候选多时（root / 旧版本的端口枚举）平摊到每个端口。平摊后单段握手的总等待上限是
     * max(预算, 下限 × 候选数)：候选满额（20 个）时逐端口 15ms，预算不够分时才落到下限；任何候选数下
     * 总等待都不超过预算与「最初的 20 端口 × 5ms」中的较大者。
     */
    fun dbusPortTimeoutMs(budgetMs: Int, candidates: Int): Int =
        if (candidates <= 0) budgetMs else (budgetMs / candidates).coerceAtLeast(DBUS_MIN_PORT_TIMEOUT_MS)

    /** D-Bus 认证的标准机制名（协议层固定）。 */
    private val KNOWN_DBUS_MECHANISMS = setOf("EXTERNAL", "DBUS_COOKIE_SHA1", "ANONYMOUS")

    private val DBUS_REJECTED_LINE = Regex("^REJECTED(?: [A-Z0-9_]+)+\r\n")

    /**
     * 旧式判据：裸 TCP 上的 D-Bus 认证服务端对不带机制的 `AUTH` 的应答——一整行
     * `REJECTED <机制1> <机制2> …\r\n`，且至少列出一个标准机制名（GDBus 认证状态机的固定应答，
     * frida-forks/glib 的 `gio/gdbusauth.c`，SERVER_STATE_WAITING_FOR_AUTH 分支）。机制名属于协议层，
     * 改名壳改不动——改了自家客户端就连不上。2026-12-15 收紧前的判据是「前 64 字节里含
     * EXTERNAL / ANONYMOUS 子串」，任何恰好带这些大写词的文本都会命中。
     *
     * ⚠️ 真实的 frida-server 上从未见过这句应答。2026-12-16 在 P8 上实测 16.5.7 / 17.9.1 / 17.15.2 /
     * 17.18.0 / 17.26.2：控制端口对这段握手回的是 HTTP 400（见 [isHttpErrorReply]）——D-Bus 认证跑在
     * WebSocket 里面，不在裸 TCP 上（此前「frida ≤16 与 17.x 同」的源码推断漏了外面这层传输）。
     * 本判据保留给更早的版本，那一档没有样本，未验证；现代形态走 [isWebSocketUpgradeReply]。
     */
    fun isDBusAuthServerReply(reply: String): Boolean {
        if (!DBUS_REJECTED_LINE.containsMatchIn(reply)) return false
        return reply.substringAfter("REJECTED ").substringBefore("\r\n").split(' ').any { it in KNOWN_DBUS_MECHANISMS }
    }

    /** D-Bus 握手的起步行：NUL + 不带机制的 AUTH。 */
    const val DBUS_AUTH_HANDSHAKE = "\u0000AUTH\r\n"

    /**
     * HTTP 头块的结束（空行）。补发在握手之后让 libsoup 结束解析——真实 frida-server 对裸握手不应答，
     * 读到空行才回 400（见 InstrumentProbeCollector.dbusHandshakeReply）。
     */
    const val HTTP_HEADER_END = "\r\n"

    /** 命中形态（Finding.raw["transport"]）：现代传输，HTTP + `/ws` WebSocket。 */
    const val TRANSPORT_WEBSOCKET = "websocket"

    /** 命中形态（Finding.raw["transport"]）：旧式传输，裸 TCP 上的 D-Bus 认证。 */
    const val TRANSPORT_DBUS_AUTH = "dbus-auth"

    private val HTTP_400_STATUS_LINE = Regex("^HTTP/1\\.[01] 400(?:[ \\t]|\\r\\n|$)")

    /**
     * 现代判据的第一道：对 D-Bus 握手起步行回 HTTP 400。
     *
     * frida ≥16.5.7 的控制端点是建在 libsoup 上的 WebService（frida-core `lib/base/socket.vala`）：
     * 端口上先讲 HTTP，D-Bus 消息走 `/ws` 的 WebSocket。握手字节不是 HTTP，libsoup 在请求头结束
     * （读到 [HTTP_HEADER_END]）后回 `HTTP/1.0 400 Bad Request\r\nContent-Length: 0\r\n\r\n`；在那之前它
     * 一直等，半关闭也只换来断开连接（P8 实测 2026-12-16）。这句本身只说明「端口上有个 HTTP 服务」，
     * 回环上任何 HTTP 服务都可能这么回——必须再过 [isWebSocketUpgradeReply] 才算命中。
     */
    fun isHttpErrorReply(reply: String): Boolean = HTTP_400_STATUS_LINE.containsMatchIn(reply)

    /** RFC 6455 §1.3 的例钥。探针固定用它，对端的规定应答就是 [RFC6455_EXAMPLE_ACCEPT]。 */
    private const val RFC6455_EXAMPLE_KEY = "dGhlIHNhbXBsZSBub25jZQ=="

    /** RFC 6455 §1.3：对例钥规定的 `Sec-WebSocket-Accept`。 */
    const val RFC6455_EXAMPLE_ACCEPT = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="

    /** `/ws` 的 WebSocket 升级请求——frida 客户端连控制端点的形态。 */
    fun webSocketUpgradeRequest(port: Int): String =
        "GET /ws HTTP/1.1\r\n" +
            "Host: 127.0.0.1:$port\r\n" +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            "Sec-WebSocket-Key: $RFC6455_EXAMPLE_KEY\r\n" +
            "Sec-WebSocket-Version: 13\r\n" +
            "\r\n"

    private val HTTP_101_STATUS_LINE = Regex("^HTTP/1\\.[01] 101(?:[ \\t]|\\r\\n|$)")

    /**
     * 现代判据的确认：`/ws` 升级成功——`101` + `Upgrade: websocket` + `Sec-WebSocket-Accept` 等于
     * [expectedAccept]。Accept 是对请求里 Key 的 SHA-1 摘要再 Base64（RFC 6455 §1.3），对端只能算出来，
     * 碰不出来。回环 27042 上有按 RFC 应答的 `/ws` 端点，目前只见于 frida 控制端点（frida-server
     * 16.5.7–17.26.2，P8 实测）——强指示而非独占指纹，沿用 B。
     * 头名不分大小写；比对止于结束头部的空行，之后的帧内容不参与。
     */
    fun isWebSocketUpgradeReply(reply: String, expectedAccept: String = RFC6455_EXAMPLE_ACCEPT): Boolean {
        val lines = reply.substringBefore("\r\n\r\n").split("\r\n")
        if (!HTTP_101_STATUS_LINE.containsMatchIn(lines.first())) return false
        var upgraded = false
        var accepted = false
        for (line in lines.drop(1)) {
            val name = line.substringBefore(':', "").trim()
            val value = line.substringAfter(':', "").trim()
            when (name.lowercase()) {
                "upgrade" -> upgraded = value.equals("websocket", ignoreCase = true)
                "sec-websocket-accept" -> accepted = value == expectedAccept
            }
        }
        return upgraded && accepted
    }
}
