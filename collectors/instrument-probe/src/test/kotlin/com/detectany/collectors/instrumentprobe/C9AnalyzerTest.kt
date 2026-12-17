package com.detectany.collectors.instrumentprobe

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * C9 加固防线主机单测。fixture 取自 2026-11-16 P8 受控改名实验的真实 /proc 取证
 * （docs/REGRESSION.md 当日节）。
 */
class C9AnalyzerTest {

    // ---- P8 实测：frida-gadget 17.26.2 驻留进程的 5 处无名匿名 rwxp 簇 ----
    private val gadgetRwxMaps = listOf(
        "7856800000-7856807000 rwxp 00000000 00:00 0 ",
        "786c000000-786c007000 rwxp 00000000 00:00 0 ",
        "7893601000-7893608000 rwxp 00000000 00:00 0 ",
        "7893851000-7893852000 rwxp 00000000 00:00 0 ",
        "789385a000-789385b000 rwxp 00000000 00:00 0 ",
    )

    // 干净进程对照：带路径 r-x（apk 库）+ 命名区 + 无 rwxp
    private val cleanMaps = listOf(
        "7046d5b000-7046d5f000 r--p 00000000 fd:00 1234 /data/app/~~xyz/com.detectany.app-Abc/lib/arm64/libdetectany_native.so",
        "7046d60000-7046d64000 r-xp 00004000 fd:00 1234 /data/app/~~xyz/com.detectany.app-Abc/lib/arm64/libdetectany_native.so",
        "7fc8e2a000-7fc8e6b000 rw-p 00000000 00:00 0 [anon:dalvik-jit-code-cache]",
        "7f8a000000-7f8a002000 rw-p 00000000 00:00 0 ",
    )

    @Test
    fun anonRwxCoverage_detectsGadgetClusters() {
        val cov = C9Analyzer.anonRwxCoverage(gadgetRwxMaps)
        assertEquals(5, cov.regions)
        assertEquals(0x7000L * 3 + 0x1000L * 2, cov.bytes) // 3×28KB + 2×4KB = 92KB
        assertTrue(cov.hit, "实测 gadget 簇形态必须命中（5 处 / 92KB）")
    }

    @Test
    fun anonRwxCoverage_cleanProcessZero() {
        val cov = C9Analyzer.anonRwxCoverage(cleanMaps)
        assertEquals(0, cov.regions)
        assertFalse(cov.hit, "干净对照（含命名 jit-cache 与带路径映射）必须零命中")
    }

    @Test
    fun anonRwxCoverage_excludesNamedAndPathedRwx() {
        // 即便出现带路径/命名区的 rwxp（如极端 JIT 形态），不计入无名簇
        val maps = listOf(
            "7f00000000-7f00001000 rwxp 00000000 00:00 0 [anon:dalvik-jit-code-cache]",
            "7f10000000-7f10001000 rwxp 00000000 fd:00 9 /data/app/x/lib/arm64/libexample.so",
        )
        assertFalse(C9Analyzer.anonRwxCoverage(maps).hit)
    }

    @Test
    fun anonRwxCoverage_thresholdBoundaries() {
        // 1 处 4KB：低于双门槛 → 不命中（防孤例 FP）
        assertFalse(C9Analyzer.anonRwxCoverage(listOf("1000-2000 rwxp 00000000 00:00 0 ")).hit)
        // 2 处 4KB：段数门槛命中
        assertTrue(C9Analyzer.anonRwxCoverage(listOf("1000-2000 rwxp 00000000 00:00 0 ", "3000-4000 rwxp 00000000 00:00 0 ")).hit)
        // 1 处 16KB：字节门槛命中
        assertTrue(C9Analyzer.anonRwxCoverage(listOf("1000-5000 rwxp 00000000 00:00 0 ")).hit)
    }

    // ---- 外部路径可执行映射 ----

    @Test
    fun externalExecMapping_detectsGadgetInDataLocalTmp() {
        val maps = cleanMaps + "7a40000000-7a40010000 r-xp 00000000 fd:00 55 /data/local/tmp/fg.so"
        assertEquals("/data/local/tmp/fg.so", C9Analyzer.externalExecMapping(maps))
    }

    @Test
    fun externalExecMapping_sdcardAndStoragePrefixes() {
        assertEquals(
            "/sdcard/Download/evil.so",
            C9Analyzer.externalExecMapping(listOf("7000-8000 r-xp 00000000 00:00 0 /sdcard/Download/evil.so")),
        )
        assertEquals(
            "/storage/emulated/0/x.so",
            C9Analyzer.externalExecMapping(listOf("7000-8000 --xp 00000000 00:00 0 /storage/emulated/0/x.so")),
        )
    }

    @Test
    fun externalExecMapping_ignoresNonExecAndInternalPaths() {
        // 不可执行的外部文件（rw 数据）不算；app 内部路径（apk lib）不算
        assertNull(C9Analyzer.externalExecMapping(listOf("7000-8000 rw-p 00000000 00:00 0 /sdcard/data.bin")))
        assertNull(C9Analyzer.externalExecMapping(cleanMaps))
        // 藏进 app 私有目录（B6 尾巴最坏情况场景）不命中——由 rwx/glib 防线纵深承担
        assertNull(
            C9Analyzer.externalExecMapping(listOf("7000-8000 r-xp 00000000 00:00 0 /data/data/com.detectany.app/code_cache/fg.so")),
        )
    }

    // ---- GLib 线程组合 ----

    @Test
    fun glibPair_presentInRenamedGadgetProcess() {
        // P8 实测（改名 gadget）：xum-js-loop/xrida-gadget/gmain/gdbus 共存
        val threads = listOf("DetectAny-Colle", "xum-js-loop", "xrida-gadget", "gmain", "gdbus", "binder:1_2", "RenderThread")
        assertTrue(C9Analyzer.hasGlibPair(threads))
    }

    @Test
    fun glibPair_absentOnCleanApp() {
        // 干净 app / Chrome 对照实测：0
        assertFalse(C9Analyzer.hasGlibPair(listOf("main", "RenderThread", "binder:1_2", "hwuiTask0")))
        // 单独 gmain（GLib 合法共存形态，calibration #9）不命中
        assertFalse(C9Analyzer.hasGlibPair(listOf("main", "gmain", "RenderThread")))
    }

    // ---- D-Bus 握手候选端口（/proc/net/tcp 解析）----

    /** 生成一行 /proc/net/tcp：地址 127.0.0.1:[port]，状态 [state]（0A = LISTEN，01 = ESTABLISHED）。 */
    private fun tcpLine(port: Int, state: String = "0A") =
        "   0: 0100007F:%04X 00000000:0000 $state 00000000:00000000 00:00000000 00000000 1000 0 12345".format(port)

    @Test
    fun dbusCandidates_defaultPortFirst_thenEphemeralListenersOnly() {
        val lines = listOf(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
            tcpLine(5555),                 // LISTEN，保留
            tcpLine(8080, state = "01"),  // 已建立连接，不是监听端口
            tcpLine(25),                   // LISTEN 但 <1024
            tcpLine(C9Analyzer.FRIDA_DEFAULT_PORT), // 列表里已有默认端口 → 去重，不重复探
        )
        assertEquals(listOf(C9Analyzer.FRIDA_DEFAULT_PORT, 5555), C9Analyzer.dbusCandidatePorts(lines))
    }

    @Test
    fun dbusCandidates_defaultPortSurvivesTheCap() {
        // 监听端口多的设备：默认端口排末位会被上限截掉——最该探的端口反而探不到
        val lines = List(C9Analyzer.MAX_DBUS_PROBE_PORTS + 5) { tcpLine(20_000 + it) }
        val candidates = C9Analyzer.dbusCandidatePorts(lines)
        assertEquals(C9Analyzer.MAX_DBUS_PROBE_PORTS, candidates.size)
        assertEquals(C9Analyzer.FRIDA_DEFAULT_PORT, candidates.first())
    }

    @Test
    fun dbusCandidates_unreadableProcNetFallsBackToTheDefaultPort() {
        // API 28+：/proc/net/tcp 读不到（EACCES）→ 仅默认端口
        assertEquals(listOf(27042), C9Analyzer.dbusCandidatePorts(emptyList()))
        assertEquals(listOf(27042), C9Analyzer.dbusCandidatePorts(listOf("  sl  local_address rem_address   st")))
        // 垃圾行不得抛出
        assertEquals(listOf(27042), C9Analyzer.dbusCandidatePorts(listOf("header", "garbage", "", "a:b:c")))
    }

    // ---- 单端口等待预算（2026-12-15：原 5ms 在设备忙时漏掉多数应答；2026-12-17：100 → 300，见常量注释）----

    @Test
    fun dbusTimeout_budgetIsSplitAcrossCandidatesWithAFloor() {
        val budget = C9Analyzer.DBUS_PROBE_BUDGET_MS
        assertEquals(budget, C9Analyzer.dbusPortTimeoutMs(budget, 1)) // 现代设备：只有默认端口，整份预算
        assertEquals(budget / 2, C9Analyzer.dbusPortTimeoutMs(budget, 2))
        assertEquals(budget, C9Analyzer.dbusPortTimeoutMs(budget, 0))
        // 候选满额：预算够分，按平摊（300 / 20）；预算比候选还少：不被摊到 0，停在原值
        assertEquals(budget / C9Analyzer.MAX_DBUS_PROBE_PORTS, C9Analyzer.dbusPortTimeoutMs(budget, C9Analyzer.MAX_DBUS_PROBE_PORTS))
        assertEquals(C9Analyzer.DBUS_MIN_PORT_TIMEOUT_MS, C9Analyzer.dbusPortTimeoutMs(12, 40))
    }

    @Test
    fun dbusTimeout_totalWaitNeverExceedsTheUnsplitWorstCase() {
        // 平摊的本意：候选再多，一轮扫描的总等待上限也不超过 max(预算, 最初的「每端口 5ms」上限)
        for (candidates in 1..C9Analyzer.MAX_DBUS_PROBE_PORTS) {
            val perPort = C9Analyzer.dbusPortTimeoutMs(C9Analyzer.DBUS_PROBE_BUDGET_MS, candidates)
            val unsplit = C9Analyzer.DBUS_MIN_PORT_TIMEOUT_MS * candidates
            assertTrue(perPort * candidates <= maxOf(C9Analyzer.DBUS_PROBE_BUDGET_MS, unsplit), "candidates=$candidates perPort=$perPort")
        }
    }

    // ---- D-Bus 认证应答判据（2026-12-15 按 frida 源码收紧）----

    @Test
    fun dbusReply_wholeRejectedLineListingAMechanism() {
        // frida-server 所用 GDBus 认证状态机对裸 AUTH 的固定应答形态
        assertTrue(C9Analyzer.isDBusAuthServerReply("REJECTED EXTERNAL DBUS_COOKIE_SHA1\r\n"))
        assertTrue(C9Analyzer.isDBusAuthServerReply("REJECTED EXTERNAL ANONYMOUS\r\n"))
        assertTrue(C9Analyzer.isDBusAuthServerReply("REJECTED EXTERNAL DBUS_COOKIE_SHA1 ANONYMOUS\r\n"))
        // 同一次读里带后续行：只看首行
        assertTrue(C9Analyzer.isDBusAuthServerReply("REJECTED EXTERNAL\r\nOK deadbeefdeadbeefdeadbeefdeadbeef\r\n"))
        // 非标准机制名可以并列出现，但至少要有一个标准机制名
        assertTrue(C9Analyzer.isDBusAuthServerReply("REJECTED ANONYMOUS CUSTOM_X1\r\n"))
    }

    @Test
    fun dbusReply_anythingElseIsNotAFridaEndpoint() {
        for (reply in listOf(
            "REJECTED\r\n",                          // 没有机制列表
            "REJECTED FOO BAR\r\n",                  // 没有任何标准机制名
            "rejected external\r\n",                 // 大小写敏感
            "ERROR \"Unknown command\"\r\n",         // GDBus 对无法解析的行的应答
            "OK deadbeef\r\n",
            "HTTP/1.1 400 Bad Request\r\nX-Auth: ANONYMOUS EXTERNAL\r\n", // 旧子串判据会误命中
            "AUTH ANONYMOUS\r\n",
            "xx REJECTED EXTERNAL\r\n",              // 不在行首
            "REJECTED EXTERNAL\n",                   // 不是 CRLF 结尾的完整行
            "REJECTED EXTERNAL DBUS-COOKIE\r\n",     // 机制名含非法字符
            "",
        )) {
            assertFalse(C9Analyzer.isDBusAuthServerReply(reply), reply)
        }
    }

    // ---- 现代判据：frida ≥16.5.7 的控制端点讲 HTTP，D-Bus 走 /ws 的 WebSocket（2026-12-16 P8 实测）----

    /** 真实 frida-server 对 D-Bus 握手的应答，逐字节；16.5.7 / 17.9.1 / 17.15.2 / 17.18.0 / 17.26.2 五个版本相同。 */
    private val realHttp400 = "HTTP/1.0 400 Bad Request\r\nContent-Length: 0\r\n\r\n"

    /** 真实 frida-server 17.26.2 对 /ws 升级请求的应答，逐字节（Date 头取当次值）。 */
    private val real101 = "HTTP/1.1 101 Switching Protocols\r\nDate: Wed, 16 Dec 2026 07:26:10 GMT\r\n" +
        "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"

    @Test
    fun dbusHandshake_realFridaServerAnswersHttp400NotRejected() {
        // 此前全漏的原因：真实端点对 D-Bus 握手回的是 libsoup 的 400，旧判据不认
        assertTrue(C9Analyzer.isHttpErrorReply(realHttp400))
        assertFalse(C9Analyzer.isDBusAuthServerReply(realHttp400))
        assertTrue(C9Analyzer.isHttpErrorReply("HTTP/1.1 400 Bad Request\r\n\r\n"))
        // 其它应答不触发确认：GET / 的 404、升级成功的 101、200、旧式的 REJECTED
        for (reply in listOf(
            "HTTP/1.0 404 Not Found\r\nDate: Wed, 16 Dec 2026 07:26:10 GMT\r\nContent-Length: 0\r\n\r\n",
            real101,
            "HTTP/1.0 200 OK\r\n\r\n",
            "REJECTED EXTERNAL\r\n",
            "",
        )) {
            assertFalse(C9Analyzer.isHttpErrorReply(reply), reply)
        }
    }

    @Test
    fun websocketUpgradeReply_needs101UpgradeAndTheRfcAcceptForOurKey() {
        assertTrue(C9Analyzer.isWebSocketUpgradeReply(real101))
        // 头名大小写、头的顺序都不要紧
        assertTrue(
            C9Analyzer.isWebSocketUpgradeReply(
                "HTTP/1.1 101\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nUPGRADE: WebSocket\r\n\r\n",
            ),
        )
        // 头之后紧跟帧数据：比对止于结束头部的空行
        assertTrue(C9Analyzer.isWebSocketUpgradeReply(real101 + "\u0081\u0005hello"))
        for (reply in listOf(
            real101.replace("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "AAAAAAAAAAAAAAAAAAAAAA=="), // Accept 不是对我们 Key 的应答
            real101.replace("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n", ""), // 没有 Accept
            real101.replace("Upgrade: websocket\r\n", ""), // 没有升级
            real101.replace("101 Switching Protocols", "200 OK"), // 没切协议
            "HTTP/1.1 101 Switching Protocols\r\n", // 只有状态行，头还没到齐
            "",
        )) {
            assertFalse(C9Analyzer.isWebSocketUpgradeReply(reply), reply)
        }
    }

    @Test
    fun websocketUpgradeRequest_asksForWsWithTheRfcExampleKey() {
        val request = C9Analyzer.webSocketUpgradeRequest(27042)
        assertTrue(request.startsWith("GET /ws HTTP/1.1\r\n"))
        assertTrue(request.contains("\r\nHost: 127.0.0.1:27042\r\n"))
        assertTrue(request.contains("\r\nUpgrade: websocket\r\n"))
        assertTrue(request.contains("\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"))
        assertTrue(request.contains("\r\nSec-WebSocket-Version: 13\r\n"))
        assertTrue(request.endsWith("\r\n\r\n"))
    }

    @Test
    fun dbusHandshake_isANulByteFollowedByBareAuth() {
        val bytes = C9Analyzer.DBUS_AUTH_HANDSHAKE.toByteArray(Charsets.ISO_8859_1)
        assertEquals(byteArrayOf(0, 65, 85, 84, 72, 13, 10).toList(), bytes.toList())
    }

    @Test
    fun httpHeaderEnd_isABlankLine() {
        // 真实 frida-server 对裸握手不应答，读到空行才回 400（P8 实测：不补空行 20 秒无应答，补了约 19ms）
        assertEquals("\r\n", C9Analyzer.HTTP_HEADER_END)
    }
}
