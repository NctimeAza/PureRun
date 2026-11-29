package io.github.purerun.core

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

class PureRunVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val forwardSemaphore = Semaphore(MAX_CONCURRENT_DNS_FORWARDS)
    private val sessionLock = Any()

    @Volatile
    private var activeTunnel: TunnelWorker? = null
    private var autoStopJob: Job? = null
    private var notifyObserverJob: Job? = null
    private var settingsObserverJob: Job? = null

    override fun onCreate() {
        super.onCreate()
        AppContainer.init(applicationContext)
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            AppConstants.ACTION_STOP_VPN -> {
                stopVpnCleanly(null)
                return START_NOT_STICKY
            }
            AppConstants.ACTION_RELOAD_VPN -> {
                if (activeTunnel != null) {
                    reloadTunnel()
                }
                return START_STICKY
            }
            AppConstants.ACTION_START_VPN, null -> {
                // Android 8.0+ 要求 startForegroundService 后 5 秒内必须先进入前台状态。
                promoteToForeground(AppContainer.repository.vpnState.value.blockedCount)
                startOrEstablishVpn()
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        stopVpnCleanly(null)
        super.onRevoke()
    }

    override fun onDestroy() {
        tearDownSession(null, removeForeground = false)
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun startOrEstablishVpn() {
        val repo = AppContainer.repository
        synchronized(sessionLock) {
            if (activeTunnel != null) return

            val pfd = try {
                establishDualStackTun(repo.currentEngine)
            } catch (_: PackageManager.NameNotFoundException) {
                stopVpnCleanly("未检测到安装运动世界校园")
                return
            } catch (e: Exception) {
                stopVpnCleanly("建立本地 VPN 失败: ${e.message ?: "系统拒绝"}")
                return
            }

            if (pfd == null) {
                stopVpnCleanly("VPN 授权未就绪或已被其他工具占用")
                return
            }

            val nowElapsed = SystemClock.elapsedRealtime()
            val minutes = repo.settings.value.autoStopMinutes
            val initialAutoStop = if (minutes > 0) {
                System.currentTimeMillis() + minutes * 60_000L
            } else {
                null
            }

            repo.onVpnStarted(nowElapsed, initialAutoStop)
            startObserversAndTimer(initialAutoStop)
            activeTunnel = spawnTunnelWorker(pfd)
            updateNotification(0)
        }
    }

    // 重建 TUN 文件描述符以强制清空 Android netd 按网络绑定的 DNS 缓存，使新增拦截规则立即生效。
    private fun reloadTunnel() {
        val repo = AppContainer.repository
        synchronized(sessionLock) {
            val previous = activeTunnel ?: return
            val newPfd = runCatching { establishDualStackTun(repo.currentEngine) }.getOrNull()
                ?: run {
                    previous.close()
                    runCatching { establishDualStackTun(repo.currentEngine) }.getOrNull()
                }

            if (newPfd == null) {
                stopVpnCleanly("重载规则时建立虚拟网卡失败")
                return
            }
            previous.close()
            activeTunnel = spawnTunnelWorker(newPfd)
        }
    }

    private fun establishDualStackTun(engine: RuleEngine): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("PureRun")
            .setMtu(TUN_MTU)
            .setBlocking(true)
            .addAddress(VIRTUAL_IPV4_ADDR, 32)
            .addDnsServer(VIRTUAL_IPV4_DNS)
            .addRoute(VIRTUAL_IPV4_DNS, 32)
            .addAddress(VIRTUAL_IPV6_ADDR, 128)
            .addDnsServer(VIRTUAL_IPV6_DNS)
            .addRoute(VIRTUAL_IPV6_DNS, 128)
            .addAllowedApplication(AppConstants.TARGET_PACKAGE)

        for (cidr in engine.ipBlockRules) {
            runCatching {
                builder.addRoute(InetAddress.getByAddress(cidr.networkBytes), cidr.prefixLength)
            }
        }
        return builder.establish()
    }

    private fun spawnTunnelWorker(pfd: ParcelFileDescriptor): TunnelWorker {
        val worker = TunnelWorker(pfd)
        worker.start()
        return worker
    }

    private fun startObserversAndTimer(initialDeadlineEpochMs: Long?) {
        val repo = AppContainer.repository

        notifyObserverJob?.cancel()
        notifyObserverJob = serviceScope.launch {
            var lastShown = -1
            repo.vpnState
                .map { it.blockedCount }
                .distinctUntilChanged()
                .collect { count ->
                    if (count != lastShown && activeTunnel != null) {
                        lastShown = count
                        updateNotification(count)
                        delay(NOTIFICATION_THROTTLE_MS)
                    }
                }
        }

        settingsObserverJob?.cancel()
        var isFirstEmission = true
        settingsObserverJob = serviceScope.launch {
            repo.settings
                .map { it.autoStopMinutes }
                .distinctUntilChanged()
                .collect { minutes ->
                    val deadline = if (isFirstEmission) {
                        isFirstEmission = false
                        initialDeadlineEpochMs
                    } else if (minutes > 0) {
                        System.currentTimeMillis() + minutes * 60_000L
                    } else {
                        null
                    }
                    scheduleAutoStop(deadline)
                }
        }
    }

    private fun scheduleAutoStop(deadlineEpochMs: Long?) {
        autoStopJob?.cancel()
        AppContainer.repository.updateVpnAutoStop(deadlineEpochMs)
        if (deadlineEpochMs == null) return

        autoStopJob = serviceScope.launch {
            val waitMs = (deadlineEpochMs - System.currentTimeMillis()).coerceAtLeast(0L)
            delay(waitMs)
            if (activeTunnel != null) {
                stopVpnCleanly(null)
            }
        }
    }

    private fun stopVpnCleanly(error: String?) {
        tearDownSession(error, removeForeground = true)
        stopSelf()
    }

    private fun tearDownSession(error: String?, removeForeground: Boolean) {
        synchronized(sessionLock) {
            autoStopJob?.cancel()
            autoStopJob = null
            notifyObserverJob?.cancel()
            notifyObserverJob = null
            settingsObserverJob?.cancel()
            settingsObserverJob = null

            activeTunnel?.close()
            activeTunnel = null
        }
        AppContainer.repository.onVpnStopped(error)
        if (removeForeground) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        }
    }

    private inner class TunnelWorker(private val pfd: ParcelFileDescriptor) {
        @Volatile
        private var closed = false
        private val writeLock = Any()
        private val workerScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        private var readerThread: Thread? = null

        fun start() {
            readerThread = Thread(::readLoop, "PureRun-TunReader").apply {
                isDaemon = true
                start()
            }
        }

        fun close() {
            if (closed) return
            closed = true
            workerScope.cancel()
            runCatching { pfd.close() }
            readerThread?.interrupt()
        }

        private fun readLoop() {
            val input = FileInputStream(pfd.fileDescriptor)
            val output = FileOutputStream(pfd.fileDescriptor)
            val buffer = ByteArray(TUN_MTU + 128)

            while (!closed) {
                val len = try {
                    input.read(buffer)
                } catch (_: Exception) {
                    if (closed) break
                    continue
                }
                if (len <= 0) {
                    if (len < 0) break
                    continue
                }

                when (val action = PacketCodec.parseInboundPacket(buffer, len)) {
                    is TunInboundAction.DnsQuery -> handleDnsQuery(action, output)
                    is TunInboundAction.TcpPacket -> handleBlockedTcp(action, output)
                    TunInboundAction.Ignored -> Unit
                }
            }
        }

        private fun handleDnsQuery(query: TunInboundAction.DnsQuery, output: FileOutputStream) {
            val repo = AppContainer.repository
            val engine = repo.currentEngine

            if (!isVirtualDnsDestination(query.dstIp)) {
                val blockedCidr = engine.matchBlockedIp(query.dstIp)
                if (blockedCidr != null) {
                    val targetIp = RuleEngine.formatIpBytes(query.dstIp)
                    repo.recordDnsQuery(
                        domain = "[IP黑洞] $targetIp:53",
                        qtype = "UDP",
                        decision = MatchDecision(
                            VerdictType.BLOCKED,
                            RuleSource.BUILTIN,
                            "ip:${blockedCidr.rawCidr}"
                        ),
                        answerSummary = "DROP"
                    )
                }
                return
            }

            val decision = engine.evaluateDomain(query.domain)
            if (decision.verdict == VerdictType.BLOCKED) {
                val mode = repo.settings.value.blockResponseMode
                val respPacket = PacketCodec.buildBlockedDnsResponsePacket(query, mode)
                writePacket(output, respPacket)
                val summary = if (mode == BlockResponseMode.NXDOMAIN) {
                    "NXDOMAIN"
                } else {
                    when (query.qtype) {
                        1 -> "0.0.0.0"
                        28 -> "::"
                        else -> "NODATA"
                    }
                }
                repo.recordDnsQuery(query.domain, query.qtypeName, decision, summary)
                return
            }

            workerScope.launch {
                forwardSemaphore.withPermit {
                    if (closed) return@withPermit
                    val upstreamReply = forwardDnsToPhysicalNetwork(query.dnsPayload)
                    if (upstreamReply != null && !closed) {
                        val ipPacket = PacketCodec.buildForwardedDnsResponsePacket(query, upstreamReply)
                        writePacket(output, ipPacket)
                        val summary = PacketCodec.summarizeDnsResponse(upstreamReply)
                        repo.recordDnsQuery(query.domain, query.qtypeName, decision, summary)
                    } else if (!closed) {
                        repo.recordDnsQuery(query.domain, query.qtypeName, decision, "上游超时")
                    }
                }
            }
        }

        private fun handleBlockedTcp(tcp: TunInboundAction.TcpPacket, output: FileOutputStream) {
            val rstPacket = PacketCodec.buildTcpRstAckPacket(tcp) ?: return
            writePacket(output, rstPacket)

            val repo = AppContainer.repository
            val targetIp = RuleEngine.formatIpBytes(tcp.dstIp)
            val matched = repo.currentEngine.matchBlockedIp(tcp.dstIp)?.rawCidr ?: targetIp
            repo.recordDnsQuery(
                domain = "[IP黑洞] $targetIp:${tcp.dstPort}",
                qtype = "TCP",
                decision = MatchDecision(VerdictType.BLOCKED, RuleSource.BUILTIN, "ip:$matched"),
                answerSummary = "RST"
            )
        }

        private fun writePacket(output: FileOutputStream, packet: ByteArray) {
            if (closed) return
            synchronized(writeLock) {
                runCatching { output.write(packet) }
            }
        }
    }

    private fun forwardDnsToPhysicalNetwork(dnsPayload: ByteArray): ByteArray? {
        val candidates = resolveUpstreamDnsServers()
        for ((index, server) in candidates.withIndex()) {
            val timeoutMs = if (index == 0) UPSTREAM_PRIMARY_TIMEOUT_MS else UPSTREAM_FALLBACK_TIMEOUT_MS
            val reply = querySingleUpstream(server, dnsPayload, timeoutMs)
            if (reply != null) return reply
        }
        return null
    }

    private fun querySingleUpstream(
        server: InetAddress,
        dnsPayload: ByteArray,
        timeoutMs: Int
    ): ByteArray? {
        return runCatching {
            DatagramSocket().use { socket ->
                // 绑定物理网卡豁免，防止上游 DNS 流量重入虚拟网卡形成死循环。
                if (!protect(socket)) return null
                socket.soTimeout = timeoutMs
                val req = DatagramPacket(dnsPayload, dnsPayload.size, server, 53)
                socket.send(req)
                val recvBuf = ByteArray(1472)
                val resp = DatagramPacket(recvBuf, recvBuf.size)
                socket.receive(resp)
                if (resp.length >= 12) recvBuf.copyOf(resp.length) else null
            }
        }.getOrNull()
    }

    @Suppress("DEPRECATION")
    private fun resolveUpstreamDnsServers(): List<InetAddress> {
        val cm = getSystemService(ConnectivityManager::class.java)
        val ipv4Candidates = LinkedHashSet<InetAddress>()
        val ipv6Candidates = LinkedHashSet<InetAddress>()

        if (cm != null) {
            val activeNet = cm.activeNetwork
            val orderedNetworks = buildList {
                if (activeNet != null) add(activeNet)
                for (n in cm.allNetworks) {
                    if (n != activeNet) add(n)
                }
            }

            for (network in orderedNetworks) {
                val caps = cm.getNetworkCapabilities(network) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue

                val dnsList = cm.getLinkProperties(network)?.dnsServers.orEmpty()
                for (addr in dnsList) {
                    if (addr.isLoopbackAddress || addr.isAnyLocalAddress) continue
                    if (addr is Inet4Address && !addr.address.contentEquals(VIRTUAL_IPV4_DNS_BYTES)) {
                        ipv4Candidates.add(addr)
                    } else if (addr is Inet6Address &&
                        !addr.isLinkLocalAddress &&
                        !addr.address.contentEquals(VIRTUAL_IPV6_DNS_BYTES)
                    ) {
                        ipv6Candidates.add(addr)
                    }
                }
            }
        }

        val fallbackSetting = AppContainer.repository.settings.value.fallbackDns
        runCatching { InetAddress.getByName(fallbackSetting) }.getOrNull()?.let { ipv4Candidates.add(it) }
        runCatching { InetAddress.getByName(BACKUP_IPV4_DNS) }.getOrNull()?.let { ipv4Candidates.add(it) }

        return (ipv4Candidates + ipv6Candidates).take(3)
    }

    private fun isVirtualDnsDestination(dstIp: ByteArray): Boolean = when (dstIp.size) {
        4 -> dstIp.contentEquals(VIRTUAL_IPV4_DNS_BYTES)
        16 -> dstIp.contentEquals(VIRTUAL_IPV6_DNS_BYTES)
        else -> false
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            "净跑防护状态",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "显示运动世界校园广告拦截运行状态与快捷停止按钮"
            setShowBadge(false)
        }
        nm.createNotificationChannel(channel)
    }

    private fun promoteToForeground(blockedCount: Int) {
        val notification = buildStatusNotification(blockedCount)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateNotification(blockedCount: Int) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        runCatching {
            nm.notify(NOTIFICATION_ID, buildStatusNotification(blockedCount))
        }
    }

    private fun buildStatusNotification(blockedCount: Int): Notification {
        val customIcon = resources.getIdentifier("ic_shield_notify", "drawable", packageName)
        val smallIcon = if (customIcon != 0) customIcon else android.R.drawable.ic_lock_lock

        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)?.apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val contentPending = launchIntent?.let {
            PendingIntent.getActivity(
                this,
                1,
                it,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
        }

        val stopIntent = Intent(this, PureRunVpnService::class.java).apply {
            action = AppConstants.ACTION_STOP_VPN
        }
        val stopPending = PendingIntent.getService(
            this,
            2,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopAction = Notification.Action.Builder(
            null,
            "停止并退出",
            stopPending
        ).build()

        val builder = Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(smallIcon)
            .setContentTitle("净跑防护中 · 已拦截 $blockedCount 次广告请求")
            .setContentText("仅接管运动世界校园 · 跑步完可点下方按钮释放 VPN")
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(stopAction)

        if (contentPending != null) {
            builder.setContentIntent(contentPending)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        }
        return builder.build()
    }

    companion object {
        private const val CHANNEL_ID = "purerun_vpn"
        private const val NOTIFICATION_ID = 1001
        private const val TUN_MTU = 1500
        private const val MAX_CONCURRENT_DNS_FORWARDS = 64
        private const val UPSTREAM_PRIMARY_TIMEOUT_MS = 3000
        private const val UPSTREAM_FALLBACK_TIMEOUT_MS = 2000
        private const val NOTIFICATION_THROTTLE_MS = 1000L

        private const val VIRTUAL_IPV4_ADDR = "10.99.0.1"
        private const val VIRTUAL_IPV4_DNS = "10.99.0.2"
        private const val VIRTUAL_IPV6_ADDR = "fd00:99::1"
        private const val VIRTUAL_IPV6_DNS = "fd00:99::2"
        private const val BACKUP_IPV4_DNS = "119.29.29.29"

        private val VIRTUAL_IPV4_DNS_BYTES = RuleEngine.parseIpv4Literal(VIRTUAL_IPV4_DNS)!!
        private val VIRTUAL_IPV6_DNS_BYTES = RuleEngine.parseIpv6Literal(VIRTUAL_IPV6_DNS)!!

        fun start(context: Context) {
            val intent = Intent(context, PureRunVpnService::class.java).apply {
                action = AppConstants.ACTION_START_VPN
            }
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            AppContainer.init(context.applicationContext)
            val intent = Intent(context, PureRunVpnService::class.java).apply {
                action = AppConstants.ACTION_STOP_VPN
            }
            runCatching { context.startService(intent) }
        }

        fun reloadIfRunning(context: Context) {
            AppContainer.init(context.applicationContext)
            if (!AppContainer.repository.vpnState.value.isRunning) return
            val intent = Intent(context, PureRunVpnService::class.java).apply {
                action = AppConstants.ACTION_RELOAD_VPN
            }
            runCatching { context.startService(intent) }
        }
    }
}
