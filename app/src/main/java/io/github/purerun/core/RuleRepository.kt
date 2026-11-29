package io.github.purerun.core

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.util.ArrayDeque
import java.util.concurrent.atomic.AtomicLong

class RuleRepository internal constructor(private val appContext: Context) {

    private val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val userBlockFile = File(appContext.filesDir, FILE_USER_BLOCK)
    private val userAllowFile = File(appContext.filesDir, FILE_USER_ALLOW)
    private val remoteRuleFile = File(appContext.filesDir, FILE_REMOTE_BLOCK)

    private val stateLock = Any()
    private val logLock = Any()
    private val logIdGen = AtomicLong(0L)
    private val logBuffer = ArrayDeque<DnsLogEntry>(MAX_LOG_ENTRIES + 1)
    private val unblockedCounts = LinkedHashMap<String, Int>()

    private val protectedSet: Set<String>
    private val builtinRuleSet: ParsedRuleSet
    private var remoteRuleSet: ParsedRuleSet
    private val mutableUserBlock = LinkedHashSet<String>()
    private val mutableUserAllow = LinkedHashSet<String>()

    @Volatile
    internal var currentEngine: RuleEngine

    private val _vpnState = MutableStateFlow(VpnRunningState())
    val vpnState: StateFlow<VpnRunningState> = _vpnState.asStateFlow()

    private val _dnsLogs = MutableStateFlow<List<DnsLogEntry>>(emptyList())
    val dnsLogs: StateFlow<List<DnsLogEntry>> = _dnsLogs.asStateFlow()

    private val _settings = MutableStateFlow(loadSettings())
    val settings: StateFlow<AppSettings> = _settings.asStateFlow()

    private val _userBlockedDomains = MutableStateFlow<Set<String>>(emptySet())
    val userBlockedDomains: StateFlow<Set<String>> = _userBlockedDomains.asStateFlow()

    private val _userAllowedDomains = MutableStateFlow<Set<String>>(emptySet())
    val userAllowedDomains: StateFlow<Set<String>> = _userAllowedDomains.asStateFlow()

    private val _ruleStats = MutableStateFlow(RuleStats())
    val ruleStats: StateFlow<RuleStats> = _ruleStats.asStateFlow()

    init {
        val assetProtected = RuleEngine.extractUserDomains(readAssetText(ASSET_PROTECTED_ALLOW))
        protectedSet = (CORE_FALLBACK_PROTECTED + assetProtected).toSet()
        builtinRuleSet = RuleEngine.parseRuleSet(readAssetText(ASSET_BUILTIN_BLOCK))
        remoteRuleSet = if (remoteRuleFile.exists()) {
            RuleEngine.parseRuleSet(runCatching { remoteRuleFile.readText(Charsets.UTF_8) }.getOrDefault(""))
        } else {
            ParsedRuleSet(emptySet(), emptySet(), emptyList())
        }

        if (userBlockFile.exists()) {
            val loaded = RuleEngine.extractUserDomains(
                runCatching { userBlockFile.readText(Charsets.UTF_8) }.getOrDefault("")
            )
            for (d in loaded) {
                if (d !in protectedSet && !isChildOfProtected(d)) {
                    mutableUserBlock.add(d)
                }
            }
        }
        if (userAllowFile.exists()) {
            mutableUserAllow.addAll(
                RuleEngine.extractUserDomains(
                    runCatching { userAllowFile.readText(Charsets.UTF_8) }.getOrDefault("")
                )
            )
        }

        currentEngine = buildEngineLocked()
        _userBlockedDomains.value = LinkedHashSet(mutableUserBlock)
        _userAllowedDomains.value = LinkedHashSet(mutableUserAllow)
        _ruleStats.value = currentEngine.stats
    }

    fun evaluateDomain(domain: String): MatchDecision = currentEngine.evaluateDomain(domain)

    fun isProtectedDomain(domain: String): Boolean = currentEngine.isProtectedDomain(domain)

    fun addUserBlockDomain(domain: String): Boolean {
        val normalized = RuleEngine.normalizeDomain(domain) ?: return false
        if (isProtectedDomain(normalized)) return false
        var changed = false
        synchronized(stateLock) {
            if (mutableUserAllow.remove(normalized)) {
                persistLines(userAllowFile, mutableUserAllow)
                _userAllowedDomains.value = LinkedHashSet(mutableUserAllow)
                changed = true
            }
            if (mutableUserBlock.add(normalized)) {
                persistLines(userBlockFile, mutableUserBlock)
                _userBlockedDomains.value = LinkedHashSet(mutableUserBlock)
                changed = true
            }
            if (changed) refreshEngineLocked()
        }
        if (changed) PureRunVpnService.reloadIfRunning(appContext)
        return true
    }

    fun removeUserBlockDomain(domain: String) {
        val key = RuleEngine.normalizeDomain(domain) ?: domain.trim().lowercase()
        val changed = synchronized(stateLock) {
            if (mutableUserBlock.remove(key)) {
                persistLines(userBlockFile, mutableUserBlock)
                _userBlockedDomains.value = LinkedHashSet(mutableUserBlock)
                refreshEngineLocked()
                true
            } else {
                false
            }
        }
        if (changed) PureRunVpnService.reloadIfRunning(appContext)
    }

    fun addUserAllowDomain(domain: String) {
        val normalized = RuleEngine.normalizeDomain(domain) ?: return
        val changed = synchronized(stateLock) {
            if (mutableUserAllow.add(normalized)) {
                persistLines(userAllowFile, mutableUserAllow)
                _userAllowedDomains.value = LinkedHashSet(mutableUserAllow)
                refreshEngineLocked()
                true
            } else {
                false
            }
        }
        if (changed) PureRunVpnService.reloadIfRunning(appContext)
    }

    fun removeUserAllowDomain(domain: String) {
        val key = RuleEngine.normalizeDomain(domain) ?: domain.trim().lowercase()
        val changed = synchronized(stateLock) {
            if (mutableUserAllow.remove(key)) {
                persistLines(userAllowFile, mutableUserAllow)
                _userAllowedDomains.value = LinkedHashSet(mutableUserAllow)
                refreshEngineLocked()
                true
            } else {
                false
            }
        }
        if (changed) PureRunVpnService.reloadIfRunning(appContext)
    }

    fun importUserBlockRulesText(rawText: String): Int {
        return importRulesOrEncryptedText(rawText).getOrNull()?.addedCount ?: 0
    }

    fun importRulesOrEncryptedText(rawText: String): Result<ImportResult> {
        val trimmed = rawText.trim()
        if (trimmed.isEmpty()) {
            return Result.failure(IllegalArgumentException("请输入域名列表或加密分享码"))
        }

        val hasExplicitPrefix = trimmed.contains(RuleShareCodec.SHARE_PREFIX, ignoreCase = true)
        var fromEncrypted = false
        val plainText = if (RuleShareCodec.looksLikeEncryptedInput(trimmed)) {
            val decoded = RuleShareCodec.decode(trimmed)
            if (decoded.isSuccess) {
                fromEncrypted = true
                decoded.getOrThrow()
            } else if (hasExplicitPrefix) {
                return Result.failure(
                    decoded.exceptionOrNull()
                        ?: IllegalArgumentException("加密分享码格式无效或校验失败")
                )
            } else {
                trimmed
            }
        } else {
            trimmed
        }

        val candidates = RuleEngine.extractUserDomains(plainText)
        if (candidates.isEmpty()) {
            return Result.failure(IllegalArgumentException("未识别到有效域名，请检查输入格式"))
        }

        var addedCount = 0
        var skippedProtectedCount = 0
        var allowModified = false

        synchronized(stateLock) {
            for (domain in candidates) {
                if (currentEngine.isProtectedDomain(domain)) {
                    skippedProtectedCount++
                    continue
                }
                if (mutableUserAllow.remove(domain)) {
                    allowModified = true
                }
                if (mutableUserBlock.add(domain)) {
                    addedCount++
                }
            }
            if (allowModified) {
                persistLines(userAllowFile, mutableUserAllow)
                _userAllowedDomains.value = LinkedHashSet(mutableUserAllow)
            }
            if (addedCount > 0) {
                persistLines(userBlockFile, mutableUserBlock)
                _userBlockedDomains.value = LinkedHashSet(mutableUserBlock)
            }
            if (addedCount > 0 || allowModified) {
                refreshEngineLocked()
            }
        }

        if (addedCount > 0 || allowModified) {
            PureRunVpnService.reloadIfRunning(appContext)
        }
        return Result.success(
            ImportResult(
                addedCount = addedCount,
                skippedProtectedCount = skippedProtectedCount,
                fromEncrypted = fromEncrypted
            )
        )
    }

    fun exportEncryptedUserRules(): String {
        val plain = synchronized(stateLock) {
            if (mutableUserBlock.isEmpty()) return ""
            exportUserRulesText()
        }
        return if (plain.isEmpty()) "" else RuleShareCodec.encode(plain)
    }

    fun exportUserRulesText(): String = synchronized(stateLock) {
        buildString {
            if (mutableUserBlock.isNotEmpty()) {
                appendLine("# PureRun 自定义黑名单 (${mutableUserBlock.size})")
                mutableUserBlock.forEach { appendLine(it) }
            }
            if (mutableUserAllow.isNotEmpty()) {
                if (isNotEmpty()) appendLine()
                appendLine("# 自定义临时放行白名单 (${mutableUserAllow.size})")
                mutableUserAllow.forEach { appendLine("# allow: $it") }
            }
        }.trimEnd()
    }

    fun exportUnblockedDomainsReport(): String {
        val engine = currentEngine
        val snapshot = synchronized(logLock) {
            unblockedCounts.entries
                .filter { (domain, _) -> engine.evaluateDomain(domain).verdict == VerdictType.ALLOWED_DEFAULT }
                .sortedByDescending { it.value }
                .map { it.key to it.value }
        }
        if (snapshot.isEmpty()) return ""
        return buildString {
            appendLine("# PureRun 未拦截域名记录 (共 ${snapshot.size} 个)")
            for ((domain, count) in snapshot) {
                appendLine("$domain # $count 次")
            }
        }.trimEnd()
    }

    suspend fun syncRemoteRules(url: String): Result<Int> = withContext(Dispatchers.IO) {
        runCatching {
            val targetUrl = url.trim()
            require(targetUrl.startsWith("https://") || targetUrl.startsWith("http://")) {
                "仅支持 HTTP/HTTPS 规则地址"
            }

            val conn = (URL(targetUrl).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 10_000
                readTimeout = 10_000
                instanceFollowRedirects = true
                setRequestProperty("User-Agent", "PureRun/1.0")
                setRequestProperty("Accept", "text/plain")
            }

            val body = try {
                val code = conn.responseCode
                if (code !in 200..299) {
                    throw IOException("服务器返回 HTTP $code")
                }
                conn.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                    val sb = StringBuilder()
                    val buf = CharArray(4096)
                    var totalChars = 0
                    while (true) {
                        val n = reader.read(buf)
                        if (n == -1) break
                        totalChars += n
                        if (totalChars > MAX_REMOTE_CHARS) {
                            throw IOException("规则文件过大（超过 2MB 上限）")
                        }
                        sb.append(buf, 0, n)
                    }
                    sb.toString()
                }
            } finally {
                conn.disconnect()
            }

            val parsed = RuleEngine.parseRuleSet(body)
            val ruleCount = parsed.suffixDomains.size + parsed.exactDomains.size + parsed.ipCidrs.size
            check(ruleCount > 0) { "未解析到有效规则，请检查网络认证状态或规则链接" }

            remoteRuleFile.writeText(body, Charsets.UTF_8)
            val syncTime = System.currentTimeMillis()

            synchronized(stateLock) {
                remoteRuleSet = parsed
                refreshEngineLocked()
            }
            updateSettings {
                it.copy(remoteRuleUrl = targetUrl, lastRemoteSyncEpochMs = syncTime)
            }
            PureRunVpnService.reloadIfRunning(appContext)
            ruleCount
        }
    }

    fun clearLogs() {
        synchronized(logLock) {
            logBuffer.clear()
            unblockedCounts.clear()
            _dnsLogs.value = emptyList()
        }
    }

    fun updateSettings(transform: (AppSettings) -> AppSettings) {
        val updated = synchronized(stateLock) {
            val cur = _settings.value
            val rawNext = transform(cur)
            val cleanDns = rawNext.fallbackDns.trim().let {
                if (RuleEngine.parseIpv4Literal(it) != null) it else cur.fallbackDns
            }
            val next = rawNext.copy(
                autoStopMinutes = rawNext.autoStopMinutes.coerceAtLeast(0),
                fallbackDns = cleanDns
            )
            saveSettings(next)
            _settings.value = next
            next
        }
        // AppSettings Flow 已被 PureRunVpnService 实时监听，无需断流即可自动响应设置变更。
        updated.hashCode()
    }

    internal fun recordDnsQuery(
        domain: String,
        qtype: String,
        decision: MatchDecision,
        answerSummary: String
    ) {
        val nowMs = System.currentTimeMillis()
        synchronized(logLock) {
            if (decision.verdict == VerdictType.ALLOWED_DEFAULT && !domain.startsWith("[")) {
                unblockedCounts[domain] = (unblockedCounts[domain] ?: 0) + 1
            }

            val head = logBuffer.peekFirst()
            if (head != null &&
                head.domain == domain &&
                head.qtype == qtype &&
                head.decision.verdict == decision.verdict &&
                (nowMs - head.timestampMs) <= COALESCE_WINDOW_MS
            ) {
                logBuffer.removeFirst()
                logBuffer.addFirst(
                    head.copy(
                        timestampMs = nowMs,
                        decision = decision,
                        answerSummary = answerSummary,
                        hitCount = head.hitCount + 1
                    )
                )
            } else {
                if (logBuffer.size >= MAX_LOG_ENTRIES) {
                    logBuffer.removeLast()
                }
                logBuffer.addFirst(
                    DnsLogEntry(
                        id = logIdGen.incrementAndGet(),
                        timestampMs = nowMs,
                        domain = domain,
                        qtype = qtype,
                        decision = decision,
                        answerSummary = answerSummary,
                        hitCount = 1
                    )
                )
            }
            _dnsLogs.value = ArrayList(logBuffer)
        }

        _vpnState.update { state ->
            if (!state.isRunning) {
                state
            } else {
                state.copy(
                    totalQueries = state.totalQueries + 1,
                    blockedCount = state.blockedCount + if (decision.verdict == VerdictType.BLOCKED) 1 else 0
                )
            }
        }
    }

    internal fun onVpnStarted(startedAtElapsedMs: Long, autoStopAtEpochMs: Long?) {
        _vpnState.value = VpnRunningState(
            isRunning = true,
            startedAtElapsedMs = startedAtElapsedMs,
            autoStopAtEpochMs = autoStopAtEpochMs,
            blockedCount = 0,
            totalQueries = 0,
            lastError = null
        )
    }

    internal fun updateVpnAutoStop(autoStopAtEpochMs: Long?) {
        _vpnState.update { state ->
            if (state.isRunning) state.copy(autoStopAtEpochMs = autoStopAtEpochMs) else state
        }
    }

    internal fun onVpnStopped(error: String? = null) {
        _vpnState.update { prev ->
            VpnRunningState(
                isRunning = false,
                startedAtElapsedMs = null,
                autoStopAtEpochMs = null,
                blockedCount = prev.blockedCount,
                totalQueries = prev.totalQueries,
                lastError = error
            )
        }
    }

    private fun refreshEngineLocked() {
        currentEngine = buildEngineLocked()
        _ruleStats.value = currentEngine.stats
    }

    private fun buildEngineLocked(): RuleEngine = RuleEngine(
        protectedAllowDomains = protectedSet,
        userAllowDomains = LinkedHashSet(mutableUserAllow),
        userBlockDomains = LinkedHashSet(mutableUserBlock),
        remoteRules = remoteRuleSet,
        builtinRules = builtinRuleSet
    )

    private fun isChildOfProtected(domain: String): Boolean =
        RuleEngine(protectedAllowDomains = protectedSet).isProtectedDomain(domain)

    private fun readAssetText(fileName: String): String =
        runCatching {
            appContext.assets.open(fileName).bufferedReader(Charsets.UTF_8).use { it.readText() }
        }.getOrDefault("")

    private fun persistLines(file: File, lines: Collection<String>) {
        runCatching {
            val content = lines.joinToString("\n")
            file.writeText(content, Charsets.UTF_8)
        }
    }

    private fun loadSettings(): AppSettings {
        val modeStr = prefs.getString(KEY_BLOCK_MODE, BlockResponseMode.ZERO_IP.name)
        val mode = runCatching { BlockResponseMode.valueOf(modeStr!!) }
            .getOrDefault(BlockResponseMode.ZERO_IP)
        val savedRemoteUrl = prefs.getString(KEY_REMOTE_URL, AppConstants.DEFAULT_REMOTE_RULE_URL)
            ?: AppConstants.DEFAULT_REMOTE_RULE_URL
        val effectiveRemoteUrl = if (savedRemoteUrl == LEGACY_REMOTE_RULE_URL || savedRemoteUrl.isBlank()) {
            prefs.edit().putString(KEY_REMOTE_URL, AppConstants.DEFAULT_REMOTE_RULE_URL).apply()
            AppConstants.DEFAULT_REMOTE_RULE_URL
        } else {
            savedRemoteUrl
        }
        return AppSettings(
            autoLaunchTargetApp = prefs.getBoolean(KEY_AUTO_LAUNCH, true),
            autoStopMinutes = prefs.getInt(KEY_AUTO_STOP_MIN, 60),
            blockResponseMode = mode,
            fallbackDns = prefs.getString(KEY_FALLBACK_DNS, "223.5.5.5") ?: "223.5.5.5",
            remoteRuleUrl = effectiveRemoteUrl,
            lastRemoteSyncEpochMs = prefs.getLong(KEY_LAST_SYNC_MS, 0L)
        )
    }

    private fun saveSettings(s: AppSettings) {
        prefs.edit()
            .putBoolean(KEY_AUTO_LAUNCH, s.autoLaunchTargetApp)
            .putInt(KEY_AUTO_STOP_MIN, s.autoStopMinutes)
            .putString(KEY_BLOCK_MODE, s.blockResponseMode.name)
            .putString(KEY_FALLBACK_DNS, s.fallbackDns)
            .putString(KEY_REMOTE_URL, s.remoteRuleUrl)
            .putLong(KEY_LAST_SYNC_MS, s.lastRemoteSyncEpochMs)
            .apply()
    }

    companion object {
        private const val PREFS_NAME = "purerun_prefs"
        private const val ASSET_BUILTIN_BLOCK = "builtin_blocklist.txt"
        private const val ASSET_PROTECTED_ALLOW = "protected_allowlist.txt"
        private const val FILE_USER_BLOCK = "user_blocklist.txt"
        private const val FILE_USER_ALLOW = "user_allowlist.txt"
        private const val FILE_REMOTE_BLOCK = "remote_blocklist.txt"

        private const val KEY_AUTO_LAUNCH = "auto_launch_target"
        private const val KEY_AUTO_STOP_MIN = "auto_stop_minutes"
        private const val KEY_BLOCK_MODE = "block_response_mode"
        private const val KEY_FALLBACK_DNS = "fallback_dns"
        private const val KEY_REMOTE_URL = "remote_rule_url"
        private const val KEY_LAST_SYNC_MS = "last_remote_sync_ms"
        private const val LEGACY_REMOTE_RULE_URL =
            "https://raw.githubusercontent.com/purerun/PureRun/main/rules/yundong_ad_blocklist.txt"

        private const val MAX_LOG_ENTRIES = 500
        private const val COALESCE_WINDOW_MS = 2_000L
        private const val MAX_REMOTE_CHARS = 2 * 1024 * 1024

        private val CORE_FALLBACK_PROTECTED = setOf(
            "iydsj.com",
            "amap.com",
            "autonavi.com",
            "geetest.com",
            "geevisit.com",
            "gsensebot.com",
            "cmpassport.com",
            "weixin.qq.com",
            "alipay.com",
            "alipay.net"
        )
    }
}
