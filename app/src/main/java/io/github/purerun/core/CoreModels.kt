package io.github.purerun.core

object AppConstants {
    const val TARGET_PACKAGE = "com.zjwh.android_wh_physicalfitness"
    const val TARGET_APP_NAME = "运动世界校园"
    const val ACTION_START_VPN = "io.github.purerun.action.START_VPN"
    const val ACTION_STOP_VPN = "io.github.purerun.action.STOP_VPN"
    const val ACTION_RELOAD_VPN = "io.github.purerun.action.RELOAD_VPN"
    const val DEFAULT_REMOTE_RULE_URL = "https://raw.githubusercontent.com/NctimeAza/PureRun/main/rules/yundong_ad_blocklist.txt"
}

enum class BlockResponseMode { ZERO_IP, NXDOMAIN }
enum class VerdictType { BLOCKED, PROTECTED_ALLOW, USER_ALLOW, ALLOWED_DEFAULT }
enum class RuleSource { BUILTIN, REMOTE, USER_CUSTOM, PROTECTED, NONE }

data class MatchDecision(
    val verdict: VerdictType,
    val source: RuleSource,
    val matchedRule: String? = null
)

data class DnsLogEntry(
    val id: Long,
    val timestampMs: Long,
    val domain: String,
    val qtype: String,
    val decision: MatchDecision,
    val answerSummary: String,
    val hitCount: Int = 1
)

data class VpnRunningState(
    val isRunning: Boolean = false,
    val startedAtElapsedMs: Long? = null,
    val autoStopAtEpochMs: Long? = null,
    val blockedCount: Int = 0,
    val totalQueries: Int = 0,
    val lastError: String? = null
)

data class AppSettings(
    val autoLaunchTargetApp: Boolean = true,
    val autoStopMinutes: Int = 60,
    val blockResponseMode: BlockResponseMode = BlockResponseMode.ZERO_IP,
    val fallbackDns: String = "223.5.5.5",
    val remoteRuleUrl: String = AppConstants.DEFAULT_REMOTE_RULE_URL,
    val lastRemoteSyncEpochMs: Long = 0L
)

data class RuleStats(
    val builtinBlockCount: Int = 0,
    val remoteBlockCount: Int = 0,
    val userBlockCount: Int = 0,
    val userAllowCount: Int = 0,
    val protectedAllowCount: Int = 0,
    val ipBlockCount: Int = 0
)

data class ImportResult(
    val addedCount: Int,
    val skippedProtectedCount: Int,
    val fromEncrypted: Boolean
)
