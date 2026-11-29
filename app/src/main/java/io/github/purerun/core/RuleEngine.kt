package io.github.purerun.core

import java.util.Locale

data class CidrRule(
    val networkBytes: ByteArray,
    val prefixLength: Int,
    val rawCidr: String
) {
    val isIpv6: Boolean get() = networkBytes.size == 16

    fun matches(ipBytes: ByteArray): Boolean {
        if (ipBytes.size != networkBytes.size) return false
        val fullBytes = prefixLength ushr 3
        for (i in 0 until fullBytes) {
            if (ipBytes[i] != networkBytes[i]) return false
        }
        val remBits = prefixLength and 7
        if (remBits > 0) {
            val mask = (0xFF shl (8 - remBits)) and 0xFF
            if ((ipBytes[fullBytes].toInt() and mask) != (networkBytes[fullBytes].toInt() and mask)) {
                return false
            }
        }
        return true
    }

    override fun equals(other: Any?): Boolean =
        other is CidrRule && prefixLength == other.prefixLength && networkBytes.contentEquals(other.networkBytes)

    override fun hashCode(): Int = 31 * networkBytes.contentHashCode() + prefixLength
}

data class ParsedRuleSet(
    val suffixDomains: Set<String>,
    val exactDomains: Set<String>,
    val ipCidrs: List<CidrRule>
)

/**
 * 不可变、无锁线程安全的域名后缀与 IP CIDR 匹配引擎。
 * 纯 JVM 实现，不依赖 Android 框架类，可直接用于单元测试与高并发数据面。
 */
class RuleEngine(
    val protectedAllowDomains: Set<String> = emptySet(),
    val userAllowDomains: Set<String> = emptySet(),
    val userBlockDomains: Set<String> = emptySet(),
    val remoteRules: ParsedRuleSet = ParsedRuleSet(emptySet(), emptySet(), emptyList()),
    val builtinRules: ParsedRuleSet = ParsedRuleSet(emptySet(), emptySet(), emptyList())
) {
    val ipBlockRules: List<CidrRule> = (remoteRules.ipCidrs + builtinRules.ipCidrs).distinct()

    val stats: RuleStats = RuleStats(
        builtinBlockCount = builtinRules.suffixDomains.size + builtinRules.exactDomains.size,
        remoteBlockCount = remoteRules.suffixDomains.size + remoteRules.exactDomains.size,
        userBlockCount = userBlockDomains.size,
        userAllowCount = userAllowDomains.size,
        protectedAllowCount = protectedAllowDomains.size,
        ipBlockCount = ipBlockRules.size
    )

    fun isProtectedDomain(rawDomain: String): Boolean {
        val domain = normalizeDomain(rawDomain) ?: return false
        return findSuffixMatch(domain, protectedAllowDomains) != null
    }

    fun evaluateDomain(rawDomain: String): MatchDecision {
        val domain = normalizeDomain(rawDomain)
            ?: return MatchDecision(VerdictType.ALLOWED_DEFAULT, RuleSource.NONE)

        findSuffixMatch(domain, protectedAllowDomains)?.let {
            return MatchDecision(VerdictType.PROTECTED_ALLOW, RuleSource.PROTECTED, it)
        }
        findSuffixMatch(domain, userAllowDomains)?.let {
            return MatchDecision(VerdictType.USER_ALLOW, RuleSource.USER_CUSTOM, it)
        }
        findSuffixMatch(domain, userBlockDomains)?.let {
            return MatchDecision(VerdictType.BLOCKED, RuleSource.USER_CUSTOM, it)
        }
        findRuleSetMatch(domain, remoteRules)?.let {
            return MatchDecision(VerdictType.BLOCKED, RuleSource.REMOTE, it)
        }
        findRuleSetMatch(domain, builtinRules)?.let {
            return MatchDecision(VerdictType.BLOCKED, RuleSource.BUILTIN, it)
        }
        return MatchDecision(VerdictType.ALLOWED_DEFAULT, RuleSource.NONE)
    }

    fun matchBlockedIp(ipBytes: ByteArray): CidrRule? =
        ipBlockRules.firstOrNull { it.matches(ipBytes) }

    private fun findRuleSetMatch(domain: String, ruleSet: ParsedRuleSet): String? {
        if (domain in ruleSet.exactDomains) return domain
        return findSuffixMatch(domain, ruleSet.suffixDomains)
    }

    // 仅在 '.' 标签边界逐级回退，防止 e.qq.com 误匹配 fakee.qq.com。
    private fun findSuffixMatch(domain: String, ruleSet: Set<String>): String? {
        if (ruleSet.isEmpty()) return null
        if (domain in ruleSet) return domain
        var dot = domain.indexOf('.')
        while (dot != -1 && dot + 1 < domain.length) {
            val parent = domain.substring(dot + 1)
            if (parent in ruleSet) return parent
            dot = domain.indexOf('.', dot + 1)
        }
        return null
    }

    companion object {
        private val IGNORED_HOSTS = setOf(
            "localhost", "localhost.localdomain", "local", "broadcasthost",
            "ip6-localhost", "ip6-loopback", "0.0.0.0"
        )
        private val HOSTS_PREFIXES = setOf("0.0.0.0", "127.0.0.1", "::", "::0", "::1")
        private val USER_TOKEN_SPLIT = Regex("[\\s,，;；]+")

        fun normalizeDomain(raw: String): String? {
            var s = raw.trim().lowercase(Locale.ROOT)
            if (s.isEmpty()) return null
            if (s.startsWith("domain:")) s = s.removePrefix("domain:").trim()
            else if (s.startsWith("full:")) s = s.removePrefix("full:").trim()
            else if (s.startsWith("||")) s = s.removePrefix("||").trimEnd('^').trim()

            while (s.startsWith("*.") || s.startsWith(".")) {
                s = if (s.startsWith("*.")) s.substring(2) else s.substring(1)
            }
            s = s.trimEnd('.')
            if (s.isEmpty() || s.length > 253 || !s.contains('.') || s in IGNORED_HOSTS) return null
            if (parseIpv4Literal(s) != null) return null

            var labelLen = 0
            for (ch in s) {
                if (ch == '.') {
                    if (labelLen == 0 || labelLen > 63) return null
                    labelLen = 0
                } else if (ch in 'a'..'z' || ch in '0'..'9' || ch == '-' || ch == '_') {
                    labelLen++
                } else {
                    return null
                }
            }
            return if (labelLen in 1..63) s else null
        }

        fun parseRuleSet(rawText: String): ParsedRuleSet {
            val suffixes = LinkedHashSet<String>()
            val exacts = LinkedHashSet<String>()
            val cidrs = ArrayList<CidrRule>()

            for (rawLine in rawText.lineSequence()) {
                val line = rawLine.substringBefore('#').trim()
                if (line.isEmpty()) continue
                val lower = line.lowercase(Locale.ROOT)

                if (lower.startsWith("ip:") || lower.startsWith("ip-cidr:")) {
                    val cidrSpec = lower.substringAfter(':').trim()
                    parseCidr(cidrSpec)?.let { cidrs.add(it) }
                    continue
                }

                if (lower.startsWith("full:")) {
                    normalizeDomain(lower.removePrefix("full:"))?.let { exacts.add(it) }
                    continue
                }

                val tokens = lower.split(Regex("\\s+")).filter { it.isNotEmpty() }
                if (tokens.size >= 2 && tokens[0] in HOSTS_PREFIXES) {
                    for (i in 1 until tokens.size) {
                        normalizeDomain(tokens[i])?.let { suffixes.add(it) }
                    }
                } else {
                    normalizeDomain(lower)?.let { suffixes.add(it) }
                }
            }
            return ParsedRuleSet(suffixes, exacts, cidrs.distinct())
        }

        fun extractUserDomains(rawText: String): List<String> {
            val out = LinkedHashSet<String>()
            for (rawLine in rawText.lineSequence()) {
                val line = rawLine.substringBefore('#').trim()
                if (line.isEmpty()) continue
                val lower = line.lowercase(Locale.ROOT)
                if (lower.startsWith("ip:") || lower.startsWith("ip-cidr:")) continue
                for (token in lower.split(USER_TOKEN_SPLIT)) {
                    if (token.isEmpty() || token in HOSTS_PREFIXES) continue
                    normalizeDomain(token)?.let { out.add(it) }
                }
            }
            return out.toList()
        }

        fun parseCidr(rawCidr: String): CidrRule? {
            val trimmed = rawCidr.trim()
            if (trimmed.isEmpty()) return null
            val slash = trimmed.indexOf('/')
            val ipPart = if (slash == -1) trimmed else trimmed.substring(0, slash).trim()
            val rawBytes = if (ipPart.contains(':')) parseIpv6Literal(ipPart) else parseIpv4Literal(ipPart)
            rawBytes ?: return null

            val maxBits = rawBytes.size * 8
            val prefix = if (slash == -1) {
                maxBits
            } else {
                trimmed.substring(slash + 1).trim().toIntOrNull() ?: return null
            }
            if (prefix !in 0..maxBits) return null

            // 将主机位归零，避免 Android VpnService.Builder.addRoute 因主机位非零抛异常。
            val masked = rawBytes.copyOf()
            val fullBytes = prefix ushr 3
            val remBits = prefix and 7
            if (remBits > 0 && fullBytes < masked.size) {
                val mask = (0xFF shl (8 - remBits)) and 0xFF
                masked[fullBytes] = (masked[fullBytes].toInt() and mask).toByte()
                for (i in (fullBytes + 1) until masked.size) masked[i] = 0
            } else {
                for (i in fullBytes until masked.size) masked[i] = 0
            }
            val canonicalIp = formatIpBytes(masked)
            return CidrRule(masked, prefix, "$canonicalIp/$prefix")
        }

        fun parseIpv4Literal(ip: String): ByteArray? {
            val parts = ip.trim().split('.')
            if (parts.size != 4) return null
            val out = ByteArray(4)
            for (i in 0..3) {
                val p = parts[i]
                if (p.isEmpty() || p.length > 3 || p.any { it !in '0'..'9' }) return null
                val v = p.toInt()
                if (v !in 0..255) return null
                out[i] = v.toByte()
            }
            return out
        }

        fun parseIpv6Literal(ip: String): ByteArray? {
            val s = ip.trim().lowercase(Locale.ROOT)
            if (s.isEmpty() || s.count { it == ':' } < 2) return null
            val doubleColon = s.indexOf("::")
            if (doubleColon != -1 && s.indexOf("::", doubleColon + 2) != -1) return null

            val headGroups = if (doubleColon == -1) {
                s.split(':')
            } else if (doubleColon == 0) {
                emptyList()
            } else {
                s.substring(0, doubleColon).split(':')
            }
            val tailGroups = if (doubleColon == -1 || doubleColon + 2 == s.length) {
                emptyList()
            } else {
                s.substring(doubleColon + 2).split(':')
            }

            if (doubleColon == -1 && headGroups.size != 8) return null
            if (doubleColon != -1 && headGroups.size + tailGroups.size >= 8) return null

            val out = ByteArray(16)
            var bytePos = 0
            for (g in headGroups) {
                val word = parseHexWord(g) ?: return null
                out[bytePos++] = (word ushr 8).toByte()
                out[bytePos++] = (word and 0xFF).toByte()
            }
            if (doubleColon != -1) {
                val zeroGroups = 8 - headGroups.size - tailGroups.size
                bytePos += zeroGroups * 2
            }
            for (g in tailGroups) {
                val word = parseHexWord(g) ?: return null
                out[bytePos++] = (word ushr 8).toByte()
                out[bytePos++] = (word and 0xFF).toByte()
            }
            return if (bytePos == 16) out else null
        }

        private fun parseHexWord(group: String): Int? {
            if (group.isEmpty() || group.length > 4) return null
            var v = 0
            for (ch in group) {
                val digit = when (ch) {
                    in '0'..'9' -> ch - '0'
                    in 'a'..'f' -> ch - 'a' + 10
                    else -> return null
                }
                v = (v shl 4) or digit
            }
            return v
        }

        fun formatIpBytes(bytes: ByteArray): String = when (bytes.size) {
            4 -> "${bytes[0].toInt() and 0xFF}.${bytes[1].toInt() and 0xFF}." +
                "${bytes[2].toInt() and 0xFF}.${bytes[3].toInt() and 0xFF}"
            16 -> {
                val words = IntArray(8) { i ->
                    ((bytes[i * 2].toInt() and 0xFF) shl 8) or (bytes[i * 2 + 1].toInt() and 0xFF)
                }
                var bestStart = -1
                var bestLen = 0
                var curStart = -1
                var curLen = 0
                for (i in 0..7) {
                    if (words[i] == 0) {
                        if (curStart == -1) curStart = i
                        curLen++
                        if (curLen > bestLen && curLen >= 2) {
                            bestStart = curStart
                            bestLen = curLen
                        }
                    } else {
                        curStart = -1
                        curLen = 0
                    }
                }
                buildString {
                    var i = 0
                    while (i < 8) {
                        if (i == bestStart) {
                            append("::")
                            i += bestLen
                            continue
                        }
                        if (i > 0 && (bestStart == -1 || i != bestStart + bestLen)) append(':')
                        append(words[i].toString(16))
                        i++
                    }
                }
            }
            else -> ""
        }
    }
}
