package io.github.purerun.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RuleEngineTest {

    @Test
    fun suffixMatchingRespectsSubdomainBoundaries() {
        val builtin = RuleEngine.parseRuleSet(
            """
            # 腾讯优量汇广告
            e.qq.com
            full:exact.ad.example.com
            """.trimIndent()
        )
        val engine = RuleEngine(builtinRules = builtin)

        val exactHit = engine.evaluateDomain("e.qq.com")
        assertEquals(VerdictType.BLOCKED, exactHit.verdict)
        assertEquals(RuleSource.BUILTIN, exactHit.source)
        assertEquals("e.qq.com", exactHit.matchedRule)

        val subHit = engine.evaluateDomain("SDK.GDT.E.QQ.COM.")
        assertEquals(VerdictType.BLOCKED, subHit.verdict)
        assertEquals("e.qq.com", subHit.matchedRule)

        // 兄弟子域名与同尾字符域名不得误判
        assertEquals(VerdictType.ALLOWED_DEFAULT, engine.evaluateDomain("service.qq.com").verdict)
        assertEquals(VerdictType.ALLOWED_DEFAULT, engine.evaluateDomain("qq.com").verdict)
        assertEquals(VerdictType.ALLOWED_DEFAULT, engine.evaluateDomain("fakee.qq.com").verdict)

        // full: 仅精确匹配，不扩散至子域名
        assertEquals(VerdictType.BLOCKED, engine.evaluateDomain("exact.ad.example.com").verdict)
        assertEquals(VerdictType.ALLOWED_DEFAULT, engine.evaluateDomain("sub.exact.ad.example.com").verdict)
    }

    @Test
    fun priorityOrderEnforcesProtectedAllowOverAllBlocks() {
        val protectedSet = setOf("iydsj.com", "amap.com", "weixin.qq.com")
        val builtin = RuleEngine.parseRuleSet("adx.sigmob.cn\niydsj.com\nqq.com")
        val remote = RuleEngine.parseRuleSet("remote.tracker.cn")
        val userBlock = setOf("iydsj.com", "custom.ad.cn", "temp-allowed.ad.cn")
        val userAllow = setOf("adx.sigmob.cn", "temp-allowed.ad.cn")

        val engine = RuleEngine(
            protectedAllowDomains = protectedSet,
            userAllowDomains = userAllow,
            userBlockDomains = userBlock,
            remoteRules = remote,
            builtinRules = builtin
        )

        // 1. 核心保护白名单压制用户/内置黑名单及父域名黑名单
        val runBackend = engine.evaluateDomain("run.gxapp.iydsj.com")
        assertEquals(VerdictType.PROTECTED_ALLOW, runBackend.verdict)
        assertEquals(RuleSource.PROTECTED, runBackend.source)
        assertEquals("iydsj.com", runBackend.matchedRule)
        assertTrue(engine.isProtectedDomain("run.gxapp.iydsj.com"))
        assertTrue(engine.isProtectedDomain("amap.com"))
        assertFalse(engine.isProtectedDomain("sdk.e.qq.com"))

        // 即使 qq.com 在黑名单，weixin.qq.com 依然受保护放行，而 e.qq.com 仍按 qq.com 拦截
        assertEquals(VerdictType.PROTECTED_ALLOW, engine.evaluateDomain("pay.weixin.qq.com").verdict)
        assertEquals(VerdictType.BLOCKED, engine.evaluateDomain("sdk.e.qq.com").verdict)

        // 2. 用户放行覆盖内置与自定义黑名单
        val userAllowedBuiltin = engine.evaluateDomain("dc.adx.sigmob.cn")
        assertEquals(VerdictType.USER_ALLOW, userAllowedBuiltin.verdict)
        assertEquals(RuleSource.USER_CUSTOM, userAllowedBuiltin.source)

        val userAllowedCustom = engine.evaluateDomain("temp-allowed.ad.cn")
        assertEquals(VerdictType.USER_ALLOW, userAllowedCustom.verdict)

        // 3. 用户自定义黑名单 -> 远程黑名单 -> 默认放行
        val customBlocked = engine.evaluateDomain("api.custom.ad.cn")
        assertEquals(VerdictType.BLOCKED, customBlocked.verdict)
        assertEquals(RuleSource.USER_CUSTOM, customBlocked.source)

        val remoteBlocked = engine.evaluateDomain("log.remote.tracker.cn")
        assertEquals(VerdictType.BLOCKED, remoteBlocked.verdict)
        assertEquals(RuleSource.REMOTE, remoteBlocked.source)

        val normalAllow = engine.evaluateDomain("restapi.autonavi-other.org")
        assertEquals(VerdictType.ALLOWED_DEFAULT, normalAllow.verdict)
        assertEquals(RuleSource.NONE, normalAllow.source)
        assertNull(normalAllow.matchedRule)
    }

    @Test
    fun parsesCommentsHostsPrefixesAndExtractsCleanUserDomains() {
        val raw = """
            # 头部整行注释
            0.0.0.0 localhost
            0.0.0.0 api.yfanads.com tracker.yfanads.com # 行内注释
            127.0.0.1   ad.toutiao.com
            domain:pangolin-sdk-toutiao.com
            full:open.e.kuaishou.com
            *.zztfly.com
            ||adgain.cn^
            ip:203.0.113.10/24
            invalid_single_label
            192.168.1.1
        """.trimIndent()

        val parsed = RuleEngine.parseRuleSet(raw)
        assertTrue("api.yfanads.com" in parsed.suffixDomains)
        assertTrue("tracker.yfanads.com" in parsed.suffixDomains)
        assertTrue("ad.toutiao.com" in parsed.suffixDomains)
        assertTrue("pangolin-sdk-toutiao.com" in parsed.suffixDomains)
        assertTrue("zztfly.com" in parsed.suffixDomains)
        assertTrue("adgain.cn" in parsed.suffixDomains)
        assertTrue("open.e.kuaishou.com" in parsed.exactDomains)
        assertFalse("localhost" in parsed.suffixDomains)
        assertEquals(1, parsed.ipCidrs.size)
        assertEquals("203.0.113.0/24", parsed.ipCidrs[0].rawCidr)

        val extracted = RuleEngine.extractUserDomains(raw)
        assertTrue("open.e.kuaishou.com" in extracted)
        assertFalse(extracted.any { it.contains("203.0.113") })
    }

    @Test
    fun ipv4AndIpv6CidrMatchingHandlesBitMasksAndHostZeroing() {
        val rules = RuleEngine.parseRuleSet(
            """
            ip:203.0.113.99/24
            ip:198.51.100.130/25
            ip:2001:db8:abcd:1234::9/48
            """.trimIndent()
        )
        val engine = RuleEngine(builtinRules = rules)
        assertEquals(3, engine.stats.ipBlockCount)

        // /24 匹配
        assertNotNull(engine.matchBlockedIp(RuleEngine.parseIpv4Literal("203.0.113.0")!!))
        assertNotNull(engine.matchBlockedIp(RuleEngine.parseIpv4Literal("203.0.113.255")!!))
        assertNull(engine.matchBlockedIp(RuleEngine.parseIpv4Literal("203.0.114.0")!!))

        // /25 非整字节掩码边界匹配 (128..255 命中，0..127 不命中)
        val cidr25 = engine.matchBlockedIp(RuleEngine.parseIpv4Literal("198.51.100.200")!!)
        assertNotNull(cidr25)
        assertEquals("198.51.100.128/25", cidr25!!.rawCidr)
        assertNull(engine.matchBlockedIp(RuleEngine.parseIpv4Literal("198.51.100.127")!!))

        // IPv6 字面量与 /48 CIDR 匹配
        val v6Dns = RuleEngine.parseIpv6Literal("fd00:99::2")
        assertNotNull(v6Dns)
        assertArrayEquals(
            byteArrayOf(
                0xFD.toByte(), 0x00, 0x00, 0x99.toByte(),
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
            ),
            v6Dns
        )
        assertEquals("fd00:99::2", RuleEngine.formatIpBytes(v6Dns!!))

        assertNotNull(engine.matchBlockedIp(RuleEngine.parseIpv6Literal("2001:db8:abcd:ffff::1")!!))
        assertNull(engine.matchBlockedIp(RuleEngine.parseIpv6Literal("2001:db8:abce::1")!!))
    }

    @Test
    fun v110FieldTestedDomainsAndMultiDelimiterExtractionHaveZeroProtectedConflict() {
        val v110Domains = listOf(
            "webcast-open.douyin.com",
            "tnc0-alisc1.zijieapi.com",
            "webcast5-open-lf.douyin.com",
            "vcs.zijieapi.com",
            "lf-cdn-tos.bytescm.com",
            "mssdk.volces.com"
        )
        val assetCandidates = listOf(
            java.io.File("src/main/assets/protected_allowlist.txt"),
            java.io.File("app/src/main/assets/protected_allowlist.txt"),
            java.io.File("PureRun/app/src/main/assets/protected_allowlist.txt")
        )
        val assetProtectedText = assetCandidates.firstOrNull { it.exists() }
            ?.readText(Charsets.UTF_8).orEmpty()
        val protectedDomains = (
            setOf(
                "iydsj.com", "amap.com", "autonavi.com", "geetest.com",
                "geevisit.com", "gsensebot.com", "cmpassport.com",
                "weixin.qq.com", "alipay.com", "alipay.net"
            ) + RuleEngine.extractUserDomains(assetProtectedText)
            ).toSet()

        val mixedInput = "webcast-open.douyin.com, tnc0-alisc1.zijieapi.com; " +
            "webcast5-open-lf.douyin.com，vcs.zijieapi.com；lf-cdn-tos.bytescm.com\n" +
            "0.0.0.0 mssdk.volces.com # 实测字节系 SDK"
        val extracted = RuleEngine.extractUserDomains(mixedInput)
        assertEquals(v110Domains, extracted)

        val engine = RuleEngine(
            protectedAllowDomains = protectedDomains,
            userBlockDomains = extracted.toSet()
        )
        for (domain in v110Domains) {
            assertFalse("Must not conflict with protected allowlist: $domain", engine.isProtectedDomain(domain))
            val decision = engine.evaluateDomain(domain)
            assertEquals(VerdictType.BLOCKED, decision.verdict)
        }
    }
}
