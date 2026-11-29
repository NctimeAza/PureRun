package io.github.purerun.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RuleShareCodecTest {

    private val sampleRules = """
        # PureRun 自定义黑名单 (6)
        webcast-open.douyin.com
        tnc0-alisc1.zijieapi.com
        webcast5-open-lf.douyin.com
        vcs.zijieapi.com
        lf-cdn-tos.bytescm.com
        mssdk.volces.com
    """.trimIndent()

    @Test
    fun roundTripEncodeDecodeAndHeuristicDetectionWork() {
        val token = RuleShareCodec.encode(sampleRules)
        assertTrue(token.startsWith(RuleShareCodec.SHARE_PREFIX))
        assertTrue(RuleShareCodec.looksLikeEncryptedInput(token))
        assertFalse(RuleShareCodec.looksLikeEncryptedInput(sampleRules))
        assertFalse(RuleShareCodec.looksLikeEncryptedInput("webcast-open.douyin.com"))

        val decoded = RuleShareCodec.decode(token)
        assertTrue(decoded.isSuccess)
        assertEquals(sampleRules, decoded.getOrThrow())
    }

    @Test
    fun extractsFromNoisyChineseChatTextWithLineBreaksAndTrailingNotes() {
        val cleanToken = RuleShareCodec.encode(sampleRules)
        val rawBase64 = cleanToken.removePrefix(RuleShareCodec.SHARE_PREFIX)
        val mid1 = rawBase64.length / 3
        val mid2 = (rawBase64.length * 2) / 3
        val brokenToken = "purerun1:" +
            rawBase64.substring(0, mid1) + "\r\n  " +
            rawBase64.substring(mid1, mid2) + "\n" +
            rawBase64.substring(mid2)

        val chatMessage = """
            【运动世界校园 v1.1 实测补充广告规则】
            直接复制整段消息，打开净跑 -> 规则与设置 -> 粘贴导入：
            $brokenToken
            Enjoy clean campus running!（默认密钥 PureRun，无需翻墙）
        """.trimIndent()

        assertTrue(RuleShareCodec.looksLikeEncryptedInput(chatMessage))
        val decoded = RuleShareCodec.decode(chatMessage)
        assertTrue(decoded.isSuccess)
        assertEquals(sampleRules, decoded.getOrThrow())
    }

    @Test
    fun rejectsTamperedTruncatedAndWrongSecretTokens() {
        val token = RuleShareCodec.encode(sampleRules)

        // 1. 密钥不匹配
        val wrongKeyResult = RuleShareCodec.decode(token, secret = "WrongKey")
        assertTrue(wrongKeyResult.isFailure)

        // 2. 篡改末尾字符（破坏 128-bit GCM Tag）
        val lastChar = token.last()
        val flipped = if (lastChar == 'A') 'B' else 'A'
        val tampered = token.dropLast(1) + flipped
        assertTrue(RuleShareCodec.decode(tampered).isFailure)

        // 3. 截断密文与空口令
        val truncated = token.take(RuleShareCodec.SHARE_PREFIX.length + 16)
        assertTrue(RuleShareCodec.decode(truncated).isFailure)
        assertTrue(RuleShareCodec.decode("PURERUN1:   ").isFailure)
    }

    @Test
    fun supportsUncompressedUtf8GcmAndRawUnprefixedBase64Variants() {
        // 1. 未经 GZIP 压缩的纯 UTF-8 AES-GCM 密文向后兼容
        val uncompressedPlain = "webcast-open.douyin.com\nmssdk.volces.com"
        val uncompressedToken = RuleShareCodec.encryptRawPayloadForTest(
            payloadBytes = uncompressedPlain.toByteArray(Charsets.UTF_8),
            withPrefix = true
        )
        val res1 = RuleShareCodec.decode(uncompressedToken)
        assertTrue(res1.isSuccess)
        assertEquals(uncompressedPlain, res1.getOrThrow())

        // 2. 无 PURERUN1: 前缀的裸密文（同时兼容标准 Base64 + / = 字符集）
        val rawUrlSafe = RuleShareCodec.encode(sampleRules).removePrefix(RuleShareCodec.SHARE_PREFIX)
        val rawStandardB64 = rawUrlSafe.replace('-', '+').replace('_', '/') +
            "=".repeat((4 - rawUrlSafe.length % 4) % 4)

        assertTrue(RuleShareCodec.looksLikeEncryptedInput(rawStandardB64))
        val res2 = RuleShareCodec.decode("  \n$rawStandardB64\n  ")
        assertTrue(res2.isSuccess)
        assertEquals(sampleRules, res2.getOrThrow())
    }
}
