package io.github.purerun.core

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * 规则加密分享码编解码器（GZIP + AES-256-GCM + URL-Safe Base64）。
 * 纯 JDK 标准库实现，支持从含群聊前后缀与折行的文本中自动提取口令并校验完整性。
 */
object RuleShareCodec {
    const val SHARE_PREFIX = "PURERUN1:"
    const val DEFAULT_SECRET = "PureRun"

    private const val GCM_IV_LENGTH = 12
    private const val GCM_TAG_BITS = 128
    private const val MIN_CIPHERTEXT_BYTES = 12 + 1 + 16
    private const val MAX_DECOMPRESSED_BYTES = 2 * 1024 * 1024
    private const val MAX_CHUNK_PROBES = 24

    private val PREFIX_REGEX = Regex("(?i)purerun1:")
    private val BASE64_CHUNK_REGEX = Regex("[A-Za-z0-9+/_=-]+")
    private val SINGLE_BASE64_TOKEN_REGEX = Regex("^[A-Za-z0-9+/_=-]{40,}$")
    private val secureRandom = SecureRandom()

    fun encode(plainText: String, secret: String = DEFAULT_SECRET): String {
        val compressed = gzipCompress(plainText.toByteArray(Charsets.UTF_8))
        val iv = ByteArray(GCM_IV_LENGTH).also { secureRandom.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, deriveAesKey(secret), GCMParameterSpec(GCM_TAG_BITS, iv))
        val encrypted = cipher.doFinal(compressed)

        val combined = ByteArray(iv.size + encrypted.size)
        System.arraycopy(iv, 0, combined, 0, iv.size)
        System.arraycopy(encrypted, 0, combined, iv.size, encrypted.size)

        return SHARE_PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(combined)
    }

    fun decode(rawInput: String, secret: String = DEFAULT_SECRET): Result<String> {
        val key = deriveAesKey(secret)
        val prefixMatch = PREFIX_REGEX.find(rawInput)
        if (prefixMatch != null) {
            val tail = rawInput.substring(prefixMatch.range.last + 1)
            val chunks = collectContiguousBase64Chunks(tail)
            if (chunks.isEmpty()) return invalidShareFailure()

            // 利用 AES-GCM 128-bit 认证标签逐段探测完整密文边界，既兼容口令折行又自动剥离后续英文/中文聊天尾注。
            val sb = StringBuilder()
            val limit = minOf(chunks.size, MAX_CHUNK_PROBES)
            for (i in 0 until limit) {
                sb.append(chunks[i])
                tryDecryptBase64Token(sb.toString(), key)?.let { return Result.success(it) }
            }
            return invalidShareFailure()
        }

        val compact = rawInput.filterNot { it.isWhitespace() }
        if (compact.isEmpty() || compact.contains('.') || !compact.all(::isBase64Char)) {
            return invalidShareFailure()
        }
        val plain = tryDecryptBase64Token(compact, key) ?: return invalidShareFailure()
        return Result.success(plain)
    }

    fun looksLikeEncryptedInput(rawInput: String): Boolean {
        if (PREFIX_REGEX.containsMatchIn(rawInput)) return true
        val trimmed = rawInput.trim()
        if (trimmed.contains('.')) return false
        val compact = trimmed.filterNot { it == '\r' || it == '\n' }
        return SINGLE_BASE64_TOKEN_REGEX.matches(compact)
    }

    internal fun encryptRawPayloadForTest(
        payloadBytes: ByteArray,
        secret: String = DEFAULT_SECRET,
        withPrefix: Boolean = true
    ): String {
        val iv = ByteArray(GCM_IV_LENGTH).also { secureRandom.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, deriveAesKey(secret), GCMParameterSpec(GCM_TAG_BITS, iv))
        val encrypted = cipher.doFinal(payloadBytes)
        val combined = iv + encrypted
        val encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(combined)
        return if (withPrefix) SHARE_PREFIX + encoded else encoded
    }

    private fun collectContiguousBase64Chunks(tail: String): List<String> {
        val chunks = ArrayList<String>()
        var idx = 0
        while (idx < tail.length && chunks.size < MAX_CHUNK_PROBES) {
            while (idx < tail.length && tail[idx].isWhitespace()) idx++
            if (idx >= tail.length || !isBase64Char(tail[idx])) break
            val match = BASE64_CHUNK_REGEX.matchAt(tail, idx) ?: break
            chunks.add(match.value)
            idx = match.range.last + 1
        }
        return chunks
    }

    private fun tryDecryptBase64Token(token: String, key: SecretKeySpec): String? {
        val normalized = token
            .replace('+', '-')
            .replace('/', '_')
            .trimEnd('=')
        if (normalized.isEmpty() || (normalized.length % 4) == 1) return null

        val combined = runCatching { Base64.getUrlDecoder().decode(normalized) }.getOrNull()
            ?: return null
        if (combined.size < MIN_CIPHERTEXT_BYTES) return null

        val plainBytes = runCatching {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val spec = GCMParameterSpec(GCM_TAG_BITS, combined, 0, GCM_IV_LENGTH)
            cipher.init(Cipher.DECRYPT_MODE, key, spec)
            cipher.doFinal(combined, GCM_IV_LENGTH, combined.size - GCM_IV_LENGTH)
        }.getOrNull() ?: return null

        return runCatching {
            if (plainBytes.size >= 2 &&
                plainBytes[0] == 0x1F.toByte() &&
                plainBytes[1] == 0x8B.toByte()
            ) {
                gzipDecompress(plainBytes).toString(Charsets.UTF_8)
            } else {
                plainBytes.toString(Charsets.UTF_8)
            }
        }.getOrNull()
    }

    private fun deriveAesKey(secret: String): SecretKeySpec {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(secret.toByteArray(Charsets.UTF_8))
        return SecretKeySpec(digest, "AES")
    }

    private fun gzipCompress(input: ByteArray): ByteArray {
        val bos = ByteArrayOutputStream()
        GZIPOutputStream(bos).use { it.write(input) }
        return bos.toByteArray()
    }

    private fun gzipDecompress(compressed: ByteArray): ByteArray {
        GZIPInputStream(ByteArrayInputStream(compressed)).use { gis ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(4096)
            var total = 0
            while (true) {
                val n = gis.read(buf)
                if (n == -1) break
                total += n
                check(total <= MAX_DECOMPRESSED_BYTES) { "Decompressed payload exceeds limit" }
                out.write(buf, 0, n)
            }
            return out.toByteArray()
        }
    }

    private fun isBase64Char(ch: Char): Boolean =
        ch in 'A'..'Z' || ch in 'a'..'z' || ch in '0'..'9' ||
            ch == '+' || ch == '/' || ch == '-' || ch == '_' || ch == '='

    private fun invalidShareFailure(): Result<String> = Result.failure(
        IllegalArgumentException("加密分享码格式无效或校验失败，请确认密钥为 PureRun 且内容完整")
    )
}
