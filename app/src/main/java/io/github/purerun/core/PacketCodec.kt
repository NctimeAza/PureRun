package io.github.purerun.core

import java.io.ByteArrayOutputStream

sealed interface TunInboundAction {
    data class DnsQuery(
        val isIpv6: Boolean,
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val srcPort: Int,
        val dstPort: Int,
        val dnsPayload: ByteArray,
        val txId: Int,
        val flags: Int,
        val domain: String,
        val qtype: Int,
        val qclass: Int,
        val questionEndOffset: Int
    ) : TunInboundAction {
        val qtypeName: String get() = PacketCodec.qtypeToString(qtype)
    }

    data class TcpPacket(
        val isIpv6: Boolean,
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val srcPort: Int,
        val dstPort: Int,
        val seq: Long,
        val ack: Long,
        val tcpFlags: Int,
        val payloadLength: Int
    ) : TunInboundAction

    data object Ignored : TunInboundAction
}

/**
 * 纯 Kotlin 双栈（IPv4/IPv6）L3/L4 与 DNS 编解码器。
 * 负责 TUN 入站报文解析、本地拦截 DNS 响应合成、上游 DNS 响应回包封装与无状态 TCP RST+ACK 合成。
 */
object PacketCodec {
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17
    private const val DNS_PORT = 53
    private const val BLOCK_TTL_SECONDS = 30

    private val IPV6_EXT_HEADERS = setOf(0, 43, 60)

    fun parseInboundPacket(buffer: ByteArray, length: Int = buffer.size): TunInboundAction {
        if (length < 20 || length > buffer.size) return TunInboundAction.Ignored
        return when ((buffer[0].toInt() ushr 4) and 0x0F) {
            4 -> parseIpv4(buffer, length)
            6 -> parseIpv6(buffer, length)
            else -> TunInboundAction.Ignored
        }
    }

    private fun parseIpv4(buf: ByteArray, length: Int): TunInboundAction {
        val ihl = (buf[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl) return TunInboundAction.Ignored
        val totalLen = minOf(readU16(buf, 2), length)
        if (totalLen < ihl) return TunInboundAction.Ignored

        // 忽略 IP 分片包（MF != 0 或 Fragment Offset != 0）。
        val fragInfo = readU16(buf, 6)
        if ((fragInfo and 0x3FFF) != 0) return TunInboundAction.Ignored

        val protocol = buf[9].toInt() and 0xFF
        val srcIp = buf.copyOfRange(12, 16)
        val dstIp = buf.copyOfRange(16, 20)
        return parseTransport(false, srcIp, dstIp, protocol, buf, ihl, totalLen - ihl)
    }

    private fun parseIpv6(buf: ByteArray, length: Int): TunInboundAction {
        if (length < 40) return TunInboundAction.Ignored
        val payloadLen = readU16(buf, 4)
        val totalLen = minOf(40 + payloadLen, length)
        if (totalLen < 40) return TunInboundAction.Ignored

        var nextHeader = buf[6].toInt() and 0xFF
        var offset = 40
        var extHops = 0
        while (nextHeader in IPV6_EXT_HEADERS && extHops < 4) {
            if (offset + 2 > totalLen) return TunInboundAction.Ignored
            val extLen = ((buf[offset + 1].toInt() and 0xFF) + 1) * 8
            nextHeader = buf[offset].toInt() and 0xFF
            offset += extLen
            extHops++
            if (offset > totalLen) return TunInboundAction.Ignored
        }

        val srcIp = buf.copyOfRange(8, 24)
        val dstIp = buf.copyOfRange(24, 40)
        return parseTransport(true, srcIp, dstIp, nextHeader, buf, offset, totalLen - offset)
    }

    private fun parseTransport(
        isIpv6: Boolean,
        srcIp: ByteArray,
        dstIp: ByteArray,
        protocol: Int,
        buf: ByteArray,
        l4Offset: Int,
        l4Length: Int
    ): TunInboundAction = when (protocol) {
        PROTO_UDP -> {
            if (l4Length < 8) TunInboundAction.Ignored
            else {
                val srcPort = readU16(buf, l4Offset)
                val dstPort = readU16(buf, l4Offset + 2)
                val udpLen = minOf(readU16(buf, l4Offset + 4), l4Length)
                if (dstPort != DNS_PORT || udpLen < 8 + 12) {
                    TunInboundAction.Ignored
                } else {
                    val dnsPayload = buf.copyOfRange(l4Offset + 8, l4Offset + udpLen)
                    parseDnsPayload(isIpv6, srcIp, dstIp, srcPort, dstPort, dnsPayload)
                }
            }
        }
        PROTO_TCP -> {
            if (l4Length < 20) TunInboundAction.Ignored
            else {
                val srcPort = readU16(buf, l4Offset)
                val dstPort = readU16(buf, l4Offset + 2)
                val seq = readU32(buf, l4Offset + 4)
                val ack = readU32(buf, l4Offset + 8)
                val dataOffset = ((buf[l4Offset + 12].toInt() ushr 4) and 0x0F) * 4
                if (dataOffset < 20 || l4Length < dataOffset) {
                    TunInboundAction.Ignored
                } else {
                    val flags = buf[l4Offset + 13].toInt() and 0xFF
                    TunInboundAction.TcpPacket(
                        isIpv6 = isIpv6,
                        srcIp = srcIp,
                        dstIp = dstIp,
                        srcPort = srcPort,
                        dstPort = dstPort,
                        seq = seq,
                        ack = ack,
                        tcpFlags = flags,
                        payloadLength = l4Length - dataOffset
                    )
                }
            }
        }
        else -> TunInboundAction.Ignored
    }

    private fun parseDnsPayload(
        isIpv6: Boolean,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        dns: ByteArray
    ): TunInboundAction {
        if (dns.size < 12) return TunInboundAction.Ignored
        val txId = readU16(dns, 0)
        val flags = readU16(dns, 2)
        // QR 位为 1 表示响应报文，TUN 入站仅处理客户端发出的查询（QR == 0）。
        if ((flags and 0x8000) != 0) return TunInboundAction.Ignored
        val qdCount = readU16(dns, 4)
        if (qdCount < 1) return TunInboundAction.Ignored

        val nameResult = readDnsName(dns, 12) ?: return TunInboundAction.Ignored
        val endName = nameResult.second
        if (endName + 4 > dns.size) return TunInboundAction.Ignored

        val qtype = readU16(dns, endName)
        val qclass = readU16(dns, endName + 2)
        return TunInboundAction.DnsQuery(
            isIpv6 = isIpv6,
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            dnsPayload = dns,
            txId = txId,
            flags = flags,
            domain = nameResult.first,
            qtype = qtype,
            qclass = qclass,
            questionEndOffset = endName + 4
        )
    }

    /**
     * 读取 DNS 域名，带压缩指针防环保护（最大跳转 16 次、总标签长度上限 253）。
     * 返回 Pair(小写无尾点域名, 当前记录紧随域名字段后的偏移量)。
     */
    internal fun readDnsName(buf: ByteArray, startOffset: Int): Pair<String, Int>? {
        if (startOffset >= buf.size) return null
        val sb = StringBuilder(64)
        var pos = startOffset
        var endOffset = -1
        var jumps = 0
        var totalChars = 0

        while (true) {
            if (pos >= buf.size) return null
            val len = buf[pos].toInt() and 0xFF
            if (len == 0) {
                if (endOffset == -1) endOffset = pos + 1
                break
            }
            val topBits = len and 0xC0
            if (topBits == 0xC0) {
                if (pos + 1 >= buf.size || jumps >= 16) return null
                val ptr = ((len and 0x3F) shl 8) or (buf[pos + 1].toInt() and 0xFF)
                if (ptr >= buf.size || ptr == pos) return null
                if (endOffset == -1) endOffset = pos + 2
                pos = ptr
                jumps++
                continue
            } else if (topBits != 0) {
                return null
            }

            if (pos + 1 + len > buf.size) return null
            if (sb.isNotEmpty()) {
                sb.append('.')
                totalChars++
            }
            totalChars += len
            if (totalChars > 253) return null

            for (i in 0 until len) {
                val b = buf[pos + 1 + i].toInt() and 0xFF
                val ch = if (b in 65..90) (b + 32).toChar() else b.toChar()
                sb.append(ch)
            }
            pos += 1 + len
        }
        return sb.toString() to endOffset
    }

    fun buildBlockedDnsResponsePacket(
        query: TunInboundAction.DnsQuery,
        mode: BlockResponseMode
    ): ByteArray {
        val dnsPayload = buildBlockedDnsPayload(query, mode)
        return wrapUdpIpPacket(
            isIpv6 = query.isIpv6,
            srcIp = query.dstIp,
            dstIp = query.srcIp,
            srcPort = query.dstPort,
            dstPort = query.srcPort,
            udpPayload = dnsPayload
        )
    }

    fun buildBlockedDnsPayload(
        query: TunInboundAction.DnsQuery,
        mode: BlockResponseMode
    ): ByteArray {
        val out = ByteArrayOutputStream(query.questionEndOffset + 32)
        val opcodeAndRd = query.flags and 0x7900
        // QR=1 (0x8000), RA=1 (0x0080), 保留原查询 OPCODE 与 RD。
        val baseFlags = 0x8080 or opcodeAndRd

        val isNxdomain = mode == BlockResponseMode.NXDOMAIN
        val answerBytes: ByteArray? = when {
            isNxdomain -> null
            query.qtype == 1 -> ByteArray(4)   // 0.0.0.0
            query.qtype == 28 -> ByteArray(16) // ::
            else -> null                       // HTTPS(65)/其他返回 NOERROR + 0 Answer，避免客户端重试卡顿
        }

        val respFlags = if (isNxdomain) (baseFlags or 0x0003) else baseFlags
        val anCount = if (answerBytes != null) 1 else 0

        writeU16(out, query.txId)
        writeU16(out, respFlags)
        writeU16(out, 1)       // QDCOUNT
        writeU16(out, anCount) // ANCOUNT
        writeU16(out, 0)       // NSCOUNT
        writeU16(out, 0)       // ARCOUNT

        // 原样保留原查询 Question 字节，兼容 DNS 0x20 大小写校验。
        out.write(query.dnsPayload, 12, query.questionEndOffset - 12)

        if (answerBytes != null) {
            writeU16(out, 0xC00C) // 指向偏移 12 处的 QNAME
            writeU16(out, query.qtype)
            writeU16(out, query.qclass)
            writeU32(out, BLOCK_TTL_SECONDS.toLong())
            writeU16(out, answerBytes.size)
            out.write(answerBytes)
        }
        return out.toByteArray()
    }

    fun buildForwardedDnsResponsePacket(
        query: TunInboundAction.DnsQuery,
        upstreamDnsResponse: ByteArray
    ): ByteArray = wrapUdpIpPacket(
        isIpv6 = query.isIpv6,
        srcIp = query.dstIp,
        dstIp = query.srcIp,
        srcPort = query.dstPort,
        dstPort = query.srcPort,
        udpPayload = upstreamDnsResponse
    )

    /**
     * 对路由进黑洞 TUN 的非 RST TCP 报文合成无状态 RST+ACK，使广告连接在 1ms 内立即失败。
     */
    fun buildTcpRstAckPacket(tcp: TunInboundAction.TcpPacket): ByteArray? {
        if ((tcp.tcpFlags and 0x04) != 0) return null // 入站本身已带 RST，严禁回包以防风暴

        val synFinDelta = (if ((tcp.tcpFlags and 0x02) != 0) 1L else 0L) +
            (if ((tcp.tcpFlags and 0x01) != 0) 1L else 0L)
        val outSeq = tcp.ack and 0xFFFFFFFFL
        val outAck = (tcp.seq + tcp.payloadLength + synFinDelta) and 0xFFFFFFFFL

        val tcpSeg = ByteArray(20)
        putU16(tcpSeg, 0, tcp.dstPort)
        putU16(tcpSeg, 2, tcp.srcPort)
        putU32(tcpSeg, 4, outSeq)
        putU32(tcpSeg, 8, outAck)
        tcpSeg[12] = 0x50.toByte() // Data Offset = 5 (20 bytes)
        tcpSeg[13] = 0x14.toByte() // Flags = RST (0x04) | ACK (0x10)
        putU16(tcpSeg, 14, 0)      // Window = 0
        putU16(tcpSeg, 16, 0)      // Checksum 占位
        putU16(tcpSeg, 18, 0)      // Urgent Pointer = 0

        val tcpChecksum = computeTransportChecksum(
            isIpv6 = tcp.isIpv6,
            srcIp = tcp.dstIp,
            dstIp = tcp.srcIp,
            protocol = PROTO_TCP,
            l4Bytes = tcpSeg
        )
        putU16(tcpSeg, 16, tcpChecksum)

        return wrapIpHeader(
            isIpv6 = tcp.isIpv6,
            srcIp = tcp.dstIp,
            dstIp = tcp.srcIp,
            protocol = PROTO_TCP,
            l4Bytes = tcpSeg
        )
    }

    fun wrapUdpIpPacket(
        isIpv6: Boolean,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        udpPayload: ByteArray
    ): ByteArray {
        val udpLen = 8 + udpPayload.size
        val udpSeg = ByteArray(udpLen)
        putU16(udpSeg, 0, srcPort)
        putU16(udpSeg, 2, dstPort)
        putU16(udpSeg, 4, udpLen)
        putU16(udpSeg, 6, 0)
        System.arraycopy(udpPayload, 0, udpSeg, 8, udpPayload.size)

        var udpChecksum = computeTransportChecksum(
            isIpv6 = isIpv6,
            srcIp = srcIp,
            dstIp = dstIp,
            protocol = PROTO_UDP,
            l4Bytes = udpSeg
        )
        // RFC 768 / RFC 8200: UDP 校验和计算结果为 0 时必须填入 0xFFFF（IPv6 强制非零）。
        if (udpChecksum == 0) udpChecksum = 0xFFFF
        putU16(udpSeg, 6, udpChecksum)

        return wrapIpHeader(isIpv6, srcIp, dstIp, PROTO_UDP, udpSeg)
    }

    private fun wrapIpHeader(
        isIpv6: Boolean,
        srcIp: ByteArray,
        dstIp: ByteArray,
        protocol: Int,
        l4Bytes: ByteArray
    ): ByteArray {
        return if (!isIpv6) {
            val totalLen = 20 + l4Bytes.size
            val pkt = ByteArray(totalLen)
            pkt[0] = 0x45.toByte()     // Version 4, IHL 5
            pkt[1] = 0
            putU16(pkt, 2, totalLen)
            putU16(pkt, 4, 0)
            putU16(pkt, 6, 0x4000)     // Don't Fragment
            pkt[8] = 64                // TTL
            pkt[9] = protocol.toByte()
            putU16(pkt, 10, 0)
            System.arraycopy(srcIp, 0, pkt, 12, 4)
            System.arraycopy(dstIp, 0, pkt, 16, 4)
            putU16(pkt, 10, computeIpv4HeaderChecksum(pkt, 0, 20))
            System.arraycopy(l4Bytes, 0, pkt, 20, l4Bytes.size)
            pkt
        } else {
            val pkt = ByteArray(40 + l4Bytes.size)
            pkt[0] = 0x60.toByte()     // Version 6, Traffic Class = 0, Flow Label = 0
            putU16(pkt, 4, l4Bytes.size)
            pkt[6] = protocol.toByte() // Next Header
            pkt[7] = 64                // Hop Limit
            System.arraycopy(srcIp, 0, pkt, 8, 16)
            System.arraycopy(dstIp, 0, pkt, 24, 16)
            System.arraycopy(l4Bytes, 0, pkt, 40, l4Bytes.size)
            pkt
        }
    }

    fun computeIpv4HeaderChecksum(buf: ByteArray, offset: Int, headerLen: Int): Int {
        var sum = 0L
        var i = 0
        while (i + 1 < headerLen) {
            if (i != 10) {
                sum += readU16(buf, offset + i)
            }
            i += 2
        }
        return foldOnesComplement(sum)
    }

    fun computeTransportChecksum(
        isIpv6: Boolean,
        srcIp: ByteArray,
        dstIp: ByteArray,
        protocol: Int,
        l4Bytes: ByteArray,
        offset: Int = 0,
        length: Int = l4Bytes.size
    ): Int {
        var sum = 0L
        if (!isIpv6) {
            sum += readU16(srcIp, 0) + readU16(srcIp, 2)
            sum += readU16(dstIp, 0) + readU16(dstIp, 2)
            sum += protocol and 0xFF
            sum += length and 0xFFFF
        } else {
            for (i in 0 until 16 step 2) {
                sum += readU16(srcIp, i)
                sum += readU16(dstIp, i)
            }
            sum += (length ushr 16) and 0xFFFF
            sum += length and 0xFFFF
            sum += protocol and 0xFF
        }

        var i = 0
        while (i + 1 < length) {
            sum += readU16(l4Bytes, offset + i)
            i += 2
        }
        if (i < length) {
            sum += (l4Bytes[offset + i].toInt() and 0xFF) shl 8
        }
        return foldOnesComplement(sum)
    }

    private fun foldOnesComplement(initialSum: Long): Int {
        var sum = initialSum
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return sum.inv().toInt() and 0xFFFF
    }

    fun summarizeDnsResponse(dns: ByteArray): String {
        if (dns.size < 12) return "畸形响应"
        val rcode = dns[3].toInt() and 0x0F
        if (rcode != 0) {
            return when (rcode) {
                1 -> "FORMERR"
                2 -> "SERVFAIL"
                3 -> "NXDOMAIN"
                4 -> "NOTIMP"
                5 -> "REFUSED"
                else -> "RCODE=$rcode"
            }
        }
        val qdCount = readU16(dns, 4)
        val anCount = readU16(dns, 6)
        if (anCount == 0) return "NODATA"

        var pos = 12
        for (q in 0 until qdCount) {
            val res = readDnsName(dns, pos) ?: return "$anCount 条记录"
            pos = res.second + 4
            if (pos > dns.size) return "$anCount 条记录"
        }

        var firstCname: String? = null
        val scanLimit = minOf(anCount, 10)
        for (a in 0 until scanLimit) {
            val nameRes = readDnsName(dns, pos) ?: break
            pos = nameRes.second
            if (pos + 10 > dns.size) break
            val rtype = readU16(dns, pos)
            val rdLen = readU16(dns, pos + 8)
            val rdataPos = pos + 10
            if (rdataPos + rdLen > dns.size) break

            if (rtype == 1 && rdLen == 4) {
                val ip = RuleEngine.formatIpBytes(dns.copyOfRange(rdataPos, rdataPos + 4))
                return if (anCount > 1) "$ip (+${anCount - 1})" else ip
            }
            if (rtype == 28 && rdLen == 16) {
                val ip = RuleEngine.formatIpBytes(dns.copyOfRange(rdataPos, rdataPos + 16))
                return if (anCount > 1) "$ip (+${anCount - 1})" else ip
            }
            if (rtype == 5 && firstCname == null) {
                firstCname = readDnsName(dns, rdataPos)?.first
            }
            pos = rdataPos + rdLen
        }
        return firstCname?.let { "CNAME $it" } ?: "$anCount 条记录"
    }

    fun qtypeToString(qtype: Int): String = when (qtype) {
        1 -> "A"
        2 -> "NS"
        5 -> "CNAME"
        6 -> "SOA"
        12 -> "PTR"
        15 -> "MX"
        16 -> "TXT"
        28 -> "AAAA"
        33 -> "SRV"
        64 -> "SVCB"
        65 -> "HTTPS"
        else -> "TYPE$qtype"
    }

    internal fun readU16(buf: ByteArray, offset: Int): Int =
        ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)

    internal fun readU32(buf: ByteArray, offset: Int): Long =
        ((buf[offset].toLong() and 0xFFL) shl 24) or
            ((buf[offset + 1].toLong() and 0xFFL) shl 16) or
            ((buf[offset + 2].toLong() and 0xFFL) shl 8) or
            (buf[offset + 3].toLong() and 0xFFL)

    internal fun putU16(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 1] = (value and 0xFF).toByte()
    }

    internal fun putU32(buf: ByteArray, offset: Int, value: Long) {
        buf[offset] = ((value ushr 24) and 0xFFL).toByte()
        buf[offset + 1] = ((value ushr 16) and 0xFFL).toByte()
        buf[offset + 2] = ((value ushr 8) and 0xFFL).toByte()
        buf[offset + 3] = (value and 0xFFL).toByte()
    }

    private fun writeU16(out: ByteArrayOutputStream, value: Int) {
        out.write((value ushr 8) and 0xFF)
        out.write(value and 0xFF)
    }

    private fun writeU32(out: ByteArrayOutputStream, value: Long) {
        out.write(((value ushr 24) and 0xFFL).toInt())
        out.write(((value ushr 16) and 0xFFL).toInt())
        out.write(((value ushr 8) and 0xFFL).toInt())
        out.write((value and 0xFFL).toInt())
    }
}
