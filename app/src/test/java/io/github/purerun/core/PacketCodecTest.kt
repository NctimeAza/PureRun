package io.github.purerun.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class PacketCodecTest {

    private val clientIpv4 = RuleEngine.parseIpv4Literal("10.99.0.1")!!
    private val dnsIpv4 = RuleEngine.parseIpv4Literal("10.99.0.2")!!
    private val clientIpv6 = RuleEngine.parseIpv6Literal("fd00:99::1")!!
    private val dnsIpv6 = RuleEngine.parseIpv6Literal("fd00:99::2")!!

    @Test
    fun parsesIpv4WithOptionsAndCraftsZeroIpAndNxdomainResponsesWithValidChecksums() {
        val dnsQueryPayload = buildRawDnsQuery(txId = 0x4A2B, domain = "AdX.SigMob.CN", qtype = 1)
        val inboundPkt = buildIpv4WithOptionsUdpPacket(
            srcIp = clientIpv4,
            dstIp = dnsIpv4,
            srcPort = 54321,
            dstPort = 53,
            udpPayload = dnsQueryPayload
        )

        val parsed = PacketCodec.parseInboundPacket(inboundPkt)
        assertTrue(parsed is TunInboundAction.DnsQuery)
        val query = parsed as TunInboundAction.DnsQuery
        assertEquals(false, query.isIpv6)
        assertEquals(0x4A2B, query.txId)
        assertEquals("adx.sigmob.cn", query.domain)
        assertEquals(1, query.qtype)
        assertEquals("A", query.qtypeName)

        // 1. ZERO_IP (A -> 0.0.0.0)
        val zeroIpResp = PacketCodec.buildBlockedDnsResponsePacket(query, BlockResponseMode.ZERO_IP)
        assertIpv4HeaderChecksumValid(zeroIpResp)
        assertTransportChecksumValid(zeroIpResp, isIpv6 = false, protocol = PacketCodec.PROTO_UDP)

        // 核验源目 IP 与端口已反转
        assertArrayEquals(dnsIpv4, zeroIpResp.copyOfRange(12, 16))
        assertArrayEquals(clientIpv4, zeroIpResp.copyOfRange(16, 20))
        assertEquals(53, PacketCodec.readU16(zeroIpResp, 20))
        assertEquals(54321, PacketCodec.readU16(zeroIpResp, 22))
        assertNotEquals(0, PacketCodec.readU16(zeroIpResp, 26)) // UDP Checksum 非零

        val zeroDnsPayload = zeroIpResp.copyOfRange(28, zeroIpResp.size)
        assertEquals(0x4A2B, PacketCodec.readU16(zeroDnsPayload, 0))
        val flags = PacketCodec.readU16(zeroDnsPayload, 2)
        assertTrue((flags and 0x8000) != 0) // QR = 1
        assertTrue((flags and 0x0100) != 0) // RD copied = 1
        assertTrue((flags and 0x0080) != 0) // RA = 1
        assertEquals(0, flags and 0x000F)   // RCODE = 0
        assertEquals(1, PacketCodec.readU16(zeroDnsPayload, 6)) // ANCOUNT = 1
        assertEquals("0.0.0.0", PacketCodec.summarizeDnsResponse(zeroDnsPayload))

        // 验证 DNS 0x20 原始 Question 大小写完全保留
        assertArrayEquals(
            dnsQueryPayload.copyOfRange(12, query.questionEndOffset),
            zeroDnsPayload.copyOfRange(12, query.questionEndOffset)
        )

        // 2. NXDOMAIN (RCODE = 3, ANCOUNT = 0)
        val nxResp = PacketCodec.buildBlockedDnsResponsePacket(query, BlockResponseMode.NXDOMAIN)
        assertIpv4HeaderChecksumValid(nxResp)
        assertTransportChecksumValid(nxResp, isIpv6 = false, protocol = PacketCodec.PROTO_UDP)
        val nxDnsPayload = nxResp.copyOfRange(28, nxResp.size)
        assertEquals(3, PacketCodec.readU16(nxDnsPayload, 2) and 0x000F)
        assertEquals(0, PacketCodec.readU16(nxDnsPayload, 6))
        assertEquals("NXDOMAIN", PacketCodec.summarizeDnsResponse(nxDnsPayload))
    }

    @Test
    fun parsesIpv6DnsQueriesAndCraftsAaaaAndHttpsZeroIpResponses() {
        // QTYPE = AAAA (28)
        val aaaaPayload = buildRawDnsQuery(txId = 0x9901, domain = "sdk.e.qq.com", qtype = 28)
        val ipv6AaaaPkt = PacketCodec.wrapUdpIpPacket(
            isIpv6 = true,
            srcIp = clientIpv6,
            dstIp = dnsIpv6,
            srcPort = 60123,
            dstPort = 53,
            udpPayload = aaaaPayload
        )

        val queryAaaa = PacketCodec.parseInboundPacket(ipv6AaaaPkt) as TunInboundAction.DnsQuery
        assertTrue(queryAaaa.isIpv6)
        assertEquals("sdk.e.qq.com", queryAaaa.domain)
        assertEquals(28, queryAaaa.qtype)
        assertEquals("AAAA", queryAaaa.qtypeName)

        val respAaaaPkt = PacketCodec.buildBlockedDnsResponsePacket(queryAaaa, BlockResponseMode.ZERO_IP)
        assertTransportChecksumValid(respAaaaPkt, isIpv6 = true, protocol = PacketCodec.PROTO_UDP)
        assertNotEquals(0, PacketCodec.readU16(respAaaaPkt, 46)) // IPv6 UDP Checksum 强制非零
        assertArrayEquals(dnsIpv6, respAaaaPkt.copyOfRange(8, 24))
        assertArrayEquals(clientIpv6, respAaaaPkt.copyOfRange(24, 40))

        val respAaaaDns = respAaaaPkt.copyOfRange(48, respAaaaPkt.size)
        assertEquals(1, PacketCodec.readU16(respAaaaDns, 6))
        assertEquals("::", PacketCodec.summarizeDnsResponse(respAaaaDns))

        // QTYPE = HTTPS (65) -> ZERO_IP 模式应返回 NOERROR + 0 Answer (NODATA)
        val httpsPayload = buildRawDnsQuery(txId = 0x9902, domain = "gromore.pangolin-sdk-toutiao.com", qtype = 65)
        val ipv6HttpsPkt = PacketCodec.wrapUdpIpPacket(
            isIpv6 = true,
            srcIp = clientIpv6,
            dstIp = dnsIpv6,
            srcPort = 60124,
            dstPort = 53,
            udpPayload = httpsPayload
        )
        val queryHttps = PacketCodec.parseInboundPacket(ipv6HttpsPkt) as TunInboundAction.DnsQuery
        assertEquals("HTTPS", queryHttps.qtypeName)

        val respHttpsPkt = PacketCodec.buildBlockedDnsResponsePacket(queryHttps, BlockResponseMode.ZERO_IP)
        assertTransportChecksumValid(respHttpsPkt, isIpv6 = true, protocol = PacketCodec.PROTO_UDP)
        val respHttpsDns = respHttpsPkt.copyOfRange(48, respHttpsPkt.size)
        assertEquals(0, PacketCodec.readU16(respHttpsDns, 2) and 0x000F) // RCODE = 0
        assertEquals(0, PacketCodec.readU16(respHttpsDns, 6))             // ANCOUNT = 0
        assertEquals("NODATA", PacketCodec.summarizeDnsResponse(respHttpsDns))
    }

    @Test
    fun rejectsMalformedCompressionPointerLoopsSafely() {
        // 构造两个互相跳转的压缩指针：offset 12 -> offset 14 -> offset 12
        val loopDns = byteArrayOf(
            0x12, 0x34, 0x01, 0x00,
            0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0xC0.toByte(), 0x0E,
            0xC0.toByte(), 0x0C,
            0x00, 0x01, 0x00, 0x01
        )
        val loopPkt = PacketCodec.wrapUdpIpPacket(
            isIpv6 = false,
            srcIp = clientIpv4,
            dstIp = dnsIpv4,
            srcPort = 40000,
            dstPort = 53,
            udpPayload = loopDns
        )
        assertEquals(TunInboundAction.Ignored, PacketCodec.parseInboundPacket(loopPkt))
    }

    @Test
    fun craftsStatelessIpv4AndIpv6TcpRstAckAndSkipsIncomingRst() {
        val blockedAdIpv4 = RuleEngine.parseIpv4Literal("203.0.113.88")!!
        val blockedAdIpv6 = RuleEngine.parseIpv6Literal("2001:db8:ad::88")!!

        // 1. IPv4 TCP SYN (flags = 0x02, seq = 1000, ack = 0, payload = 0) -> outSeq = 0, outAck = 1001
        val synIpv4 = buildRawTcpIpPacket(
            isIpv6 = false,
            srcIp = clientIpv4,
            dstIp = blockedAdIpv4,
            srcPort = 49152,
            dstPort = 443,
            seq = 1000L,
            ack = 0L,
            flags = 0x02,
            payload = ByteArray(0)
        )
        val parsedSyn = PacketCodec.parseInboundPacket(synIpv4) as TunInboundAction.TcpPacket
        val rstV4 = PacketCodec.buildTcpRstAckPacket(parsedSyn)
        assertNotNull(rstV4)
        rstV4!!
        assertIpv4HeaderChecksumValid(rstV4)
        assertTransportChecksumValid(rstV4, isIpv6 = false, protocol = PacketCodec.PROTO_TCP)

        assertArrayEquals(blockedAdIpv4, rstV4.copyOfRange(12, 16))
        assertArrayEquals(clientIpv4, rstV4.copyOfRange(16, 20))
        assertEquals(443, PacketCodec.readU16(rstV4, 20))
        assertEquals(49152, PacketCodec.readU16(rstV4, 22))
        assertEquals(0L, PacketCodec.readU32(rstV4, 24))
        assertEquals(1001L, PacketCodec.readU32(rstV4, 28))
        assertEquals(0x14, rstV4[33].toInt() and 0xFF) // RST | ACK

        // 2. IPv6 TCP PSH+ACK 含 32-bit 序列号回绕 (seq = 0xFFFFFFFE, ack = 7777, payload = 10 -> outAck = 8)
        val pshIpv6 = buildRawTcpIpPacket(
            isIpv6 = true,
            srcIp = clientIpv6,
            dstIp = blockedAdIpv6,
            srcPort = 51000,
            dstPort = 80,
            seq = 0xFFFFFFFEL,
            ack = 7777L,
            flags = 0x18,
            payload = ByteArray(10) { 0x41 }
        )
        val parsedPsh = PacketCodec.parseInboundPacket(pshIpv6) as TunInboundAction.TcpPacket
        val rstV6 = PacketCodec.buildTcpRstAckPacket(parsedPsh)
        assertNotNull(rstV6)
        rstV6!!
        assertTransportChecksumValid(rstV6, isIpv6 = true, protocol = PacketCodec.PROTO_TCP)
        assertEquals(80, PacketCodec.readU16(rstV6, 40))
        assertEquals(51000, PacketCodec.readU16(rstV6, 42))
        assertEquals(7777L, PacketCodec.readU32(rstV6, 44))
        assertEquals(8L, PacketCodec.readU32(rstV6, 48))
        assertEquals(0x14, rstV6[53].toInt() and 0xFF)

        // 3. 入站已携带 RST 时严禁回包
        val incomingRst = PacketCodec.parseInboundPacket(rstV4) as TunInboundAction.TcpPacket
        assertNull(PacketCodec.buildTcpRstAckPacket(incomingRst))
    }

    private fun buildRawDnsQuery(txId: Int, domain: String, qtype: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(0x01) // RD = 1
        out.write(0x00)
        out.write(0x00)
        out.write(0x01) // QDCOUNT = 1
        repeat(6) { out.write(0x00) }
        for (label in domain.split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00)
        out.write((qtype ushr 8) and 0xFF)
        out.write(qtype and 0xFF)
        out.write(0x00)
        out.write(0x01) // QCLASS = IN
        return out.toByteArray()
    }

    private fun buildIpv4WithOptionsUdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        udpPayload: ByteArray
    ): ByteArray {
        val ihlBytes = 24 // IHL = 6 (带 4 字节 NOP Option)
        val udpLen = 8 + udpPayload.size
        val pkt = ByteArray(ihlBytes + udpLen)
        pkt[0] = 0x46.toByte()
        PacketCodec.putU16(pkt, 2, pkt.size)
        pkt[8] = 64
        pkt[9] = PacketCodec.PROTO_UDP.toByte()
        System.arraycopy(srcIp, 0, pkt, 12, 4)
        System.arraycopy(dstIp, 0, pkt, 16, 4)
        PacketCodec.putU16(pkt, 10, PacketCodec.computeIpv4HeaderChecksum(pkt, 0, ihlBytes))
        PacketCodec.putU16(pkt, ihlBytes, srcPort)
        PacketCodec.putU16(pkt, ihlBytes + 2, dstPort)
        PacketCodec.putU16(pkt, ihlBytes + 4, udpLen)
        System.arraycopy(udpPayload, 0, pkt, ihlBytes + 8, udpPayload.size)
        return pkt
    }

    private fun buildRawTcpIpPacket(
        isIpv6: Boolean,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        payload: ByteArray
    ): ByteArray {
        val tcpLen = 20 + payload.size
        val l3Len = if (isIpv6) 40 else 20
        val pkt = ByteArray(l3Len + tcpLen)
        if (!isIpv6) {
            pkt[0] = 0x45.toByte()
            PacketCodec.putU16(pkt, 2, pkt.size)
            pkt[8] = 64
            pkt[9] = PacketCodec.PROTO_TCP.toByte()
            System.arraycopy(srcIp, 0, pkt, 12, 4)
            System.arraycopy(dstIp, 0, pkt, 16, 4)
            PacketCodec.putU16(pkt, 10, PacketCodec.computeIpv4HeaderChecksum(pkt, 0, 20))
        } else {
            pkt[0] = 0x60.toByte()
            PacketCodec.putU16(pkt, 4, tcpLen)
            pkt[6] = PacketCodec.PROTO_TCP.toByte()
            pkt[7] = 64
            System.arraycopy(srcIp, 0, pkt, 8, 16)
            System.arraycopy(dstIp, 0, pkt, 24, 16)
        }
        PacketCodec.putU16(pkt, l3Len, srcPort)
        PacketCodec.putU16(pkt, l3Len + 2, dstPort)
        PacketCodec.putU32(pkt, l3Len + 4, seq)
        PacketCodec.putU32(pkt, l3Len + 8, ack)
        pkt[l3Len + 12] = 0x50.toByte()
        pkt[l3Len + 13] = flags.toByte()
        PacketCodec.putU16(pkt, l3Len + 14, 65535)
        System.arraycopy(payload, 0, pkt, l3Len + 20, payload.size)
        return pkt
    }

    private fun assertIpv4HeaderChecksumValid(pkt: ByteArray) {
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        var sum = 0L
        for (i in 0 until ihl step 2) {
            sum += PacketCodec.readU16(pkt, i)
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        assertEquals(0xFFFFL, sum)
    }

    private fun assertTransportChecksumValid(pkt: ByteArray, isIpv6: Boolean, protocol: Int) {
        val l4Offset = if (isIpv6) 40 else ((pkt[0].toInt() and 0x0F) * 4)
        val srcIp = if (isIpv6) pkt.copyOfRange(8, 24) else pkt.copyOfRange(12, 16)
        val dstIp = if (isIpv6) pkt.copyOfRange(24, 40) else pkt.copyOfRange(16, 20)
        val residual = PacketCodec.computeTransportChecksum(
            isIpv6 = isIpv6,
            srcIp = srcIp,
            dstIp = dstIp,
            protocol = protocol,
            l4Bytes = pkt,
            offset = l4Offset,
            length = pkt.size - l4Offset
        )
        assertEquals(0, residual)
    }
}
