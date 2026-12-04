package com.kurowall.guard

import com.kurowall.guard.vpn.DnsPacketInspector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import java.io.ByteArrayOutputStream

class DnsPacketInspectorTest {

    @Test
    fun `parses dns question and builds 0_0_0_0 sinkhole reply`() {
        val pkt = ByteArrayOutputStream()
        // Header: txId=0x1234, flags=0x0100, qdcount=1, 0, 0, 0
        pkt.write(byteArrayOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        // QNAME: assets.rbxcdn.com
        for (label in listOf("assets", "rbxcdn", "com")) {
            pkt.write(label.length)
            pkt.write(label.toByteArray())
        }
        pkt.write(0)
        // QTYPE=A (1), QCLASS=IN (1)
        pkt.write(byteArrayOf(0x00, 0x01, 0x00, 0x01))

        val req = pkt.toByteArray()
        val q = DnsPacketInspector.parseQuestion(req)
        assertNotNull(q)
        assertEquals("assets.rbxcdn.com", q!!.qname)
        assertEquals(1, q.qtype)

        val resp = DnsPacketInspector.buildSinkholeResponse(req, q)
        // Verify txId preserved & ANCOUNT == 1 & last 4 bytes are 0.0.0.0
        assertEquals(0x12.toByte(), resp[0])
        assertEquals(0x34.toByte(), resp[1])
        assertEquals(1, resp[7].toInt())
        assertEquals(0, resp[resp.size - 1].toInt())
        assertEquals(0, resp[resp.size - 2].toInt())
        assertEquals(0, resp[resp.size - 3].toInt())
        assertEquals(0, resp[resp.size - 4].toInt())
    }
}
