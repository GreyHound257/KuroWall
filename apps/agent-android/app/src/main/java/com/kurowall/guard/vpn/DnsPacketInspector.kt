package com.kurowall.guard.vpn

import java.io.ByteArrayOutputStream

/**
 * Lightweight DNS wire-protocol parser & sinkhole response builder for KuroGuard's local VpnService.
 */
object DnsPacketInspector {

    data class DnsQuestion(
        val transactionId: Int,
        val qname: String,
        val qtype: Int,
        val qclass: Int,
        val questionEndOffset: Int,
    )

    fun parseQuestion(dnsPayload: ByteArray): DnsQuestion? {
        if (dnsPayload.size < 12) return null
        val txId = ((dnsPayload[0].toInt() and 0xFF) shl 8) or (dnsPayload[1].toInt() and 0xFF)
        val qdCount = ((dnsPayload[4].toInt() and 0xFF) shl 8) or (dnsPayload[5].toInt() and 0xFF)
        if (qdCount < 1) return null

        val labels = mutableListOf<String>()
        var idx = 12
        while (idx < dnsPayload.size) {
            val len = dnsPayload[idx].toInt() and 0xFF
            idx++
            if (len == 0) break
            if ((len and 0xC0) != 0 || idx + len > dnsPayload.size) return null
            labels.add(String(dnsPayload, idx, len, Charsets.UTF_8))
            idx += len
        }
        if (idx + 4 > dnsPayload.size || labels.isEmpty()) return null

        val qtype = ((dnsPayload[idx].toInt() and 0xFF) shl 8) or (dnsPayload[idx + 1].toInt() and 0xFF)
        val qclass = ((dnsPayload[idx + 2].toInt() and 0xFF) shl 8) or (dnsPayload[idx + 3].toInt() and 0xFF)

        return DnsQuestion(
            transactionId = txId,
            qname = labels.joinToString(".").lowercase(),
            qtype = qtype,
            qclass = qclass,
            questionEndOffset = idx + 4,
        )
    }

    /**
     * Builds a DNS response returning 0.0.0.0 (A), :: (AAAA), or NXDOMAIN for other qtypes.
     */
    fun buildSinkholeResponse(request: ByteArray, q: DnsQuestion): ByteArray {
        val out = ByteArrayOutputStream()
        // Transaction ID
        out.write((q.transactionId ushr 8) and 0xFF)
        out.write(q.transactionId and 0xFF)

        val isA = q.qtype == 1
        val isAAAA = q.qtype == 28
        val rcode = if (isA || isAAAA) 0 else 3 // NOERROR vs NXDOMAIN

        // Flags: QR=1, RD copied, RA=1
        val rdBit = request[2].toInt() and 0x01
        out.write(0x81 or rdBit)
        out.write(0x80 or rcode)

        // QDCOUNT = 1, ANCOUNT = 1 (if A/AAAA) else 0, NSCOUNT = 0, ARCOUNT = 0
        out.write(0); out.write(1)
        out.write(0); out.write(if (isA || isAAAA) 1 else 0)
        out.write(0); out.write(0)
        out.write(0); out.write(0)

        // Copy original Question section
        out.write(request, 12, q.questionEndOffset - 12)

        if (isA || isAAAA) {
            // Name pointer to offset 12 (0xC00C)
            out.write(0xC0); out.write(0x0C)
            out.write((q.qtype ushr 8) and 0xFF); out.write(q.qtype and 0xFF)
            out.write(0); out.write(1) // Class IN
            out.write(0); out.write(0); out.write(0); out.write(30) // TTL 30s
            if (isA) {
                out.write(0); out.write(4)
                out.write(0); out.write(0); out.write(0); out.write(0)
            } else {
                out.write(0); out.write(16)
                repeat(16) { out.write(0) }
            }
        }
        return out.toByteArray()
    }
}
