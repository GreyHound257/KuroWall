package com.kurowall.guard.vpn

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.kurowall.guard.policy.PolicyCacheStore
import com.kurowall.guard.policy.PolicyEvaluator
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.Executors

/**
 * Local VpnService DNS interceptor enforcing KuroPacks, custom domain blocks,
 * Study-Only zero-trust allowlist, and Bedtime Lockdown even away from home Wi-Fi.
 */
class KuroGuardVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private val executor = Executors.newCachedThreadPool()
    private lateinit var cacheStore: PolicyCacheStore

    @Volatile
    private var running = false

    override fun onCreate() {
        super.onCreate()
        cacheStore = PolicyCacheStore(applicationContext)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!running) {
            startTunnel()
        }
        return START_STICKY
    }

    private fun startTunnel() {
        val builder = Builder()
            .setSession("KuroGuard DNS")
            .addAddress("10.254.254.2", 32)
            .addDnsServer("10.254.254.1")
            .addRoute("10.254.254.1", 32)
            .setMtu(1500)

        runCatching { builder.addDisallowedApplication(packageName) }
        vpnInterface = builder.establish() ?: return
        running = true

        executor.submit { runPacketLoop() }
    }

    private fun runPacketLoop() {
        val pfd = vpnInterface ?: return
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(4096)

        while (running) {
            val len = runCatching { input.read(buffer) }.getOrDefault(-1)
            if (len <= 0) {
                if (!running) break
                continue
            }
            val packet = buffer.copyOf(len)
            executor.submit { handleIpPacket(packet, output) }
        }
    }

    private fun handleIpPacket(packet: ByteArray, output: FileOutputStream) {
        if (packet.size < 28) return
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return

        val ihl = (packet[0].toInt() and 0x0F) * 4
        val protocol = packet[9].toInt() and 0xFF
        if (protocol != 17 || packet.size < ihl + 8) return // UDP only

        val dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
        if (dstPort != 53) return

        val dnsOffset = ihl + 8
        val dnsPayload = packet.copyOfRange(dnsOffset, packet.size)
        val question = DnsPacketInspector.parseQuestion(dnsPayload) ?: return

        val bundle = cacheStore.loadCachedBundle()
        val blocked = PolicyEvaluator.shouldBlockDomain(
            rawDomain = question.qname,
            bundle = bundle,
            offlineUnlockUntilMs = cacheStore.offlineUnlockUntilMs,
        )

        val dnsReply = if (blocked) {
            DnsPacketInspector.buildSinkholeResponse(dnsPayload, question)
        } else {
            forwardUpstream(dnsPayload) ?: return
        }

        val responsePacket = buildIpv4UdpReply(packet, ihl, dnsReply)
        synchronized(output) {
            runCatching { output.write(responsePacket) }
        }
    }

    private fun forwardUpstream(dnsPayload: ByteArray): ByteArray? {
        return runCatching {
            DatagramSocket().use { socket ->
                protect(socket)
                socket.soTimeout = 3000
                val upstream = InetAddress.getByName("1.1.1.1")
                socket.send(DatagramPacket(dnsPayload, dnsPayload.size, upstream, 53))
                val recvBuf = ByteArray(2048)
                val recvPkt = DatagramPacket(recvBuf, recvBuf.size)
                socket.receive(recvPkt)
                recvBuf.copyOf(recvPkt.length)
            }
        }.getOrNull()
    }

    private fun buildIpv4UdpReply(req: ByteArray, ihl: Int, dnsReply: ByteArray): ByteArray {
        val udpLen = 8 + dnsReply.size
        val totalLen = 20 + udpLen
        val out = ByteArray(totalLen)

        // IPv4 header
        out[0] = 0x45.toByte()
        out[1] = 0x00
        out[2] = ((totalLen ushr 8) and 0xFF).toByte()
        out[3] = (totalLen and 0xFF).toByte()
        out[4] = 0; out[5] = 0
        out[6] = 0x40.toByte(); out[7] = 0
        out[8] = 64 // TTL
        out[9] = 17 // UDP
        out[10] = 0; out[11] = 0
        // Swap src (12..15) and dst (16..19)
        System.arraycopy(req, 16, out, 12, 4)
        System.arraycopy(req, 12, out, 16, 4)

        val ipSum = ipv4Checksum(out, 20)
        out[10] = ((ipSum ushr 8) and 0xFF).toByte()
        out[11] = (ipSum and 0xFF).toByte()

        // Swap UDP ports
        out[20] = req[ihl + 2]; out[21] = req[ihl + 3]
        out[22] = req[ihl]; out[23] = req[ihl + 1]
        out[24] = ((udpLen ushr 8) and 0xFF).toByte()
        out[25] = (udpLen and 0xFF).toByte()
        out[26] = 0; out[27] = 0

        System.arraycopy(dnsReply, 0, out, 28, dnsReply.size)
        return out
    }

    private fun ipv4Checksum(hdr: ByteArray, len: Int): Int {
        var sum = 0L
        var i = 0
        while (i < len) {
            val word = ((hdr[i].toInt() and 0xFF) shl 8) or (hdr[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    override fun onDestroy() {
        running = false
        runCatching { vpnInterface?.close() }
        executor.shutdownNow()
        super.onDestroy()
    }
}
