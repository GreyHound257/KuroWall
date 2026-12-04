using System.Net;
using System.Net.Sockets;
using System.Text;
using KuroGuard.Core.Models;
using KuroGuard.Core.Policy;

namespace KuroGuard.Service.Dns;

/// <summary>
/// Lightweight local UDP DNS proxy enforcing KuroPacks, custom domains, and Study/Bedtime modes.
/// </summary>
public sealed class LocalDnsFilterServer
{
    private readonly Func<(SignedPolicyBundle? Bundle, long OfflineUnlockUntilMs)> _policyProvider;
    private readonly IPEndPoint _upstream = new(IPAddress.Parse("1.1.1.1"), 53);

    public LocalDnsFilterServer(Func<(SignedPolicyBundle? Bundle, long OfflineUnlockUntilMs)> policyProvider)
    {
        _policyProvider = policyProvider;
    }

    public async Task RunAsync(int port, CancellationToken ct)
    {
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, port));
        while (!ct.IsCancellationRequested)
        {
            UdpReceiveResult req;
            try
            {
                req = await udp.ReceiveAsync(ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            _ = Task.Run(async () =>
            {
                var qname = ParseQName(req.Buffer);
                var (bundle, unlockUntil) = _policyProvider();

                byte[]? reply = null;
                if (qname is not null && PolicyEvaluator.ShouldBlockDomain(qname, bundle, unlockUntil))
                {
                    reply = BuildZeroSinkholeResponse(req.Buffer);
                }
                else
                {
                    reply = await ForwardUpstreamAsync(req.Buffer, ct);
                }

                if (reply is not null)
                {
                    await udp.SendAsync(reply, req.RemoteEndPoint, ct);
                }
            }, ct);
        }
    }

    private async Task<byte[]?> ForwardUpstreamAsync(byte[] query, CancellationToken ct)
    {
        try
        {
            using var client = new UdpClient();
            await client.SendAsync(query, _upstream, ct);
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(3));
            var resp = await client.ReceiveAsync(timeoutCts.Token);
            return resp.Buffer;
        }
        catch
        {
            return null;
        }
    }

    private static string? ParseQName(byte[] dns)
    {
        if (dns.Length < 13) return null;
        int idx = 12;
        var labels = new List<string>();
        while (idx < dns.Length)
        {
            int len = dns[idx++];
            if (len == 0) break;
            if ((len & 0xC0) != 0 || idx + len > dns.Length) return null;
            labels.Add(Encoding.UTF8.GetString(dns, idx, len));
            idx += len;
        }
        return labels.Count == 0 ? null : string.Join('.', labels).ToLowerInvariant();
    }

    private static byte[] BuildZeroSinkholeResponse(byte[] req)
    {
        // Minimal A-record 0.0.0.0 sinkhole response copying question section
        int qEnd = 12;
        while (qEnd < req.Length && req[qEnd] != 0)
        {
            qEnd += req[qEnd] + 1;
        }
        qEnd = Math.Min(req.Length, qEnd + 5);

        using var ms = new MemoryStream();
        ms.WriteByte(req[0]);
        ms.WriteByte(req[1]);
        ms.WriteByte((byte)(0x81 | (req[2] & 0x01)));
        ms.WriteByte(0x80);
        ms.WriteByte(0); ms.WriteByte(1); // QDCOUNT
        ms.WriteByte(0); ms.WriteByte(1); // ANCOUNT
        ms.WriteByte(0); ms.WriteByte(0);
        ms.WriteByte(0); ms.WriteByte(0);
        ms.Write(req, 12, qEnd - 12);

        ms.WriteByte(0xC0); ms.WriteByte(0x0C);
        ms.WriteByte(0); ms.WriteByte(1); // A
        ms.WriteByte(0); ms.WriteByte(1); // IN
        ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(30); // TTL 30s
        ms.WriteByte(0); ms.WriteByte(4);
        ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(0);
        return ms.ToArray();
    }
}
