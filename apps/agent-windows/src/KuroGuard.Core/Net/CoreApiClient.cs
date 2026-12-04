using System.Net.Http.Json;
using System.Text.Json;
using KuroGuard.Core.Models;

namespace KuroGuard.Core.Net;

public sealed class EnrollResponse
{
    public string DeviceId { get; set; } = string.Empty;
    public string DeviceToken { get; set; } = string.Empty;
    public string OfflineUnlockSecretHex { get; set; } = string.Empty;
    public string BundleSigningPublicKeyPem { get; set; } = string.Empty;
    public JsonElement InitialPolicyBundle { get; set; }
}

public sealed class CoreApiClient : IDisposable
{
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(10) };

    public async Task<EnrollResponse> EnrollAsync(string serverUrl, string inviteToken, string deviceName, CancellationToken ct = default)
    {
        var res = await _http.PostAsJsonAsync(
            $"{serverUrl.TrimEnd('/')}/enroll",
            new { inviteToken, deviceName, platform = "windows" },
            ct);
        res.EnsureSuccessStatusCode();
        return (await res.Content.ReadFromJsonAsync<EnrollResponse>(cancellationToken: ct))!;
    }

    public async Task<string> FetchPolicyJsonAsync(string serverUrl, string deviceId, string deviceToken, CancellationToken ct = default)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, $"{serverUrl.TrimEnd('/')}/devices/{deviceId}/policy");
        req.Headers.Add("X-Device-Token", deviceToken);
        var res = await _http.SendAsync(req, ct);
        res.EnsureSuccessStatusCode();
        using var doc = await JsonDocument.ParseAsync(await res.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
        return doc.RootElement.GetProperty("policyBundle").GetRawText();
    }

    public async Task UploadTelemetryAsync(string serverUrl, string deviceId, string deviceToken, DeviceTelemetryPayload payload, CancellationToken ct = default)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, $"{serverUrl.TrimEnd('/')}/devices/{deviceId}/telemetry")
        {
            Content = JsonContent.Create(payload),
        };
        req.Headers.Add("X-Device-Token", deviceToken);
        var res = await _http.SendAsync(req, ct);
        res.EnsureSuccessStatusCode();
    }

    public async Task RequestUnlockAsync(string serverUrl, string deviceId, string deviceToken, string target, string reason, CancellationToken ct = default)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, $"{serverUrl.TrimEnd('/')}/devices/{deviceId}/unlock-requests")
        {
            Content = JsonContent.Create(new { target, reason }),
        };
        req.Headers.Add("X-Device-Token", deviceToken);
        var res = await _http.SendAsync(req, ct);
        res.EnsureSuccessStatusCode();
    }

    public void Dispose() => _http.Dispose();
}
