using System.Text.Json;
using KuroGuard.Core.Models;
using KuroGuard.Core.Security;

namespace KuroGuard.Core.Policy;

public sealed class KuroGuardConfigState
{
    public string ServerUrl { get; set; } = "http://localhost:4000";
    public string? DeviceId { get; set; }
    public string? DeviceToken { get; set; }
    public string? OfflineSecretHex { get; set; }
    public string? SigningPublicKeyPem { get; set; }
    public long OfflineUnlockUntilMs { get; set; }
}

public sealed class PolicyCacheStore
{
    private readonly string _baseDir;
    private readonly string _configPath;
    private readonly string _bundlePath;

    public PolicyCacheStore(string? baseDir = null)
    {
        _baseDir = baseDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "KuroWall",
            "KuroGuard");
        Directory.CreateDirectory(_baseDir);
        _configPath = Path.Combine(_baseDir, "config.json");
        _bundlePath = Path.Combine(_baseDir, "policy.bundle.json");
    }

    public KuroGuardConfigState LoadConfig()
    {
        if (!File.Exists(_configPath)) return new KuroGuardConfigState();
        try
        {
            return JsonSerializer.Deserialize<KuroGuardConfigState>(File.ReadAllText(_configPath))
                ?? new KuroGuardConfigState();
        }
        catch
        {
            return new KuroGuardConfigState();
        }
    }

    public void SaveConfig(KuroGuardConfigState cfg)
    {
        File.WriteAllText(_configPath, JsonSerializer.Serialize(cfg, new JsonSerializerOptions { WriteIndented = true }));
    }

    public bool SaveVerifiedBundle(string rawJson, string publicKeyPem)
    {
        var parsed = JsonSerializer.Deserialize<SignedPolicyBundle>(rawJson);
        if (parsed is null || !BundleSignatureVerifier.Verify(parsed, publicKeyPem))
            return false;

        File.WriteAllText(_bundlePath, rawJson);
        return true;
    }

    public SignedPolicyBundle? LoadCachedBundle(string publicKeyPem)
    {
        if (!File.Exists(_bundlePath)) return null;
        try
        {
            var parsed = JsonSerializer.Deserialize<SignedPolicyBundle>(File.ReadAllText(_bundlePath));
            if (parsed is null) return null;
            return BundleSignatureVerifier.Verify(parsed, publicKeyPem) ? parsed : null;
        }
        catch
        {
            return null;
        }
    }
}
