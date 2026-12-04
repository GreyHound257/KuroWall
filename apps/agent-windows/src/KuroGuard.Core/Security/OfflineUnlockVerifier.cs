using System.Security.Cryptography;
using System.Text;

namespace KuroGuard.Core.Security;

/// <summary>
/// Verifies 8-digit rotating Offline Unlock Codes matching KuroWall Core (apps/api)
/// and KuroWall Admin (apps/admin-mobile).
/// </summary>
public static class OfflineUnlockVerifier
{
    public static string GenerateCode(
        string deviceOfflineSecretHex,
        string deviceId,
        long? timestampMs = null,
        long periodSec = 300)
    {
        var nowMs = timestampMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var step = (nowMs / 1000L) / periodSec;
        var key = Convert.FromHexString(deviceOfflineSecretHex.Trim());
        var msg = Encoding.UTF8.GetBytes($"{deviceId}:{step}");

        using var hmac = new HMACSHA256(key);
        var digest = hmac.ComputeHash(msg);

        uint unsigned = ((uint)digest[0] << 24)
                      | ((uint)digest[1] << 16)
                      | ((uint)digest[2] << 8)
                      | digest[3];
        var numeric = unsigned % 100_000_000U;
        return numeric.ToString().PadLeft(8, '0');
    }

    public static bool VerifyCode(
        string deviceOfflineSecretHex,
        string deviceId,
        string code,
        long? timestampMs = null,
        int windowSteps = 1,
        long periodSec = 300)
    {
        var normalized = code.Trim();
        if (normalized.Length != 8 || !normalized.All(char.IsAsciiDigit))
            return false;

        var nowMs = timestampMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var normBytes = Encoding.UTF8.GetBytes(normalized);

        for (int delta = -windowSteps; delta <= windowSteps; delta++)
        {
            var candidate = GenerateCode(
                deviceOfflineSecretHex,
                deviceId,
                nowMs + delta * periodSec * 1000L,
                periodSec);
            if (CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(candidate),
                normBytes))
            {
                return true;
            }
        }
        return false;
    }
}
