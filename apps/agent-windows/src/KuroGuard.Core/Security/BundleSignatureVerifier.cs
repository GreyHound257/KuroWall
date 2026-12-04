using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using KuroGuard.Core.Models;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace KuroGuard.Core.Security;

public static class BundleSignatureVerifier
{
    public static string CanonicalPayload(SignedPolicyBundle bundle)
    {
        using var stream = new MemoryStream();
        using var writer = new Utf8JsonWriter(stream, new JsonWriterOptions
        {
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
            Indented = false,
        });

        writer.WriteStartObject();
        writer.WriteNumber("bundleVersion", bundle.BundleVersion);
        writer.WriteString("deviceId", bundle.DeviceId);
        if (bundle.MemberId is null)
            writer.WriteNull("memberId");
        else
            writer.WriteString("memberId", bundle.MemberId);
        writer.WriteString("groupId", bundle.GroupId);
        writer.WriteString("activeMode", bundle.ActiveMode);
        writer.WriteBoolean("superdevHardLocked", bundle.SuperdevHardLocked);
        writer.WriteBoolean("zeroTrustAllowlistOnly", bundle.ZeroTrustAllowlistOnly);
        writer.WriteBoolean("lockdownActive", bundle.LockdownActive);

        WriteSortedArray(writer, "blockedAppIds", bundle.BlockedAppIds);
        WriteSortedArray(writer, "allowedAppIds", bundle.AllowedAppIds);
        WriteSortedArray(writer, "blockedDomains", bundle.BlockedDomains);
        WriteSortedArray(writer, "allowedDomains", bundle.AllowedDomains);

        writer.WriteStartObject("cnameOverrides");
        foreach (var kv in bundle.CnameOverrides.OrderBy(k => k.Key, StringComparer.Ordinal))
            writer.WriteString(kv.Key, kv.Value);
        writer.WriteEndObject();

        writer.WriteStartObject("dailyQuotaMinutesByTarget");
        foreach (var kv in bundle.DailyQuotaMinutesByTarget.OrderBy(k => k.Key, StringComparer.Ordinal))
            writer.WriteNumber(kv.Key, kv.Value);
        writer.WriteEndObject();

        writer.WriteStartObject("quotaUsedMinutesByTarget");
        foreach (var kv in bundle.QuotaUsedMinutesByTarget.OrderBy(k => k.Key, StringComparer.Ordinal))
            writer.WriteNumber(kv.Key, kv.Value);
        writer.WriteEndObject();

        writer.WriteString("issuedAtIso", bundle.IssuedAtIso);
        writer.WriteString("expiresAtIso", bundle.ExpiresAtIso);
        writer.WriteEndObject();
        writer.Flush();

        return Encoding.UTF8.GetString(stream.ToArray());
    }

    public static bool Verify(SignedPolicyBundle bundle, string publicKeyPem)
    {
        if (string.IsNullOrWhiteSpace(bundle.Signature) || string.IsNullOrWhiteSpace(publicKeyPem))
            return false;

        try
        {
            var pemBody = publicKeyPem
                .Replace("-----BEGIN PUBLIC KEY-----", string.Empty, StringComparison.Ordinal)
                .Replace("-----END PUBLIC KEY-----", string.Empty, StringComparison.Ordinal)
                .Replace("\r", string.Empty, StringComparison.Ordinal)
                .Replace("\n", string.Empty, StringComparison.Ordinal)
                .Trim();

            var spkiDer = Convert.FromBase64String(pemBody);
            var pubParam = (Ed25519PublicKeyParameters)PublicKeyFactory.CreateKey(spkiDer);

            var sigBytes = Base64UrlDecode(bundle.Signature);
            var payloadBytes = Encoding.UTF8.GetBytes(CanonicalPayload(bundle));

            var verifier = new Ed25519Signer();
            verifier.Init(false, pubParam);
            verifier.BlockUpdate(payloadBytes, 0, payloadBytes.Length);
            return verifier.VerifySignature(sigBytes);
        }
        catch
        {
            return false;
        }
    }

    private static void WriteSortedArray(Utf8JsonWriter writer, string propName, IEnumerable<string> items)
    {
        writer.WriteStartArray(propName);
        foreach (var item in items.OrderBy(x => x, StringComparer.Ordinal))
            writer.WriteStringValue(item);
        writer.WriteEndArray();
    }

    private static byte[] Base64UrlDecode(string input)
    {
        var padded = input.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2: padded += "=="; break;
            case 3: padded += "="; break;
        }
        return Convert.FromBase64String(padded);
    }
}
