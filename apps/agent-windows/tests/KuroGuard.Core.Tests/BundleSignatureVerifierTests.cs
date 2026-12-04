using System.Text;
using KuroGuard.Core.Models;
using KuroGuard.Core.Security;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;

namespace KuroGuard.Core.Tests;

public sealed class BundleSignatureVerifierTests
{
    [Fact]
    public void VerifiesValidEd25519Bundle_AndRejectsTampering()
    {
        var gen = new Ed25519KeyPairGenerator();
        gen.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        var kp = gen.GenerateKeyPair();
        var priv = (Ed25519PrivateKeyParameters)kp.Private;
        var pub = (Ed25519PublicKeyParameters)kp.Public;

        var spkiBytes = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(pub).GetDerEncoded();
        var pem = "-----BEGIN PUBLIC KEY-----\n" +
                  Convert.ToBase64String(spkiBytes) +
                  "\n-----END PUBLIC KEY-----";

        var bundle = new SignedPolicyBundle
        {
            BundleVersion = 1,
            DeviceId = "dev-win-1",
            MemberId = "mem-1",
            GroupId = "grp-1",
            ActiveMode = "normal",
            SuperdevHardLocked = false,
            ZeroTrustAllowlistOnly = false,
            LockdownActive = false,
            BlockedAppIds = ["RobloxPlayerBeta.exe"],
            AllowedAppIds = [],
            BlockedDomains = ["rbxcdn.com"],
            AllowedDomains = [],
            CnameOverrides = new Dictionary<string, string> { ["google.com"] = "forcesafesearch.google.com" },
            DailyQuotaMinutesByTarget = new Dictionary<string, int> { ["RobloxPlayerBeta.exe"] = 30 },
            QuotaUsedMinutesByTarget = new Dictionary<string, int> { ["RobloxPlayerBeta.exe"] = 15 },
            IssuedAtIso = "2026-12-04T09:00:00.000Z",
            ExpiresAtIso = "2026-12-11T09:00:00.000Z",
        };

        var payloadBytes = Encoding.UTF8.GetBytes(BundleSignatureVerifier.CanonicalPayload(bundle));
        var signer = new Ed25519Signer();
        signer.Init(true, priv);
        signer.BlockUpdate(payloadBytes, 0, payloadBytes.Length);
        var sig = signer.GenerateSignature();
        bundle.Signature = Convert.ToBase64String(sig).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        Assert.True(BundleSignatureVerifier.Verify(bundle, pem));

        bundle.BlockedAppIds = [];
        Assert.False(BundleSignatureVerifier.Verify(bundle, pem));
    }
}
