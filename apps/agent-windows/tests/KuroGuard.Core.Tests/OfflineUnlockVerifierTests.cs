using KuroGuard.Core.Security;
using Xunit;

namespace KuroGuard.Core.Tests;

public sealed class OfflineUnlockVerifierTests
{
    [Fact]
    public void VerifiesMatching8DigitCode_AndRejectsWrongDeviceOrCode()
    {
        const string secretHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        const string deviceId = "6b9f74e8-0f5a-4d3b-9c88-112233445566";
        const long nowMs = 1_760_000_123_000L;

        var code = OfflineUnlockVerifier.GenerateCode(secretHex, deviceId, nowMs);
        Assert.Equal(8, code.Length);
        Assert.True(OfflineUnlockVerifier.VerifyCode(secretHex, deviceId, code, nowMs));
        Assert.False(OfflineUnlockVerifier.VerifyCode(secretHex, "other-device", code, nowMs));
        Assert.False(OfflineUnlockVerifier.VerifyCode(secretHex, deviceId, "00000000", nowMs));
    }
}
