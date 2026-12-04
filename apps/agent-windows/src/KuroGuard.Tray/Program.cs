using KuroGuard.Core.Models;
using KuroGuard.Core.Net;
using KuroGuard.Core.Policy;
using KuroGuard.Core.Security;

namespace KuroGuard.Tray;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        ApplicationConfiguration.Initialize();
        Application.Run(new TrayAppContext());
    }
}

internal sealed class TrayAppContext : ApplicationContext
{
    private readonly NotifyIcon _trayIcon;
    private readonly PolicyCacheStore _cacheStore = new();
    private readonly CoreApiClient _api = new();

    public TrayAppContext()
    {
        var menu = new ContextMenuStrip();
        menu.Items.Add("KuroGuard Status", null, (_, _) => ShowStatusWindow());
        menu.Items.Add("Join Family (Invite Token)...", null, (_, _) => ShowEnrollDialog());
        menu.Items.Add("Ask Admin to Unlock...", null, (_, _) => ShowAskDialog());
        menu.Items.Add("Enter 8-Digit Offline Unlock Code...", null, (_, _) => ShowOfflineUnlockDialog());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit Tray UI", null, (_, _) =>
        {
            _trayIcon!.Visible = false;
            Application.Exit();
        });

        _trayIcon = new NotifyIcon
        {
            Icon = LoadTrayIcon(),
            Text = "KuroGuard — Protected",
            ContextMenuStrip = menu,
            Visible = true,
        };
        _trayIcon.DoubleClick += (_, _) => ShowStatusWindow();
    }

    private static Icon LoadTrayIcon()
    {
        var pngPath = Path.Combine(AppContext.BaseDirectory, "kuroguard-tray-32.png");
        if (File.Exists(pngPath))
        {
            using var bmp = new Bitmap(pngPath);
            return Icon.FromHandle(bmp.GetHicon());
        }
        return SystemIcons.Shield;
    }

    private void ShowStatusWindow()
    {
        var cfg = _cacheStore.LoadConfig();
        var bundle = cfg.SigningPublicKeyPem is not null
            ? _cacheStore.LoadCachedBundle(cfg.SigningPublicKeyPem)
            : null;

        var text = cfg.DeviceId is null
            ? "Not enrolled yet.\nUse 'Join Family (Invite Token)...' from the tray menu."
            : $"Device ID: {cfg.DeviceId}\nActive Mode: {bundle?.ActiveMode ?? "offline/cached"}\n" +
              $"Blocked Apps: {bundle?.BlockedAppIds.Count ?? 0} | Blocked Domains: {bundle?.BlockedDomains.Count ?? 0}";
        MessageBox.Show(text, "KuroGuard Status", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private async void ShowEnrollDialog()
    {
        var cfg = _cacheStore.LoadConfig();
        var server = PromptInput("Enroll Device", "KuroWall Core URL:", cfg.ServerUrl);
        if (string.IsNullOrWhiteSpace(server)) return;
        var token = PromptInput("Enroll Device", "Add-to-Family Invite Token:");
        if (string.IsNullOrWhiteSpace(token)) return;

        try
        {
            var res = await _api.EnrollAsync(server.Trim(), token.Trim(), Environment.MachineName);
            cfg.ServerUrl = server.Trim();
            cfg.DeviceId = res.DeviceId;
            cfg.DeviceToken = res.DeviceToken;
            cfg.OfflineSecretHex = res.OfflineUnlockSecretHex;
            cfg.SigningPublicKeyPem = res.BundleSigningPublicKeyPem;
            _cacheStore.SaveConfig(cfg);
            _cacheStore.SaveVerifiedBundle(res.InitialPolicyBundle.GetRawText(), res.BundleSigningPublicKeyPem);

            await _api.UploadTelemetryAsync(cfg.ServerUrl, res.DeviceId, res.DeviceToken, new DeviceTelemetryPayload
            {
                DeviceId = res.DeviceId,
                AutomaticTimeLocked = true,
                TamperStatus = "healthy",
            });
            MessageBox.Show("Enrolled into Family!", "KuroGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Enrollment failed: {ex.Message}", "KuroGuard", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private async void ShowAskDialog()
    {
        var cfg = _cacheStore.LoadConfig();
        if (cfg.DeviceId is null || cfg.DeviceToken is null)
        {
            MessageBox.Show("Enroll device first.", "KuroGuard", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        var target = PromptInput("Ask Admin to Unlock", "App or domain (e.g. roblox-embedded):");
        if (string.IsNullOrWhiteSpace(target)) return;

        try
        {
            await _api.RequestUnlockAsync(cfg.ServerUrl, cfg.DeviceId, cfg.DeviceToken, target.Trim(), "Requested from Windows Tray");
            MessageBox.Show("Request sent to your Admin!", "KuroGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Failed: {ex.Message}", "KuroGuard", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void ShowOfflineUnlockDialog()
    {
        var cfg = _cacheStore.LoadConfig();
        if (cfg.DeviceId is null || cfg.OfflineSecretHex is null)
        {
            MessageBox.Show("Device not enrolled.", "KuroGuard", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        var code = PromptInput("Offline Unlock", "Enter 8-Digit Offline Unlock Code:");
        if (string.IsNullOrWhiteSpace(code)) return;

        if (OfflineUnlockVerifier.VerifyCode(cfg.OfflineSecretHex, cfg.DeviceId, code))
        {
            cfg.OfflineUnlockUntilMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + 30 * 60 * 1000L;
            _cacheStore.SaveConfig(cfg);
            MessageBox.Show("Unlocked for 30 minutes (unless Hard-Locked).", "KuroGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        else
        {
            MessageBox.Show("Invalid 8-Digit Offline Unlock Code.", "KuroGuard", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private static string? PromptInput(string title, string label, string defaultVal = "")
    {
        using var form = new Form { Width = 420, Height = 160, Text = title, StartPosition = FormStartPosition.CenterScreen };
        var lbl = new Label { Left = 14, Top = 12, Width = 370, Text = label };
        var box = new TextBox { Left = 14, Top = 38, Width = 370, Text = defaultVal };
        var ok = new Button { Text = "OK", Left = 225, Top = 76, Width = 75, DialogResult = DialogResult.OK };
        var cancel = new Button { Text = "Cancel", Left = 309, Top = 76, Width = 75, DialogResult = DialogResult.Cancel };
        form.Controls.AddRange([lbl, box, ok, cancel]);
        form.AcceptButton = ok;
        return form.ShowDialog() == DialogResult.OK ? box.Text : null;
    }
}
