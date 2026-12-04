using KuroGuard.Core.Models;
using KuroGuard.Core.Net;
using KuroGuard.Core.Policy;
using KuroGuard.Service.Dns;
using KuroGuard.Service.Monitor;
using KuroGuard.Service.Wfp;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => { options.ServiceName = "KuroGuard.Service"; });
builder.Services.AddHostedService<KuroGuardWorker>();

var host = builder.Build();
await host.RunAsync();

public sealed class KuroGuardWorker : BackgroundService
{
    private readonly ILogger<KuroGuardWorker> _logger;
    private readonly PolicyCacheStore _cacheStore = new();
    private readonly CoreApiClient _api = new();
    private readonly WfpFirewallManager _wfp = new();
    private readonly ProcessQuotaMonitor _monitor = new();

    private SignedPolicyBundle? _currentBundle;
    private long _offlineUnlockUntilMs;

    public KuroGuardWorker(ILogger<KuroGuardWorker> logger)
    {
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("KuroGuard.Service starting...");
        _wfp.TryInitialize(_logger);

        var dnsServer = new LocalDnsFilterServer(() => (_currentBundle, _offlineUnlockUntilMs));
        _ = Task.Run(async () =>
        {
            try
            {
                await dnsServer.RunAsync(5353, stoppingToken);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Local DNS filter listener exited.");
            }
        }, stoppingToken);

        while (!stoppingToken.IsCancellationRequested)
        {
            var cfg = _cacheStore.LoadConfig();
            _offlineUnlockUntilMs = cfg.OfflineUnlockUntilMs;

            if (!string.IsNullOrEmpty(cfg.DeviceId) && !string.IsNullOrEmpty(cfg.DeviceToken) && !string.IsNullOrEmpty(cfg.SigningPublicKeyPem))
            {
                try
                {
                    var latestJson = await _api.FetchPolicyJsonAsync(cfg.ServerUrl, cfg.DeviceId, cfg.DeviceToken, stoppingToken);
                    _cacheStore.SaveVerifiedBundle(latestJson, cfg.SigningPublicKeyPem);
                }
                catch (Exception ex)
                {
                    _logger.LogDebug("Policy sync offline/failed: {Msg}", ex.Message);
                }

                _currentBundle = _cacheStore.LoadCachedBundle(cfg.SigningPublicKeyPem);
            }

            var blockedPaths = _monitor.EnforceRunningProcesses(_currentBundle, _offlineUnlockUntilMs, _logger);
            if (blockedPaths.Count > 0)
            {
                _wfp.SyncBlockedExecutables(blockedPaths, _logger);
            }

            await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
        }
    }

    public override void Dispose()
    {
        _wfp.Dispose();
        _api.Dispose();
        base.Dispose();
    }
}
