using System.Diagnostics;
using KuroGuard.Core.Models;
using KuroGuard.Core.Policy;

namespace KuroGuard.Service.Monitor;

public sealed class ProcessQuotaMonitor
{
    private readonly Dictionary<string, int> _localMinutesToday = new(StringComparer.OrdinalIgnoreCase);
    private DateOnly _currentDay = DateOnly.FromDateTime(DateTime.UtcNow);

    public IReadOnlyList<string> EnforceRunningProcesses(
        SignedPolicyBundle? bundle,
        long offlineUnlockUntilMs,
        ILogger logger)
    {
        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        if (today != _currentDay)
        {
            _localMinutesToday.Clear();
            _currentDay = today;
        }

        var blockedPaths = new List<string>();
        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                var exeName = $"{proc.ProcessName}.exe";
                if (PolicyEvaluator.ShouldBlockExecutable(exeName, bundle, _localMinutesToday, offlineUnlockUntilMs))
                {
                    try
                    {
                        var fullPath = proc.MainModule?.FileName;
                        if (!string.IsNullOrEmpty(fullPath)) blockedPaths.Add(fullPath);
                    }
                    catch { /* Access denied on protected system process */ }

                    proc.Kill(entireProcessTree: true);
                    logger.LogInformation("Terminated blocked process {Exe}", exeName);
                }
            }
            catch
            {
                // Ignore processes that exited concurrently
            }
            finally
            {
                proc.Dispose();
            }
        }
        return blockedPaths;
    }
}
