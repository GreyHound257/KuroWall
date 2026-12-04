using System.Runtime.InteropServices;

namespace KuroGuard.Service.Wfp;

/// <summary>
/// Manages Windows Filtering Platform (WFP) outbound block filters for blocked executables.
/// </summary>
public sealed class WfpFirewallManager : IDisposable
{
    private static readonly Guid SubLayerKey = new("9d4e7f12-3b18-4b7f-a0e1-112233445599");
    private readonly List<Guid> _activeFilterKeys = [];
    private IntPtr _engineHandle;

    public bool TryInitialize(ILogger logger)
    {
        if (_engineHandle != IntPtr.Zero) return true;

        var session = new WfpNative.FWPM_SESSION0
        {
            displayData = new WfpNative.FWPM_DISPLAY_DATA0
            {
                name = "KuroGuard WFP Session",
                description = "Dynamic KuroWall application and network filtering",
            },
            flags = 1, // FWPM_SESSION_FLAG_DYNAMIC (auto-cleans if service stops)
        };

        var rc = WfpNative.FwpmEngineOpen0(null, WfpNative.RPC_C_AUTHN_DEFAULT, IntPtr.Zero, ref session, out _engineHandle);
        if (rc != 0)
        {
            logger.LogWarning("WFP engine open returned 0x{Code:X8} (requires Administrator/LocalSystem).", rc);
            _engineHandle = IntPtr.Zero;
            return false;
        }

        var subLayer = new WfpNative.FWPM_SUBLAYER0
        {
            subLayerKey = SubLayerKey,
            displayData = new WfpNative.FWPM_DISPLAY_DATA0
            {
                name = "KuroGuard SubLayer",
                description = "Enforces KuroWall executable blocks",
            },
            weight = 0x7FFF,
        };
        _ = WfpNative.FwpmSubLayerAdd0(_engineHandle, ref subLayer, IntPtr.Zero);
        return true;
    }

    public void SyncBlockedExecutables(IEnumerable<string> executablePaths, ILogger logger)
    {
        if (_engineHandle == IntPtr.Zero && !TryInitialize(logger)) return;

        ClearActiveFilters();

        foreach (var path in executablePaths.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!File.Exists(path)) continue;
            var rcApp = WfpNative.FwpmGetAppIdFromFileName0(path, out var appIdPtr);
            if (rcApp != 0 || appIdPtr == IntPtr.Zero) continue;

            try
            {
                var filterKey = Guid.NewGuid();
                var cond = new WfpNative.FWPM_FILTER_CONDITION0
                {
                    fieldKey = WfpNative.FWPM_CONDITION_ALE_APP_ID,
                    matchType = WfpNative.FWP_MATCH_EQUAL,
                    conditionValue = new WfpNative.FWP_CONDITION_VALUE0
                    {
                        type = WfpNative.FWP_BYTE_BLOB_TYPE,
                        valuePtr = appIdPtr,
                    },
                };

                var condPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WfpNative.FWPM_FILTER_CONDITION0>());
                try
                {
                    Marshal.StructureToPtr(cond, condPtr, false);
                    var filter = new WfpNative.FWPM_FILTER0
                    {
                        filterKey = filterKey,
                        displayData = new WfpNative.FWPM_DISPLAY_DATA0
                        {
                            name = $"KuroGuard Block: {Path.GetFileName(path)}",
                            description = "Blocked by KuroWall policy",
                        },
                        layerKey = WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                        subLayerKey = SubLayerKey,
                        weight = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, valuePtr = new IntPtr(10) },
                        numFilterConditions = 1,
                        filterCondition = condPtr,
                        action = new WfpNative.FWPM_ACTION0 { type = WfpNative.FWP_ACTION_BLOCK },
                    };

                    var rcAdd = WfpNative.FwpmFilterAdd0(_engineHandle, ref filter, IntPtr.Zero, out _);
                    if (rcAdd == 0)
                    {
                        _activeFilterKeys.Add(filterKey);
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(condPtr);
                }
            }
            finally
            {
                WfpNative.FwpmFreeMemory0(ref appIdPtr);
            }
        }
    }

    private void ClearActiveFilters()
    {
        if (_engineHandle == IntPtr.Zero) return;
        foreach (var key in _activeFilterKeys)
        {
            var k = key;
            _ = WfpNative.FwpmFilterDeleteByKey0(_engineHandle, ref k);
        }
        _activeFilterKeys.Clear();
    }

    public void Dispose()
    {
        ClearActiveFilters();
        if (_engineHandle != IntPtr.Zero)
        {
            _ = WfpNative.FwpmEngineClose0(_engineHandle);
            _engineHandle = IntPtr.Zero;
        }
    }
}
