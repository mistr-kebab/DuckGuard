using System.Runtime.InteropServices;
using DuckGuard.Core.Logging;
using DuckGuard.Core.Models;

namespace DuckGuard.Core.Blocking;

/// <summary>
/// Disables/enables USB devices via cfgmgr32 CM_Disable_DevNode / CM_Enable_DevNode.
/// Operates on all sibling devices of a group (composite devices share interfaces across MI_xx children).
/// </summary>
public sealed class DeviceBlocker
{
    private readonly FileLogger? _logger;
    private readonly TimeSpan _retryDelay = TimeSpan.FromMilliseconds(150);
    private const int MaxRetries = 2;

    public DeviceBlocker(FileLogger? logger = null)
    {
        _logger = logger;
    }

    public BlockResult DisableDevice(string deviceId)
    {
        return ExecuteWithRetry(deviceId, (devInst) => Native.CM_Disable_DevNode(devInst, 0), "disable");
    }

    public BlockResult EnableDevice(string deviceId)
    {
        return ExecuteWithRetry(deviceId, (devInst) => Native.CM_Enable_DevNode(devInst, 0), "enable");
    }

    public IReadOnlyList<BlockResult> DisableGroup(UsbDeviceGroup group)
    {
        var results = new List<BlockResult>();
        foreach (var dev in group.Devices)
        {
            var r = DisableDevice(dev.DeviceId);
            results.Add(r);
            if (!r.Success)
                _logger?.Warn($"Failed to disable sibling {dev.DeviceId} in group {group.GroupId[..8]}: {r.ErrorMessage} (0x{r.ErrorCode:X})");
            else
                _logger?.Info($"Disabled {dev.DeviceId} (group {group.GroupId[..8]})");
        }
        return results;
    }

    public IReadOnlyList<BlockResult> EnableGroup(UsbDeviceGroup group)
    {
        var results = new List<BlockResult>();
        foreach (var dev in group.Devices)
        {
            var r = EnableDevice(dev.DeviceId);
            results.Add(r);
        }
        return results;
    }

    public bool IsSafeToBlock(UsbDeviceGroup group)
    {
        if (!group.HasHidKeyboard && !group.HasHid) return true;

        try
        {
            var current = Monitoring.UsbDeviceEnumerator.EnumerateCurrentDevices();
            var keyboardDevices = current.Count(d => d.HasHidKeyboardInterface);
            var keyboardGroups = current.Count(d => d.HasHidInterface);

            // If the group to block is the only keyboard in the system, don't auto-block
            if (keyboardDevices <= 1 && group.HasHidKeyboard)
            {
                _logger?.Warn($"Failsafe: refusing to auto-block group {group.GroupId[..8]} — it appears to be the only keyboard device in the system ({keyboardDevices} HID keyboard present). Only warning.");
                return false;
            }

            // Also check groups
            var grouper = new Detection.UsbDeviceGrouper(TimeSpan.FromMilliseconds(500), null, _logger);
            var groups = grouper.BuildGroupsFromSnapshot(current);
            var kbGroups = groups.Count(g => g.HasHidKeyboard);
            if (kbGroups <= 1 && group.HasHidKeyboard)
            {
                _logger?.Warn($"Failsafe: only one HID keyboard group in system, refusing auto-block for {group.GroupId[..8]}.");
                return false;
            }
        }
        catch (Exception ex)
        {
            _logger?.Warn($"Failsafe check failed, assuming safe to block (conservative): {ex.Message}");
        }

        return true;
    }

    private BlockResult ExecuteWithRetry(string deviceId, Func<uint, int> action, string op)
    {
        int lastCode = -1;
        for (int attempt = 0; attempt <= MaxRetries; attempt++)
        {
            int cr = Native.CM_Locate_DevNode(out var devInst, deviceId, 0);
            if (cr != Native.CR_SUCCESS)
            {
                lastCode = cr;
                var msg = $"Locate failed for {deviceId}: {ErrorText(cr)}";
                if (attempt < MaxRetries)
                {
                    _logger?.Warn($"{msg} — retry {attempt + 1}/{MaxRetries}");
                    Thread.Sleep(_retryDelay);
                    continue;
                }
                _logger?.Error($"{op} failed: {msg}");
                return new BlockResult(deviceId, false, cr, msg);
            }

            cr = action(devInst);
            if (cr == Native.CR_SUCCESS)
            {
                return new BlockResult(deviceId, true, cr, $"{op} succeeded");
            }

            lastCode = cr;
            var err = $"{op} failed for {deviceId}: {ErrorText(cr)}";
            if (attempt < MaxRetries)
            {
                _logger?.Warn($"{err} — retry {attempt + 1}/{MaxRetries}");
                Thread.Sleep(_retryDelay);
                continue;
            }

            _logger?.Error(err);
            return new BlockResult(deviceId, false, cr, err);
        }

        return new BlockResult(deviceId, false, lastCode, $"{op} failed after retries");
    }

    private static string ErrorText(int code) => code switch
    {
        0x00 => "CR_SUCCESS",
        0x01 => "CR_DEFAULT",
        0x02 => "CR_OUT_OF_MEMORY",
        0x03 => "CR_INVALID_POINTER",
        0x04 => "CR_INVALID_FLAG",
        0x05 => "CR_INVALID_DEVNODE",
        0x06 => "CR_INVALID_DEVINST (device not present or already removed)",
        0x08 => "CR_INVALID_RESOURCEID",
        0x09 => "CR_DLVXD_NOT_FOUND",
        0x0A => "CR_NO_SUCH_DEVNODE",
        0x0B => "CR_NO_SUCH_VALUE",
        0x0C => "CR_WRONG_TYPE",
        0x0D => "CR_INVALID_PRIORITY",
        0x0E => "CR_NOT_DISABLEABLE (device cannot be disabled)",
        0x0F => "CR_FREE_RESOURCES",
        0x10 => "CR_QUERY_VETOED",
        0x11 => "CR_CANT_SHARE_IRQ",
        0x12 => "CR_NO_DEPENDENT",
        0x13 => "CR_SAME_RESOURCES",
        0x14 => "CR_NO_SUCH_REGISTRY_KEY",
        0x15 => "CR_INVALID_MACHINENAME",
        0x16 => "CR_REMOTE_COMM_FAILURE",
        0x17 => "CR_MACHINE_UNAVAILABLE",
        0x18 => "CR_NO_CM_SERVICES",
        0x19 => "CR_ACCESS_DENIED (run as administrator)",
        0x1A => "CR_CALL_NOT_IMPLEMENTED",
        0x1B => "CR_INVALID_PROPERTY",
        0x1C => "CR_DEVICE_INTERFACE_ACTIVE",
        0x1D => "CR_NO_SUCH_DEVICE_INTERFACE",
        0x1E => "CR_INVALID_REFERENCE_STRING",
        0x1F => "CR_INVALID_CONFLICT_LIST",
        0x20 => "CR_INVALID_INDEX",
        0x21 => "CR_INVALID_STRUCTURE_SIZE",
        _ => $"CR_UNKNOWN(0x{code:X})"
    };

    private static class Native
    {
        public const int CR_SUCCESS = 0x00;

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, SetLastError = false)]
        public static extern int CM_Locate_DevNode(out uint pdnDevInst, string pDeviceID, uint ulFlags);

        [DllImport("cfgmgr32.dll", SetLastError = false)]
        public static extern int CM_Disable_DevNode(uint dnDevInst, uint ulFlags);

        [DllImport("cfgmgr32.dll", SetLastError = false)]
        public static extern int CM_Enable_DevNode(uint dnDevInst, uint ulFlags);

        [DllImport("cfgmgr32.dll", SetLastError = false)]
        public static extern int CM_Reenumerate_DevNode(uint dnDevInst, uint ulFlags);
    }
}

public sealed record BlockResult(string DeviceId, bool Success, int ErrorCode, string ErrorMessage);
