using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace DuckGuard.Core.Monitoring;

/// <summary>
/// Resolves physical topology for a USB device (ContainerId, LocationInfo, LocationPaths).
/// Used for reliable grouping of composite devices, even when VID/PID is randomized.
/// Strategy:
/// 1) Registry (HKLM\SYSTEM\CurrentControlSet\Enum\&lt;DeviceId&gt;) for ContainerId / LocationInformation / Address (no admin required for main key)
/// 2) cfgmgr32 CM_Get_DevNode_Property for LocationPaths / ContainerId fallback (works without admin for present devices)
/// </summary>
internal static class UsbTopologyResolver
{
    // Registry-based quick path
    public static TopologyInfo? TryResolveFromRegistry(string deviceId)
    {
        try
        {
            // DeviceId is like "USB\VID_1038&PID_1622\5&16A88BD2&0&5"
            // Registry path: SYSTEM\CurrentControlSet\Enum\USB\VID_1038&PID_1622\5&16A88BD2&0&5
            var regPath = $@"SYSTEM\CurrentControlSet\Enum\{deviceId}";
            using var key = Registry.LocalMachine.OpenSubKey(regPath, writable: false);
            if (key == null) return null;

            var locationInfo = key.GetValue("LocationInformation") as string;
            var containerIdStr = key.GetValue("ContainerID") as string;
            var parentPrefix = key.GetValue("ParentIdPrefix") as string;
            var addressObj = key.GetValue("Address");
            var busNumberObj = key.GetValue("BusNumber"); // rarely in Enum main key

            Guid? containerId = null;
            if (!string.IsNullOrWhiteSpace(containerIdStr) && Guid.TryParse(containerIdStr, out var g))
                containerId = g;

            int? address = null;
            if (addressObj is int ai) address = ai;
            else if (addressObj is byte[] ab && ab.Length >= 4) address = BitConverter.ToInt32(ab, 0);
            else if (addressObj != null && int.TryParse(addressObj.ToString(), out var av)) address = av;

            int? busNumber = null;
            if (busNumberObj is int bi) busNumber = bi;
            else if (busNumberObj != null && int.TryParse(busNumberObj.ToString(), out var bv)) busNumber = bv;

            // LocationPaths requires SetupAPI (stored under Properties subkey which needs admin)
            // Try via cfgmgr32 if not found in registry
            var locationPaths = TryGetLocationPathsViaCfgMgr(deviceId);

            return new TopologyInfo(
                LocationInfo: locationInfo,
                LocationPaths: locationPaths ?? Array.Empty<string>(),
                ContainerId: containerId,
                BaseContainerId: null, // could be fetched via cfgmgr32 if needed
                BusNumber: busNumber,
                Address: address,
                ParentIdPrefix: parentPrefix
            );
        }
        catch
        {
            return null;
        }
    }

    public static TopologyInfo? TryResolve(string deviceId)
    {
        // Prefer registry + cfgmgr combined
        var reg = TryResolveFromRegistry(deviceId);
        if (reg != null) return reg;

        // Fallback: pure cfgmgr (e.g., for HID\... devices not in USB\ Enum path)
        try
        {
            var locPaths = TryGetLocationPathsViaCfgMgr(deviceId);
            var locInfo = TryGetStringPropertyViaCfgMgr(deviceId, DevPropKeys.LocationInfo);
            var container = TryGetGuidPropertyViaCfgMgr(deviceId, DevPropKeys.ContainerId);

            if (locInfo == null && locPaths == null && container == null) return null;

            return new TopologyInfo(
                LocationInfo: locInfo,
                LocationPaths: locPaths ?? Array.Empty<string>(),
                ContainerId: container,
                BaseContainerId: null,
                BusNumber: null,
                Address: null,
                ParentIdPrefix: null
            );
        }
        catch
        {
            return null;
        }
    }

    // --- cfgmgr32 helpers for LocationPaths / string / guid ---

    private static IReadOnlyList<string>? TryGetLocationPathsViaCfgMgr(string deviceId)
    {
        var raw = TryGetStringListPropertyViaCfgMgr(deviceId, DevPropKeys.LocationPaths);
        return raw;
    }

    private static string? TryGetStringPropertyViaCfgMgr(string deviceId, DevPropKey key)
    {
        if (NativeMethods.CM_Locate_DevNode(out var devInst, deviceId, 0) != 0) return null;

        uint size = 0;
        uint type = 0;
        var cr = NativeMethods.CM_Get_DevNode_Property(devInst, ref key, ref type, IntPtr.Zero, ref size, 0);
        if (cr != 0 && cr != 0x1A /* CR_BUFFER_SMALL */) return null;
        if (size == 0) return null;

        var buffer = Marshal.AllocHGlobal((int)size);
        try
        {
            cr = NativeMethods.CM_Get_DevNode_Property(devInst, ref key, ref type, buffer, ref size, 0);
            if (cr != 0) return null;
            // DEVPROP_TYPE_STRING = 0x00000002
            return Marshal.PtrToStringUni(buffer);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static Guid? TryGetGuidPropertyViaCfgMgr(string deviceId, DevPropKey key)
    {
        if (NativeMethods.CM_Locate_DevNode(out var devInst, deviceId, 0) != 0) return null;
        uint size = 0;
        uint type = 0;
        var cr = NativeMethods.CM_Get_DevNode_Property(devInst, ref key, ref type, IntPtr.Zero, ref size, 0);
        if (cr != 0 && cr != 0x1A) return null;
        if (size < 16) return null;
        var buffer = Marshal.AllocHGlobal((int)size);
        try
        {
            cr = NativeMethods.CM_Get_DevNode_Property(devInst, ref key, ref type, buffer, ref size, 0);
            if (cr != 0) return null;
            return Marshal.PtrToStructure<Guid>(buffer);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static IReadOnlyList<string>? TryGetStringListPropertyViaCfgMgr(string deviceId, DevPropKey key)
    {
        if (NativeMethods.CM_Locate_DevNode(out var devInst, deviceId, 0) != 0) return null;
        uint size = 0;
        uint type = 0;
        var cr = NativeMethods.CM_Get_DevNode_Property(devInst, ref key, ref type, IntPtr.Zero, ref size, 0);
        if (cr != 0 && cr != 0x1A) return null;
        if (size == 0) return null;

        var buffer = Marshal.AllocHGlobal((int)size);
        try
        {
            cr = NativeMethods.CM_Get_DevNode_Property(devInst, ref key, ref type, buffer, ref size, 0);
            if (cr != 0) return null;

            // STRING_LIST is double-null-terminated list of null-terminated strings
            var list = new List<string>();
            var ptr = buffer;
            var remaining = (int)size;
            while (remaining > 2)
            {
                var s = Marshal.PtrToStringUni(ptr);
                if (string.IsNullOrEmpty(s)) break;
                list.Add(s);
                var len = (s.Length + 1) * 2;
                ptr += len;
                remaining -= len;
            }
            return list.Count > 0 ? list : null;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    internal record TopologyInfo(
        string? LocationInfo,
        IReadOnlyList<string> LocationPaths,
        Guid? ContainerId,
        Guid? BaseContainerId,
        int? BusNumber,
        int? Address,
        string? ParentIdPrefix
    );

    // DEVPROPKEY definitions (from devpkey.h)
    private static class DevPropKeys
    {
        // DEVPKEY_Device_LocationInfo {A45C254E-DF1C-4EFD-8020-67D146A850E0} 15
        public static readonly DevPropKey LocationInfo = new(
            new Guid(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0), 15);

        // DEVPKEY_Device_LocationPaths {A45C254E-DF1C-4EFD-8020-67D146A850E0} 37
        public static readonly DevPropKey LocationPaths = new(
            new Guid(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0), 37);

        // DEVPKEY_Device_ContainerId {8C7ED206-3F8A-4827-B3AB-AE9E1FAEF602} 2
        public static readonly DevPropKey ContainerId = new(
            new Guid(0x8C7ED206, 0x3F8A, 0x4827, 0xB3, 0xAB, 0xAE, 0x9E, 0x1F, 0xAE, 0xF6, 0x02), 2);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DevPropKey
    {
        public Guid fmtid;
        public uint pid;
        public DevPropKey(Guid fmtid, uint pid) { this.fmtid = fmtid; this.pid = pid; }
    }

    private static class NativeMethods
    {
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, SetLastError = false)]
        public static extern int CM_Locate_DevNode(out uint pdnDevInst, string pDeviceID, uint ulFlags);

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, SetLastError = false)]
        public static extern int CM_Get_DevNode_Property(
            uint dnDevInst,
            ref DevPropKey PropertyKey,
            ref uint PropertyType,
            IntPtr PropertyBuffer,
            ref uint PropertyBufferSize,
            uint ulFlags);
    }
}
