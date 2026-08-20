namespace DuckGuard.Core.Models;

/// <summary>
/// Represents a physical USB device that may consist of multiple PnP entities (siblings).
/// Composite BadUSB devices (e.g., Rubber Ducky) expose Mass Storage and HID Keyboard
/// as separate MI_xx child devices under the same VID/PID and ContainerId.
/// Grouping also handles randomized/cloned VID/PID via physical port correlation
/// (ContainerId, BaseLocationPath) within a short time window.
/// </summary>
public sealed class UsbDeviceGroup
{
    /// <summary>Unique group identifier (GUID)</summary>
    public string GroupId { get; } = Guid.NewGuid().ToString("N");

    /// <summary>All member devices belonging to this physical device</summary>
    public IReadOnlyList<UsbDeviceInfo> Devices => _devices.AsReadOnly();

    private readonly List<UsbDeviceInfo> _devices = new();

    /// <summary>Timestamp of first device arrival in this group</summary>
    public DateTime FirstSeen { get; private set; }

    /// <summary>Timestamp of last device arrival/update</summary>
    public DateTime LastSeen { get; private set; }

    /// <summary>Time spread between first and last member (0 for single-device groups)</summary>
    public TimeSpan Spread => LastSeen - FirstSeen;

    /// <summary>Common ContainerId if all members share it (strong physical identity)</summary>
    public Guid? ContainerId { get; private set; }

    /// <summary>Base location path (e.g., PCIROOT(0)#PCI(1400)#USBROOT(0)#USB(5)) without MI suffix</summary>
    public string? BaseLocationPath { get; private set; }

    /// <summary>Human-readable location info (e.g., Port_#0005.Hub_#0001)</summary>
    public string? LocationInfo { get; private set; }

    /// <summary>Primary VID if consistent across members, otherwise null (randomized case)</summary>
    public string? PrimaryVendorId { get; private set; }

    /// <summary>Primary PID if consistent, otherwise null</summary>
    public string? PrimaryProductId { get; private set; }

    /// <summary>Aggregated distinct interfaces across all members</summary>
    public IReadOnlyList<UsbInterfaceInfo> AggregatedInterfaces => _aggregatedInterfaces.AsReadOnly();

    private readonly List<UsbInterfaceInfo> _aggregatedInterfaces = new();

    /// <summary>Whether the group contains a Mass Storage interface (Class 0x08) on any member</summary>
    public bool HasMassStorage { get; private set; }

    /// <summary>Whether the group contains a HID Keyboard interface (Class 0x03/Sub 0x01/Prot 0x01) on any member</summary>
    public bool HasHidKeyboard { get; private set; }

    /// <summary>Whether the group contains any HID interface</summary>
    public bool HasHid { get; private set; }

    /// <summary>
    /// Suspicious combination at group level: both Mass Storage and HID Keyboard present
    /// across sibling interfaces. This is the primary BadUSB signal (group-level).
    /// </summary>
    public bool HasSuspiciousCombo => HasMassStorage && HasHidKeyboard;

    /// <summary>Number of distinct VID/PID pairs in group (1 = consistent, &gt;1 = randomized/cloned)</summary>
    public int DistinctVidPidCount => _distinctVidPids.Count;

    private readonly HashSet<string> _distinctVidPids = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>True if VID/PID varies within group (potential randomization to evade grouping)</summary>
    public bool HasRandomizedVidPid => DistinctVidPidCount > 1;

    /// <summary>Whether group is considered "complete" (no new members expected after time window)</summary>
    public bool IsComplete { get; private set; }

    /// <summary>
    /// True if this group was created as a Bluetooth reconnect (same parent within short window).
    /// Reconnects are scored with reduced weight to avoid false positives on every Bluetooth re-pair.
    /// </summary>
    public bool IsReconnect { get; private set; }

    internal void MarkReconnect() => IsReconnect = true;

    internal UsbDeviceGroup(UsbDeviceInfo firstDevice)
    {
        AddInternal(firstDevice);
    }

    internal void Add(UsbDeviceInfo device)
    {
        AddInternal(device);
    }

    private void AddInternal(UsbDeviceInfo device)
    {
        _devices.Add(device);

        if (_devices.Count == 1)
        {
            FirstSeen = device.DetectedAt;
            LastSeen = device.DetectedAt;
            ContainerId = device.ContainerId;
            BaseLocationPath = device.BaseLocationPath;
            LocationInfo = device.LocationInfo;
            PrimaryVendorId = device.VendorId;
            PrimaryProductId = device.ProductId;
        }
        else
        {
            if (device.DetectedAt < FirstSeen) FirstSeen = device.DetectedAt;
            if (device.DetectedAt > LastSeen) LastSeen = device.DetectedAt;

            // If ContainerId differs, null it (mixed physical devices should not share group, but keep null to indicate heterogeneity)
            if (ContainerId != null && device.ContainerId != null && ContainerId != device.ContainerId)
            {
                // Keep original but mark as heterogeneous - grouping by container should have prevented this,
                // but time+location grouping may combine randomized VID/PID on same port
                // In that case ContainerId will differ, we keep first's but flag randomized
            }
            else if (ContainerId == null && device.ContainerId != null)
            {
                ContainerId = device.ContainerId;
            }

            if (BaseLocationPath == null && device.BaseLocationPath != null)
                BaseLocationPath = device.BaseLocationPath;

            if (LocationInfo == null && device.LocationInfo != null)
                LocationInfo = device.LocationInfo;

            // Track VID/PID consistency
            if (PrimaryVendorId != null && device.VendorId != null && !PrimaryVendorId.Equals(device.VendorId, StringComparison.OrdinalIgnoreCase))
                PrimaryVendorId = null; // mark as inconsistent
            if (PrimaryProductId != null && device.ProductId != null && !PrimaryProductId.Equals(device.ProductId, StringComparison.OrdinalIgnoreCase))
                PrimaryProductId = null;
        }

        // Track distinct VID/PIDs
        if (device.VendorId != null && device.ProductId != null)
            _distinctVidPids.Add($"{device.VendorId}:{device.ProductId}");

        // Aggregate interfaces (deduplicate by Class/Sub/Prot)
        foreach (var iface in device.Interfaces)
        {
            if (!_aggregatedInterfaces.Any(a => a.ClassCode == iface.ClassCode
                                             && a.SubClassCode == iface.SubClassCode
                                             && a.ProtocolCode == iface.ProtocolCode))
            {
                _aggregatedInterfaces.Add(iface);
            }
        }

        // Update flags
        if (device.HasMassStorageInterface) HasMassStorage = true;
        if (device.HasHidKeyboardInterface) HasHidKeyboard = true;
        if (device.HasHidInterface) HasHid = true;

        // Also check aggregated interfaces for combo (covers cases where single device had no interface but group does)
        if (!HasMassStorage) HasMassStorage = _aggregatedInterfaces.Any(i => i.IsMassStorage);
        if (!HasHidKeyboard) HasHidKeyboard = _aggregatedInterfaces.Any(i => i.IsHidKeyboard);
        if (!HasHid) HasHid = _aggregatedInterfaces.Any(i => i.IsHid);
    }

    internal void MarkComplete() => IsComplete = true;

    /// <summary>
    /// Short summary for logging.
    /// </summary>
    public override string ToString()
    {
        var vidPid = PrimaryVendorId != null && PrimaryProductId != null
            ? $"VID_{PrimaryVendorId}&PID_{PrimaryProductId}"
            : HasRandomizedVidPid ? $"RANDOMIZED({DistinctVidPidCount} VID/PIDs)" : "unknown VID/PID";
        var loc = BaseLocationPath ?? LocationInfo ?? "no location";
        var ifaces = AggregatedInterfaces.Count > 0 ? string.Join(", ", AggregatedInterfaces) : "no interfaces";
        var sus = HasSuspiciousCombo ? " SUSPICIOUS" : "";
        return $"Group {GroupId[..8]} [{vidPid}] Loc={loc} Devices={_devices.Count} Spread={Spread.TotalMilliseconds:F0}ms Interfaces=[{ifaces}]{sus}";
    }

    /// <summary>Detailed debug view</summary>
    public string ToDetailedString()
    {
        var members = string.Join("\n  ", Devices.Select(d => $"- {d.DeviceId} | {d.Name} | {d.VidPid} | Ifaces={string.Join(", ", d.Interfaces)} | Container={d.ContainerId}"));
        return $"{this}\n Members:\n  {members}";
    }
}
