using DuckGuard.Core.Logging;
using DuckGuard.Core.Models;

namespace DuckGuard.Core.Detection;

/// <summary>
/// Groups individual USB PnP entities into physical device groups.
/// Handles composite BadUSB (MI_xx siblings via ContainerId), randomized VID/PID via BaseLocationPath,
/// Bluetooth reconnect dedup, and docking-station anti-over-grouping.
/// </summary>
public sealed class UsbDeviceGrouper
{
    private readonly object _lock = new();
    private readonly List<UsbDeviceGroup> _activeGroups = new();
    private readonly List<UsbDeviceGroup> _completedGroups = new();
    private readonly FileLogger? _logger;

    public TimeSpan GroupingWindow { get; }
    public TimeSpan GroupCompletionTimeout { get; }
    private readonly TimeSpan _reconnectWindow = TimeSpan.FromSeconds(30);

    public event EventHandler<GroupEventArgs>? GroupUpdated;
    public event EventHandler<GroupEventArgs>? GroupCompleted;

    public UsbDeviceGrouper(TimeSpan? groupingWindow = null, TimeSpan? completionTimeout = null, FileLogger? logger = null)
    {
        GroupingWindow = groupingWindow ?? TimeSpan.FromMilliseconds(500);
        GroupCompletionTimeout = completionTimeout ?? TimeSpan.FromSeconds(2);
        _logger = logger;
    }

    public UsbDeviceGroup AddDevice(UsbDeviceInfo device)
    {
        lock (_lock)
        {
            ExpireStaleGroupsLocked();

            // Bluetooth reconnect dedup: if same parent reappears quickly, treat as reconnect, not new suspicious group
            if (IsBluetoothReconnect(device, out var prior))
            {
                _logger?.Info($"Bluetooth reconnect dedup: {device.DeviceId} matches recent group {prior!.GroupId[..8]} (same parent {prior.ContainerId ?? (object)(prior.BaseLocationPath ?? "")}) within {_reconnectWindow.TotalSeconds}s — marking as reconnect, reduced scoring");
                var reconnectGroup = new UsbDeviceGroup(device);
                reconnectGroup.MarkReconnect();
                _activeGroups.Add(reconnectGroup);
                GroupUpdated?.Invoke(this, new GroupEventArgs(reconnectGroup, device));
                _logger?.Info($"Grouping decision: NEW reconnect group {reconnectGroup.GroupId[..8]} for {device.DeviceId} (dedup, not merged with {prior.GroupId[..8]})");
                return reconnectGroup;
            }

            var target = FindGroupForDevice(device);
            if (target != null)
            {
                target.Add(device);
                GroupUpdated?.Invoke(this, new GroupEventArgs(target, device));
                _logger?.Info($"Grouping decision: MERGED {device.DeviceId} into {target.GroupId[..8]} (Container={target.ContainerId} Loc={target.BaseLocationPath} spread {target.Spread.TotalMilliseconds:F0}ms)");
                return target;
            }

            var newGroup = new UsbDeviceGroup(device);
            _activeGroups.Add(newGroup);
            GroupUpdated?.Invoke(this, new GroupEventArgs(newGroup, device));
            _logger?.Info($"Grouping decision: NEW group {newGroup.GroupId[..8]} for {device.DeviceId} (Container={device.ContainerId} BasePath={device.BaseLocationPath ?? device.LocationInfo})");
            return newGroup;
        }
    }

    public IReadOnlyList<UsbDeviceGroup> GetActiveGroups()
    {
        lock (_lock) return _activeGroups.ToList().AsReadOnly();
    }

    public IReadOnlyList<UsbDeviceGroup> GetCompletedGroups()
    {
        lock (_lock) return _completedGroups.ToList().AsReadOnly();
    }

    public IReadOnlyList<UsbDeviceGroup> GetAllGroups()
    {
        lock (_lock) return _activeGroups.Concat(_completedGroups).ToList().AsReadOnly();
    }

    public void ExpireStaleGroups()
    {
        lock (_lock) ExpireStaleGroupsLocked();
    }

    private void ExpireStaleGroupsLocked()
    {
        var toComplete = new List<UsbDeviceGroup>();
        foreach (var g in _activeGroups)
        {
            var age = DateTime.Now - g.LastSeen;
            if (age >= GroupCompletionTimeout)
                toComplete.Add(g);
        }
        foreach (var g in toComplete)
        {
            g.MarkComplete();
            _activeGroups.Remove(g);
            _completedGroups.Add(g);
            GroupCompleted?.Invoke(this, new GroupEventArgs(g, null));
        }
        if (_completedGroups.Count > 100)
            _completedGroups.RemoveRange(0, _completedGroups.Count - 100);
    }

    private bool IsBluetoothReconnect(UsbDeviceInfo device, out UsbDeviceGroup? prior)
    {
        prior = null;
        if (!device.HasHidInterface && !device.HasHidKeyboardInterface) return false;

        var now = device.DetectedAt;
        // Only check recently completed groups — active groups are siblings (MI_xx) that share ContainerId and should be merged, not deduped
        var candidates = _completedGroups
            .Where(g => (now - g.LastSeen).Duration() <= _reconnectWindow)
            .OrderByDescending(g => g.LastSeen);

        foreach (var g in candidates)
        {
            // Exact same device reconnecting: same DeviceId already seen in prior group
            bool sameDevice = g.Devices.Any(d => d.DeviceId.Equals(device.DeviceId, StringComparison.OrdinalIgnoreCase));
            if (!sameDevice) continue;

            bool sameParent = false;
            if (device.ContainerId.HasValue && g.ContainerId.HasValue && device.ContainerId.Value == g.ContainerId.Value)
                sameParent = true;
            else if (!string.IsNullOrEmpty(device.BaseLocationPath) && !string.IsNullOrEmpty(g.BaseLocationPath)
                && string.Equals(device.BaseLocationPath, g.BaseLocationPath, StringComparison.OrdinalIgnoreCase))
                sameParent = true;
            else if (!string.IsNullOrEmpty(device.LocationInfo) && !string.IsNullOrEmpty(g.LocationInfo)
                && string.Equals(device.LocationInfo, g.LocationInfo, StringComparison.OrdinalIgnoreCase))
                sameParent = true;

            if (!sameParent) continue;

            if (g.HasHid && !g.HasSuspiciousCombo)
            {
                prior = g;
                return true;
            }
        }
        return false;
    }

    private UsbDeviceGroup? FindGroupForDevice(UsbDeviceInfo device)
    {
        for (int i = _activeGroups.Count - 1; i >= 0; i--)
        {
            var group = _activeGroups[i];
            var timeDelta = (device.DetectedAt - group.LastSeen).Duration();

            // 1) ContainerId exact — strongest, even without time window
            if (device.ContainerId.HasValue && group.ContainerId.HasValue
                && device.ContainerId.Value == group.ContainerId.Value)
            {
                _logger?.Info($"Grouping check: {device.DeviceId} ContainerId {device.ContainerId} matches {group.GroupId[..8]}");
                return group;
            }

            if (timeDelta > GroupingWindow)
            {
                _logger?.Info($"Grouping check: {device.DeviceId} vs {group.GroupId[..8]} timeDelta {timeDelta.TotalMilliseconds:F0}ms > window {GroupingWindow.TotalMilliseconds}ms — skip (anti-over-grouping)");
                continue;
            }

            // 2) BaseLocationPath exact — required when ContainerId missing; prevents docking over-grouping
            // Only group if exact match, not similar prefix, to avoid merging independent peripherals on same dock
            if (!string.IsNullOrEmpty(device.BaseLocationPath)
                && !string.IsNullOrEmpty(group.BaseLocationPath)
                && string.Equals(device.BaseLocationPath, group.BaseLocationPath, StringComparison.OrdinalIgnoreCase))
            {
                _logger?.Info($"Grouping check: {device.DeviceId} BaseLocationPath {device.BaseLocationPath} exact match {group.GroupId[..8]}");
                return group;
            }

            // Fallback LocationInfo exact
            if (!string.IsNullOrEmpty(device.LocationInfo)
                && !string.IsNullOrEmpty(group.LocationInfo)
                && string.Equals(device.LocationInfo, group.LocationInfo, StringComparison.OrdinalIgnoreCase))
            {
                _logger?.Info($"Grouping check: {device.DeviceId} LocationInfo {device.LocationInfo} exact match {group.GroupId[..8]}");
                return group;
            }

            // 3) VID/PID within window — only when topology unavailable; avoid docking over-grouping by requiring no location or same hub
            if (!string.IsNullOrEmpty(device.VendorId) && !string.IsNullOrEmpty(group.PrimaryVendorId)
                && !string.IsNullOrEmpty(device.ProductId) && !string.IsNullOrEmpty(group.PrimaryProductId)
                && device.VendorId.Equals(group.PrimaryVendorId, StringComparison.OrdinalIgnoreCase)
                && device.ProductId.Equals(group.PrimaryProductId, StringComparison.OrdinalIgnoreCase))
            {
                if (string.IsNullOrEmpty(device.BaseLocationPath) || string.IsNullOrEmpty(group.BaseLocationPath))
                {
                    _logger?.Info($"Grouping check: {device.DeviceId} VID/PID {device.VendorId}:{device.ProductId} matches {group.GroupId[..8]} (no topology, fallback)");
                    return group;
                }
                // Both have location but differ → different physical ports, don't group (docking anti-over-grouping)
                _logger?.Info($"Grouping check: {device.DeviceId} VID/PID matches {group.GroupId[..8]} but BaseLocationPath differs ({device.BaseLocationPath} vs {group.BaseLocationPath}) — NOT grouping (docking)");
                continue;
            }

            // 4) ParentIdPrefix exact
            if (!string.IsNullOrEmpty(device.ParentIdPrefix)
                && group.Devices.Any(d => string.Equals(d.ParentIdPrefix, device.ParentIdPrefix, StringComparison.OrdinalIgnoreCase)))
            {
                _logger?.Info($"Grouping check: {device.DeviceId} ParentIdPrefix {device.ParentIdPrefix} matches {group.GroupId[..8]}");
                return group;
            }

            _logger?.Info($"Grouping check: {device.DeviceId} vs {group.GroupId[..8]} — no match (Container {device.ContainerId} vs {group.ContainerId}, Loc {device.BaseLocationPath} vs {group.BaseLocationPath}, VID {device.VendorId}:{device.ProductId} vs {group.PrimaryVendorId}:{group.PrimaryProductId})");
        }
        return null;
    }

    public void Clear()
    {
        lock (_lock)
        {
            _activeGroups.Clear();
            _completedGroups.Clear();
        }
    }

    public IReadOnlyList<UsbDeviceGroup> BuildGroupsFromSnapshot(IEnumerable<UsbDeviceInfo> devices)
    {
        var snapshotGrouper = new UsbDeviceGrouper(GroupingWindow, GroupCompletionTimeout, _logger);
        foreach (var dev in devices.OrderBy(d => d.DetectedAt))
            snapshotGrouper.AddDevice(dev);
        return snapshotGrouper.GetActiveGroups();
    }
}

public sealed class GroupEventArgs : EventArgs
{
    public UsbDeviceGroup Group { get; }
    public UsbDeviceInfo? TriggerDevice { get; }
    public GroupEventArgs(UsbDeviceGroup group, UsbDeviceInfo? trigger) { Group = group; TriggerDevice = trigger; }
}
