using System.Text.Json;
using System.Text.Json.Serialization;
using DuckGuard.Core.Detection;
using DuckGuard.Core.Models;

namespace DuckGuard.Core.Blocking;

/// <summary>
/// Persistent store for blocked device groups. Survives app restart so a blocked device
/// stays disabled even after unplug/replug or reboot.
/// </summary>
public sealed class BlockedDeviceStore
{
    private readonly object _lock = new();
    private readonly string _path;
    private List<BlockedDeviceEntry> _entries = new();

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public BlockedDeviceStore(string? path = null)
    {
        _path = path ?? GetDefaultPath();
        Load();
    }

    public static string GetDefaultPath()
    {
        var exeDir = Path.Combine(AppContext.BaseDirectory, "config", "blocked-devices.json");
        var programData = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "DuckGuard", "blocked-devices.json");
        if (File.Exists(programData)) return programData;
        if (File.Exists(exeDir)) return exeDir;
        return exeDir;
    }

    public IReadOnlyList<BlockedDeviceEntry> Entries
    {
        get { lock (_lock) return _entries.ToList().AsReadOnly(); }
    }

    public bool IsBlocked(UsbDeviceGroup group)
    {
        lock (_lock) return _entries.Any(e => e.Matches(group));
    }

    public BlockedDeviceEntry? FindMatch(UsbDeviceGroup group)
    {
        lock (_lock) return _entries.FirstOrDefault(e => e.Matches(group));
    }

    public void Add(UsbDeviceGroup group, DetectionResult result)
    {
        lock (_lock)
        {
            if (_entries.Any(e => e.Matches(group))) return;

            var entry = BlockedDeviceEntry.FromGroup(group, result);
            _entries.Add(entry);
            SaveLocked();
        }
    }

    public bool Remove(UsbDeviceGroup group)
    {
        lock (_lock)
        {
            var existing = _entries.FirstOrDefault(e => e.Matches(group));
            if (existing == null) return false;
            _entries.Remove(existing);
            SaveLocked();
            return true;
        }
    }

    public bool RemoveById(string groupIdOrDeviceId)
    {
        lock (_lock)
        {
            var existing = _entries.FirstOrDefault(e =>
                e.GroupId.Equals(groupIdOrDeviceId, StringComparison.OrdinalIgnoreCase) ||
                e.DeviceIds.Any(id => id.Equals(groupIdOrDeviceId, StringComparison.OrdinalIgnoreCase)));
            if (existing == null) return false;
            _entries.Remove(existing);
            SaveLocked();
            return true;
        }
    }

    public void Save()
    {
        lock (_lock) SaveLocked();
    }

    private void SaveLocked()
    {
        try
        {
            var dir = Path.GetDirectoryName(_path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var json = JsonSerializer.Serialize(_entries, JsonOptions);
            File.WriteAllText(_path, json);
        }
        catch { /* best effort */ }
    }

    private void Load()
    {
        try
        {
            if (!File.Exists(_path))
            {
                _entries = new List<BlockedDeviceEntry>();
                return;
            }
            var json = File.ReadAllText(_path);
            var list = JsonSerializer.Deserialize<List<BlockedDeviceEntry>>(json, JsonOptions);
            _entries = list ?? new List<BlockedDeviceEntry>();
        }
        catch
        {
            _entries = new List<BlockedDeviceEntry>();
        }
    }
}

public sealed class BlockedDeviceEntry
{
    [JsonPropertyName("groupId")]
    public string GroupId { get; set; } = "";

    [JsonPropertyName("blockedAt")]
    public DateTime BlockedAt { get; set; }

    [JsonPropertyName("score")]
    public int Score { get; set; }

    [JsonPropertyName("reason")]
    public string Reason { get; set; } = "";

    [JsonPropertyName("topSignals")]
    public List<string> TopSignals { get; set; } = new();

    [JsonPropertyName("containerId")]
    public Guid? ContainerId { get; set; }

    [JsonPropertyName("baseLocationPath")]
    public string? BaseLocationPath { get; set; }

    [JsonPropertyName("locationInfo")]
    public string? LocationInfo { get; set; }

    [JsonPropertyName("vid")]
    public string? Vid { get; set; }

    [JsonPropertyName("pid")]
    public string? Pid { get; set; }

    [JsonPropertyName("serial")]
    public string? Serial { get; set; }

    [JsonPropertyName("deviceIds")]
    public List<string> DeviceIds { get; set; } = new();

    [JsonPropertyName("names")]
    public List<string> Names { get; set; } = new();

    [JsonPropertyName("distinctVidPids")]
    public List<string> DistinctVidPids { get; set; } = new();

    public static BlockedDeviceEntry FromGroup(UsbDeviceGroup group, DetectionResult result)
    {
        var top = result.Contributions.Where(c => c.Triggered).OrderByDescending(c => c.Points).Take(3).Select(c => $"{c.Signal}:{c.Points}").ToList();
        return new BlockedDeviceEntry
        {
            GroupId = group.GroupId,
            BlockedAt = DateTime.Now,
            Score = result.TotalScore,
            Reason = string.Join(", ", top),
            TopSignals = top,
            ContainerId = group.ContainerId,
            BaseLocationPath = group.BaseLocationPath,
            LocationInfo = group.LocationInfo,
            Vid = group.PrimaryVendorId,
            Pid = group.PrimaryProductId,
            Serial = group.Devices.FirstOrDefault()?.SerialNumber,
            DeviceIds = group.Devices.Select(d => d.DeviceId).ToList(),
            Names = group.Devices.Select(d => d.Name ?? d.Description ?? d.DeviceId).Distinct().ToList(),
            DistinctVidPids = group.Devices.Where(d => d.VendorId != null && d.ProductId != null).Select(d => $"{d.VendorId}:{d.ProductId}").Distinct(StringComparer.OrdinalIgnoreCase).ToList()
        };
    }

    public bool Matches(UsbDeviceGroup group)
    {
        // Strongest: ContainerId
        if (ContainerId.HasValue && group.ContainerId.HasValue && ContainerId.Value == group.ContainerId.Value)
            return true;

        // Exact DeviceId match (covers randomized case where both siblings stored)
        if (DeviceIds.Count > 0 && group.Devices.Any(d => DeviceIds.Contains(d.DeviceId, StringComparer.OrdinalIgnoreCase)))
            return true;

        // BaseLocationPath + Vid/Pid (same port and same model)
        if (!string.IsNullOrEmpty(BaseLocationPath) && !string.IsNullOrEmpty(group.BaseLocationPath)
            && BaseLocationPath.Equals(group.BaseLocationPath, StringComparison.OrdinalIgnoreCase))
        {
            // If we have Vid/Pid, require match; if randomized entry has no single Vid, check distinct sets overlap
            if (Vid != null && Pid != null && group.PrimaryVendorId != null && group.PrimaryProductId != null
                && Vid.Equals(group.PrimaryVendorId, StringComparison.OrdinalIgnoreCase)
                && Pid.Equals(group.PrimaryProductId, StringComparison.OrdinalIgnoreCase))
                return true;

            // For randomized, check if any distinct VidPid overlaps and same port
            if (DistinctVidPids.Count > 0 && group.DistinctVidPidCount > 0
                && DistinctVidPids.Any(v => group.Devices.Any(d => $"{d.VendorId}:{d.ProductId}".Equals(v, StringComparison.OrdinalIgnoreCase))))
                return true;

            // Fallback: same port alone is weak, only match if entry has no Vid (unknown)
            if (Vid == null && Pid == null) return true;
        }

        // Fallback: Vid/Pid + Serial
        if (Vid != null && Pid != null && group.PrimaryVendorId != null && group.PrimaryProductId != null
            && Vid.Equals(group.PrimaryVendorId, StringComparison.OrdinalIgnoreCase)
            && Pid.Equals(group.PrimaryProductId, StringComparison.OrdinalIgnoreCase))
        {
            if (Serial == null) return true;
            return group.Devices.Any(d => Serial.Equals(d.SerialNumber, StringComparison.OrdinalIgnoreCase));
        }

        return false;
    }
}
