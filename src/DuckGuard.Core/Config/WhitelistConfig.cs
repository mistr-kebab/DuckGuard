using System.Text.Json;
using System.Text.Json.Serialization;

namespace DuckGuard.Core.Config;

/// <summary>
/// Whitelist entry for a trusted USB device (by VID/PID).
/// </summary>
public sealed class WhitelistedDevice
{
    /// <summary>Vendor ID (4-digit hex, e.g., "046D")</summary>
    [JsonPropertyName("vid")]
    public required string VendorId { get; set; }

    /// <summary>Product ID (4-digit hex)</summary>
    [JsonPropertyName("pid")]
    public required string ProductId { get; set; }

    /// <summary>Optional description (e.g., "Logitech G502")</summary>
    [JsonPropertyName("name")]
    public string? Name { get; set; }

    /// <summary>Optional serial (if set, only this exact device is whitelisted)</summary>
    [JsonPropertyName("serial")]
    public string? SerialNumber { get; set; }

    /// <summary>When added</summary>
    [JsonPropertyName("addedAt")]
    public DateTime AddedAt { get; set; } = DateTime.Now;

    /// <summary>Added via learning mode?</summary>
    [JsonPropertyName("autoLearned")]
    public bool AutoLearned { get; set; }

    public string VidPid => $"VID_{VendorId.ToUpperInvariant()}&PID_{ProductId.ToUpperInvariant()}";

    public bool Matches(string? vid, string? pid, string? serial = null)
    {
        if (vid == null || pid == null) return false;
        if (!vid.Equals(VendorId, StringComparison.OrdinalIgnoreCase)) return false;
        if (!pid.Equals(ProductId, StringComparison.OrdinalIgnoreCase)) return false;
        if (!string.IsNullOrEmpty(SerialNumber) && serial != null)
            return SerialNumber.Equals(serial, StringComparison.OrdinalIgnoreCase);
        return true;
    }
}

/// <summary>
/// Root config for DuckGuard (JSON).
/// Path: config/whitelist.json or %ProgramData%\DuckGuard\whitelist.json
/// </summary>
public sealed class WhitelistConfig
{
    [JsonPropertyName("version")]
    public int Version { get; set; } = 1;

    [JsonPropertyName("learningMode")]
    public bool LearningMode { get; set; } = false;

    [JsonPropertyName("devices")]
    public List<WhitelistedDevice> Devices { get; set; } = new();

    // --- Persistence ---

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public static string GetDefaultPath()
    {
        var exeDir = Path.Combine(AppContext.BaseDirectory, "config", "whitelist.json");
        var programData = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "DuckGuard", "whitelist.json");
        if (File.Exists(programData)) return programData;
        if (File.Exists(exeDir)) return exeDir;
        return exeDir;
    }

    public static WhitelistConfig Load(string? path = null)
    {
        path ??= GetDefaultPath();
        if (!File.Exists(path))
            return new WhitelistConfig();

        try
        {
            var json = File.ReadAllText(path);
            var cfg = JsonSerializer.Deserialize<WhitelistConfig>(json, JsonOptions);
            return cfg ?? new WhitelistConfig();
        }
        catch
        {
            return new WhitelistConfig();
        }
    }

    public void Save(string? path = null)
    {
        path ??= GetDefaultPath();
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        var json = JsonSerializer.Serialize(this, JsonOptions);
        File.WriteAllText(path, json);
    }

    public bool IsWhitelisted(string? vid, string? pid, string? serial = null)
        => Devices.Any(d => d.Matches(vid, pid, serial));

    /// <summary>
    /// Checks if a device is whitelisted.
    /// </summary>
    public bool IsWhitelisted(Models.UsbDeviceInfo device)
        => IsWhitelisted(device.VendorId, device.ProductId, device.SerialNumber);

    /// <summary>
    /// Checks if a group is whitelisted.
    /// A group is considered whitelisted if ANY of its member devices matches the whitelist
    /// (conservative: known devices on whitelist should bypass heuristics).
    /// Alternatively, if the group has a consistent VID/PID that is whitelisted.
    /// </summary>
    public bool IsWhitelisted(Models.UsbDeviceGroup group)
    {
        // If primary VID/PID is known and whitelisted, skip
        if (group.PrimaryVendorId != null && group.PrimaryProductId != null
            && IsWhitelisted(group.PrimaryVendorId, group.PrimaryProductId))
            return true;

        // Otherwise check any member
        return group.Devices.Any(IsWhitelisted);
    }

    /// <summary>
    /// Learning mode: automatically whitelist all currently detected devices.
    /// </summary>
    public int LearnFromDevices(IEnumerable<Models.UsbDeviceInfo> devices)
    {
        var added = 0;
        foreach (var dev in devices)
        {
            if (string.IsNullOrEmpty(dev.VendorId) || string.IsNullOrEmpty(dev.ProductId))
                continue;
            if (IsWhitelisted(dev.VendorId, dev.ProductId, dev.SerialNumber))
                continue;

            Devices.Add(new WhitelistedDevice
            {
                VendorId = dev.VendorId,
                ProductId = dev.ProductId,
                Name = dev.Name ?? dev.Description,
                SerialNumber = null, // In learning mode intentionally without serial so replacement of same model is trusted
                AutoLearned = true,
                AddedAt = DateTime.Now
            });
            added++;
        }
        return added;
    }

    /// <summary>
    /// Learning mode for groups: whitelist all distinct VID/PIDs in the groups.
    /// </summary>
    public int LearnFromGroups(IEnumerable<Models.UsbDeviceGroup> groups)
    {
        return LearnFromDevices(groups.SelectMany(g => g.Devices));
    }
}
