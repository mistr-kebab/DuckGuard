using System.Text.Json;
using System.Text.Json.Serialization;

namespace DuckGuard.Core.Detection;

/// <summary>
/// Configurable detection thresholds and weights for SuspicionScorer.
/// Loaded from config/detection-rules.json (optional). Sensible defaults are provided.
/// </summary>
public sealed class DetectionRules
{
    [JsonPropertyName("version")]
    public int Version { get; set; } = 1;

    // --- Grouping ---
    [JsonPropertyName("groupingWindowMs")]
    public int GroupingWindowMs { get; set; } = 500;

    [JsonPropertyName("groupCompletionTimeoutMs")]
    public int GroupCompletionTimeoutMs { get; set; } = 2000;

    // --- Scoring thresholds ---
    [JsonPropertyName("warningThreshold")]
    public int WarningThreshold { get; set; } = 50;

    [JsonPropertyName("blockThreshold")]
    public int BlockThreshold { get; set; } = 75;

    // --- Weights for Suspicious Combo heuristic ---
    [JsonPropertyName("suspiciousComboWeight")]
    public int SuspiciousComboWeight { get; set; } = 70; // Mass Storage + HID Keyboard in same group

    [JsonPropertyName("massStoragePlusHidWeight")]
    public int MassStoragePlusHidWeight { get; set; } = 40; // Mass Storage + generic HID (not boot keyboard)

    [JsonPropertyName("hidKeyboardAloneWeight")]
    public int HidKeyboardAloneWeight { get; set; } = 20; // Single HID Keyboard without Mass Storage (low confidence alone, needs keystroke timing)

    [JsonPropertyName("randomizedVidPidWeight")]
    public int RandomizedVidPidWeight { get; set; } = 15; // Multiple distinct VID/PIDs in same group -> evasion

    [JsonPropertyName("fastEnumerationWeight")]
    public int FastEnumerationWeight { get; set; } = 10; // Multiple interfaces enumerated within <200ms

    [JsonPropertyName("fastEnumerationThresholdMs")]
    public int FastEnumerationThresholdMs { get; set; } = 200;

    [JsonPropertyName("keystrokeTimingWeight")]
    public int KeystrokeTimingWeight { get; set; } = 40;

    [JsonPropertyName("keystrokeWindowSeconds")]
    public int KeystrokeWindowSeconds { get; set; } = 5; // Keystrokes within N seconds after connection are attributed to the group

    [JsonPropertyName("keystrokeMinSamples")]
    public int KeystrokeMinSamples { get; set; } = 15;

    [JsonPropertyName("singleDeviceComboWeight")]
    public int SingleDeviceComboWeight { get; set; } = 10; // Single PnP entity with both classes

    [JsonPropertyName("verboseLogging")]
    public bool VerboseLogging { get; set; } = false;

    public TimeSpan GroupingWindow => TimeSpan.FromMilliseconds(GroupingWindowMs);
    public TimeSpan GroupCompletionTimeout => TimeSpan.FromMilliseconds(GroupCompletionTimeoutMs);
    public TimeSpan FastEnumerationThreshold => TimeSpan.FromMilliseconds(FastEnumerationThresholdMs);
    public TimeSpan KeystrokeWindow => TimeSpan.FromSeconds(KeystrokeWindowSeconds);

    // --- Persistence ---

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public static string GetDefaultPath()
    {
        var exeDir = Path.Combine(AppContext.BaseDirectory, "config", "detection-rules.json");
        var programData = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "DuckGuard", "detection-rules.json");
        if (File.Exists(programData)) return programData;
        if (File.Exists(exeDir)) return exeDir;
        return exeDir;
    }

    public static DetectionRules Load(string? path = null)
    {
        path ??= GetDefaultPath();
        if (!File.Exists(path)) return new DetectionRules();
        try
        {
            var json = File.ReadAllText(path);
            var cfg = JsonSerializer.Deserialize<DetectionRules>(json, JsonOptions);
            return cfg ?? new DetectionRules();
        }
        catch
        {
            return new DetectionRules();
        }
    }

    public void Save(string? path = null)
    {
        path ??= GetDefaultPath();
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var json = JsonSerializer.Serialize(this, JsonOptions);
        File.WriteAllText(path, json);
    }
}
