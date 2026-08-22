using System.Text;

namespace DuckGuard.Core.Detection;

/// <summary>
/// Keeps last N scoring events for diagnostics and CSV export.
/// Thread-safe ring buffer.
/// </summary>
public sealed class ScoringHistory
{
    private readonly object _lock = new();
    private readonly Queue<HistoryEntry> _entries = new();
    private readonly int _capacity;

    public ScoringHistory(int capacity = 200)
    {
        _capacity = capacity;
    }

    public void Add(DetectionResult result)
    {
        var entry = HistoryEntry.FromResult(result);
        lock (_lock)
        {
            _entries.Enqueue(entry);
            while (_entries.Count > _capacity) _entries.Dequeue();
        }
    }

    public IReadOnlyList<HistoryEntry> GetSnapshot()
    {
        lock (_lock) return _entries.ToList().AsReadOnly();
    }

    public int Count { get { lock (_lock) return _entries.Count; } }

    public string ExportCsv()
    {
        var sb = new StringBuilder();
        sb.AppendLine("Timestamp,GroupId,DeviceCount,VidPid,Location,Score,Level,IsSuspicious,ShouldWarn,ShouldBlock,SuspiciousCombo,MassStoragePlusHid,HidKeyboardAlone,RandomizedVidPid,FastEnumeration,SingleDeviceCombo,KeystrokeTiming,KeyMeanMs,KeyStdDevMs,KeySamples,Reason");
        lock (_lock)
        {
            foreach (var e in _entries)
            {
                string Escape(string s) => "\"" + s.Replace("\"", "\"\"") + "\"";
                sb.AppendLine($"{e.Timestamp:O},{e.GroupId},{e.DeviceCount},{e.VidPid},{Escape(e.Location)},{e.Score},{e.Level},{e.IsSuspicious},{e.ShouldWarn},{e.ShouldBlock},{e.SuspiciousCombo},{e.MassStoragePlusHid},{e.HidKeyboardAlone},{e.RandomizedVidPid},{e.FastEnumeration},{e.SingleDeviceCombo},{e.KeystrokeTiming},{e.KeyMeanMs:F1},{e.KeyStdDevMs:F1},{e.KeySamples},{Escape(e.Reason)}");
            }
        }
        return sb.ToString();
    }

    public bool ExportToFile(string path, int? lastN = null)
    {
        try
        {
            var csv = ExportCsv();
            if (lastN.HasValue)
            {
                var lines = csv.Split('\n');
                var header = lines[0];
                var data = lines.Skip(1).Where(l => !string.IsNullOrWhiteSpace(l)).TakeLast(lastN.Value);
                csv = header + "\n" + string.Join("\n", data) + "\n";
            }
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.WriteAllText(path, csv, Encoding.UTF8);
            return true;
        }
        catch { return false; }
    }
}

public sealed class HistoryEntry
{
    public DateTime Timestamp { get; init; }
    public string GroupId { get; init; } = "";
    public int DeviceCount { get; init; }
    public string VidPid { get; init; } = "";
    public string Location { get; init; } = "";
    public int Score { get; init; }
    public string Level { get; init; } = "";
    public bool IsSuspicious { get; init; }
    public bool ShouldWarn { get; init; }
    public bool ShouldBlock { get; init; }
    public int SuspiciousCombo { get; init; }
    public int MassStoragePlusHid { get; init; }
    public int HidKeyboardAlone { get; init; }
    public int RandomizedVidPid { get; init; }
    public int FastEnumeration { get; init; }
    public int SingleDeviceCombo { get; init; }
    public int KeystrokeTiming { get; init; }
    public double KeyMeanMs { get; init; }
    public double KeyStdDevMs { get; init; }
    public int KeySamples { get; init; }
    public string Reason { get; init; } = "";

    public static HistoryEntry FromResult(DetectionResult r)
    {
        int Get(string s) => r.Contributions.FirstOrDefault(c => c.Signal == s)?.Points ?? 0;
        var timing = r.Contributions.FirstOrDefault(c => c.Signal == "KeystrokeTiming");
        double mean = 0, std = 0; int samples = 0;
        if (timing != null)
        {
            // Parse from description if available, otherwise 0
            // Description format: "... (samples=X, mean=Y, stddev=Z)"
            // We store raw via TimingScore already, but we can extract from result if analyzer provided
            // For history, we keep points and try to parse mean/std from description
            // If not parseable, leave 0
            var desc = timing.Description;
            try
            {
                var m = System.Text.RegularExpressions.Regex.Match(desc, @"mean=([\d\.]+)ms");
                if (m.Success) mean = double.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
                m = System.Text.RegularExpressions.Regex.Match(desc, @"stddev=([\d\.]+)ms");
                if (m.Success) std = double.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
                m = System.Text.RegularExpressions.Regex.Match(desc, @"samples=(\d+)");
                if (m.Success) samples = int.Parse(m.Groups[1].Value);
            }
            catch { }
        }

        return new HistoryEntry
        {
            Timestamp = r.EvaluatedAt,
            GroupId = r.Group.GroupId,
            DeviceCount = r.Group.Devices.Count,
            VidPid = r.Group.PrimaryVendorId != null && r.Group.PrimaryProductId != null ? $"{r.Group.PrimaryVendorId}:{r.Group.PrimaryProductId}" : "unknown",
            Location = r.Group.BaseLocationPath ?? r.Group.LocationInfo ?? "",
            Score = r.TotalScore,
            Level = r.Level.ToString(),
            IsSuspicious = r.IsSuspicious,
            ShouldWarn = r.ShouldWarn,
            ShouldBlock = r.ShouldBlock,
            SuspiciousCombo = Get("SuspiciousCombo"),
            MassStoragePlusHid = Get("MassStoragePlusHid"),
            HidKeyboardAlone = Get("HidKeyboardAlone"),
            RandomizedVidPid = Get("RandomizedVidPid"),
            FastEnumeration = Get("FastEnumeration"),
            SingleDeviceCombo = Get("SingleDeviceCombo"),
            KeystrokeTiming = Get("KeystrokeTiming"),
            KeyMeanMs = mean,
            KeyStdDevMs = std,
            KeySamples = samples,
            Reason = string.Join("; ", r.Contributions.Where(c => c.Triggered).Select(c => $"{c.Signal}:{c.Points}"))
        };
    }
}
