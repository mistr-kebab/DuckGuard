using System.Diagnostics;
using System.Runtime.InteropServices;
using DuckGuard.Core.Models;

namespace DuckGuard.Core.Detection;

/// <summary>
/// Captures low-level keyboard timing and attributes keystrokes to recently connected HID groups.
/// Only timing metadata (intervals) is stored, never key content.
/// Hook is active only while at least one group is within its observation window.
/// </summary>
public sealed class KeystrokeTimingAnalyzer : IDisposable
{
    private readonly DetectionRules _rules;
    private readonly object _lock = new();
    private readonly Dictionary<string, GroupTimingState> _states = new();
    private readonly Timer _cleanupTimer;

    private IntPtr _hookId = IntPtr.Zero;
    private LowLevelKeyboardProc? _hookProc;
    private bool _disposed;

    // Raised when a group's timing buffer changes enough to affect scoring
    public event EventHandler<TimingUpdatedEventArgs>? TimingUpdated;

    public KeystrokeTimingAnalyzer(DetectionRules? rules = null)
    {
        _rules = rules ?? new DetectionRules();
        // Align window to spec: 5s observation for keystrokes after connection
        // If rules has 10s, keep it but analyzer uses min(5s, rules window) for hook attribution
        _cleanupTimer = new Timer(_ => CleanupExpired(), null, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1));
    }

    public TimeSpan ObservationWindow => TimeSpan.FromSeconds(Math.Min(5, _rules.KeystrokeWindowSeconds));

    public int MinSamples => _rules.KeystrokeMinSamples;

    public void RegisterGroup(UsbDeviceGroup group)
    {
        if (!group.HasHidKeyboard && !group.HasHid) return;

        lock (_lock)
        {
            if (_disposed) return;
            if (_states.ContainsKey(group.GroupId)) return;

            var state = new GroupTimingState(group);
            _states[group.GroupId] = state;
            EnsureHookInstalledLocked();
        }
    }

    public bool IsObserving(string groupId)
    {
        lock (_lock)
        {
            return _states.TryGetValue(groupId, out var s) && !s.IsExpired(ObservationWindow);
        }
    }

    public TimingSnapshot? GetSnapshot(string groupId)
    {
        lock (_lock)
        {
            if (!_states.TryGetValue(groupId, out var state)) return null;
            return state.CreateSnapshot(_rules);
        }
    }

    public TimingScore GetScore(UsbDeviceGroup group)
    {
        lock (_lock)
        {
            if (!_states.TryGetValue(group.GroupId, out var state))
                return TimingScore.NoData("No timing data (group not observed or outside window)");

            return state.ComputeScore(_rules);
        }
    }

    // For testing without a real hook: inject synthetic keystrokes at controlled intervals
    public void SimulateKeystrokes(string groupId, IEnumerable<TimeSpan> intervals)
    {
        lock (_lock)
        {
            if (!_states.TryGetValue(groupId, out var state)) return;
            var baseTime = DateTime.UtcNow - TimeSpan.FromMilliseconds(intervals.Sum(i => i.TotalMilliseconds));
            var current = baseTime;
            foreach (var iv in intervals)
            {
                current += iv;
                state.AddTimestamp(current);
            }
            var score = state.ComputeScore(_rules);
            TimingUpdated?.Invoke(this, new TimingUpdatedEventArgs(groupId, score));
        }
    }

    // Direct timestamp injection for testing (bypasses interval generation)
    public void SimulateTimestamps(string groupId, IEnumerable<DateTime> timestamps)
    {
        lock (_lock)
        {
            if (!_states.TryGetValue(groupId, out var state)) return;
            foreach (var t in timestamps) state.AddTimestamp(t);
            var score = state.ComputeScore(_rules);
            TimingUpdated?.Invoke(this, new TimingUpdatedEventArgs(groupId, score));
        }
    }

    private void EnsureHookInstalledLocked()
    {
        if (_hookId != IntPtr.Zero) return;
        _hookProc = HookCallback;
        using var proc = Process.GetCurrentProcess();
        using var mod = proc.MainModule;
        var handle = GetModuleHandle(mod?.ModuleName);
        _hookId = SetWindowsHookEx(WH_KEYBOARD_LL, _hookProc, handle, 0);
    }

    private void EnsureHookRemovedIfIdleLocked()
    {
        bool anyActive = _states.Values.Any(s => !s.IsExpired(ObservationWindow));
        if (!anyActive && _hookId != IntPtr.Zero)
        {
            UnhookWindowsHookEx(_hookId);
            _hookId = IntPtr.Zero;
            _hookProc = null;
        }
    }

    private void CleanupExpired()
    {
        lock (_lock)
        {
            if (_disposed) return;
            var expired = _states.Where(kv => kv.Value.IsExpired(ObservationWindow) && kv.Value.IsStale(TimeSpan.FromSeconds(10))).Select(kv => kv.Key).ToList();
            foreach (var id in expired) _states.Remove(id);
            EnsureHookRemovedIfIdleLocked();
        }
    }

    private IntPtr HookCallback(int nCode, IntPtr wParam, IntPtr lParam)
    {
        if (nCode >= 0 && (wParam == (IntPtr)WM_KEYDOWN || wParam == (IntPtr)WM_SYSKEYDOWN))
        {
            var now = DateTime.UtcNow;
            List<Action>? pendingEvents = null;

            lock (_lock)
            {
                foreach (var state in _states.Values)
                {
                    if (state.IsExpired(ObservationWindow)) continue;
                    // Only groups with HID keyboard are observed, but we also check HasHid to cover generic HID that might still be keyboard-like
                    if (!state.Group.HasHidKeyboard && !state.Group.HasHid) continue;

                    state.AddTimestamp(now);
                    var score = state.ComputeScore(_rules);
                    // Raise event outside lock
                    pendingEvents ??= new List<Action>();
                    var capturedScore = score;
                    var gid = state.Group.GroupId;
                    pendingEvents.Add(() => TimingUpdated?.Invoke(this, new TimingUpdatedEventArgs(gid, capturedScore)));
                }
            }

            if (pendingEvents != null)
                foreach (var a in pendingEvents) a();
        }

        return CallNextHookEx(_hookId, nCode, wParam, lParam);
    }

    public void Dispose()
    {
        lock (_lock)
        {
            if (_disposed) return;
            _disposed = true;
        }
        _cleanupTimer.Dispose();
        if (_hookId != IntPtr.Zero)
        {
            UnhookWindowsHookEx(_hookId);
            _hookId = IntPtr.Zero;
        }
        _hookProc = null;
        GC.SuppressFinalize(this);
    }

    // Native
    private const int WH_KEYBOARD_LL = 13;
    private const int WM_KEYDOWN = 0x0100;
    private const int WM_SYSKEYDOWN = 0x0104;

    private delegate IntPtr LowLevelKeyboardProc(int nCode, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    private static extern IntPtr SetWindowsHookEx(int idHook, LowLevelKeyboardProc lpfn, IntPtr hMod, uint dwThreadId);

    [DllImport("user32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    private static extern bool UnhookWindowsHookEx(IntPtr hhk);

    [DllImport("user32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    private static extern IntPtr CallNextHookEx(IntPtr hhk, int nCode, IntPtr wParam, IntPtr lParam);

    [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    private static extern IntPtr GetModuleHandle(string? lpModuleName);

    private sealed class GroupTimingState
    {
        public UsbDeviceGroup Group { get; }
        private readonly Queue<DateTime> _timestamps = new();
        private const int MaxBuffer = 15;
        private DateTime _lastActivity = DateTime.UtcNow;

        public GroupTimingState(UsbDeviceGroup group) { Group = group; }

        public void AddTimestamp(DateTime ts)
        {
            _timestamps.Enqueue(ts);
            _lastActivity = ts;
            while (_timestamps.Count > MaxBuffer) _timestamps.Dequeue();
        }

        public bool IsExpired(TimeSpan window) => DateTime.UtcNow - Group.FirstSeen.ToUniversalTime() > window;
        public bool IsStale(TimeSpan idle) => DateTime.UtcNow - _lastActivity > idle;

        public TimingSnapshot CreateSnapshot(DetectionRules rules)
        {
            var times = _timestamps.ToArray();
            if (times.Length < 2) return new TimingSnapshot(times.Length, 0, 0, 0, Array.Empty<double>(), TimingScore.NoData("Insufficient samples"));
            var intervals = new double[times.Length - 1];
            for (int i = 1; i < times.Length; i++)
                intervals[i - 1] = (times[i] - times[i - 1]).TotalMilliseconds;

            var mean = intervals.Average();
            var variance = intervals.Average(v => Math.Pow(v - mean, 2));
            var stddev = Math.Sqrt(variance);

            var score = ComputeScoreFromStats(intervals, mean, stddev, rules);
            return new TimingSnapshot(times.Length, mean, stddev, score.Points, intervals, score);
        }

        public TimingScore ComputeScore(DetectionRules rules)
        {
            var times = _timestamps.ToArray();
            if (times.Length < 2)
                return TimingScore.NoData("No keystrokes yet (need at least 2)");

            var intervals = new double[times.Length - 1];
            for (int i = 1; i < times.Length; i++)
                intervals[i - 1] = (times[i] - times[i - 1]).TotalMilliseconds;

            var mean = intervals.Average();
            var variance = intervals.Average(v => Math.Pow(v - mean, 2));
            var stddev = Math.Sqrt(variance);

            return ComputeScoreFromStats(intervals, mean, stddev, rules);
        }

        private static TimingScore ComputeScoreFromStats(double[] intervals, double mean, double stddev, DetectionRules rules)
        {
            int required = rules.KeystrokeMinSamples;
            int weight = rules.KeystrokeTimingWeight;

            if (intervals.Length + 1 < 2)
                return new TimingScore(0, mean, stddev, intervals.Length + 1, "Insufficient samples", false);

            // Not enough samples for high confidence: scale down proportionally
            double completeness = Math.Min(1.0, (double)(intervals.Length + 1) / required);

            int baseScore;
            string reason;

            if (stddev < 20 && mean < 50)
            {
                baseScore = weight; // 40
                reason = $"Highly suspicious: stddev {stddev:F1}ms <20ms and mean {mean:F1}ms <50ms (automated injection)";
            }
            else if (stddev < 20 && mean < 80)
            {
                baseScore = (int)(weight * 0.75); // 30
                reason = $"Suspicious: stddev {stddev:F1}ms <20ms with mean {mean:F1}ms (very low variance)";
            }
            else if (stddev < 20)
            {
                baseScore = (int)(weight * 0.5); // 20
                reason = $"Moderate: stddev {stddev:F1}ms <20ms but mean {mean:F1}ms high (consistent but slow)";
            }
            else if (stddev < 40 && mean < 50)
            {
                baseScore = (int)(weight * 0.62); // ~25
                reason = $"Suspicious: mean {mean:F1}ms fast with stddev {stddev:F1}ms (low but not flat)";
            }
            else if (stddev < 40)
            {
                baseScore = (int)(weight * 0.37); // ~15
                reason = $"Low-moderate: stddev {stddev:F1}ms (20-40ms) mean {mean:F1}ms";
            }
            else if (stddev < 80)
            {
                // 40-80: linearly scale from 10 to 0
                var t = (80 - stddev) / 40.0; // 1 at 40, 0 at 80
                baseScore = (int)(weight * 0.25 * t); // 10 at 40, 0 at 80
                reason = $"Low: stddev {stddev:F1}ms (40-80ms) mean {mean:F1}ms — human-like variance";
            }
            else
            {
                baseScore = 0;
                reason = $"Normal: stddev {stddev:F1}ms >80ms mean {mean:F1}ms — human typing";
            }

            // Scale by completeness if not enough samples
            if (completeness < 1.0 && baseScore > 0)
            {
                // Require at least 5 samples to give any score, otherwise keep low
                if (intervals.Length + 1 < 5)
                {
                    baseScore = 0;
                    reason += $" (insufficient samples {intervals.Length + 1}/{required}, need ≥5)";
                }
                else
                {
                    var scaled = (int)(baseScore * completeness);
                    reason += $" (scaled by completeness {intervals.Length + 1}/{required})";
                    baseScore = scaled;
                }
            }

            bool triggered = baseScore > 0;
            return new TimingScore(baseScore, mean, stddev, intervals.Length + 1, reason, triggered);
        }
    }
}

public sealed record TimingScore(int Points, double MeanMs, double StdDevMs, int SampleCount, string Description, bool Triggered)
{
    public static TimingScore NoData(string reason) => new(0, 0, 0, 0, reason, false);
}

public sealed record TimingSnapshot(int SampleCount, double MeanMs, double StdDevMs, int ScorePoints, double[] Intervals, TimingScore Score);

public sealed class TimingUpdatedEventArgs : EventArgs
{
    public string GroupId { get; }
    public TimingScore Score { get; }
    public TimingUpdatedEventArgs(string groupId, TimingScore score) { GroupId = groupId; Score = score; }
}
