using DuckGuard.Core.Models;

namespace DuckGuard.Core.Detection;

/// <summary>
/// Scores a UsbDeviceGroup for BadUSB suspicion based on multiple heuristics.
/// Currently implements Suspicious Combo (group-level) as primary signal.
/// Keystroke timing will be integrated in the next iteration (placeholder).
/// Each signal is logged with its contribution for auditability.
/// </summary>
public sealed class SuspicionScorer
{
    private readonly DetectionRules _rules;

    public SuspicionScorer(DetectionRules? rules = null)
    {
        _rules = rules ?? new DetectionRules();
    }

    /// <summary>
    /// Scores a group without keystroke data (initial score).
    /// </summary>
    public DetectionResult Score(UsbDeviceGroup group) => Score(group, null);

    /// <summary>
    /// Scores a group, optionally incorporating keystroke timing from analyzer.
    /// No blocking action is performed here (step 3).
    /// </summary>
    public DetectionResult Score(UsbDeviceGroup group, KeystrokeTimingAnalyzer? analyzer)
    {
        // Bluetooth reconnect dedup: same parent quickly reappearing should not be re-scored as suspicious
        if (group.IsReconnect)
        {
            var dedup = new List<SignalContribution>
            {
                new() { Signal = "ReconnectDedup", Points = 0, Weight = 0, Triggered = true, Description = "Bluetooth reconnect dedup: same parent (ContainerId/BaseLocationPath) within 30s — scoring suppressed to avoid false positive" },
                new() { Signal = "SuspiciousCombo", Points = 0, Weight = _rules.SuspiciousComboWeight, Triggered = false, Description = "Skipped due to reconnect dedup" },
                new() { Signal = "MassStoragePlusHid", Points = 0, Weight = _rules.MassStoragePlusHidWeight, Triggered = false, Description = "Skipped due to reconnect dedup" },
                new() { Signal = "HidKeyboardAlone", Points = 0, Weight = _rules.HidKeyboardAloneWeight, Triggered = false, Description = "Skipped due to reconnect dedup" },
                new() { Signal = "RandomizedVidPid", Points = 0, Weight = _rules.RandomizedVidPidWeight, Triggered = false, Description = "Skipped due to reconnect dedup" },
                new() { Signal = "FastEnumeration", Points = 0, Weight = _rules.FastEnumerationWeight, Triggered = false, Description = "Skipped due to reconnect dedup" },
                new() { Signal = "SingleDeviceCombo", Points = 0, Weight = _rules.SingleDeviceComboWeight, Triggered = false, Description = "Skipped due to reconnect dedup" },
                new() { Signal = "KeystrokeTiming", Points = 0, Weight = _rules.KeystrokeTimingWeight, Triggered = false, Description = "Skipped due to reconnect dedup" }
            };
            return new DetectionResult
            {
                Group = group,
                TotalScore = 0,
                Level = RiskLevel.Low,
                Contributions = dedup,
                IsSuspicious = false,
                ShouldWarn = false,
                ShouldBlock = false,
                EvaluatedAt = DateTime.Now
            };
        }

        var contributions = new List<SignalContribution>();
        int total = 0;

        // Signal 1: Suspicious Combo — Mass Storage + HID Keyboard in same physical device group
        // This is high confidence: normal sticks are only Mass Storage, normal keyboards only HID
        var hasCombo = group.HasSuspiciousCombo;
        var comboPoints = hasCombo ? _rules.SuspiciousComboWeight : 0;
        contributions.Add(new SignalContribution
        {
            Signal = "SuspiciousCombo",
            Points = comboPoints,
            Weight = _rules.SuspiciousComboWeight,
            Triggered = hasCombo,
            Description = hasCombo
                ? $"Group contains both Mass Storage (0x08) and HID Keyboard (0x03/0x01/0x01) across {group.Devices.Count} sibling(s)"
                : "No Mass Storage + HID Keyboard combo in group"
        });
        total += comboPoints;

        // Signal 2: Mass Storage + generic HID (weaker than keyboard-specific, but still unusual)
        var hasMassPlusHid = !hasCombo && group.HasMassStorage && group.HasHid;
        var massHidPoints = hasMassPlusHid ? _rules.MassStoragePlusHidWeight : 0;
        contributions.Add(new SignalContribution
        {
            Signal = "MassStoragePlusHid",
            Points = massHidPoints,
            Weight = _rules.MassStoragePlusHidWeight,
            Triggered = hasMassPlusHid,
            Description = hasMassPlusHid
                ? $"Group has Mass Storage and generic HID (but not boot keyboard) across {group.Devices.Count} device(s)"
                : "No Mass Storage + generic HID"
        });
        total += massHidPoints;

        // Signal 3: HID Keyboard alone (low confidence, needs keystroke timing for confirmation)
        // A newly appearing HID Keyboard shortly after boot/connection is slightly suspicious,
        // but legitimate keyboards also appear this way. This signal alone should not trigger block.
        var hidAlone = !hasCombo && !hasMassPlusHid && group.HasHidKeyboard && group.Devices.Count == 1;
        var hidAlonePoints = hidAlone ? _rules.HidKeyboardAloneWeight : 0;
        contributions.Add(new SignalContribution
        {
            Signal = "HidKeyboardAlone",
            Points = hidAlonePoints,
            Weight = _rules.HidKeyboardAloneWeight,
            Triggered = hidAlone,
            Description = hidAlone
                ? $"Single HID Keyboard device (no Mass Storage). Requires keystroke timing for confirmation."
                : "Not a lone HID Keyboard"
        });
        total += hidAlonePoints;

        // Signal 4: Randomized / cloned VID/PID within group (evasion attempt)
        var hasRandomized = group.HasRandomizedVidPid;
        var randomizedPoints = hasRandomized ? _rules.RandomizedVidPidWeight : 0;
        contributions.Add(new SignalContribution
        {
            Signal = "RandomizedVidPid",
            Points = randomizedPoints,
            Weight = _rules.RandomizedVidPidWeight,
            Triggered = hasRandomized,
            Description = hasRandomized
                ? $"Group has {group.DistinctVidPidCount} distinct VID/PIDs on same port within {group.Spread.TotalMilliseconds:F0}ms (possible randomization)"
                : $"Single VID/PID ({group.DistinctVidPidCount})"
        });
        total += randomizedPoints;

        // Signal 5: Fast enumeration — multiple interfaces appeared very quickly (typical for BadUSB composite)
        var isFast = group.Devices.Count > 1 && group.Spread <= _rules.FastEnumerationThreshold;
        var fastPoints = isFast ? _rules.FastEnumerationWeight : 0;
        contributions.Add(new SignalContribution
        {
            Signal = "FastEnumeration",
            Points = fastPoints,
            Weight = _rules.FastEnumerationWeight,
            Triggered = isFast,
            Description = isFast
                ? $"Fast enumeration: {group.Devices.Count} interfaces in {group.Spread.TotalMilliseconds:F0}ms (threshold {_rules.FastEnumerationThresholdMs}ms)"
                : $"Spread {group.Spread.TotalMilliseconds:F0}ms (threshold {_rules.FastEnumerationThresholdMs}ms)"
        });
        total += fastPoints;

        var singleDeviceCombo = group.Devices.Any(d => d.HasSuspiciousCombo);
        var singlePoints = singleDeviceCombo && !hasCombo ? _rules.SingleDeviceComboWeight : 0;
        contributions.Add(new SignalContribution
        {
            Signal = "SingleDeviceCombo",
            Points = singlePoints,
            Weight = _rules.SingleDeviceComboWeight,
            Triggered = singlePoints > 0,
            Description = singleDeviceCombo && !hasCombo
                ? "Single PnP entity reports both Mass Storage and HID Keyboard (unusual single-device composite)"
                : singleDeviceCombo ? "Single device combo present (already counted)" : "No single-device combo"
        });
        total += singlePoints;

        // Keystroke timing — real data from analyzer if available
        var timingScore = 0;
        var timingDesc = "No keystroke data (no HID activity within observation window)";
        var timingTriggered = false;
        if (analyzer != null)
        {
            var ts = analyzer.GetScore(group);
            timingScore = Math.Clamp(ts.Points, 0, _rules.KeystrokeTimingWeight);
            timingDesc = $"{ts.Description} (samples={ts.SampleCount}, mean={ts.MeanMs:F1}ms, stddev={ts.StdDevMs:F1}ms)";
            timingTriggered = ts.Triggered;
        }

        contributions.Add(new SignalContribution
        {
            Signal = "KeystrokeTiming",
            Points = timingScore,
            Weight = _rules.KeystrokeTimingWeight,
            Triggered = timingTriggered,
            Description = timingDesc
        });
        total += timingScore;

        // Clamp 0-100
        total = Math.Clamp(total, 0, 100);

        var level = total switch
        {
            >= 75 => RiskLevel.Critical,
            >= 50 => RiskLevel.High,
            >= 25 => RiskLevel.Medium,
            _ => RiskLevel.Low
        };

        var isSuspicious = total >= _rules.WarningThreshold;
        var shouldWarn = total >= _rules.WarningThreshold;
        var shouldBlock = total >= _rules.BlockThreshold;

        return new DetectionResult
        {
            Group = group,
            TotalScore = total,
            Level = level,
            Contributions = contributions,
            IsSuspicious = isSuspicious,
            ShouldWarn = shouldWarn,
            ShouldBlock = shouldBlock
        };
    }

    /// <summary>
    /// Future hook for keystroke timing integration.
    /// Adds timing score to an existing result (returns new result).
    /// </summary>
    public DetectionResult WithKeystrokeTiming(DetectionResult baseResult, int timingScore, string timingDescription)
    {
        var clampedTiming = Math.Clamp(timingScore, 0, _rules.KeystrokeTimingWeight);
        var newContributions = baseResult.Contributions.ToList();
        // Replace placeholder
        var idx = newContributions.FindIndex(c => c.Signal == "KeystrokeTiming");
        if (idx >= 0) newContributions.RemoveAt(idx);
        newContributions.Add(new SignalContribution
        {
            Signal = "KeystrokeTiming",
            Points = clampedTiming,
            Weight = _rules.KeystrokeTimingWeight,
            Triggered = clampedTiming > 0,
            Description = timingDescription
        });

        var newTotal = Math.Clamp(baseResult.TotalScore + clampedTiming, 0, 100);
        var level = newTotal switch
        {
            >= 75 => RiskLevel.Critical,
            >= 50 => RiskLevel.High,
            >= 25 => RiskLevel.Medium,
            _ => RiskLevel.Low
        };

        return new DetectionResult
        {
            Group = baseResult.Group,
            TotalScore = newTotal,
            Level = level,
            Contributions = newContributions,
            IsSuspicious = newTotal >= _rules.WarningThreshold,
            ShouldWarn = newTotal >= _rules.WarningThreshold,
            ShouldBlock = newTotal >= _rules.BlockThreshold,
            EvaluatedAt = DateTime.Now
        };
    }
}
