using DuckGuard.Core.Models;

namespace DuckGuard.Core.Detection;

/// <summary>
/// Result of scoring a device group for BadUSB suspicion.
/// </summary>
public sealed class DetectionResult
{
    public required UsbDeviceGroup Group { get; init; }
    public required int TotalScore { get; init; } // 0-100
    public required RiskLevel Level { get; init; }
    public required IReadOnlyList<SignalContribution> Contributions { get; init; }
    public required bool IsSuspicious { get; init; }
    public required bool ShouldWarn { get; init; }
    public required bool ShouldBlock { get; init; }
    public DateTime EvaluatedAt { get; init; } = DateTime.Now;

    public override string ToString()
    {
        var contrib = string.Join(", ", Contributions.Select(c => $"{c.Signal}={c.Points}"));
        return $"Score {TotalScore}/100 [{Level}] Suspicious={IsSuspicious} Warn={ShouldWarn} Block={ShouldBlock} | {contrib} | {Group}";
    }

    public string ToDetailedString()
    {
        var lines = Contributions.Select(c =>
            $"  - {c.Signal,-30} +{c.Points,2} : {c.Description} (weight={c.Weight}, triggered={c.Triggered})");
        return $"Detection Result for {Group.GroupId[..8]}:\n" +
               $" Score: {TotalScore}/100  Level: {Level}  Suspicious: {IsSuspicious}\n" +
               $" Group: {Group}\n" +
               $" Contributions:\n{string.Join("\n", lines)}\n" +
               $" EvaluatedAt: {EvaluatedAt:O}";
    }
}

public enum RiskLevel
{
    Low = 0,
    Medium = 1,
    High = 2,
    Critical = 3
}

public sealed class SignalContribution
{
    public required string Signal { get; init; }
    public required int Points { get; init; }
    public required int Weight { get; init; }
    public required bool Triggered { get; init; }
    public required string Description { get; init; }
}
