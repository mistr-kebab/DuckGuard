namespace DuckGuard.Core.Models;

/// <summary>
/// Art des USB-Events, wie es von WMI gemeldet wird.
/// </summary>
public enum UsbEventType
{
    /// <summary>Gerät wurde angeschlossen</summary>
    Arrival,

    /// <summary>Gerät wurde entfernt</summary>
    Removal,

    /// <summary>Gerät wurde modifiziert (z.B. Treiberstatus geändert)</summary>
    Modification
}

/// <summary>
/// Event-Args für USB-Geräte-Events.
/// Enthält das erkannte Gerät und den Event-Typ.
/// </summary>
public sealed class UsbDeviceEventArgs : EventArgs
{
    public required UsbDeviceInfo Device { get; init; }
    public required UsbEventType EventType { get; init; }
    public DateTime Timestamp { get; init; } = DateTime.Now;
}
