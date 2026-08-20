using DuckGuard.Core.Models;

namespace DuckGuard.Core.Monitoring;

/// <summary>
/// Interface für USB-Monitoring.
/// Implementierungen liefern Echtzeit-Events für neu angeschlossene/entfernte USB-Geräte.
/// </summary>
public interface IUsbMonitor : IDisposable
{
    /// <summary>Wird ausgelöst, wenn ein neues USB-Gerät erkannt wurde.</summary>
    event EventHandler<UsbDeviceEventArgs>? DeviceArrived;

    /// <summary>Wird ausgelöst, wenn ein USB-Gerät entfernt wurde.</summary>
    event EventHandler<UsbDeviceEventArgs>? DeviceRemoved;

    /// <summary>Wird bei internen Fehlern ausgelöst (z.B. WMI-Verbindung verloren).</summary>
    event EventHandler<ErrorEventArgs>? ErrorOccurred;

    /// <summary>Ob der Monitor aktuell aktiv ist.</summary>
    bool IsRunning { get; }

    /// <summary>Startet das Monitoring.</summary>
    void Start();

    /// <summary>Stoppt das Monitoring.</summary>
    void Stop();

    /// <summary>Liefert einen Snapshot aller aktuell verbundenen USB-Geräte.</summary>
    IReadOnlyList<UsbDeviceInfo> GetCurrentDevices();
}
