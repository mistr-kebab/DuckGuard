using System.Management;
using DuckGuard.Core.Models;

namespace DuckGuard.Core.Monitoring;

/// <summary>
/// Echtzeit USB-Monitoring via WMI (System.Management).
/// Nutzt __InstanceCreationEvent / __InstanceDeletionEvent auf Win32_PnPEntity.
/// Filtert auf USB-relevante Geräte und parst Deskriptoren via <see cref="UsbDescriptorParser"/>.
/// </summary>
/// <remarks>
/// WMI-Queries:
/// - Arrival:    SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_PnPEntity'
/// - Removal:    SELECT * FROM __InstanceDeletionEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_PnPEntity'
/// Anschließend wird über <see cref="UsbDescriptorParser.IsUsbRelevant"/> gefiltert.
/// Alternative (performanter aber weniger detailliert): Win32_USBHub / Win32_USBControllerDevice.
/// Hier wird bewusst Win32_PnPEntity genutzt, da es HardwareID/CompatibleID (Interface Classes) liefert.
/// </remarks>
public sealed class WmiUsbMonitor : IUsbMonitor
{
    private readonly TimeSpan _pollingInterval;
    private ManagementEventWatcher? _arrivalWatcher;
    private ManagementEventWatcher? _removalWatcher;
    private bool _disposed;
    private bool _isRunning;

    /// <summary>
    /// Optionaler Filter: Nur Geräte mit USB-Bezug melden.
    /// Standard: true (empfohlen, reduziert Log-Spam).
    /// </summary>
    public bool FilterUsbOnly { get; set; } = true;

    public bool IsRunning => _isRunning;

    public event EventHandler<UsbDeviceEventArgs>? DeviceArrived;
    public event EventHandler<UsbDeviceEventArgs>? DeviceRemoved;
    public event EventHandler<ErrorEventArgs>? ErrorOccurred;

    /// <param name="pollingInterval">
    /// WMI WITHIN-Intervall. Kleinere Werte = schnellere Erkennung, mehr Last.
    /// Empfohlen: 1 Sekunde für BadUSB (Angriff erfolgt in ms, aber WMI-Polling ist limitiert).
    /// Für sub-Sekunden-Erkennung wäre später ein Wechsel zu CM_Notifications (SetupAPI) nötig.
    /// </param>
    public WmiUsbMonitor(TimeSpan? pollingInterval = null)
    {
        _pollingInterval = pollingInterval ?? TimeSpan.FromSeconds(1);
    }

    public void Start()
    {
        if (_disposed) throw new ObjectDisposedException(nameof(WmiUsbMonitor));
        if (_isRunning) return;

        try
        {
            // WQL: Win32_PnPEntity Creation/Deletion.
            // Hinweis: WMI liefert TargetInstance als ManagementBaseObject mit allen Properties.
            var intervalSec = Math.Max(1, (int)_pollingInterval.TotalSeconds);

            var arrivalQuery = new WqlEventQuery(
                $"SELECT * FROM __InstanceCreationEvent WITHIN {intervalSec} WHERE TargetInstance ISA 'Win32_PnPEntity'");

            var removalQuery = new WqlEventQuery(
                $"SELECT * FROM __InstanceDeletionEvent WITHIN {intervalSec} WHERE TargetInstance ISA 'Win32_PnPEntity'");

            _arrivalWatcher = new ManagementEventWatcher(arrivalQuery);
            _removalWatcher = new ManagementEventWatcher(removalQuery);

            _arrivalWatcher.EventArrived += OnArrivalEvent;
            _removalWatcher.EventArrived += OnRemovalEvent;

            _arrivalWatcher.Start();
            _removalWatcher.Start();

            _isRunning = true;
        }
        catch (Exception ex)
        {
            ErrorOccurred?.Invoke(this, new ErrorEventArgs(ex));
            throw;
        }
    }

    public void Stop()
    {
        if (!_isRunning) return;

        try
        {
            if (_arrivalWatcher != null)
            {
                _arrivalWatcher.EventArrived -= OnArrivalEvent;
                _arrivalWatcher.Stop();
                _arrivalWatcher.Dispose();
                _arrivalWatcher = null;
            }

            if (_removalWatcher != null)
            {
                _removalWatcher.EventArrived -= OnRemovalEvent;
                _removalWatcher.Stop();
                _removalWatcher.Dispose();
                _removalWatcher = null;
            }
        }
        catch (Exception ex)
        {
            ErrorOccurred?.Invoke(this, new ErrorEventArgs(ex));
        }
        finally
        {
            _isRunning = false;
        }
    }

    public IReadOnlyList<UsbDeviceInfo> GetCurrentDevices()
        => UsbDeviceEnumerator.EnumerateCurrentDevices();

    private void OnArrivalEvent(object sender, EventArrivedEventArgs e)
    {
        try
        {
            var targetInstance = e.NewEvent["TargetInstance"] as ManagementBaseObject;
            if (targetInstance == null) return;

            var device = UsbDescriptorParser.TryParseFromWmi(targetInstance, DateTime.Now);
            if (device == null) return;

            // FilterUsbOnly wird bereits im Parser via IsUsbRelevant geprüft.
            // Falls der Parser null liefert, wurde gefiltert.
            // Zusätzlicher harter Filter, falls Parser-Konfiguration geändert wird:
            if (FilterUsbOnly && !IsConsideredUsb(device))
                return;

            DeviceArrived?.Invoke(this, new UsbDeviceEventArgs
            {
                Device = device,
                EventType = UsbEventType.Arrival,
                Timestamp = DateTime.Now
            });
        }
        catch (Exception ex)
        {
            ErrorOccurred?.Invoke(this, new ErrorEventArgs(ex));
        }
    }

    private void OnRemovalEvent(object sender, EventArrivedEventArgs e)
    {
        try
        {
            var targetInstance = e.NewEvent["TargetInstance"] as ManagementBaseObject;
            if (targetInstance == null) return;

            var device = UsbDescriptorParser.TryParseFromWmi(targetInstance, DateTime.Now);
            if (device == null) return;

            if (FilterUsbOnly && !IsConsideredUsb(device))
                return;

            DeviceRemoved?.Invoke(this, new UsbDeviceEventArgs
            {
                Device = device,
                EventType = UsbEventType.Removal,
                Timestamp = DateTime.Now
            });
        }
        catch (Exception ex)
        {
            ErrorOccurred?.Invoke(this, new ErrorEventArgs(ex));
        }
    }

    private static bool IsConsideredUsb(UsbDeviceInfo device)
    {
        // DeviceId beginnt mit USB / HID\VID / USBSTOR
        if (device.DeviceId.StartsWith("USB", StringComparison.OrdinalIgnoreCase)) return true;
        if (device.DeviceId.StartsWith("HID\\VID", StringComparison.OrdinalIgnoreCase)) return true;
        if (device.Service != null && device.Service.Equals("HidUsb", StringComparison.OrdinalIgnoreCase)) return true;
        if (device.HardwareIds.Any(h => h.StartsWith("USB", StringComparison.OrdinalIgnoreCase))) return true;
        return false;
    }

    public void Dispose()
    {
        if (_disposed) return;
        Stop();
        _disposed = true;
        GC.SuppressFinalize(this);
    }
}
