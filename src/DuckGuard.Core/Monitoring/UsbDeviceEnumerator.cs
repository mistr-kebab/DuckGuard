using System.Management;
using DuckGuard.Core.Models;

namespace DuckGuard.Core.Monitoring;

/// <summary>
/// Enumeriert alle aktuell verbundenen USB-Geräte via WMI.
/// Nützlich für:
/// - Initialen Snapshot beim Start (vor WMI-Event-Subscription)
/// - Lernmodus: Automatisch alle aktuell verbundenen Geräte whitelisten
/// - Debugging / Diagnose
/// </summary>
public static class UsbDeviceEnumerator
{
    /// <summary>
    /// Liefert alle aktuell verbundenen USB-Geräte.
    /// Query: SELECT * FROM Win32_PnPEntity WHERE DeviceID LIKE 'USB%'
    /// Zusätzlich werden HID-Geräte mit HID\VID_ berücksichtigt (USB-Tastaturen).
    /// </summary>
    public static IReadOnlyList<UsbDeviceInfo> EnumerateCurrentDevices()
    {
        var result = new List<UsbDeviceInfo>();

        try
        {
            // Primär: Alle PnP-Entities, die USB im DeviceID haben
            // WMI LIKE ist case-insensitive, braucht aber WQL-Syntax
            using var searcher = new ManagementObjectSearcher(
                "SELECT DeviceID, PNPDeviceID, Name, Description, Manufacturer, Service, Status, ClassGuid, HardwareID, CompatibleID " +
                "FROM Win32_PnPEntity WHERE DeviceID LIKE 'USB%'");

            foreach (ManagementBaseObject obj in searcher.Get())
            {
                using (obj)
                {
                    var device = UsbDescriptorParser.TryParseFromWmi(obj);
                    if (device != null)
                        result.Add(device);
                }
            }

            // Sekundär: HID-Geräte, die über USB angeschlossen sind (Service=HidUsb)
            // Diese tauchen nicht unter USB\ auf, sondern als HID\VID_... oder HID\...
            // Sie sind aber relevant, weil BadUSB sich als HID ausgibt.
            using var hidSearcher = new ManagementObjectSearcher(
                "SELECT DeviceID, PNPDeviceID, Name, Description, Manufacturer, Service, Status, ClassGuid, HardwareID, CompatibleID " +
                "FROM Win32_PnPEntity WHERE Service = 'HidUsb'");

            foreach (ManagementBaseObject obj in hidSearcher.Get())
            {
                using (obj)
                {
                    var deviceId = obj["DeviceID"] as string;
                    if (string.IsNullOrEmpty(deviceId)) continue;

                    // Deduplizierung: Falls bereits über USB-Query gefunden
                    if (result.Any(d => d.DeviceId.Equals(deviceId, StringComparison.OrdinalIgnoreCase)))
                        continue;

                    var device = UsbDescriptorParser.TryParseFromWmi(obj);
                    if (device != null)
                        result.Add(device);
                }
            }

            // Tertiär: USBSTOR (Mass Storage) – für vollständige Abdeckung von Rubber-Ducky-Combo-Geräten
            using var storSearcher = new ManagementObjectSearcher(
                "SELECT DeviceID, PNPDeviceID, Name, Description, Manufacturer, Service, Status, ClassGuid, HardwareID, CompatibleID " +
                "FROM Win32_PnPEntity WHERE Service = 'USBSTOR'");

            foreach (ManagementBaseObject obj in storSearcher.Get())
            {
                using (obj)
                {
                    var deviceId = obj["DeviceID"] as string;
                    if (string.IsNullOrEmpty(deviceId)) continue;
                    if (result.Any(d => d.DeviceId.Equals(deviceId, StringComparison.OrdinalIgnoreCase)))
                        continue;

                    var device = UsbDescriptorParser.TryParseFromWmi(obj);
                    if (device != null)
                        result.Add(device);
                }
            }
        }
        catch (ManagementException)
        {
            // WMI nicht verfügbar – leere Liste zurückgeben, Fehler wird über Monitor gemeldet
        }

        return result;
    }

    /// <summary>
    /// Hilfsmethode: Enumeriert nur via Win32_USBControllerDevice (Assoziationsklasse).
    /// Liefert die DeviceIDs aller USB-Geräte, die an einem USB-Controller hängen.
    /// Nützlich als alternative Validierung.
    /// </summary>
    public static IReadOnlyList<string> EnumerateUsbControllerDeviceIds()
    {
        var ids = new List<string>();
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT Dependent FROM Win32_USBControllerDevice");
            foreach (ManagementBaseObject obj in searcher.Get())
            {
                using (obj)
                {
                    var dependent = obj["Dependent"] as string;
                    if (!string.IsNullOrEmpty(dependent))
                        ids.Add(dependent);
                }
            }
        }
        catch { /* ignore */ }
        return ids;
    }
}
