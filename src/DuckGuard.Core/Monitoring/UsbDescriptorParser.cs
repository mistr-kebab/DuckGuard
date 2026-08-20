using System.Management;
using System.Text.RegularExpressions;
using DuckGuard.Core.Models;

namespace DuckGuard.Core.Monitoring;

/// <summary>
/// Parst USB-Deskriptoren aus WMI-Daten (Win32_PnPEntity).
/// Liest Device Class, Interface Class, VID/PID/Seriennummer aus DeviceID und CompatibleIDs.
/// </summary>
public static partial class UsbDescriptorParser
{
    // Regex für VID/PID aus DeviceID: USB\VID_XXXX&PID_XXXX[&REV_XXXX]\SERIAL
    [GeneratedRegex(@"VID_([0-9A-Fa-f]{4})", RegexOptions.Compiled)]
    private static partial Regex VidRegex();

    [GeneratedRegex(@"PID_([0-9A-Fa-f]{4})", RegexOptions.Compiled)]
    private static partial Regex PidRegex();

    [GeneratedRegex(@"REV_([0-9A-Fa-f]{4})", RegexOptions.Compiled)]
    private static partial Regex RevRegex();

    // Regex für Interface-Klassen: USB\Class_XX&SubClass_XX&Prot_XX
    // Beispiele: USB\Class_08&SubClass_06&Prot_50 (Mass Storage SCSI), USB\Class_03&SubClass_01&Prot_01 (HID Keyboard)
    [GeneratedRegex(@"Class_([0-9A-Fa-f]{2})", RegexOptions.Compiled)]
    private static partial Regex ClassRegex();

    [GeneratedRegex(@"SubClass_([0-9A-Fa-f]{2})", RegexOptions.Compiled)]
    private static partial Regex SubClassRegex();

    [GeneratedRegex(@"Prot_([0-9A-Fa-f]{2})", RegexOptions.Compiled)]
    private static partial Regex ProtRegex();

    /// <summary>
    /// Erstellt ein UsbDeviceInfo aus einem WMI ManagementBaseObject (Win32_PnPEntity).
    /// </summary>
    public static UsbDeviceInfo? TryParseFromWmi(ManagementBaseObject wmiObject, DateTime? detectedAt = null)
    {
        try
        {
            var deviceId = wmiObject["DeviceID"] as string
                        ?? wmiObject["PNPDeviceID"] as string;

            if (string.IsNullOrWhiteSpace(deviceId))
                return null;

            // Nur USB-Geräte (optional, kann auch HID\VID_... sein, die über USB angeschlossen sind)
            // Wir akzeptieren USB\*, HID\VID_*, USBSTOR\*
            if (!IsUsbRelevant(deviceId, wmiObject))
                return null;

            var hardwareIds = ExtractStringArray(wmiObject["HardwareID"]);
            var compatibleIds = ExtractStringArray(wmiObject["CompatibleID"]);

            // VID/PID/REV aus DeviceID parsen
            var vid = ExtractVid(deviceId) ?? ExtractVidFromArray(hardwareIds);
            var pid = ExtractPid(deviceId) ?? ExtractPidFromArray(hardwareIds);
            var rev = ExtractRev(deviceId) ?? ExtractRevFromArray(hardwareIds);

            // Seriennummer = letzter Teil nach letztem Backslash in DeviceID
            var serial = ExtractSerial(deviceId);

            // Interfaces aus CompatibleIDs + HardwareIDs parsen
            var interfaces = ParseInterfaces(compatibleIds, hardwareIds);

            // Falls keine Interface-Info über CompatibleID verfügbar, versuche Fallback über Service/Class
            if (interfaces.Count == 0)
            {
                var fallback = InferInterfaceFromService(wmiObject["Service"] as string, wmiObject["ClassGuid"] as string);
                if (fallback != null)
                    interfaces = new List<UsbInterfaceInfo> { fallback };
            }

            var rawProps = new Dictionary<string, object?>();
            foreach (var prop in wmiObject.Properties)
            {
                try { rawProps[prop.Name] = prop.Value; } catch { /* ignore */ }
            }

            // Enrich with physical topology (ContainerId, LocationInfo, LocationPaths) for grouping
            // Registry + cfgmgr32; failure is non-fatal (grouping will fall back to VID/PID + time window)
            var topo = UsbTopologyResolver.TryResolve(deviceId);
            if (topo == null)
                topo = UsbTopologyResolver.TryResolveFromRegistry(deviceId);

            return new UsbDeviceInfo
            {
                DeviceId = deviceId,
                Name = wmiObject["Name"] as string,
                Description = wmiObject["Description"] as string,
                Manufacturer = wmiObject["Manufacturer"] as string,
                Service = wmiObject["Service"] as string,
                Status = wmiObject["Status"] as string,
                ClassGuid = wmiObject["ClassGuid"] as string,
                VendorId = vid?.ToUpperInvariant(),
                ProductId = pid?.ToUpperInvariant(),
                SerialNumber = serial,
                Revision = rev?.ToUpperInvariant(),
                DetectedAt = detectedAt ?? DateTime.Now,
                HardwareIds = hardwareIds,
                CompatibleIds = compatibleIds,
                Interfaces = interfaces,
                RawProperties = rawProps,
                LocationInfo = topo?.LocationInfo,
                LocationPaths = topo?.LocationPaths ?? Array.Empty<string>(),
                ContainerId = topo?.ContainerId,
                BaseContainerId = topo?.BaseContainerId,
                BusNumber = topo?.BusNumber,
                Address = topo?.Address,
                ParentIdPrefix = topo?.ParentIdPrefix
            };
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Parst USB-Interface-Informationen aus CompatibleIDs / HardwareIDs.
    /// Berücksichtigt:
    /// - DevClass_* (Device Class) wird ignoriert – nur Interface-Class (Class_*) ist relevant.
    /// - Pro PnP-Entity wird auf die spezifischste Variante dedupliziert (z.B. Class_03&SubClass_01&Prot_02 statt Class_03).
    /// - Mehrfach-Interfaces bei Composite-Geräten werden als separate MI_xx Devices gemeldet, daher pro Entity meist 0-1 Ergebnis.
    /// </summary>
    public static IReadOnlyList<UsbInterfaceInfo> ParseInterfaces(
        IReadOnlyList<string> compatibleIds,
        IReadOnlyList<string> hardwareIds)
    {
        // Key: ClassCode -> best entry (höchste Spezifität)
        var bestByClass = new Dictionary<byte, (UsbInterfaceInfo info, int specificity)>();

        // Beide Quellen kombinieren, CompatibleIDs zuerst (enthalten Class_xx häufiger)
        var allIds = compatibleIds.Concat(hardwareIds);

        foreach (var id in allIds)
        {
            if (string.IsNullOrWhiteSpace(id)) continue;
            // DevClass ist Device-Klasse (z.B. bei Composite Parents), nicht Interface-Klasse
            if (id.Contains("DevClass_", StringComparison.OrdinalIgnoreCase))
                continue;
            if (!id.Contains("Class_", StringComparison.OrdinalIgnoreCase)) continue;

            var classMatch = ClassRegex().Match(id);
            if (!classMatch.Success) continue;

            var classCode = Convert.ToByte(classMatch.Groups[1].Value, 16);
            // Class 0x00 (UseInterface) bei Composite-Parents ist nichtssagend – nur behalten wenn keine andere Info vorhanden
            // Wird später via IsComposite-Fallback behandelt; hier nicht als echtes Interface zählen wenn nur 00
            // Aber für MI_xx Kinder mit HID etc. bleibt 03 etc. erhalten

            var subClassMatch = SubClassRegex().Match(id);
            var protMatch = ProtRegex().Match(id);

            byte subClass = 0;
            byte prot = 0;
            int specificity = 1; // Class immer vorhanden

            if (subClassMatch.Success)
            {
                subClass = Convert.ToByte(subClassMatch.Groups[1].Value, 16);
                specificity++;
            }
            if (protMatch.Success)
            {
                prot = Convert.ToByte(protMatch.Groups[1].Value, 16);
                specificity++;
            }

            // Bevorzuge spezifischste Variante pro ClassCode
            if (bestByClass.TryGetValue(classCode, out var existing))
            {
                if (specificity <= existing.specificity) continue;
            }

            bestByClass[classCode] = (new UsbInterfaceInfo
            {
                ClassCode = classCode,
                SubClassCode = subClass,
                ProtocolCode = prot,
                RawCompatibleId = id
            }, specificity);
        }

        // Filter: Wenn nur Class 0x00 (UseInterface) übrig bleibt und es ein Composite-Parent ist,
        // dann lieber leer zurückgeben – der Aufrufer nutzt Fallback/Service.
        if (bestByClass.Count == 1 && bestByClass.ContainsKey(0x00))
        {
            // Prüfe ob es nur die 00-Einträge waren (z.B. USB\DevClass_00 wurde bereits gefiltert,
            // aber USB\Class_00 könnte theoretisch vorkommen). Für jetzt als leer betrachten,
            // damit IsComposite korrekt via usbccgp erkannt wird und nicht 6x UseInterface.
            // Wir geben leer zurück, Fallback InferInterfaceFromService greift dann ggf.
            return Array.Empty<UsbInterfaceInfo>();
        }

        // Falls mehrere Classes vorhanden (z.B. echtes Composite Single-Device ohne MI_xx – selten),
        // alle behalten, sortiert nach ClassCode
        return bestByClass.Values.Select(v => v.info).OrderBy(i => i.ClassCode).ToList();
    }

    /// <summary>
    /// Prüft, ob das Gerät USB-relevant ist.
    /// Akzeptiert: USB\*, USBSTOR\*, HID\VID_*, auch generische PnP-Geräte mit USB-Verweis.
    /// </summary>
    private static bool IsUsbRelevant(string deviceId, ManagementBaseObject wmi)
    {
        // Direkter USB-Pfad
        if (deviceId.StartsWith("USB", StringComparison.OrdinalIgnoreCase))
            return true;

        // HID-Geräte, die über USB angeschlossen sind (z.B. HID\VID_... ), haben oft Service "HidUsb"
        var service = wmi["Service"] as string;
        if (service != null && (service.Equals("HidUsb", StringComparison.OrdinalIgnoreCase)
                             || service.Equals("usbhub", StringComparison.OrdinalIgnoreCase)
                             || service.Equals("USBSTOR", StringComparison.OrdinalIgnoreCase)
                             || service.Equals("usbccgp", StringComparison.OrdinalIgnoreCase))) // USB Generic Parent (Composite)
            return true;

        // HardwareIDs enthalten oft USB\...
        var hids = wmi["HardwareID"] as string[];
        if (hids != null && hids.Any(h => h?.StartsWith("USB", StringComparison.OrdinalIgnoreCase) == true))
            return true;

        return false;
    }

    private static UsbInterfaceInfo? InferInterfaceFromService(string? service, string? classGuid)
    {
        // Fallback: Wenn kein Class_xx vorhanden, aber Service bekannt ist
        // USBHUB3 (USB 3.0 Hub) ebenfalls berücksichtigen
        return service?.ToUpperInvariant() switch
        {
            "USBSTOR" => new UsbInterfaceInfo { ClassCode = (byte)UsbClassCode.MassStorage, SubClassCode = 0x06, ProtocolCode = 0x50, RawCompatibleId = $"Inferred from Service={service}" },
            "HIDUSB" => new UsbInterfaceInfo { ClassCode = (byte)UsbClassCode.Hid, SubClassCode = 0x00, ProtocolCode = 0x00, RawCompatibleId = $"Inferred from Service={service}" },
            "USBHUB" or "USBHUB3" or "USBHUB3_DEVICE" => new UsbInterfaceInfo { ClassCode = (byte)UsbClassCode.Hub, SubClassCode = 0x00, ProtocolCode = 0x00, RawCompatibleId = $"Inferred from Service={service}" },
            _ => null
        };
    }

    private static IReadOnlyList<string> ExtractStringArray(object? value)
    {
        if (value is string[] arr) return arr.Where(s => !string.IsNullOrWhiteSpace(s)).ToArray();
        if (value is string s) return new[] { s };
        return Array.Empty<string>();
    }

    private static string? ExtractVid(string deviceId)
    {
        var m = VidRegex().Match(deviceId);
        return m.Success ? m.Groups[1].Value : null;
    }

    private static string? ExtractPid(string deviceId)
    {
        var m = PidRegex().Match(deviceId);
        return m.Success ? m.Groups[1].Value : null;
    }

    private static string? ExtractRev(string deviceId)
    {
        var m = RevRegex().Match(deviceId);
        return m.Success ? m.Groups[1].Value : null;
    }

    private static string? ExtractVidFromArray(IReadOnlyList<string> ids)
    {
        foreach (var id in ids)
        {
            var v = ExtractVid(id);
            if (v != null) return v;
        }
        return null;
    }

    private static string? ExtractPidFromArray(IReadOnlyList<string> ids)
    {
        foreach (var id in ids)
        {
            var v = ExtractPid(id);
            if (v != null) return v;
        }
        return null;
    }

    private static string? ExtractRevFromArray(IReadOnlyList<string> ids)
    {
        foreach (var id in ids)
        {
            var v = ExtractRev(id);
            if (v != null) return v;
        }
        return null;
    }

    private static string? ExtractSerial(string deviceId)
    {
        // DeviceID Format: USB\VID_XXXX&PID_XXXX\Serial  oder USB\VID_XXXX&PID_XXXX&MI_00\Serial
        // Serial ist alles nach dem letzten '\'
        var lastSlash = deviceId.LastIndexOf('\\');
        if (lastSlash >= 0 && lastSlash < deviceId.Length - 1)
        {
            var candidate = deviceId.Substring(lastSlash + 1);
            // VID/PID-Teil ausschließen (wenn kein Serial vorhanden, enthält der Teil VID_)
            if (!candidate.Contains("VID_", StringComparison.OrdinalIgnoreCase))
                return candidate;
        }
        return null;
    }
}
