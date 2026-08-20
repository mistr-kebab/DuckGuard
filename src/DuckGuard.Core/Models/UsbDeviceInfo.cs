namespace DuckGuard.Core.Models;

/// <summary>
/// Complete information about a detected USB device.
/// Built from WMI (Win32_PnPEntity) and HardwareID/CompatibleID descriptors,
/// enriched with physical topology data (ContainerId, LocationInfo, LocationPaths).
/// </summary>
public sealed class UsbDeviceInfo
{
    /// <summary>PNP Device ID (e.g., "USB\VID_1234&PID_5678\ABC123")</summary>
    public required string DeviceId { get; init; }

    /// <summary>Instance ID (often identical to DeviceId)</summary>
    public string InstanceId => DeviceId;

    /// <summary>Display name from WMI (e.g., "USB Input Device")</summary>
    public string? Name { get; init; }

    /// <summary>Description from WMI</summary>
    public string? Description { get; init; }

    /// <summary>Manufacturer from WMI</summary>
    public string? Manufacturer { get; init; }

    /// <summary>Service / driver name (e.g., "USBSTOR", "HidUsb")</summary>
    public string? Service { get; init; }

    /// <summary>Status from WMI (e.g., "OK", "Error")</summary>
    public string? Status { get; init; }

    /// <summary>Class GUID</summary>
    public string? ClassGuid { get; init; }

    /// <summary>Vendor ID (4-digit hex, e.g., "1234")</summary>
    public string? VendorId { get; init; }

    /// <summary>Product ID (4-digit hex)</summary>
    public string? ProductId { get; init; }

    /// <summary>Serial number / instance suffix (part after last \\)</summary>
    public string? SerialNumber { get; init; }

    /// <summary>Revision (e.g., "0100")</summary>
    public string? Revision { get; init; }

    /// <summary>Detection timestamp</summary>
    public DateTime DetectedAt { get; init; } = DateTime.Now;

    /// <summary>Hardware IDs from WMI (e.g., "USB\VID_1234&PID_5678&REV_0100")</summary>
    public IReadOnlyList<string> HardwareIds { get; init; } = Array.Empty<string>();

    /// <summary>Compatible IDs from WMI (contains interface classes: "USB\Class_08&...")</summary>
    public IReadOnlyList<string> CompatibleIds { get; init; } = Array.Empty<string>();

    /// <summary>Parsed interface descriptors from CompatibleIds/HardwareIds</summary>
    public IReadOnlyList<UsbInterfaceInfo> Interfaces { get; init; } = Array.Empty<UsbInterfaceInfo>();

    /// <summary>Raw WMI properties for debugging</summary>
    public IReadOnlyDictionary<string, object?> RawProperties { get; init; } = new Dictionary<string, object?>();

    // --- Physical topology (for grouping) ---

    /// <summary>
    /// Location information from registry / DEVPKEY_Device_LocationInfo.
    /// Examples: "Port_#0005.Hub_#0001" for composite parents,
    /// "0000.0014.0000.006.000.000.000.000.000" for MI/HID children.
    /// Used as fallback grouping key when VID/PID is randomized.
    /// </summary>
    public string? LocationInfo { get; init; }

    /// <summary>
    /// Location paths from DEVPKEY_Device_LocationPaths.
    /// Examples: "PCIROOT(0)#PCI(1400)#USBROOT(0)#USB(5)" and
    /// "PCIROOT(0)#PCI(1400)#USBROOT(0)#USB(6)#USBMI(0)" for MI children.
    /// The base path without "#USBMI(...)" identifies the physical port.
    /// </summary>
    public IReadOnlyList<string> LocationPaths { get; init; } = Array.Empty<string>();

    /// <summary>
    /// Normalized base location path (LocationPaths[0] without MI suffix) for grouping.
    /// For non-MI devices it equals the full path; for MI children it strips "#USBMI(x)".
    /// Devices sharing the same base path are on the same physical USB port.
    /// </summary>
    public string? BaseLocationPath => GetBaseLocationPath();

    /// <summary>Container ID (DEVPKEY_Device_ContainerId) - groups all interfaces of the same physical device</summary>
    public Guid? ContainerId { get; init; }

    /// <summary>Base Container ID (fallback)</summary>
    public Guid? BaseContainerId { get; init; }

    /// <summary>Bus number (e.g., 0)</summary>
    public int? BusNumber { get; init; }

    /// <summary>Address on bus (e.g., 5)</summary>
    public int? Address { get; init; }

    /// <summary>ParentIdPrefix from registry (e.g., "6&10d525f&0")</summary>
    public string? ParentIdPrefix { get; init; }

    // --- Derived heuristic flags (for step 2) ---

    /// <summary>
    /// Whether the device is a composite device.
    /// True if multiple interfaces in same PnP entity OR Service == usbccgp.
    /// For composite devices, interfaces are split across MI_xx children (e.g., MI_00=HID, MI_01=Mass Storage).
    /// Group-level detection via UsbDeviceGroup is required for those.
    /// </summary>
    public bool IsComposite => Interfaces.Count > 1
                               || Service?.Equals("usbccgp", StringComparison.OrdinalIgnoreCase) == true;

    /// <summary>Has a Mass Storage interface?</summary>
    public bool HasMassStorageInterface => Interfaces.Any(i => i.IsMassStorage);

    /// <summary>Has a HID-Keyboard interface? (Boot Protocol Keyboard)</summary>
    public bool HasHidKeyboardInterface => Interfaces.Any(i => i.IsHidKeyboard);

    /// <summary>Has any HID interface?</summary>
    public bool HasHidInterface => Interfaces.Any(i => i.IsHid);

    /// <summary>
    /// Suspicious combination on single device: Mass Storage + HID Keyboard at the same time?
    /// This is warning signal 1 (unusual combination). Rare for single PnP entity;
    /// most BadUSB uses sibling MI devices, so group-level check is needed (see UsbDeviceGroup).
    /// </summary>
    public bool HasSuspiciousCombo => HasMassStorageInterface && HasHidKeyboardInterface;

    /// <summary>
    /// Short ID for logging/whitelist: "VID_XXXX&PID_XXXX"
    /// </summary>
    public string VidPid => VendorId != null && ProductId != null
        ? $"VID_{VendorId}&PID_{ProductId}"
        : DeviceId;

    private string? GetBaseLocationPath()
    {
        if (LocationPaths.Count == 0) return null;
        var raw = LocationPaths[0];
        // Strip MI suffix: "...#USBMI(0)" -> "..."
        var idx = raw.IndexOf("#USBMI(", StringComparison.OrdinalIgnoreCase);
        return idx >= 0 ? raw.Substring(0, idx) : raw;
    }

    public override string ToString()
    {
        var vidPid = VidPid;
        var name = Name ?? Description ?? "Unknown USB Device";
        var ifaces = Interfaces.Count > 0 ? string.Join(", ", Interfaces) : "Unknown Interfaces";
        var loc = LocationInfo != null ? $" Loc={LocationInfo}" : "";
        return $"{name} [{vidPid}] - {ifaces}{loc}";
    }
}
