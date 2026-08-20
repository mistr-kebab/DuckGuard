namespace DuckGuard.Core.Models;

/// <summary>
/// Repräsentiert eine einzelne USB-Interface-Deskriptor-Information.
/// Bei Composite-Geräten (z.B. BadUSB: Mass Storage + HID Keyboard) gibt es mehrere Interfaces.
/// WMI liefert diese über CompatibleID / HardwareID als "USB\\Class_xx&SubClass_xx&Prot_xx".
/// </summary>
public sealed record UsbInterfaceInfo
{
    /// <summary>USB Class Code (z.B. 0x08 = Mass Storage, 0x03 = HID)</summary>
    public required byte ClassCode { get; init; }

    /// <summary>SubClass Code</summary>
    public required byte SubClassCode { get; init; }

    /// <summary>Protocol Code</summary>
    public required byte ProtocolCode { get; init; }

    /// <summary>Menschenlesbarer Klassenname</summary>
    public string ClassName => GetClassName(ClassCode);

    /// <summary>Roh-String aus WMI (z.B. "USB\\Class_08&SubClass_06&Prot_50")</summary>
    public string? RawCompatibleId { get; init; }

    /// <summary>Ist dieses Interface ein Mass-Storage-Interface?</summary>
    public bool IsMassStorage => ClassCode == (byte)UsbClassCode.MassStorage;

    /// <summary>Ist dieses Interface ein HID-Keyboard? (Class 03, SubClass 01, Protocol 01)</summary>
    public bool IsHidKeyboard => ClassCode == (byte)UsbClassCode.Hid
                                 && SubClassCode == (byte)HidSubClass.BootInterface
                                 && ProtocolCode == (byte)HidProtocol.Keyboard;

    /// <summary>Ist dieses Interface generell HID?</summary>
    public bool IsHid => ClassCode == (byte)UsbClassCode.Hid;

    public override string ToString()
        => $"{ClassName} (Class 0x{ClassCode:X2}, Sub 0x{SubClassCode:X2}, Prot 0x{ProtocolCode:X2})";

    private static string GetClassName(byte code) => code switch
    {
        (byte)UsbClassCode.Hid => "HID",
        (byte)UsbClassCode.MassStorage => "Mass Storage",
        (byte)UsbClassCode.Hub => "Hub",
        (byte)UsbClassCode.VendorSpecific => "Vendor Specific",
        (byte)UsbClassCode.Audio => "Audio",
        (byte)UsbClassCode.Video => "Video",
        (byte)UsbClassCode.Printer => "Printer",
        (byte)UsbClassCode.Communications => "Communications",
        (byte)UsbClassCode.Wireless => "Wireless",
        (byte)UsbClassCode.UseInterface => "Use Interface",
        _ => $"Class 0x{code:X2}"
    };
}
