namespace DuckGuard.Core.Models;

/// <summary>
/// USB Device/Interface Class Codes (USB-IF Defined Class Codes).
/// Siehe https://www.usb.org/defined-class-codes
/// Nur die für DuckGuard relevanten Codes sind dokumentiert.
/// </summary>
public enum UsbClassCode : byte
{
    /// <summary>Interface Descriptor: Use Interface descriptor</summary>
    UseInterface = 0x00,

    /// <summary>Audio</summary>
    Audio = 0x01,

    /// <summary>Communications and CDC Control</summary>
    Communications = 0x02,

    /// <summary>Human Interface Device (HID) - Tastatur, Maus</summary>
    Hid = 0x03,

    /// <summary>Physical</summary>
    Physical = 0x05,

    /// <summary>Image</summary>
    Image = 0x06,

    /// <summary>Printer</summary>
    Printer = 0x07,

    /// <summary>Mass Storage (USB-Stick, Rubber Ducky emuliert oft 0x08)</summary>
    MassStorage = 0x08,

    /// <summary>Hub</summary>
    Hub = 0x09,

    /// <summary>CDC-Data</summary>
    CdcData = 0x0A,

    /// <summary>Smart Card</summary>
    SmartCard = 0x0B,

    /// <summary>Content Security</summary>
    ContentSecurity = 0x0D,

    /// <summary>Video</summary>
    Video = 0x0E,

    /// <summary>Personal Healthcare</summary>
    PersonalHealthcare = 0x0F,

    /// <summary>Audio/Video</summary>
    AudioVideo = 0x10,

    /// <summary>Billboard</summary>
    Billboard = 0x11,

    /// <summary>USB Type-C Bridge</summary>
    TypeCBridge = 0x12,

    /// <summary>Diagnostic Device</summary>
    Diagnostic = 0xDC,

    /// <summary>Wireless Controller</summary>
    Wireless = 0xE0,

    /// <summary>Miscellaneous</summary>
    Miscellaneous = 0xEF,

    /// <summary>Application Specific</summary>
    ApplicationSpecific = 0xFE,

    /// <summary>Vendor Specific (oft bei BadUSB mit custom Firmware)</summary>
    VendorSpecific = 0xFF
}

/// <summary>
/// HID SubClass Codes (nur relevante).
/// </summary>
public enum HidSubClass : byte
{
    NoSubclass = 0x00,
    BootInterface = 0x01
}

/// <summary>
/// HID Protocol Codes für Boot Interface.
/// </summary>
public enum HidProtocol : byte
{
    None = 0x00,
    Keyboard = 0x01,
    Mouse = 0x02
}

/// <summary>
/// Mass Storage SubClass.
/// </summary>
public enum MassStorageSubClass : byte
{
    Rbc = 0x01,
    Atapi = 0x02,
    Qic157 = 0x03,
    Ufi = 0x04,
    Sff8070i = 0x05,
    Scsi = 0x06
}
