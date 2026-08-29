# DuckGuard

BadUSB defense for Windows. Detects USB devices that pretend to be a keyboard (e.g. Rubber Ducky) and blocks them before they can inject keystrokes.

![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)

## What it does

- Watches USB plug/unplug in real time (WMI `Win32_PnPEntity`)
- Groups composite devices by `ContainerId` / `BaseLocationPath` so `Mass Storage + HID Keyboard` on the same stick is caught even with randomized VID/PID
- Scores each device group (0-100) on suspicious combo, fast enumeration, randomized IDs and keystroke timing
- Blocks the whole group at driver level (`CM_Disable_DevNode`) when the score hits the block threshold, or just warns

No key content is ever logged — only timing between keystrokes.

## Install

**Installer (recommended)**
```powershell
.\build-installer.ps1
# → dist\DuckGuard-Setup-0.5.0.exe
```
Run the setup, choose folder, optionally “Start with Windows” and desktop icon. Requires admin (manifest).

**Portable**
```powershell
dotnet publish src\DuckGuard.App\DuckGuard.App.csproj -c Release -o publish
.\publish\DuckGuard.exe          # tray only
.\publish\DuckGuard.exe --console --verbose  # with console logging
```
On first run DuckGuard creates a Start Menu shortcut so `Win → DuckGuard` finds it.

## Usage

DuckGuard lives in the tray (shield icon). Click `Open DuckGuard` for the dashboard:

- **Blocked Devices** — what was blocked and why, `Unblock` / `Unblock + Whitelist`
- **USB Devices** — all connected devices grouped by physical port, with live score
- **Whitelist** — add/remove trusted `VID:PID`
- **Settings** — `warning` / `block` thresholds, theme (Light/Dark/System), autostart, learning mode
- **About** — version, GitHub link

Tray shows a balloon when something is blocked or suspicious — click it opens the dashboard.

Console mode is useful for tuning:
```powershell
DuckGuard.exe --console --verbose
# verbose logs every signal with raw values, even below threshold
# CSV history: logs/scoring-history.csv via ScoringHistory
```

## Configuration

All files live in `config\` next to the exe or `%ProgramData%\DuckGuard\` (portable vs installed):

- `whitelist.json` — trusted `VID:PID` (learning mode auto-fills on first run)
- `detection-rules.json` — `groupingWindowMs`, `warningThreshold`/`blockThreshold`, all weights; hot-reload without rebuild
- `blocked-devices.json` — persisted blocks, re-applied after reboot/replug

Edit via dashboard or directly in JSON. Logs go to `%ProgramData%\DuckGuard\logs\duckguard.log`.

## How it works

1. **Monitoring** — `WmiUsbMonitor` subscribes to `__InstanceCreationEvent`/`DeletionEvent` on `Win32_PnPEntity`, parses `VID/PID/Serial` and interface classes (`USB\Class_08`, `USB\Class_03&SubClass_01&Prot_01`) from `CompatibleID`.
2. **Grouping** — `UsbDeviceGrouper` merges `MI_xx` siblings by `ContainerId` or exact `BaseLocationPath` within 500 ms (prevents docking-station over-grouping, handles randomized IDs). Bluetooth reconnects on the same parent within 30 s are de-duplicated.
3. **Scoring** — `SuspicionScorer` 0-100, `KeystrokeTimingAnalyzer` (`WH_KEYBOARD_LL`, 15 samples, `stddev <20` + `mean <50` = injection, ring buffer, hook only while HID groups are observed).
4. **Blocking** — `DeviceBlocker` disables every sibling via `CM_Disable_DevNode` (retry, `IsSafeToBlock` failsafe for last keyboard), `EnableGroup` for unblock.

More details and manual test checklist in [`docs/TESTING.md`](docs/TESTING.md).

## Build

```powershell
dotnet restore
dotnet build -c Release
dotnet publish src\DuckGuard.App\DuckGuard.App.csproj -c Release
```

Requires .NET 8 SDK, Windows 10/11, admin for blocking.

## License

MIT — see [LICENSE](LICENSE).
