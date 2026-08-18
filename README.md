# DuckGuard — BadUSB Defense (Windows)

Real-time BadUSB defense for Windows (e.g., Rubber Ducky). Detects USB devices that present as both Mass Storage and HID Keyboard and inject keystrokes, scores them, and (from step 3) disables them at driver level.

> **Current state: Step 2 completed — Device Grouping + Suspicious Combo (group-level) + Confidence Scoring**
> - Step 1: USB monitoring via WMI (Win32_PnPEntity) ✓
> - Step 2.1-2.2: Grouping by ContainerId / LocationPaths / VID/PID + 500 ms window, group-level heuristic, scoring 0-100, whitelist integration ✓
> - Step 2.3: Keystroke timing (WH_KEYBOARD_LL hook, variance) — scaffolded, integration next
> - Step 3: Blocking via SetupAPI/CM_xxx — pending

All code, comments, logs and UI texts are in English.

---

## Project Structure

```
DuckGuard/
├── DuckGuard.sln
├── NuGet.Config
├── config/
│   ├── whitelist.json                 # Active whitelist (learningMode true on first start)
│   ├── whitelist.example.json
│   ├── detection-rules.json           # Scoring thresholds & grouping window
│   └── detection-rules.example.json
├── src/
│   ├── DuckGuard.Core/ (net8.0-windows)
│   │   ├── Models/
│   │   │   ├── UsbClassCodes.cs              # USB-IF class codes (0x08 Mass Storage, 0x03 HID, ...)
│   │   │   ├── UsbInterfaceInfo.cs           # Single interface descriptor
│   │   │   ├── UsbDeviceInfo.cs              # Full device + topology (ContainerId, LocationInfo, BaseLocationPath)
│   │   │   ├── UsbDeviceGroup.cs             # ★ Physical device group (aggregates MI_xx siblings)
│   │   │   └── UsbEventType.cs
│   │   ├── Monitoring/
│   │   │   ├── IUsbMonitor.cs
│   │   │   ├── WmiUsbMonitor.cs              # Real-time WMI EventWatcher
│   │   │   ├── UsbDeviceEnumerator.cs        # Snapshot of connected devices
│   │   │   ├── UsbDescriptorParser.cs        # VID/PID/serial + class parsing + topology enrichment
│   │   │   └── UsbTopologyResolver.cs        # ★ Registry + cfgmgr32 (ContainerId, LocationPaths)
│   │   ├── Detection/
│   │   │   ├── UsbDeviceGrouper.cs           # ★ Groups by ContainerId / BaseLocationPath / VIDPID + 500 ms
│   │   │   ├── SuspicionScorer.cs            # ★ Scores group 0-100 (combo, randomized, fast enum)
│   │   │   ├── DetectionRules.cs             # Configurable thresholds/weights
│   │   │   └── DetectionResult.cs            # Score, level, per-signal contributions
│   │   ├── Logging/FileLogger.cs
│   │   └── Config/WhitelistConfig.cs         # JSON whitelist + group-aware learning
│   └── DuckGuard.App/ (WinExe, WinForms tray)
│       ├── Program.cs                        # Entry: learning mode, monitor, grouping, console/tray switch (English)
│       ├── TrayApplicationContext.cs         # NotifyIcon, balloon tips, status/groups dialogs (English)
│       └── app.manifest (requireAdministrator)
```

---

## Step 1 — USB Event Monitoring

**WMI queries via `System.Management`:**

```csharp
// Arrival / Removal
SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_PnPEntity'
SELECT * FROM __InstanceDeletionEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_PnPEntity'
```

**Snapshot:**

```csharp
SELECT ... FROM Win32_PnPEntity WHERE DeviceID LIKE 'USB%'
SELECT ... FROM Win32_PnPEntity WHERE Service='HidUsb'
```

**Descriptor parsing (`UsbDescriptorParser.cs:11`):**

- VID/PID/REV via `VID_XXXX` / `PID_XXXX` regex, serial = part after last `\`
- Interface classes from `CompatibleID`: `USB\Class_08&SubClass_06&Prot_50` (Mass Storage), `USB\Class_03&SubClass_01&Prot_01` (HID Keyboard), `USB\COMPAT_VID_...&Class_03...` handled, `DevClass_*` ignored, deduplicated to most specific per class
- Fallback via `Service`: `USBSTOR` → Mass Storage, `HidUsb` → HID, `USBHUB3` → Hub
- Topology enrichment via `UsbTopologyResolver.cs:11`:
  - Registry `HKLM\SYSTEM\CurrentControlSet\Enum\<DeviceID>` for `ContainerID`, `LocationInformation`, `Address`
  - `cfgmgr32!CM_Get_DevNode_Property` for `DEVPKEY_Device_LocationPaths` (`PCIROOT(0)#PCI(1400)#USBROOT(0)#USB(5)` and `#USBMI(0)` suffix for MI children) and `DEVPKEY_Device_ContainerId`
  - `BaseLocationPath` = first `LocationPaths` entry without `#USBMI(...)` — identifies physical port

---

## Step 2 — Detection (Grouping + Suspicious Combo)

### 1. Device Grouping (`UsbDeviceGrouper.cs:12`, `UsbDeviceGroup.cs:1`)

Composite BadUSB (Rubber Ducky style) exposes Mass Storage and HID Keyboard as separate sibling devices (`MI_00`, `MI_01`…) under same VID/PID. Some tools randomize/clone VID/PID to evade grouping.

Grouping correlates by:

- **ContainerId** (`DEVPKEY_Device_ContainerId`) — strongest, same physical device (covers MI_xx siblings even with randomized VID/PID sharing container)
- **BaseLocationPath** (`PCIROOT...#USB(5)` without MI suffix) + **500 ms window** — same physical port within 500 ms considered same device even if VID/PID differs (protection against randomized/cloned IDs)
- **VID/PID** + 500 ms window (fallback when topology unavailable)
- **ParentIdPrefix** (`6&10d525f&0`) as additional hint

`UsbDeviceGroup.cs:1` aggregates:

```csharp
class UsbDeviceGroup {
  IReadOnlyList<UsbDeviceInfo> Devices
  DateTime FirstSeen, LastSeen; TimeSpan Spread
  Guid? ContainerId; string? BaseLocationPath
  IReadOnlyList<UsbInterfaceInfo> AggregatedInterfaces
  bool HasMassStorage, HasHidKeyboard, HasSuspiciousCombo
  bool HasRandomizedVidPid; int DistinctVidPidCount
}
```

`UsbDeviceGrouper` is thread-safe, maintains `ActiveGroups` (within `GroupingWindow` 500 ms, `GroupCompletionTimeout` 2 s) and `CompletedGroups`. Events `GroupUpdated` / `GroupCompleted`. Snapshot grouping via `BuildGroupsFromSnapshot`.

**Real-world snapshot (28 devices → 8 groups):**

```
Group 7a475829 [VID_1038&PID_1622] Loc=PCIROOT(0)#PCI(1400)#USBROOT(0)#USB(5) Devices=6 Spread=115ms Interfaces=[HID ...]
  Members: USB\VID_1038&PID_1622\5&... (parent usbccgp), MI_00..MI_04
Group 0447b049 [VID_046D&PID_C08B] Loc=...#USB(6) Devices=4 Spread=29ms Interfaces=[HID Mouse + ...]
Group e081eb47 [VID_352F&PID_010C] ... Devices=3
```

Synthetic BadUSB test: Mass Storage `MI_00` + HID Keyboard `MI_01` same `ContainerId` within 100 ms → correctly grouped, `HasSuspiciousCombo=true`.

Randomized test: `VID_AAAA&PID_1111` (Mass Storage) + `VID_BBBB&PID_2222` (HID Keyboard) same `BaseLocationPath` within 200 ms but different `ContainerId` → correctly grouped via port+time, `HasRandomizedVidPid=true`.

### 2. Heuristic: Suspicious Combo (group-level) (`SuspicionScorer.cs:1`)

Previously `HasSuspiciousCombo` was per-device (rare). Now group-level:

- **Contains both Mass Storage (Class 0x08) and HID Keyboard (Class 0x03/Sub 0x01/Prot 0x01) across siblings? → high confidence**

Additional signals used for scoring:

| Signal | Weight | Trigger |
|---|---|---|
| `SuspiciousCombo` | 70 | Mass Storage + HID Keyboard in same group |
| `MassStoragePlusHid` | 40 | Mass Storage + generic HID (not boot keyboard) |
| `HidKeyboardAlone` | 20 | Single HID Keyboard alone (low, needs keystroke timing) |
| `RandomizedVidPid` | 15 | >1 distinct VID/PID in group (evasion) |
| `FastEnumeration` | 10 | Multiple interfaces in ≤200 ms |
| `KeystrokeTiming` | 40 | Placeholder for next iteration |

### 4. Confidence Scoring (`DetectionResult.cs:1`, `DetectionRules.cs:1`)

Combined score 0-100, thresholds configurable in `config/detection-rules.json`:

```json
{
  "groupingWindowMs": 500,
  "groupCompletionTimeoutMs": 2000,
  "warningThreshold": 50,
  "blockThreshold": 75,
  "suspiciousComboWeight": 70,
  "randomizedVidPidWeight": 15,
  "fastEnumerationThresholdMs": 200
}
```

`DetectionResult` contains `TotalScore`, `Level` (Low/Medium/High/Critical), `ShouldWarn`/`ShouldBlock`, and per-signal `SignalContribution` (points, weight, description) for auditability. Every signal is logged.

Example synthetic BadUSB: `SuspiciousCombo 70 + FastEnumeration 10 = 80/100 Critical → suspicious`, randomized variant: `70 + 15 + 10 = 95 Critical`.

No blocking in step 2 — only scoring + logging for verification. Step 3 will use `ShouldBlock`.

### 5. Whitelist Interaction (`WhitelistConfig.cs:1`)

- Groups/devices on whitelist bypass heuristics completely: `IsWhitelisted(group)` checks `PrimaryVendorId/ProductId` or any member.
- Learning mode now whitelists groups: `LearnFromGroups` enumerates distinct VID/PIDs across groups (covers topology-aware snapshot).
- Detection bypass logged: `Whitelisted device arrived, skipping heuristics`.

### 3. Keystroke Timing (next)

Scaffolded: `SuspicionScorer.WithKeystrokeTiming` will add `KeystrokeTiming` points (0-40) based on inter-key variance (human 80-300 ms irregular, injection <20 ms constant) for N=15 samples within 10 s after arrival. Hook via `WH_KEYBOARD_LL` pending.

---

## Build & Run

**Prerequisites:** Windows 10/11, .NET SDK 8.0.424+, Administrator (manifest `requireAdministrator`).

```powershell
dotnet restore
dotnet build -c Release
# bin: src/DuckGuard.Core/bin/Release/net8.0-windows/DuckGuard.Core.dll
#      src/DuckGuard.App/bin/Release/net8.0-windows/DuckGuard.exe
```

**Tray (default):**

```powershell
.\src\DuckGuard.App\bin\Release\net8.0-windows\DuckGuard.exe
# Shield = active, Warning = suspicious group (score >=50)
# Right-click: Show status, Show connected devices, Show device groups, Open log, Open whitelist, Open detection rules
```

**Console (debug):**

```powershell
.\src\DuckGuard.App\bin\Release\net8.0-windows\DuckGuard.exe --console
# [ARRIVAL] + Group ... score ... SUSPICIOUS, [GROUP COMPLETE], [WHITELISTED]
```

---

## Config Files

- `config/whitelist.json` (portable) or `%ProgramData%\DuckGuard\whitelist.json` — `learningMode` auto-whitelists snapshot on first start.
- `config/detection-rules.json` — grouping window, thresholds, weights (see `detection-rules.example.json`).

---

## Logging (`FileLogger.cs:1`)

Path `%ProgramData%\DuckGuard\logs\duckguard.log` fallback `.\logs\duckguard.log`.

```
2026-08-28 21:45:00.123 [INFO] [DETECTION] Group 6618a6c7 score=80/100 level=CRITICAL action=BLOCK (would block in step 3) trigger=USB\VID_1234&PID_5678&MI_01...
2026-08-28 21:45:00.124 [INFO]   Signal SuspiciousCombo: +70 (weight 70) triggered=True - Group contains both Mass Storage...
2026-08-28 21:45:00.124 [WARN] Suspicious group detected: Group 6618a6c7 ... score 80 (CRITICAL)
```

Thread-safe, never crashes main.

---

## Verification (this machine)

```
Found 28 real devices -> 8 physical groups (ContainerId + BaseLocationPath, 500 ms)
Synthetic BadUSB same ContainerId Mass Storage + HID Keyboard -> grouped, score 80 Critical PASS
Randomized VID/PID same port within 200ms -> grouped via BaseLocationPath, score 95 PASS
Single HID mouse alone -> score 0 Low, not suspicious PASS
Whitelist bypass for group -> correctly skipped PASS
Learning mode for groups -> 1 distinct VID/PID learned PASS
DetectionRules save/reload -> PASS
Build: succeeded 0 Warning(s)
WmiUsbMonitor live test: Start/Stop without exception, 28 initial
```

---

## Next Steps

**Step 2.3 — Keystroke Timing:** `WH_KEYBOARD_LL` hook, inter-key timing variance, stddev of last N=15 keystrokes, add 0-40 points via `SuspicionScorer.WithKeystrokeTiming`.

**Step 3 — Blocking:** `CM_Disable_DevNode` / `SetupDiChangeState(DICS_DISABLE)` (not `CM_Request_Device_Eject`), no brick, tray stays red, re-enable via whitelist.

---

## Notes

- WMI `WITHIN 1` is poll-based (1 s latency). For sub-second detection `CM_Register_Notification` will be added.
- Registry `Enum` main key readable without admin; `Properties\{...}\LocationPaths` needs cfgmgr32 (used).
- `app.manifest` requires admin — needed for WMI + future disabling.

## License

Internal project.
