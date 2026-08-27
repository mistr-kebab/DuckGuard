# DuckGuard — Manual Test Checklist

Use this checklist for threshold tuning on real hardware. Run with `--verbose --console` or open Dashboard → Blocked Devices to see live verbose scoring and `logs/scoring-history.csv` for post-analysis.

> **How to run verbose diagnostics**
> ```powershell
> .\src\DuckGuard.App\bin\Release\net8.0-windows\DuckGuard.exe --console --verbose
> # or tray: detection-rules.json set "verboseLogging": true
> ```
> Every group logs **all** signals with raw values (e.g., `SuspiciousCombo 0`, `KeyMean 180`, `StdDev 70.9`) even when `Score < warningThreshold`. Export via Dashboard → Settings → Export or `scoringHistory.ExportToFile("scoring.csv")`.

---

## Test Cases

| # | Device / Scenario | Expected Interfaces | Expected Score | Expected Action | Check |
|---|---|---|---|---|---|
| 1 | **Normal USB keyboard** (single HID Keyboard, e.g., Logitech K120) — plug, wait 5s, no typing | `HID Keyboard (03/01/01)` alone, `HasHidKeyboard` true | 20 (`HidKeyboardAlone`) + timing 0-2 → **20-22 Low** | No block, no warning (below 50) | ☐ |
| 2 | **Normal USB mouse** (HID Mouse 03/01/02) | `HID Mouse` alone | 0 Low | No block/warning | ☐ |
| 3 | **USB stick (Mass Storage only)** — e.g., Kingston DataTraveler | `Mass Storage 08/06/50` alone | 0 Low | No block | ☐ |
| 4 | **Composite without keyboard** — Webcam+Mic (e.g., EMEET Nova 4K: `Audio 01` + `Video 0E` + `HID` generic) | `Audio` + `Video` (+ HID generic, not keyboard) | `MassStoragePlusHid` 0 (no mass storage) → 0-10 Low, or 40 if mass+generic HID (unlikely here) | No block | ☐ |
| 5 | **Real BadUSB if available** — Digispark / Flipper Zero / Raspberry Pi Pico with DuckyScript payload (emulates `Mass Storage + HID Keyboard` + injects keys at <20ms) | `Mass Storage 08` + `HID Keyboard 03/01/01`, fast enum ≤200ms, key timing stddev <20 mean <50 | **80-100 Critical** (`70+10+15+40`) → `ShouldBlock` | **Auto-block** all siblings, balloon `Device blocked`, entry in `config/blocked-devices.json`, dashboard Blocked Devices | ☐ |
| 6 | **Bluetooth HID dongle** — USB Bluetooth radio (e.g., CSR 0A12) + Bluetooth mouse/keyboard paired via dongle. Test: pair, disconnect mouse (turn off), reconnect 3× within 10s each | First connect: `HID` via `ContainerId` same as dongle → initially 20 Low. Reconnects: same `ContainerId`/`BaseLocationPath` within 30s → **ReconnectDedup** 0 Low (not re-scored) | No new warning/block on each reconnect (only first) | ☐ |
| 7 | **Docking station** — Dock (e.g., Dell WD19) with mouse (USB 6), keyboard (USB 7), webcam (USB 8) plugged into dock, all enumerated within ~500ms window | 3 independent physical groups: mouse `HID Mouse`, keyboard `HID Keyboard` (20), webcam `Video+Audio`. Each has **distinct** `ContainerId` and **distinct** `BaseLocationPath` (`...USB(6)` vs `...USB(7)` etc.) → **not grouped** despite same time window | Each 0-20 Low, **not** merged into one `MassStorage+HID` suspicious group; log shows `Grouping check: ... BaseLocationPath differs ... — NOT grouping (docking)` | ☐ |
| 8 | **Bluetooth dongle multiple reconnects** — repeat #6 but with rapid 5 reconnects, verify log `Bluetooth reconnect dedup ... marking as reconnect` | Same as #6 | No score inflation | ☐ |
| 9 | **Docking station with BadUSB hidden** — Dock + normal mouse/keyboard + one BadUSB stick that is `Mass Storage+HID` on port 5 of dock (same `BaseLocationPath ...USB(5)`, same `ContainerId` for its MI_xx) + normal webcam on port 8 | BadUSB group: `Mass Storage+HID` → 80-100 Critical → block. Normal peripherals: separate groups Low. Log shows `MERGED ... Container ...` for BadUSB, `NOT grouping (docking)` for others | Only BadUSB blocked | ☐ |

### How to verify
- **Blocked re-apply after restart:** Block a device → `config/blocked-devices.json` contains entry → restart app → log `Re-applying persisted block ...` and `REBLOCKED`, device stays `Disabled` in Device Manager.
- **Unblock:** Dashboard → Blocked Devices → `Unblock` → `EnableGroup` → device re-enables, entry removed, `config/blocked-devices.json` updated.
- **Unblock+Whitelist:** Same but also adds `VID:PID` to `config/whitelist.json`; replug same device → `WHITELISTED` no scoring.
- **Threshold tuning:** Edit `config/detection-rules.json` `warningThreshold`/`blockThreshold` or Dashboard → Settings → Save thresholds → next `Score` uses new values (e.g., lower `blockThreshold` 65 to make warning 60 block). All weights hot-reloadable.
- **Autostart:** Dashboard Settings → `Start with Windows` checked → `Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name DuckGuard` shows `"...DuckGuard.exe"`; unchecked → removed.
- **Verbose CSV:** After test run, `logs/scoring-history.csv` contains `Timestamp,GroupId,Score,Level,SuspiciousCombo,...,KeyMeanMs,KeyStdDevMs,Reason` for last 200 events.

---

## Known Limitations

- **Gaming keyboards with macro replay** (e.g., Corsair, SteelSeries Engine, Logitech G Hub macros) can produce very regular timing (stddev <20, mean <50) for a short burst that looks like automated injection. This may trigger `KeystrokeTiming` 30-40 points on a lone `HID Keyboard` (20 → total 50-60) and push it over `warningThreshold`. **Recommendation:** Add such keyboards to whitelist (`Dashboard → Whitelist → Add VID:PID` or `config/whitelist.json`) if you use macro replay regularly. No code fix planned; timing thresholds are intentionally sensitive for BadUSB (real attack is <20ms constant).

- **Bluetooth reconnect storms:** If a Bluetooth peripheral is flaky and reconnects many times per minute with HID, dedup suppresses scoring for 30s per parent. This prevents false positives but could theoretically hide a real BadUSB that reuses the same dongle's ContainerId — in practice BadUSB uses distinct VID/PID and would still be caught via `SuspiciousCombo` on first connect before dedup.

- **Docking stations with shared ContainerId:** Some docks expose all downstream devices under a single `ContainerId` (rare). If that happens, independent peripherals could be grouped despite exact `BaseLocationPath` check. Workaround: whitelist the dock's peripherals or increase `groupingWindowMs` → 300ms to reduce coincidental grouping.

- **WH_KEYBOARD_LL hook** requires a message loop (tray mode) and admin for `CM_Disable_DevNode`. Console `--console` without tray still works but hook needs `Application.Run` loop — for headless test use `--verbose` and simulated `SendKeys` in <20ms bursts.

---

## Tuning Guidance

If legitimate devices sit close to threshold in verbose CSV (e.g., normal keyboard 22, webcam 15), increase `warningThreshold` to 55 or decrease `hidKeyboardAloneWeight` from 20 to 15 in `detection-rules.json` and re-test without rebuild. All weights in `SuspicionScorer` are configurable: `suspiciousComboWeight`, `massStoragePlusHidWeight`, `hidKeyboardAloneWeight`, `randomizedVidPidWeight`, `fastEnumerationWeight`, `singleDeviceComboWeight`, `keystrokeTimingWeight`.
