using System.Diagnostics;
using DuckGuard.App.Dashboard;
using DuckGuard.Core.Blocking;
using DuckGuard.Core.Config;
using DuckGuard.Core.Detection;
using DuckGuard.Core.Logging;
using DuckGuard.Core.Monitoring;
using DuckGuard.Core.Models;

namespace DuckGuard.App;

/// <summary>
/// WinForms ApplicationContext for the tray icon.
/// No main window - runs in system tray only.
/// Status: normal (shield) / suspicious (warning). Blocking will be added in step 4.
/// Supports group-level detection + keystroke timing (step 3) with English UI.
/// </summary>
public sealed class TrayApplicationContext : ApplicationContext
{
    private readonly WmiUsbMonitor _monitor;
    private readonly FileLogger _logger;
    private readonly WhitelistConfig _config;
    private readonly string _configPath;
    private readonly UsbDeviceGrouper? _grouper;
    private readonly SuspicionScorer? _scorer;
    private readonly DetectionRules? _rules;
    private readonly KeystrokeTimingAnalyzer? _analyzer;
    private readonly DeviceBlocker? _blocker;
    private readonly BlockedDeviceStore? _blockedStore;
    private readonly HashSet<string> _blockedGroups = new();
    private DashboardForm? _dashboard;
    private string _pendingBalloonAction = "";
    private readonly NotifyIcon _trayIcon;
    private readonly ContextMenuStrip _contextMenu;
    private readonly Icon _iconNormal;
    private readonly Icon _iconBlocked;

    public TrayApplicationContext(WmiUsbMonitor monitor, FileLogger logger, WhitelistConfig config, string configPath)
        : this(monitor, logger, config, configPath, null, null, null, null) { }

    public TrayApplicationContext(
        WmiUsbMonitor monitor,
        FileLogger logger,
        WhitelistConfig config,
        string configPath,
        UsbDeviceGrouper? grouper,
        SuspicionScorer? scorer,
        DetectionRules? rules)
        : this(monitor, logger, config, configPath, grouper, scorer, rules, null) { }

    public TrayApplicationContext(
        WmiUsbMonitor monitor,
        FileLogger logger,
        WhitelistConfig config,
        string configPath,
        UsbDeviceGrouper? grouper,
        SuspicionScorer? scorer,
        DetectionRules? rules,
        KeystrokeTimingAnalyzer? analyzer,
        DeviceBlocker? blocker = null,
        BlockedDeviceStore? blockedStore = null)
    {
        _monitor = monitor;
        _logger = logger;
        _config = config;
        _configPath = configPath;
        _grouper = grouper;
        _scorer = scorer;
        _rules = rules;
        _analyzer = analyzer;
        _blocker = blocker;
        _blockedStore = blockedStore;
        if (_blockedStore != null)
            foreach (var e in _blockedStore.Entries) _blockedGroups.Add(e.GroupId);

        _iconNormal = SystemIcons.Shield;
        _iconBlocked = SystemIcons.Warning;

        _contextMenu = BuildContextMenu();

        _trayIcon = new NotifyIcon
        {
            Icon = _iconNormal,
            Text = "DuckGuard - BadUSB protection active",
            ContextMenuStrip = _contextMenu,
            Visible = true
        };

        _trayIcon.DoubleClick += (_, _) => OpenDashboard("Blocked Devices");
        _trayIcon.BalloonTipClicked += (_, _) => HandleBalloonClick();

        _monitor.DeviceArrived += OnDeviceArrived;
        _monitor.DeviceRemoved += OnDeviceRemoved;
        _monitor.ErrorOccurred += OnMonitorError;

        if (_grouper != null)
            _grouper.GroupCompleted += OnGroupCompleted;

        if (_analyzer != null)
            _analyzer.TimingUpdated += OnTimingUpdated;

        _logger.Info("Tray icon initialized.");
        UpdateTrayTooltip();
    }

    private ContextMenuStrip BuildContextMenu()
    {
        var menu = new ContextMenuStrip();

        var openItem = new ToolStripMenuItem("Open DuckGuard", null, (_, _) => OpenDashboard("Blocked Devices"))
        {
            Font = new Font(menu.Font, FontStyle.Bold)
        };
        var statusItem = new ToolStripMenuItem("Show status...", null, (_, _) => ShowStatusDialog());
        var logItem = new ToolStripMenuItem("Open log file", null, (_, _) => OpenLogFile());
        var configItem = new ToolStripMenuItem("Open whitelist", null, (_, _) => OpenWhitelist());
        var rulesItem = new ToolStripMenuItem("Open detection rules", null, (_, _) => OpenDetectionRules());
        var devicesItem = new ToolStripMenuItem("Show connected devices", null, (_, _) => ShowConnectedDevices());
        var groupsItem = new ToolStripMenuItem("Show device groups", null, (_, _) => ShowGroups());
        var blockedItem = new ToolStripMenuItem("Blocked devices", null, (_, _) => OpenDashboard("Blocked Devices"));
        var separator1 = new ToolStripSeparator();
        var aboutItem = new ToolStripMenuItem("About DuckGuard", null, (_, _) => ShowAbout());
        var separator2 = new ToolStripSeparator();
        var exitItem = new ToolStripMenuItem("Exit", null, (_, _) => ExitApplication());

        menu.Items.AddRange(new ToolStripItem[]
        {
            openItem, statusItem, new ToolStripSeparator(),
            devicesItem, groupsItem, blockedItem, logItem, configItem, rulesItem, separator1,
            aboutItem, separator2, exitItem
        });

        return menu;
    }

    public void OpenDashboard(string tabName)
    {
        if (_blockedStore == null || _config == null || _rules == null || _blocker == null) return;
        if (_dashboard == null || _dashboard.IsDisposed)
        {
            _dashboard = new DashboardForm(_blockedStore, _config, _configPath, _rules, DetectionRules.GetDefaultPath(), _blocker, _grouper, _scorer, _analyzer);
            _dashboard.FormClosed += (_, _) => _dashboard = null;
        }
        if (!_dashboard.Visible) _dashboard.Show();
        _dashboard.WindowState = FormWindowState.Normal;
        _dashboard.BringToFront();
        _dashboard.Activate();
        _dashboard.SelectTab(tabName);
    }

    private void HandleBalloonClick()
    {
        if (_pendingBalloonAction == "blocked" || _pendingBalloonAction == "warning")
            OpenDashboard("Blocked Devices");
        else
            ShowStatusDialog();
        _pendingBalloonAction = "";
    }

    private void OnDeviceArrived(object? sender, UsbDeviceEventArgs e)
    {
        var dev = e.Device;

        if (_grouper != null && _scorer != null)
        {
            if (_config.IsWhitelisted(dev))
            {
                _logger.Info($"Whitelisted device arrived, skipping heuristics: {dev.DeviceId} [{dev.VidPid}]");
                if (InvokeRequired) BeginInvoke(UpdateTrayTooltip);
                else UpdateTrayTooltip();
                return;
            }

            var group = _grouper.AddDevice(dev);

            if (_config.IsWhitelisted(group))
            {
                _logger.Info($"Whitelisted group, skipping heuristics: {group}");
                return;
            }

            if ((group.HasHidKeyboard || group.HasHid) && _analyzer != null)
                _analyzer.RegisterGroup(group);

            var result = _scorer.Score(group, _analyzer);
            LogDetectionResult(result, dev);

            // Threshold handling: auto-block only if ShouldBlock and not already blocked
            if (result.ShouldBlock)
                TryBlockGroup(group, result);

            if (InvokeRequired)
                BeginInvoke(() => HandleGroupUi(group, result, dev));
            else
                HandleGroupUi(group, result, dev);
        }
        else
        {
            var isWhitelisted = _config.IsWhitelisted(dev.VendorId, dev.ProductId);
            var suspicious = dev.HasSuspiciousCombo;
            var msg = BuildDeviceLogLine(dev, isWhitelisted, suspicious);
            _logger.LogDevice(suspicious ? "SUSPICIOUS_ARRIVAL" : "ARRIVAL", dev.DeviceId, msg);

            if (InvokeRequired)
                BeginInvoke(() => HandleArrivalUi(dev, isWhitelisted, suspicious));
            else
                HandleArrivalUi(dev, isWhitelisted, suspicious);
        }
    }

    private void OnTimingUpdated(object? sender, TimingUpdatedEventArgs e)
    {
        if (_grouper == null || _scorer == null || _analyzer == null) return;

        var group = _grouper.GetActiveGroups().FirstOrDefault(g => g.GroupId == e.GroupId)
                 ?? _grouper.GetAllGroups().FirstOrDefault(g => g.GroupId == e.GroupId);
        if (group == null) return;
        if (_config.IsWhitelisted(group)) return;

        var result = _scorer.Score(group, _analyzer);
        LogDetectionResult(result, group.Devices.Last());

        if (result.ShouldBlock)
            TryBlockGroup(group, result);

        if (result.IsSuspicious)
        {
            if (InvokeRequired)
                BeginInvoke(() => HandleGroupUi(group, result, group.Devices.Last()));
            else
                HandleGroupUi(group, result, group.Devices.Last());
        }
    }

    private bool InvokeRequired => _trayIcon.ContextMenuStrip?.InvokeRequired == true;
    private void BeginInvoke(Action a) => _trayIcon.ContextMenuStrip?.BeginInvoke(a);

    private void TryBlockGroup(UsbDeviceGroup group, DetectionResult result)
    {
        if (_blocker == null)
        {
            _logger.Info($"[BLOCK] Would block group {group.GroupId[..8]} score {result.TotalScore} (no blocker configured)");
            return;
        }
        if (_blockedGroups.Contains(group.GroupId)) return;
        if (!result.ShouldBlock) return;
        if (_config.IsWhitelisted(group)) return;

        if (!_blocker.IsSafeToBlock(group))
        {
            _logger.Warn($"BLOCK suppressed by failsafe for group {group.GroupId[..8]} — only keyboard, would leave system without input");
            if (InvokeRequired)
                BeginInvoke(() => ShowFailsafeWarning(group, result));
            else
                ShowFailsafeWarning(group, result);
            return;
        }

        var topSignals = string.Join(", ", result.Contributions.Where(c => c.Triggered).OrderByDescending(c => c.Points).Take(2).Select(c => c.Signal));
        _logger.Info($"BLOCK triggered for group {group.GroupId[..8]} score {result.TotalScore} reason [{topSignals}]");
        var results = _blocker.DisableGroup(group);
        foreach (var r in results)
        {
            var ts = DateTime.Now.ToString("O");
            var msg = $"group={group.GroupId[..8]} score={result.TotalScore} reason={topSignals} success={r.Success} code=0x{r.ErrorCode:X}";
            _logger.Info($"[BLOCK] {ts} device {r.DeviceId} {msg} {r.ErrorMessage}");
            _logger.LogDevice(r.Success ? "BLOCKED" : "BLOCK_FAILED", r.DeviceId, msg);
        }

        if (results.All(x => x.Success))
        {
            _blockedGroups.Add(group.GroupId);
            // Persist
            if (_blockedStore != null && result != null)
            {
                try { _blockedStore.Add(group, result); } catch { }
            }
            if (InvokeRequired)
                BeginInvoke(() => ShowBlockedBalloon(group, result));
            else
                ShowBlockedBalloon(group, result);
            // Refresh dashboard if open
            try { _dashboard?.BeginInvoke(new Action(() => _dashboard.RefreshBlockedIfOpen())); } catch { }
        }
        else if (results.Any(x => x.Success))
        {
            _logger.Warn($"Partial block for group {group.GroupId[..8]} — some siblings failed");
            if (_blockedStore != null && result != null)
            {
                try { _blockedStore.Add(group, result); } catch { }
            }
        }
    }

    private void ShowBlockedBalloon(UsbDeviceGroup group, DetectionResult result)
    {
        _trayIcon.Icon = _iconBlocked;
        var top = string.Join(", ", result.Contributions.Where(c => c.Triggered).Take(2).Select(c => c.Signal));
        _pendingBalloonAction = "blocked";
        _trayIcon.ShowBalloonTip(8000, "Device blocked",
            $"Blocked: {group.Devices.FirstOrDefault()?.Name ?? "USB device"}\nGroup {group.GroupId[..8]} score {result.TotalScore}\nReason: {top}\n\nClick to open dashboard → Blocked Devices",
            ToolTipIcon.Warning);
    }

    private void ShowFailsafeWarning(UsbDeviceGroup group, DetectionResult result)
    {
        _pendingBalloonAction = "warning";
        _trayIcon.ShowBalloonTip(8000, "Suspicious device - not blocked (failsafe)",
            $"Detected {group.Devices.FirstOrDefault()?.Name ?? "USB device"} score {result.TotalScore} but it is the only keyboard — not auto-blocked.\nClick to open dashboard.",
            ToolTipIcon.Warning);
    }

    private void LogDetectionResult(DetectionResult result, UsbDeviceInfo trigger)
    {
        var levelStr = result.Level.ToString().ToUpperInvariant();
        var action = result.ShouldBlock ? (_blocker != null ? "BLOCK" : "BLOCK (would block)") : result.ShouldWarn ? "WARN" : "OK";
        _logger.Info($"[DETECTION] Group {result.Group.GroupId[..8]} score={result.TotalScore}/100 level={levelStr} action={action} trigger={trigger.DeviceId}");
        foreach (var c in result.Contributions)
            _logger.Info($"  Signal {c.Signal}: +{c.Points} (weight {c.Weight}) triggered={c.Triggered} - {c.Description}");
        _logger.Info($"  Group detail: {result.Group.ToDetailedString()}");
        if (result.IsSuspicious)
            _logger.Warn($"Suspicious group detected: {result.Group} -> score {result.TotalScore} ({levelStr})");
    }

    private void HandleGroupUi(UsbDeviceGroup group, DetectionResult result, UsbDeviceInfo trigger)
    {
        if (_blockedGroups.Contains(group.GroupId))
        {
            UpdateTrayTooltip();
            return;
        }

        if (result.ShouldBlock)
        {
            if (_blocker == null)
            {
                _trayIcon.Icon = _iconBlocked;
                _trayIcon.Text = $"DuckGuard - WOULD BLOCK: {group.PrimaryVendorId ?? "??"} score {result.TotalScore}";
                _pendingBalloonAction = "blocked";
                _trayIcon.ShowBalloonTip(5000, "Suspicious USB device - would block",
                    $"{trigger.Name ?? trigger.Description}\n{group}\nScore {result.TotalScore}/100 [{result.Level}]\n\nClick to open dashboard → Blocked Devices", ToolTipIcon.Warning);
                Task.Delay(10000).ContinueWith(_ => { try { _trayIcon.Icon = _iconNormal; UpdateTrayTooltip(); } catch { } });
            }
            UpdateTrayTooltip();
            return;
        }

        if (result.IsSuspicious)
        {
            _trayIcon.Icon = _iconBlocked;
            _trayIcon.Text = $"DuckGuard - SUSPICIOUS: {group.PrimaryVendorId ?? "??"}:{group.PrimaryProductId ?? "??"} score {result.TotalScore}";
            var timingInfo = result.Contributions.FirstOrDefault(c => c.Signal == "KeystrokeTiming");
            var extra = timingInfo != null && timingInfo.Triggered ? $"\nTiming: {timingInfo.Description}" : "";
            var text = $"{trigger.Name ?? trigger.Description}\n{group}\nScore {result.TotalScore}/100 [{result.Level}]{extra}\n\n[Score {result.TotalScore} < block { _rules?.BlockThreshold ?? 75}: warning only — click to open dashboard and Block now]";
            if (text.Length > 250) text = text.Substring(0, 247) + "...";
            _pendingBalloonAction = "warning";
            _trayIcon.ShowBalloonTip(5000, "Suspicious device detected", text, ToolTipIcon.Warning);

            Task.Delay(10000).ContinueWith(_ =>
            {
                try { _trayIcon.Icon = _iconNormal; UpdateTrayTooltip(); } catch { }
            });
        }
        else if (!_config.IsWhitelisted(group))
        {
            if (group.Devices.Count == 1)
                _trayIcon.ShowBalloonTip(3000, "New USB device", $"{trigger.Name ?? "Unknown device"}\n{trigger.VidPid} score {result.TotalScore}", ToolTipIcon.Info);
        }
        UpdateTrayTooltip();
    }

    private void HandleArrivalUi(UsbDeviceInfo dev, bool isWhitelisted, bool suspicious)
    {
        if (suspicious && !isWhitelisted)
        {
            _trayIcon.Icon = _iconBlocked;
            _trayIcon.Text = $"DuckGuard - SUSPICIOUS: {dev.VidPid}";
            _trayIcon.ShowBalloonTip(5000, "Suspicious USB device detected",
                $"{dev.Name ?? dev.Description}\n{dev.VidPid}\nMass Storage + HID Keyboard (BadUSB typical)\n\n[Step 1: detection only, no blocking]", ToolTipIcon.Warning);
            Task.Delay(10000).ContinueWith(_ =>
            {
                try { _trayIcon.Icon = _iconNormal; UpdateTrayTooltip(); } catch { }
            });
        }
        else if (!isWhitelisted)
        {
            _trayIcon.ShowBalloonTip(3000, "New USB device", $"{dev.Name ?? "Unknown device"}\n{dev.VidPid}", ToolTipIcon.Info);
        }
        UpdateTrayTooltip();
    }

    private void OnGroupCompleted(object? sender, GroupEventArgs e)
    {
        var group = e.Group;
        if (_scorer == null) return;
        var result = _scorer.Score(group, _analyzer);
        _logger.Info($"Group completed: {group} finalScore={result.TotalScore} [{result.Level}]");
    }

    private void OnDeviceRemoved(object? sender, UsbDeviceEventArgs e)
    {
        var dev = e.Device;
        _logger.LogDevice("REMOVAL", dev.DeviceId, $"{dev.Name ?? dev.Description} | {dev.VidPid}");
        UpdateTrayTooltip();
    }

    private void OnMonitorError(object? sender, ErrorEventArgs e)
    {
        _logger.Error($"Monitor error: {e.GetException().Message}", e.GetException());
    }

    private static string BuildDeviceLogLine(UsbDeviceInfo dev, bool whitelisted, bool suspicious)
    {
        var wl = whitelisted ? "WHITELISTED" : "UNKNOWN";
        var sus = suspicious ? " | SUSPICIOUS_COMBO(MassStorage+HID)" : "";
        var ifaces = dev.Interfaces.Count > 0 ? string.Join("|", dev.Interfaces) : "NoInterfaceInfo";
        return $"{dev.Name ?? dev.Description} | {dev.VidPid} | SN={dev.SerialNumber ?? "n/a"} | Ifaces=[{ifaces}] | {wl}{sus} loc={dev.LocationInfo ?? "n/a"} container={dev.ContainerId}";
    }

    private void UpdateTrayTooltip()
    {
        try
        {
            var count = 0;
            var groups = 0;
            try { count = _monitor.GetCurrentDevices().Count; } catch { }
            try { groups = _grouper?.GetActiveGroups().Count ?? 0; } catch { }
            var text = groups > 0 ? $"DuckGuard - Active | {count} devices, {groups} groups" : $"DuckGuard - Active | {count} USB devices";
            _trayIcon.Text = text.Length > 63 ? $"DuckGuard - {count} dev, {groups} groups" : text;
        }
        catch { }
    }

    private void ShowStatusDialog()
    {
        try
        {
            var devices = _monitor.GetCurrentDevices();
            var groups = _grouper?.GetActiveGroups() ?? Array.Empty<UsbDeviceGroup>();
            var msg = $"DuckGuard Status: ACTIVE\n" +
                      $"WMI Monitoring: {(_monitor.IsRunning ? "Running (WITHIN 1s)" : "Stopped")}\n" +
                      $"Connected USB devices: {devices.Count}\n" +
                      $"Physical groups: {groups.Count}\n" +
                      $"Whitelist entries: {_config.Devices.Count}\n" +
                      $"Log file: {_logger.LogPath}\n" +
                      $"Detection rules: warn={_rules?.WarningThreshold ?? 50} block={_rules?.BlockThreshold ?? 75}\n" +
                      $"Keystroke hook: {(_analyzer != null ? "available (active only when HID groups observed)" : "disabled")}\n\n" +
                      $"Recent groups:\n" +
                      string.Join("\n", groups.Take(5).Select(g =>
                      {
                          var score = _scorer?.Score(g, _analyzer);
                          return $"  * {g} -> score {score?.TotalScore ?? 0} [{score?.Level}]";
                      })) + "\n\n" +
                      $"Recent devices:\n" +
                      string.Join("\n", devices.Take(5).Select(d => $"  - {d.Name ?? d.Description} [{d.VidPid}] - {string.Join(", ", d.Interfaces.Select(i => i.ClassName))} loc={d.LocationInfo ?? "n/a"}"));

            MessageBox.Show(msg, "DuckGuard - Status", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Failed to retrieve status:\n{ex.Message}", "DuckGuard", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private void ShowConnectedDevices()
    {
        try
        {
            var devices = _monitor.GetCurrentDevices();
            if (devices.Count == 0)
            {
                MessageBox.Show("No USB devices found (or WMI query failed).", "DuckGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            var details = string.Join("\n\n", devices.Select(d =>
                $"Name: {d.Name ?? d.Description ?? "Unknown"}\n" +
                $"ID: {d.DeviceId}\n" +
                $"VID/PID: {d.VidPid} | SN: {d.SerialNumber ?? "n/a"}\n" +
                $"Service: {d.Service ?? "n/a"} | Status: {d.Status ?? "n/a"}\n" +
                $"Location: {d.LocationInfo ?? "n/a"} | Container: {d.ContainerId} | BasePath: {d.BaseLocationPath ?? "n/a"}\n" +
                $"Interfaces: {(d.Interfaces.Count > 0 ? string.Join(", ", d.Interfaces) : "Unknown")}\n" +
                $"SuspiciousCombo: {(d.HasSuspiciousCombo ? "YES" : "No")} | Whitelisted: {(_config.IsWhitelisted(d.VendorId, d.ProductId) ? "Yes" : "No")}"));

            var form = new Form
            {
                Text = $"DuckGuard - {devices.Count} connected USB devices",
                Width = 750,
                Height = 550,
                StartPosition = FormStartPosition.CenterScreen,
                FormBorderStyle = FormBorderStyle.Sizable,
                MinimizeBox = false,
                MaximizeBox = true
            };
            var textBox = new TextBox
            {
                Multiline = true,
                ScrollBars = ScrollBars.Both,
                ReadOnly = true,
                Dock = DockStyle.Fill,
                Font = new Font("Consolas", 8.5f),
                Text = details
            };
            form.Controls.Add(textBox);
            form.Show();
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Error: {ex.Message}", "DuckGuard", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void ShowGroups()
    {
        try
        {
            var groups = _grouper?.GetAllGroups() ?? Array.Empty<UsbDeviceGroup>();
            if (groups.Count == 0)
            {
                MessageBox.Show("No groups yet. Connect a USB device to see grouping.", "DuckGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            var details = string.Join("\n\n", groups.Select(g =>
            {
                var score = _scorer?.Score(g, _analyzer);
                var timing = _analyzer?.GetSnapshot(g.GroupId);
                var timingLine = timing != null ? $"Timing: {timing.Score.Description} (mean {timing.MeanMs:F1} stddev {timing.StdDevMs:F1} samples {timing.SampleCount})" : "Timing: no data";
                return $"Group {g.GroupId[..8]} | {g.PrimaryVendorId ?? "?"}:{g.PrimaryProductId ?? "?"} | Devices={g.Devices.Count} Spread={g.Spread.TotalMilliseconds:F0}ms\n" +
                       $" Loc: {g.BaseLocationPath ?? g.LocationInfo ?? "n/a"} | Container: {g.ContainerId}\n" +
                       $" Interfaces: {string.Join(", ", g.AggregatedInterfaces)} | Suspicious={g.HasSuspiciousCombo} Randomized={g.HasRandomizedVidPid}\n" +
                       $" Score: {score?.TotalScore ?? 0}/100 [{score?.Level}] Warn={score?.ShouldWarn} Block={score?.ShouldBlock}\n" +
                       $" {timingLine}\n" +
                       $" Members:\n{string.Join("\n", g.Devices.Select(d => $"   - {d.DeviceId} [{d.VidPid}] {d.Name} Interfaces={string.Join(", ", d.Interfaces)}"))}";
            }));

            var form = new Form
            {
                Text = $"DuckGuard - {groups.Count} device groups",
                Width = 900,
                Height = 650,
                StartPosition = FormStartPosition.CenterScreen,
                FormBorderStyle = FormBorderStyle.Sizable
            };
            var textBox = new TextBox
            {
                Multiline = true,
                ScrollBars = ScrollBars.Both,
                ReadOnly = true,
                Dock = DockStyle.Fill,
                Font = new Font("Consolas", 8f),
                Text = details
            };
            form.Controls.Add(textBox);
            form.Show();
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Error: {ex.Message}", "DuckGuard", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void OpenLogFile()
    {
        try
        {
            var path = _logger.LogPath;
            if (!File.Exists(path))
            {
                MessageBox.Show($"Log file does not exist yet:\n{path}", "DuckGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Could not open log:\n{ex.Message}", "DuckGuard", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private void OpenWhitelist()
    {
        try
        {
            var path = _configPath;
            if (!File.Exists(path))
            {
                var res = MessageBox.Show($"Whitelist does not exist:\n{path}\n\nCreate example file?", "DuckGuard", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
                if (res == DialogResult.Yes)
                {
                    _config.Save(path);
                    Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });
                }
                return;
            }
            Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Could not open whitelist:\n{ex.Message}", "DuckGuard", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private void OpenDetectionRules()
    {
        try
        {
            var path = DetectionRules.GetDefaultPath();
            if (!File.Exists(path))
            {
                var rules = _rules ?? new DetectionRules();
                rules.Save(path);
            }
            Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Could not open detection rules:\n{ex.Message}", "DuckGuard", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private void ShowAbout()
    {
        MessageBox.Show(
            "DuckGuard v0.3.0\nBadUSB Defense - Step 3: Keystroke Timing\n\n" +
            "- Real-time detection via WMI + ContainerId/LocationPaths grouping\n" +
            "- Group-level heuristic + keystroke timing (WH_KEYBOARD_LL, 5s window, 15 samples)\n" +
            "- Only timing metadata stored, no key content\n" +
            "- Hook active only when HID groups are observed (privacy/performance)\n" +
            "- Confidence scoring 0-100 with live re-scoring\n\n" +
            "Next: Step 4 Blocking via SetupAPI/CM_xxx\n\n" +
            "Options:\n" +
            "  --console  Console mode (debug without tray)",
            "About DuckGuard",
            MessageBoxButtons.OK,
            MessageBoxIcon.Information);
    }

    private void ExitApplication()
    {
        _trayIcon.Visible = false;
        _monitor.Stop();
        _analyzer?.Dispose();
        Application.Exit();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _trayIcon.Visible = false;
            _trayIcon.Dispose();
            _contextMenu.Dispose();
            _monitor.DeviceArrived -= OnDeviceArrived;
            _monitor.DeviceRemoved -= OnDeviceRemoved;
            _monitor.ErrorOccurred -= OnMonitorError;
            if (_grouper != null) _grouper.GroupCompleted -= OnGroupCompleted;
            if (_analyzer != null) _analyzer.TimingUpdated -= OnTimingUpdated;
            _analyzer?.Dispose();
        }
        base.Dispose(disposing);
    }
}
