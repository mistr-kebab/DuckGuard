using System.Diagnostics;
using DuckGuard.Core.Blocking;
using DuckGuard.Core.Config;
using DuckGuard.Core.Detection;
using DuckGuard.Core.Logging;
using DuckGuard.Core.Models;
using DuckGuard.Core.Monitoring;

namespace DuckGuard.App;

internal static class Program
{
    private static Mutex? _singleInstanceMutex;

    [STAThread]
    static void Main(string[] args)
    {
        // Single instance — prevent 1000 starts
        const string mutexName = @"Global\DuckGuard-{8E9A9B2C-3F4D-4A5B-9C6D-1E2F3A4B5C6D}";
        bool createdNew;
        _singleInstanceMutex = new Mutex(true, mutexName, out createdNew);
        if (!createdNew)
        {
            // Try to bring existing instance to front
            try { BringExistingToFront(); } catch { }
            MessageBox.Show("DuckGuard is already running.\nCheck the tray icon ( ^ ) or press Windows key → DuckGuard.", "DuckGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.SetHighDpiMode(HighDpiMode.SystemAware);

        bool verbose = args.Contains("--verbose", StringComparer.OrdinalIgnoreCase) || args.Contains("--diagnose", StringComparer.OrdinalIgnoreCase);
        var logger = new FileLogger();
        logger.Info($"=== DuckGuard started (v0.3.0 - Diagnostic mode {(verbose ? "VERBOSE" : "normal")}) ===");
        logger.Info($"Log file: {logger.LogPath}");
        if (verbose) logger.Info("Verbose scoring enabled — all signals with raw values will be logged for every group");

        // Ensure Start Menu shortcut exists so Windows Search finds DuckGuard even for portable exe (no installer)
        try { EnsureStartMenuShortcut(); } catch (Exception ex) { logger.Warn($"Start Menu shortcut creation failed: {ex.Message}"); }

        // Load whitelist and detection rules
        var configPath = WhitelistConfig.GetDefaultPath();
        var config = WhitelistConfig.Load(configPath);
        var rulesPath = DetectionRules.GetDefaultPath();
        var rules = DetectionRules.Load(rulesPath);
        if (verbose) rules.VerboseLogging = true;
        // Handle CSV export request
        var exportArg = args.FirstOrDefault(a => a.StartsWith("--export-csv", StringComparison.OrdinalIgnoreCase));
        if (exportArg != null)
        {
            var outPath = exportArg.Contains("=") ? exportArg.Split('=', 2)[1] : Path.Combine(Path.GetDirectoryName(logger.LogPath) ?? ".", "scoring-history.csv");
            logger.Info($"CSV export requested to {outPath} — will export on exit and on demand");
        }
        logger.Info($"Whitelist loaded: {config.Devices.Count} entries, learningMode={(config.LearningMode ? "ON" : "OFF")} ({configPath})");
        logger.Info($"Detection rules loaded: groupingWindow={rules.GroupingWindowMs}ms warning={rules.WarningThreshold} block={rules.BlockThreshold} verbose={rules.VerboseLogging} ({rulesPath})");
        var scoringHistory = new ScoringHistory(500);

        // Learning mode: whitelist all currently connected devices AND groups
        if (config.LearningMode && config.Devices.Count == 0)
        {
            try
            {
                var currentDevices = UsbDeviceEnumerator.EnumerateCurrentDevices();
                var added = config.LearnFromDevices(currentDevices);
                // Also learn from groups (covers topology-aware grouping)
                var grouper = new UsbDeviceGrouper(rules.GroupingWindow, rules.GroupCompletionTimeout, logger);
                var groups = grouper.BuildGroupsFromSnapshot(currentDevices);
                var addedGroups = config.LearnFromGroups(groups);
                // LearnFromGroups reuses LearnFromDevices, so addedGroups may overlap; recalc unique
                if (added > 0)
                {
                    config.LearningMode = false;
                    config.Save(configPath);
                    logger.Info($"Learning mode: whitelisted {added} device(s) across {groups.Count} group(s), learning mode disabled.");
                    foreach (var g in groups)
                        logger.Info($"  Learned group: {g}");
                }
                else
                {
                    logger.Info("Learning mode: no new devices to learn.");
                }
            }
            catch (Exception ex)
            {
                logger.Error("Learning mode failed", ex);
            }
        }

        // USB monitoring + detection + blocking + persistence
        var monitor = new WmiUsbMonitor(TimeSpan.FromSeconds(1));
        var grouperInstance = new UsbDeviceGrouper(rules.GroupingWindow, rules.GroupCompletionTimeout, logger);
        var scorer = new SuspicionScorer(rules);
        var analyzer = new KeystrokeTimingAnalyzer(rules);
        var blocker = new DeviceBlocker(logger);
        var blockedStore = new BlockedDeviceStore();

        // Pre-populate groups from initial snapshot and re-apply persisted blocks
        try
        {
            var initial = monitor.GetCurrentDevices();
            foreach (var dev in initial)
                grouperInstance.AddDevice(dev);
            logger.Info($"Initial groups from snapshot: {grouperInstance.GetActiveGroups().Count} groups from {initial.Count} devices");
            foreach (var g in grouperInstance.GetActiveGroups())
                logger.Info($"  Initial group: {g.ToDetailedString()}");

            var persisted = blockedStore.Entries;
            if (persisted.Count > 0)
            {
                logger.Info($"Loaded {persisted.Count} persisted blocked entries from {BlockedDeviceStore.GetDefaultPath()}");
                foreach (var g in grouperInstance.GetActiveGroups().ToList())
                {
                    if (blockedStore.IsBlocked(g))
                    {
                        var match = blockedStore.FindMatch(g);
                        logger.Info($"Re-applying persisted block for group {g.GroupId[..8]} (matched {match?.GroupId[..8] ?? "entry"} score {match?.Score} reason {match?.Reason})");
                        var res = blocker.DisableGroup(g);
                        foreach (var r in res)
                            logger.LogDevice(r.Success ? "REBLOCKED" : "REBLOCK_FAILED", r.DeviceId, $"persisted group {g.GroupId[..8]} score={match?.Score} reason={match?.Reason}");
                    }
                }
            }
        }
        catch (Exception ex) { logger.Error("Failed to initialize groups / re-apply blocks", ex); }

        bool consoleMode = args.Contains("--console", StringComparer.OrdinalIgnoreCase);

        if (consoleMode)
        {
            RunConsoleMode(monitor, logger, config, grouperInstance, scorer, analyzer, blocker, blockedStore);
            return;
        }

        // Tray mode - error handling (grouping/scoring is handled inside TrayApplicationContext to avoid double processing)
        monitor.ErrorOccurred += (_, e) =>
        {
            logger.Error($"WMI monitor error: {e.GetException().Message}", e.GetException());
        };

        try
        {
            monitor.Start();
            logger.Info("WMI USB monitor started (WITHIN 1s, Win32_PnPEntity).");
            var current = monitor.GetCurrentDevices();
            logger.Info($"Currently connected USB devices: {current.Count}");
            foreach (var dev in current)
                logger.Info($"  - {dev} loc={dev.LocationInfo ?? "n/a"} container={dev.ContainerId} basePath={dev.BaseLocationPath ?? "n/a"}");
        }
        catch (Exception ex)
        {
            logger.Error("Failed to start USB monitor (administrator privileges required?)", ex);
            MessageBox.Show(
                $"USB monitoring could not be started:\n{ex.Message}\n\nPlease run as administrator.",
                "DuckGuard - Error",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
        }

        using var trayContext = new TrayApplicationContext(monitor, logger, config, configPath, grouperInstance, scorer, rules, analyzer, blocker, blockedStore);
        // Show proper GUI immediately — not just tray
        trayContext.OpenDashboard("Blocked Devices");
        Application.Run(trayContext);

        analyzer.Dispose();
        monitor.Dispose();
        logger.Info("=== DuckGuard stopped ===");
        logger.Dispose();
    }

    private static void LogDetectionResult(FileLogger logger, DetectionResult result, UsbDeviceInfo trigger)
    {
        var levelStr = result.Level.ToString().ToUpperInvariant();
        var action = result.ShouldBlock ? "BLOCK (would block in step 3)" : result.ShouldWarn ? "WARN" : "OK";
        logger.Info($"[DETECTION] Group {result.Group.GroupId[..8]} score={result.TotalScore}/100 level={levelStr} action={action} trigger={trigger.DeviceId}");
        foreach (var c in result.Contributions)
        {
            logger.Info($"  Signal {c.Signal}: +{c.Points} (weight {c.Weight}) triggered={c.Triggered} - {c.Description}");
        }
        logger.Info($"  Group detail: {result.Group.ToDetailedString()}");
        if (result.IsSuspicious)
            logger.Warn($"Suspicious group detected: {result.Group} -> score {result.TotalScore} ({levelStr})");
    }

    private static void RunConsoleMode(WmiUsbMonitor monitor, FileLogger logger, WhitelistConfig config, UsbDeviceGrouper grouper, SuspicionScorer scorer, KeystrokeTimingAnalyzer analyzer, DeviceBlocker blocker, BlockedDeviceStore blockedStore)
    {
        Console.WriteLine("DuckGuard - Console mode (USB Monitoring + Grouping + Scoring + Keystroke Timing + Blocking)");
        Console.WriteLine("Press ESC to exit. Commands: ESC=exit, U=unblock last, W=whitelist last blocked\n");

        var blockedGroups = new HashSet<string>();
        foreach (var e in blockedStore.Entries) blockedGroups.Add(e.GroupId);
        UsbDeviceGroup? lastBlockedGroup = null;
        UsbDeviceGroup? lastWarningGroup = null;

        void TryBlock(UsbDeviceGroup g, DetectionResult r, bool isPersistedReapply = false)
        {
            if (!isPersistedReapply && !r.ShouldBlock) return;
            if (blockedGroups.Contains(g.GroupId)) return;
            if (config.IsWhitelisted(g)) return;
            if (!isPersistedReapply && !blocker.IsSafeToBlock(g))
            {
                logger.Warn($"BLOCK suppressed by failsafe (only keyboard) for group {g.GroupId[..8]} score {r.TotalScore}");
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine($"{DateTime.Now:HH:mm:ss} [FAILSAFE] Would block {g.GroupId[..8]} but it is the only keyboard — only warning");
                Console.ResetColor();
                return;
            }

            var topSignals = string.Join(", ", r.Contributions.Where(c => c.Triggered).OrderByDescending(c => c.Points).Take(2).Select(c => c.Signal));
            var reason = isPersistedReapply ? $"re-apply persisted block ({r.TotalScore})" : $"BLOCK triggered score {r.TotalScore} [{topSignals}]";
            logger.Info($"BLOCK {(isPersistedReapply ? "re-apply" : "triggered")} for group {g.GroupId[..8]} score {r.TotalScore} reason [{topSignals}]");
            var results = blocker.DisableGroup(g);
            foreach (var res in results)
            {
                var ts = DateTime.Now.ToString("O");
                logger.Info($"[BLOCK] {ts} device {res.DeviceId} success={res.Success} code=0x{res.ErrorCode:X} msg={res.ErrorMessage} triggerScore={r.TotalScore} group={g.GroupId[..8]}");
                logger.LogDevice(res.Success ? "BLOCKED" : "BLOCK_FAILED", res.DeviceId, $"group={g.GroupId[..8]} score={r.TotalScore} reason={topSignals} success={res.Success} code={res.ErrorCode}");
            }

            if (results.All(x => x.Success) || results.Any(x => x.Success))
            {
                blockedGroups.Add(g.GroupId);
                lastBlockedGroup = g;
                if (!isPersistedReapply)
                {
                    blockedStore.Add(g, r);
                    logger.Info($"Persisted blocked group {g.GroupId[..8]} to {BlockedDeviceStore.GetDefaultPath()}");
                }
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine($"{DateTime.Now:HH:mm:ss} [{(isPersistedReapply ? "RE-BLOCKED" : "BLOCKED")}] Group {g.GroupId[..8]} disabled ({results.Count} devices) — score {r.TotalScore}");
                Console.ResetColor();
            }
            else
            {
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine($"{DateTime.Now:HH:mm:ss} [BLOCK FAILED] Group {g.GroupId[..8]} — all devices failed, see log");
                Console.ResetColor();
            }
        }

        // Live re-scoring when keystroke timing produces new data
        analyzer.TimingUpdated += (_, e) =>
        {
            var group = grouper.GetActiveGroups().FirstOrDefault(g => g.GroupId == e.GroupId)
                     ?? grouper.GetAllGroups().FirstOrDefault(g => g.GroupId == e.GroupId);
            if (group == null) return;
            if (config.IsWhitelisted(group)) return;

            var result = scorer.Score(group, analyzer);
            var color = result.ShouldBlock ? ConsoleColor.Red : result.ShouldWarn ? ConsoleColor.Yellow : ConsoleColor.Cyan;
            Console.ForegroundColor = color;
            Console.WriteLine($"{DateTime.Now:HH:mm:ss} [KEYSTROKE UPDATE] Group {group.GroupId[..8]} timing: {e.Score.Description} -> score {result.TotalScore}/100 [{result.Level}]");
            Console.ResetColor();
            logger.Info($"[KEYSTROKE] Group {group.GroupId[..8]} timing updated: {e.Score.Description} -> re-scored {result.TotalScore}/100");
            LogDetectionResult(logger, result, group.Devices.Last());
            TryBlock(group, result);
        };

        monitor.DeviceArrived += (_, e) =>
        {
            var d = e.Device;
            if (config.IsWhitelisted(d))
            {
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.WriteLine($"{DateTime.Now:HH:mm:ss} [WHITELISTED] {d.Name} | {d.VidPid} | {d.DeviceId}");
                Console.ResetColor();
                logger.Info($"Whitelisted arrival ignored: {d.DeviceId}");
                return;
            }

            var group = grouper.AddDevice(d);
            if (config.IsWhitelisted(group))
            {
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.WriteLine($"{DateTime.Now:HH:mm:ss} [WHITELISTED GROUP] {group}");
                Console.ResetColor();
                return;
            }

            // Re-apply persisted block if this group was previously blocked (survives reboot/replug)
            if (blockedStore.IsBlocked(group))
            {
                var persisted = blockedStore.FindMatch(group);
                var persistedResult = scorer.Score(group, analyzer);
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine($"{DateTime.Now:HH:mm:ss} [PERSISTED BLOCK] Group {group.GroupId[..8]} matches persisted blocked entry (score {persisted?.Score} from {persisted?.BlockedAt:O}) — re-blocking");
                Console.ResetColor();
                logger.Info($"Persisted block re-apply for group {group.GroupId[..8]} matched {persisted?.GroupId[..8]}");
                TryBlock(group, persistedResult, true);
                return;
            }

            // Register HID groups for keystroke observation (hook activates only when needed)
            if (group.HasHidKeyboard || group.HasHid)
                analyzer.RegisterGroup(group);

            var result = scorer.Score(group, analyzer);
            var color = result.ShouldBlock ? ConsoleColor.Red : result.ShouldWarn ? ConsoleColor.Yellow : ConsoleColor.Green;
            Console.ForegroundColor = color;
            Console.WriteLine($"{DateTime.Now:HH:mm:ss} [ARRIVAL] {d.Name} | {d.VidPid} | Serial={d.SerialNumber ?? "n/a"} | Ifaces: {string.Join(", ", d.Interfaces)}");
            Console.WriteLine($"  -> Group {group.GroupId[..8]}: {group.Devices.Count} device(s), {group.AggregatedInterfaces.Count} iface(s), spread {group.Spread.TotalMilliseconds:F0}ms, loc={d.BaseLocationPath ?? d.LocationInfo ?? "n/a"}");
            Console.WriteLine($"  -> Score {result.TotalScore}/100 [{result.Level}] {(result.IsSuspicious ? "SUSPICIOUS" : "ok")} | SuspiciousCombo={group.HasSuspiciousCombo}");
            foreach (var c in result.Contributions.Where(c => c.Triggered))
                Console.WriteLine($"     * {c.Signal}: +{c.Points} - {c.Description}");
            Console.ResetColor();

            if (result.ShouldBlock) lastBlockedGroup = group;
            if (result.ShouldWarn && !result.ShouldBlock) lastWarningGroup = group;

            // Detailed logging + blocking trigger
            LogDetectionResult(logger, result, d);
            TryBlock(group, result);
        };

        monitor.DeviceRemoved += (_, e) =>
        {
            var d = e.Device;
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine($"{DateTime.Now:HH:mm:ss} [REMOVAL] {d.Name} | {d.VidPid}");
            Console.ResetColor();
            logger.LogDevice("REMOVAL", d.DeviceId, $"{d.Name} | {d.VidPid}");
        };

        monitor.ErrorOccurred += (_, e) =>
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"[ERROR] {e.GetException().Message}");
            Console.ResetColor();
        };

        // Group completion logging (includes timing if available)
        grouper.GroupCompleted += (_, e) =>
        {
            var g = e.Group;
            var finalScore = scorer.Score(g, analyzer);
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine($"{DateTime.Now:HH:mm:ss} [GROUP COMPLETE] {g} -> final score {finalScore.TotalScore} [{finalScore.Level}]");
            Console.ResetColor();
            logger.Info($"Group completed: {g} finalScore={finalScore.TotalScore}");
        };

        try
        {
            monitor.Start();
            var devices = monitor.GetCurrentDevices();
            Console.WriteLine($"Monitoring active (WMI WITHIN 1s). {devices.Count} devices currently connected:");
            var groups = grouper.GetActiveGroups();
            Console.WriteLine($"  -> {groups.Count} physical group(s):");
            foreach (var g in groups)
            {
                if (g.HasHidKeyboard || g.HasHid) analyzer.RegisterGroup(g);
                var score = scorer.Score(g, analyzer);
                Console.WriteLine($"    Group {g.GroupId[..8]}: {g.Devices.Count} dev(s) {g.PrimaryVendorId ?? "?" }:{g.PrimaryProductId ?? "?"} loc={g.BaseLocationPath ?? g.LocationInfo ?? "n/a"} ifaces=[{string.Join(", ", g.AggregatedInterfaces)}] suspicious={g.HasSuspiciousCombo} score={score.TotalScore}");
            }
            Console.WriteLine("\nWaiting for USB events... (plug/unplug device to test)");
            Console.WriteLine("  -> New HID groups will be observed for 5s for keystroke timing (hook active only when needed).\n");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Failed to start: {ex.Message}");
            Console.WriteLine("Tip: Run as administrator!");
            return;
        }

        Console.WriteLine("Commands: ESC=exit | B=block last warning | U=unblock last blocked | W=unblock+whitelist last blocked");
        while (true)
        {
            var key = Console.ReadKey(true).Key;
            if (key == ConsoleKey.Escape) break;

            if (key == ConsoleKey.B && lastWarningGroup != null)
            {
                Console.WriteLine($"[MANUAL BLOCK] Blocking last warning group {lastWarningGroup.GroupId[..8]}");
                var r = scorer.Score(lastWarningGroup, analyzer);
                // Force block even if not ShouldBlock (manual)
                var res = blocker.DisableGroup(lastWarningGroup);
                foreach (var x in res) logger.LogDevice(x.Success ? "MANUAL_BLOCKED" : "MANUAL_BLOCK_FAILED", x.DeviceId, $"manual block group {lastWarningGroup.GroupId[..8]}");
                if (res.All(x => x.Success))
                {
                    blockedStore.Add(lastWarningGroup, r);
                    Console.WriteLine($"[MANUAL BLOCKED] {lastWarningGroup.GroupId[..8]}");
                }
                lastWarningGroup = null;
            }
            else if (key == ConsoleKey.U && lastBlockedGroup != null)
            {
                Console.WriteLine($"[MANUAL UNBLOCK] Unblocking {lastBlockedGroup.GroupId[..8]}");
                var res = blocker.EnableGroup(lastBlockedGroup);
                foreach (var x in res) Console.WriteLine($"  {x.DeviceId} success={x.Success} {x.ErrorMessage}");
                blockedStore.Remove(lastBlockedGroup);
                lastBlockedGroup = null;
            }
            else if (key == ConsoleKey.W && lastBlockedGroup != null)
            {
                Console.WriteLine($"[UNBLOCK+WHITELIST] {lastBlockedGroup.GroupId[..8]}");
                var res = blocker.EnableGroup(lastBlockedGroup);
                foreach (var x in res) Console.WriteLine($"  enable {x.DeviceId} {x.Success}");
                foreach (var dev in lastBlockedGroup.Devices)
                {
                    if (!string.IsNullOrEmpty(dev.VendorId) && !string.IsNullOrEmpty(dev.ProductId) && !config.IsWhitelisted(dev.VendorId, dev.ProductId))
                    {
                        config.Devices.Add(new WhitelistedDevice { VendorId = dev.VendorId, ProductId = dev.ProductId, Name = dev.Name ?? dev.Description, AutoLearned = false });
                        Console.WriteLine($"  whitelisted {dev.VidPid}");
                    }
                }
                config.Save();
                blockedStore.Remove(lastBlockedGroup);
                Console.WriteLine("  -> whitelisted and removed from blocked store");
                lastBlockedGroup = null;
            }
        }

        analyzer.Dispose();
        monitor.Stop();
        monitor.Dispose();
        logger.Dispose();
    }

    private static void EnsureStartMenuShortcut()
    {
        try
        {
            var exe = Application.ExecutablePath;
            if (string.IsNullOrWhiteSpace(exe) || !File.Exists(exe)) return;
            var programs = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.StartMenu), "Programs");
            // Also ensure per-user Start Menu
            var userPrograms = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Microsoft\Windows\Start Menu\Programs");
            foreach (var dir in new[] { programs, userPrograms }.Distinct())
            {
                try
                {
                    Directory.CreateDirectory(dir);
                    var lnk = Path.Combine(dir, "DuckGuard.lnk");
                    if (File.Exists(lnk)) continue;
                    var shellType = Type.GetTypeFromProgID("WScript.Shell");
                    if (shellType == null) continue;
                    dynamic shell = Activator.CreateInstance(shellType)!;
                    dynamic shortcut = shell.CreateShortcut(lnk);
                    shortcut.TargetPath = exe;
                    shortcut.WorkingDirectory = Path.GetDirectoryName(exe) ?? "";
                    shortcut.Description = "DuckGuard - BadUSB Defense";
                    shortcut.IconLocation = exe + ",0";
                    shortcut.Save();
                }
                catch { }
            }
        }
        catch { }
    }

    private static void BringExistingToFront()
    {
        try
        {
            var current = Process.GetCurrentProcess();
            foreach (var p in Process.GetProcessesByName(current.ProcessName))
            {
                if (p.Id == current.Id) continue;
                var hWnd = p.MainWindowHandle;
                if (hWnd == IntPtr.Zero)
                {
                    // Try to find DuckGuard window by title
                    hWnd = FindWindow(null, "DuckGuard — Dashboard");
                    if (hWnd == IntPtr.Zero) hWnd = FindWindow(null, "DuckGuard");
                }
                if (hWnd != IntPtr.Zero)
                {
                    ShowWindow(hWnd, 9); // SW_RESTORE
                    SetForegroundWindow(hWnd);
                    break;
                }
            }
        }
        catch { }
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern IntPtr FindWindow(string? lpClassName, string lpWindowName);
}
