using System.Diagnostics;
using System.Reflection;
using DuckGuard.Core.Blocking;
using DuckGuard.Core.Config;
using DuckGuard.Core.Detection;
using DuckGuard.Core.Models;
using Microsoft.Win32;

namespace DuckGuard.App.Dashboard;

public sealed class DashboardForm : Form
{
    private readonly BlockedDeviceStore _blockedStore;
    private readonly WhitelistConfig _whitelist;
    private readonly string _whitelistPath;
    private readonly DetectionRules _rules;
    private readonly string _rulesPath;
    private readonly DeviceBlocker _blocker;
    private readonly UsbDeviceGrouper? _grouper;
    private readonly SuspicionScorer? _scorer;
    private readonly KeystrokeTimingAnalyzer? _analyzer;

    private readonly Panel _sidebar = new() { Dock = DockStyle.Left, Width = 200, BackColor = Color.FromArgb(30, 32, 47) };
    private readonly Panel _content = new() { Dock = DockStyle.Fill, BackColor = Color.FromArgb(245, 246, 250) };
    private readonly Dictionary<string, Panel> _pages = new();
    private readonly Dictionary<string, Button> _navButtons = new();
    private string _activePage = "";

    // Blocked
    private readonly DataGridView _blockedGrid = new() { Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill, SelectionMode = DataGridViewSelectionMode.FullRowSelect, BackgroundColor = Color.White, BorderStyle = BorderStyle.None, GridColor = Color.FromArgb(230, 230, 230), RowHeadersVisible = false, EnableHeadersVisualStyles = false, ColumnHeadersHeight = 36 };
    private readonly DataGridView _suspiciousGrid = new() { Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill, SelectionMode = DataGridViewSelectionMode.FullRowSelect, BackgroundColor = Color.White, BorderStyle = BorderStyle.None, GridColor = Color.FromArgb(230, 230, 230), RowHeadersVisible = false, EnableHeadersVisualStyles = false, ColumnHeadersHeight = 32 };

    // All devices
    private readonly DataGridView _allDevicesGrid = new() { Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill, SelectionMode = DataGridViewSelectionMode.FullRowSelect, BackgroundColor = Color.White, BorderStyle = BorderStyle.None, GridColor = Color.FromArgb(230, 230, 230), RowHeadersVisible = false, EnableHeadersVisualStyles = false, ColumnHeadersHeight = 36, AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.AllCells };

    // Whitelist
    private readonly DataGridView _wlGrid = new() { Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill, SelectionMode = DataGridViewSelectionMode.FullRowSelect, BackgroundColor = Color.White, BorderStyle = BorderStyle.None, GridColor = Color.FromArgb(230, 230, 230), RowHeadersVisible = false, EnableHeadersVisualStyles = false, ColumnHeadersHeight = 36 };

    // Settings
    private readonly NumericUpDown _numWarning = new() { Minimum = 1, Maximum = 98, Width = 90, Height = 28 };
    private readonly NumericUpDown _numBlock = new() { Minimum = 2, Maximum = 99, Width = 90, Height = 28 };
    private readonly Label _thresholdError = new() { ForeColor = Color.FromArgb(220, 53, 69), AutoSize = true, Visible = false, Font = new Font("Segoe UI", 8.5f) };
    private readonly CheckBox _chkAutostart = new() { Text = "Start with Windows", AutoSize = true, Font = new Font("Segoe UI", 9.5f) };
    private readonly CheckBox _chkLearning = new() { Text = "Learning mode — auto-whitelist new devices", AutoSize = true, Font = new Font("Segoe UI", 9.5f) };

    private const string AutostartValueName = "DuckGuard";
    private const string AutostartRegPath = @"Software\Microsoft\Windows\CurrentVersion\Run";

    public DashboardForm(BlockedDeviceStore blockedStore, WhitelistConfig whitelist, string whitelistPath, DetectionRules rules, string rulesPath, DeviceBlocker blocker, UsbDeviceGrouper? grouper = null, SuspicionScorer? scorer = null, KeystrokeTimingAnalyzer? analyzer = null)
    {
        _blockedStore = blockedStore;
        _whitelist = whitelist;
        _whitelistPath = whitelistPath;
        _rules = rules;
        _rulesPath = rulesPath;
        _blocker = blocker;
        _grouper = grouper;
        _scorer = scorer;
        _analyzer = analyzer;

        Text = "DuckGuard — Dashboard";
        Width = 1120;
        Height = 680;
        StartPosition = FormStartPosition.CenterScreen;
        Icon = SystemIcons.Shield;
        MinimumSize = new Size(960, 560);
        BackColor = Color.FromArgb(245, 246, 250);
        Font = new Font("Segoe UI", 9f);

        BuildSidebar();
        BuildPages();
        StyleGrids();

        Controls.Add(_content);
        Controls.Add(_sidebar);

        SelectTab("Blocked Devices");
        LoadAll();
    }

    public void SelectTab(int index)
    {
        var keys = _pages.Keys.ToList();
        if (index >= 0 && index < keys.Count) SelectTab(keys[index]);
    }

    public void SelectTab(string name)
    {
        foreach (var kv in _pages) kv.Value.Visible = false;
        foreach (var b in _navButtons.Values) StyleNavButton(b, false);
        if (_pages.TryGetValue(name, out var panel))
        {
            panel.Visible = true;
            panel.BringToFront();
            _activePage = name;
            if (_navButtons.TryGetValue(name, out var btn)) StyleNavButton(btn, true);
            if (name == "Blocked Devices") { RefreshBlocked(); RefreshSuspicious(); }
            if (name == "USB Devices") RefreshAllDevices();
            if (name == "Whitelist") RefreshWhitelist();
        }
    }

    public void RefreshBlockedIfOpen()
    {
        if (InvokeRequired) { BeginInvoke(new Action(RefreshBlockedIfOpen)); return; }
        RefreshBlocked();
        RefreshSuspicious();
        if (_activePage == "USB Devices") RefreshAllDevices();
    }

    private void BuildSidebar()
    {
        var header = new Panel { Height = 70, Dock = DockStyle.Top, BackColor = Color.FromArgb(30, 32, 47) };
        var logo = new Label { Text = "🛡️  DuckGuard", Font = new Font("Segoe UI", 13f, FontStyle.Bold), ForeColor = Color.White, AutoSize = false, Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(20, 0, 0, 0) };
        var sub = new Label { Text = "BadUSB Defense", Font = new Font("Segoe UI", 7.5f), ForeColor = Color.FromArgb(160, 170, 190), AutoSize = false, Dock = DockStyle.Bottom, Height = 18, Padding = new Padding(22, 0, 0, 0) };
        header.Controls.Add(logo);
        header.Controls.Add(sub);
        _sidebar.Controls.Add(header);

        var navPanel = new Panel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(0, 12, 0, 0), BackColor = Color.FromArgb(30, 32, 47) };
        _sidebar.Controls.Add(navPanel);

        // Navigation buttons with icons (Unicode)
        AddNavButton(navPanel, "🛡️ Blocked Devices", "Blocked Devices");
        AddNavButton(navPanel, "🔌 USB Devices", "USB Devices");
        AddNavButton(navPanel, "✓  Whitelist", "Whitelist");
        AddNavButton(navPanel, "⚙  Settings", "Settings");
        AddNavButton(navPanel, "ℹ  About", "About");

        var footer = new Panel { Dock = DockStyle.Bottom, Height = 50, BackColor = Color.FromArgb(30, 32, 47) };
        var ver = Assembly.GetExecutingAssembly().GetName().Version?.ToString() ?? "0.5.0";
        var verLabel = new Label { Text = $"v{ver}  •  Protected", Font = new Font("Segoe UI", 7.5f), ForeColor = Color.FromArgb(120, 140, 160), Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleCenter };
        footer.Controls.Add(verLabel);
        _sidebar.Controls.Add(footer);
    }

    private void AddNavButton(Panel parent, string text, string tag)
    {
        var btn = new Button
        {
            Text = text,
            Tag = tag,
            Dock = DockStyle.Top,
            Height = 44,
            FlatStyle = FlatStyle.Flat,
            TextAlign = ContentAlignment.MiddleLeft,
            Padding = new Padding(20, 0, 0, 0),
            Font = new Font("Segoe UI", 9.5f),
            ForeColor = Color.FromArgb(190, 200, 220),
            BackColor = Color.FromArgb(30, 32, 47),
            FlatAppearance = { BorderSize = 0, MouseOverBackColor = Color.FromArgb(45, 48, 70), MouseDownBackColor = Color.FromArgb(55, 58, 85) },
            Cursor = Cursors.Hand
        };
        btn.Click += (_, _) => SelectTab(tag);
        // Insert at top order reversed, so add and then send to back to keep order
        parent.Controls.Add(btn);
        parent.Controls.SetChildIndex(btn, 0);
        _navButtons[tag] = btn;
    }

    private void StyleNavButton(Button btn, bool active)
    {
        if (active)
        {
            btn.BackColor = Color.FromArgb(65, 70, 110);
            btn.ForeColor = Color.White;
            btn.FlatAppearance.BorderSize = 0;
            // Left accent
            btn.Padding = new Padding(16, 0, 0, 0);
        }
        else
        {
            btn.BackColor = Color.FromArgb(30, 32, 47);
            btn.ForeColor = Color.FromArgb(190, 200, 220);
            btn.Padding = new Padding(20, 0, 0, 0);
        }
    }

    private void StyleGrids()
    {
        foreach (var g in new[] { _blockedGrid, _suspiciousGrid, _allDevicesGrid, _wlGrid })
        {
            g.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(240, 241, 245);
            g.ColumnHeadersDefaultCellStyle.ForeColor = Color.FromArgb(70, 80, 100);
            g.ColumnHeadersDefaultCellStyle.Font = new Font("Segoe UI", 8.5f, FontStyle.Bold);
            g.ColumnHeadersDefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleLeft;
            g.DefaultCellStyle.Font = new Font("Segoe UI", 9f);
            g.DefaultCellStyle.ForeColor = Color.FromArgb(45, 50, 70);
            g.DefaultCellStyle.SelectionBackColor = Color.FromArgb(230, 235, 255);
            g.DefaultCellStyle.SelectionForeColor = Color.FromArgb(30, 32, 47);
            g.AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(250, 251, 253);
            g.CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal;
            g.RowTemplate.Height = 32;
        }
        _allDevicesGrid.RowTemplate.Height = 42;
        _allDevicesGrid.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
    }

    private void BuildPages()
    {
        _pages["Blocked Devices"] = CreateBlockedPage();
        _pages["USB Devices"] = CreateAllDevicesPage();
        _pages["Whitelist"] = CreateWhitelistPage();
        _pages["Settings"] = CreateSettingsPage();
        _pages["About"] = CreateAboutPage();
        foreach (var p in _pages.Values)
        {
            p.Dock = DockStyle.Fill;
            p.Visible = false;
            p.BackColor = Color.FromArgb(245, 246, 250);
            _content.Controls.Add(p);
        }
    }

    private Panel CreateBlockedPage()
    {
        var page = new Panel { Dock = DockStyle.Fill, Padding = new Padding(20) };
        var title = new Label { Text = "Security Overview", Font = new Font("Segoe UI", 16f, FontStyle.Bold), ForeColor = Color.FromArgb(30, 32, 47), AutoSize = true, Dock = DockStyle.Top };
        var subtitle = new Label { Text = "Blocked devices stay disabled after reboot. Suspicious devices can be blocked manually.", Font = new Font("Segoe UI", 8.5f), ForeColor = Color.FromArgb(110, 120, 140), AutoSize = true, Dock = DockStyle.Top, Padding = new Padding(0, 4, 0, 12) };

        // Card for blocked
        var cardBlocked = CreateCard("🛡️  Blocked devices (persisted)", _blockedGrid, out var footerBlocked);
        var btnRefresh = new Button { Text = "↻ Refresh", AutoSize = true, FlatStyle = FlatStyle.Flat, BackColor = Color.White, ForeColor = Color.FromArgb(70, 80, 110), Padding = new Padding(12, 4, 12, 4) };
        btnRefresh.FlatAppearance.BorderColor = Color.FromArgb(220, 220, 230);
        btnRefresh.Click += (_, _) => { RefreshBlocked(); RefreshSuspicious(); RefreshAllDevices(); };
        footerBlocked.Controls.Add(btnRefresh);

        _blockedGrid.Columns.Clear();
        _blockedGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "Name", HeaderText = "Device", FillWeight = 28 });
        _blockedGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "BlockedAt", HeaderText = "Blocked at", FillWeight = 16 });
        _blockedGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "Score", HeaderText = "Score", FillWeight = 8 });
        _blockedGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "Reason", HeaderText = "Reason / Top signals", FillWeight = 28 });
        var btnUnblock = new DataGridViewButtonColumn { Name = "Unblock", HeaderText = "", Text = "Unblock", UseColumnTextForButtonValue = true, FlatStyle = FlatStyle.Flat, FillWeight = 10 };
        var btnUnblockWl = new DataGridViewButtonColumn { Name = "UnblockWl", HeaderText = "", Text = "↗ Whitelist", UseColumnTextForButtonValue = true, FlatStyle = FlatStyle.Flat, FillWeight = 12 };
        _blockedGrid.Columns.Add(btnUnblock);
        _blockedGrid.Columns.Add(btnUnblockWl);
        _blockedGrid.CellContentClick += OnBlockedGridClick;
        _blockedGrid.CellFormatting += (s, e) =>
        {
            if (e.ColumnIndex == _blockedGrid.Columns["Score"]?.Index && e.Value != null && int.TryParse(e.Value.ToString(), out var sc))
            {
                e.CellStyle.ForeColor = sc >= 75 ? Color.FromArgb(200, 40, 40) : sc >= 50 ? Color.FromArgb(200, 130, 0) : Color.FromArgb(60, 120, 60);
                e.CellStyle.Font = new Font("Segoe UI", 9f, FontStyle.Bold);
            }
        };

        // Card for suspicious
        var cardSusp = CreateCard("⚠️  Recent suspicious — manual Block now", _suspiciousGrid, out _);
        _suspiciousGrid.Columns.Clear();
        _suspiciousGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "SName", HeaderText = "Device", FillWeight = 30 });
        _suspiciousGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "SScore", HeaderText = "Score", FillWeight = 10 });
        _suspiciousGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "SReason", HeaderText = "Reason", FillWeight = 30 });
        _suspiciousGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "SInterfaces", HeaderText = "Interfaces", FillWeight = 18 });
        var btnBlockNow = new DataGridViewButtonColumn { Name = "BlockNow", HeaderText = "", Text = "Block now", UseColumnTextForButtonValue = true, FlatStyle = FlatStyle.Flat, FillWeight = 12 };
        _suspiciousGrid.Columns.Add(btnBlockNow);
        _suspiciousGrid.CellContentClick += OnSuspiciousGridClick;

        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 4, ColumnCount = 1 };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 50));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 50));
        layout.Controls.Add(title, 0, 0);
        layout.Controls.Add(subtitle, 0, 1);
        layout.Controls.Add(cardBlocked, 0, 2);
        layout.Controls.Add(cardSusp, 0, 3);
        page.Controls.Add(layout);
        return page;
    }

    private Panel CreateAllDevicesPage()
    {
        var page = new Panel { Dock = DockStyle.Fill, Padding = new Padding(20) };
        var title = new Label { Text = "Connected USB Devices", Font = new Font("Segoe UI", 16f, FontStyle.Bold), ForeColor = Color.FromArgb(30, 32, 47), AutoSize = true, Dock = DockStyle.Top };
        var subtitle = new Label { Text = "Live view — grouped by physical device (one row = one USB port). Score shows current risk.", Font = new Font("Segoe UI", 8.5f), ForeColor = Color.FromArgb(110, 120, 140), AutoSize = true, Dock = DockStyle.Top, Padding = new Padding(0, 4, 0, 12) };

        var card = CreateCard("🔌  All USB devices (grouped)", _allDevicesGrid, out var footer);
        _allDevicesGrid.Columns.Clear();
        _allDevicesGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "ADevice", HeaderText = "Device", FillWeight = 28 });
        _allDevicesGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "AVidPid", HeaderText = "VID:PID", FillWeight = 14 });
        _allDevicesGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "ALocation", HeaderText = "Location", FillWeight = 18 });
        _allDevicesGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "AInterfaces", HeaderText = "Interfaces", FillWeight = 22 });
        _allDevicesGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "AScore", HeaderText = "Score", FillWeight = 8 });
        _allDevicesGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "AStatus", HeaderText = "Status", FillWeight = 16 });
        _allDevicesGrid.CellFormatting += (s, e) =>
        {
            if (e.ColumnIndex == _allDevicesGrid.Columns["AScore"]?.Index && e.Value != null && int.TryParse(e.Value.ToString(), out var sc))
            {
                if (sc.ToString() == "-") { e.CellStyle.ForeColor = Color.Gray; }
                else if (sc >= 75) e.CellStyle.ForeColor = Color.FromArgb(200, 40, 40);
                else if (sc >= 50) e.CellStyle.ForeColor = Color.FromArgb(200, 130, 0);
                else e.CellStyle.ForeColor = Color.FromArgb(60, 120, 60);
                e.CellStyle.Font = new Font("Segoe UI", 9f, FontStyle.Bold);
            }
            if (e.ColumnIndex == _allDevicesGrid.Columns["AStatus"]?.Index && e.Value?.ToString()?.Contains("⚠️") == true)
            {
                e.CellStyle.ForeColor = Color.FromArgb(180, 60, 0);
            }
        };
        var btnRefreshAll = new Button { Text = "↻ Refresh", AutoSize = true, FlatStyle = FlatStyle.Flat, BackColor = Color.White, ForeColor = Color.FromArgb(70, 80, 110), Padding = new Padding(12, 4, 12, 4) };
        btnRefreshAll.FlatAppearance.BorderColor = Color.FromArgb(220, 220, 230);
        btnRefreshAll.Click += (_, _) => RefreshAllDevices();
        var lblInfo = new Label { Text = "Grouped by ContainerId / Port — one row per physical device, no duplicate MI_xx rows.", AutoSize = true, ForeColor = Color.FromArgb(120, 130, 150), Font = new Font("Segoe UI", 8f), Padding = new Padding(8, 6, 0, 0) };
        footer.Controls.Add(btnRefreshAll);
        footer.Controls.Add(lblInfo);

        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 3, ColumnCount = 1 };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.Controls.Add(title, 0, 0);
        layout.Controls.Add(subtitle, 0, 1);
        layout.Controls.Add(card, 0, 2);
        page.Controls.Add(layout);
        return page;
    }

    private Panel CreateWhitelistPage()
    {
        var page = new Panel { Dock = DockStyle.Fill, Padding = new Padding(20) };
        var title = new Label { Text = "Whitelist", Font = new Font("Segoe UI", 16f, FontStyle.Bold), ForeColor = Color.FromArgb(30, 32, 47), AutoSize = true, Dock = DockStyle.Top };
        var subtitle = new Label { Text = "Trusted devices are never scored or blocked.", Font = new Font("Segoe UI", 8.5f), ForeColor = Color.FromArgb(110, 120, 140), AutoSize = true, Dock = DockStyle.Top, Padding = new Padding(0, 4, 0, 12) };
        var card = CreateCard("✓  Whitelisted devices", _wlGrid, out var footer);
        _wlGrid.Columns.Clear();
        _wlGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "Vid", HeaderText = "VID", FillWeight = 12 });
        _wlGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "Pid", HeaderText = "PID", FillWeight = 12 });
        _wlGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "Name", HeaderText = "Name", FillWeight = 30 });
        _wlGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "Serial", HeaderText = "Serial", FillWeight = 18 });
        _wlGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "AddedAt", HeaderText = "Added", FillWeight = 16 });
        _wlGrid.Columns.Add(new DataGridViewCheckBoxColumn { Name = "Auto", HeaderText = "Auto", FillWeight = 8 });
        var btnAdd = new Button { Text = "+ Add...", AutoSize = true, FlatStyle = FlatStyle.Flat, BackColor = Color.FromArgb(65, 105, 255), ForeColor = Color.White, Padding = new Padding(14, 4, 14, 4) };
        btnAdd.FlatAppearance.BorderSize = 0;
        var btnRemove = new Button { Text = "Remove selected", AutoSize = true, FlatStyle = FlatStyle.Flat, BackColor = Color.White, ForeColor = Color.FromArgb(70, 80, 110), Padding = new Padding(12, 4, 12, 4) };
        btnRemove.FlatAppearance.BorderColor = Color.FromArgb(220, 220, 230);
        footer.Controls.Add(btnAdd);
        footer.Controls.Add(btnRemove);
        btnAdd.Click += OnWhitelistAdd;
        btnRemove.Click += OnWhitelistRemove;

        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 3, ColumnCount = 1 };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.Controls.Add(title, 0, 0);
        layout.Controls.Add(subtitle, 0, 1);
        layout.Controls.Add(card, 0, 2);
        page.Controls.Add(layout);
        return page;
    }

    private Panel CreateSettingsPage()
    {
        var page = new Panel { Dock = DockStyle.Fill, Padding = new Padding(20), AutoScroll = true };
        var title = new Label { Text = "Settings", Font = new Font("Segoe UI", 16f, FontStyle.Bold), ForeColor = Color.FromArgb(30, 32, 47), AutoSize = true, Dock = DockStyle.Top };
        var subtitle = new Label { Text = "Tune detection and startup behavior. Changes apply to next scoring.", Font = new Font("Segoe UI", 8.5f), ForeColor = Color.FromArgb(110, 120, 140), AutoSize = true, Dock = DockStyle.Top, Padding = new Padding(0, 4, 0, 16) };

        var cardThresh = CreateSettingsCard("Scoring thresholds");
        var grid = new TableLayoutPanel { ColumnCount = 2, AutoSize = true, Dock = DockStyle.Top, Padding = new Padding(16) };
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.Controls.Add(new Label { Text = "Warning threshold:", AutoSize = true, Anchor = AnchorStyles.Left, Font = new Font("Segoe UI", 9f) }, 0, 0);
        grid.Controls.Add(_numWarning, 1, 0);
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.Controls.Add(new Label { Text = "Block threshold:", AutoSize = true, Anchor = AnchorStyles.Left, Font = new Font("Segoe UI", 9f) }, 0, 1);
        grid.Controls.Add(_numBlock, 1, 1);
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.Controls.Add(_thresholdError, 0, 2);
        grid.SetColumnSpan(_thresholdError, 2);
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var btnSave = new Button { Text = "Save thresholds", AutoSize = true, FlatStyle = FlatStyle.Flat, BackColor = Color.FromArgb(65, 105, 255), ForeColor = Color.White, Padding = new Padding(14, 4, 14, 4), Margin = new Padding(0, 8, 0, 0) };
        btnSave.FlatAppearance.BorderSize = 0;
        btnSave.Click += OnSaveThresholds;
        grid.Controls.Add(btnSave, 0, 3);
        grid.SetColumnSpan(btnSave, 2);
        cardThresh.Controls.Add(grid);

        var cardStartup = CreateSettingsCard("System");
        var flow = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, FlowDirection = FlowDirection.TopDown, Padding = new Padding(16), WrapContents = false };
        flow.Controls.Add(_chkAutostart);
        flow.Controls.Add(_chkLearning);
        _chkAutostart.Font = new Font("Segoe UI", 9.5f);
        _chkLearning.Font = new Font("Segoe UI", 9.5f);
        cardStartup.Controls.Add(flow);

        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 4, ColumnCount = 1, AutoSize = true };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.Controls.Add(title, 0, 0);
        layout.Controls.Add(subtitle, 0, 1);
        layout.Controls.Add(cardThresh, 0, 2);
        layout.Controls.Add(cardStartup, 0, 3);
        page.Controls.Add(layout);
        return page;
    }

    private Panel CreateSettingsCard(string title)
    {
        var card = new Panel { BackColor = Color.White, Padding = new Padding(1), Margin = new Padding(0, 0, 0, 16), Dock = DockStyle.Top, AutoSize = true };
        card.Paint += (s, e) => { using var pen = new Pen(Color.FromArgb(230, 232, 240)); e.Graphics.DrawRectangle(pen, 0, 0, card.Width - 1, card.Height - 1); };
        var lbl = new Label { Text = title, Font = new Font("Segoe UI", 9.5f, FontStyle.Bold), ForeColor = Color.FromArgb(50, 60, 80), Dock = DockStyle.Top, Padding = new Padding(16, 12, 0, 8), AutoSize = true };
        card.Controls.Add(lbl);
        return card;
    }

    private Panel CreateCard(string title, DataGridView grid, out FlowLayoutPanel footer)
    {
        var card = new Panel { BackColor = Color.White, Dock = DockStyle.Fill, Padding = new Padding(1), Margin = new Padding(0, 0, 0, 12) };
        card.Paint += (s, e) => { using var pen = new Pen(Color.FromArgb(230, 232, 240)); e.Graphics.DrawRectangle(pen, 0, 0, card.Width - 1, card.Height - 1); };
        var header = new Panel { Dock = DockStyle.Top, Height = 36, BackColor = Color.FromArgb(250, 251, 253), Padding = new Padding(12, 0, 0, 0) };
        var lbl = new Label { Text = title, Font = new Font("Segoe UI", 9.5f, FontStyle.Bold), ForeColor = Color.FromArgb(60, 70, 90), Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft };
        header.Controls.Add(lbl);
        footer = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 44, BackColor = Color.White, Padding = new Padding(8), FlowDirection = FlowDirection.LeftToRight };
        card.Controls.Add(grid);
        card.Controls.Add(footer);
        card.Controls.Add(header);
        return card;
    }

    private Panel CreateAboutPage()
    {
        var page = new Panel { Dock = DockStyle.Fill, Padding = new Padding(20), AutoScroll = true, BackColor = Color.FromArgb(245, 246, 250) };
        var card = new Panel { BackColor = Color.White, Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(24), Margin = new Padding(0, 0, 0, 16) };
        card.Paint += (s, e) => { using var pen = new Pen(Color.FromArgb(230, 232, 240)); e.Graphics.DrawRectangle(pen, 0, 0, card.Width - 1, card.Height - 1); };
        var title = new Label { Text = "DuckGuard — BadUSB Defense", Font = new Font("Segoe UI", 14f, FontStyle.Bold), ForeColor = Color.FromArgb(30, 32, 47), AutoSize = true, Dock = DockStyle.Top };
        var desc = new Label { Text = "DuckGuard monitors USB devices in real time, groups composite interfaces by physical port (ContainerId / BaseLocationPath), and scores them for BadUSB patterns:\n• Mass Storage + HID Keyboard on same device\n• Randomized VID/PID\n• Fast enumeration\n• Keystroke timing (low variance = injection)\n\nSuspicious devices are disabled at driver level (CM_Disable_DevNode) for all sibling interfaces.", AutoSize = true, Dock = DockStyle.Top, MaximumSize = new Size(860, 0), Padding = new Padding(0, 12, 0, 0), ForeColor = Color.FromArgb(70, 80, 100), Font = new Font("Segoe UI", 9f) };
        var ver = Assembly.GetExecutingAssembly().GetName().Version?.ToString() ?? "0.5.0";
        var verLabel = new Label { Text = $"Version {ver}  •  Protected •  No key content ever logged", AutoSize = true, Dock = DockStyle.Top, ForeColor = Color.Gray, Font = new Font("Segoe UI", 8.5f), Padding = new Padding(0, 12, 0, 0) };
        var btnPanel = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(0, 16, 0, 0) };
        var btnGitHub = new Button { Text = "★  View on GitHub", AutoSize = true, FlatStyle = FlatStyle.Flat, BackColor = Color.FromArgb(30, 32, 47), ForeColor = Color.White, Padding = new Padding(16, 6, 16, 6) };
        btnGitHub.FlatAppearance.BorderSize = 0;
        btnGitHub.Click += (_, _) => { try { Process.Start(new ProcessStartInfo("https://github.com/mistr-kebab/DuckGuard") { UseShellExecute = true }); } catch { } };
        btnPanel.Controls.Add(btnGitHub);
        // Hidden Discord (future)
        var discordPanel = new Panel { Visible = false, Height = 40, Dock = DockStyle.Top };
        var discordLabel = new Label { Text = "Join our Discord (coming soon)", AutoSize = true, Location = new Point(0, 10) };
        var discordBtn = new Button { Text = "Discord", AutoSize = true, Location = new Point(200, 5), Enabled = false };
        discordPanel.Controls.Add(discordLabel);
        discordPanel.Controls.Add(discordBtn);
        card.Controls.Add(btnPanel);
        card.Controls.Add(verLabel);
        card.Controls.Add(desc);
        card.Controls.Add(title);
        page.Controls.Add(card);
        page.Controls.Add(discordPanel);
        return page;
    }

    private void LoadAll()
    {
        RefreshBlocked();
        RefreshSuspicious();
        RefreshAllDevices();
        RefreshWhitelist();
        LoadSettings();
    }

    private void RefreshAllDevices()
    {
        _allDevicesGrid.Rows.Clear();
        try
        {
            if (_grouper != null && _scorer != null && _grouper.GetAllGroups().Count > 0)
            {
                foreach (var g in _grouper.GetAllGroups().OrderByDescending(x => _scorer.Score(x, _analyzer).TotalScore).ThenBy(x => x.PrimaryVendorId))
                {
                    var r = _scorer.Score(g, _analyzer);
                    var name = g.Devices.FirstOrDefault(d => !string.IsNullOrWhiteSpace(d.Name) && d.Name != "USB Composite Device" && d.Name != "USB Input Device")?.Name
                        ?? g.Devices.FirstOrDefault(d => !string.IsNullOrWhiteSpace(d.Name))?.Name
                        ?? g.Devices.FirstOrDefault()?.Description ?? $"{g.PrimaryVendorId}:{g.PrimaryProductId}";
                    var displayName = g.Devices.Count > 1 ? $"{name}  •  {g.Devices.Count} interfaces" : name;
                    var loc = g.BaseLocationPath ?? g.LocationInfo ?? "";
                    if (loc.Length > 32) loc = "..." + loc.Substring(loc.Length - 32);
                    var ifaces = g.AggregatedInterfaces.Count > 0 ? string.Join(" + ", g.AggregatedInterfaces.Select(i => i.ClassName == "HID" && i.IsHidKeyboard ? "⌨ HID Keyboard" : i.IsMassStorage ? "💾 Mass Storage" : i.ClassName == "HID" ? "🖱 HID" : i.ClassName)) : string.Join(", ", g.Devices.Select(d => d.Service).Distinct());
                    var status = r.Level.ToString() + (r.IsSuspicious ? " ⚠️" : "") + (g.IsReconnect ? " (reconnect)" : "");
                    if (_whitelist.IsWhitelisted(g)) status += " ✓ whitelisted";
                    if (g.HasSuspiciousCombo) status += " SUSPICIOUS";
                    var vidpid = g.PrimaryVendorId != null ? $"VID_{g.PrimaryVendorId}&PID_{g.PrimaryProductId}" : g.DistinctVidPidCount > 1 ? $"{g.DistinctVidPidCount}× VID/PID" : "unknown";
                    var rowIdx = _allDevicesGrid.Rows.Add(displayName, vidpid, loc, ifaces, r.TotalScore, status);
                    var row = _allDevicesGrid.Rows[rowIdx];
                    // Color score
                    var scoreCell = row.Cells[4];
                    if (r.TotalScore >= 75) scoreCell.Style.ForeColor = Color.FromArgb(200, 40, 40);
                    else if (r.TotalScore >= 50) scoreCell.Style.ForeColor = Color.FromArgb(200, 130, 0);
                    else if (r.TotalScore > 20) scoreCell.Style.ForeColor = Color.FromArgb(80, 100, 200);
                    else scoreCell.Style.ForeColor = Color.FromArgb(80, 120, 80);
                    scoreCell.Style.Font = new Font("Segoe UI", 9f, FontStyle.Bold);
                    // Tooltip with full device list
                    row.Cells[0].ToolTipText = string.Join("\n", g.Devices.Select(d => $"{d.Name} — {d.DeviceId}"));
                    row.Tag = g;
                }
            }
            else
            {
                var devices = DuckGuard.Core.Monitoring.UsbDeviceEnumerator.EnumerateCurrentDevices();
                foreach (var d in devices.OrderBy(x => x.VendorId).ThenBy(x => x.ProductId))
                {
                    var loc = d.BaseLocationPath ?? d.LocationInfo ?? "";
                    var ifaces = d.Interfaces.Count > 0 ? string.Join(", ", d.Interfaces.Select(i => i.ClassName)) : d.Service ?? "";
                    var status = d.HasSuspiciousCombo ? "Suspicious" : "OK";
                    if (_whitelist.IsWhitelisted(d.VendorId, d.ProductId)) status += " ✓ whitelisted";
                    _allDevicesGrid.Rows.Add(d.Name ?? d.Description ?? d.DeviceId, d.VidPid, loc, ifaces, "-", status);
                }
            }
        }
        catch (Exception ex)
        {
            _allDevicesGrid.Rows.Add("Error", "", "", ex.Message, "", "");
        }
    }

    private void RefreshSuspicious()
    {
        _suspiciousGrid.Rows.Clear();
        if (_grouper == null || _scorer == null) return;
        var groups = _grouper.GetActiveGroups().Concat(_grouper.GetCompletedGroups().Take(20))
            .Select(g => new { Group = g, Result = _scorer.Score(g, _analyzer) })
            .Where(x => x.Result.ShouldWarn && !x.Result.ShouldBlock && !_blockedStore.IsBlocked(x.Group))
            .OrderByDescending(x => x.Result.TotalScore)
            .Take(10);
        foreach (var x in groups)
        {
            var name = x.Group.Devices.FirstOrDefault(d => !string.IsNullOrWhiteSpace(d.Name) && d.Name != "USB Composite Device")?.Name ?? $"{x.Group.PrimaryVendorId}:{x.Group.PrimaryProductId}";
            _suspiciousGrid.Rows.Add(name, x.Result.TotalScore, x.Result.Contributions.FirstOrDefault(c => c.Triggered)?.Description ?? x.Group.ToString(), string.Join(", ", x.Group.AggregatedInterfaces.Select(i => i.ClassName)), "Block now");
            _suspiciousGrid.Rows[_suspiciousGrid.Rows.Count - 1].Tag = x.Group;
        }
    }

    private void OnSuspiciousGridClick(object? sender, DataGridViewCellEventArgs e)
    {
        if (e.RowIndex < 0) return;
        var row = _suspiciousGrid.Rows[e.RowIndex];
        if (row.Tag is not DuckGuard.Core.Models.UsbDeviceGroup group) return;
        if (e.ColumnIndex != _suspiciousGrid.Columns["BlockNow"]!.Index) return;

        var result = _scorer?.Score(group, _analyzer);
        var confirm = MessageBox.Show($"Block {group.Devices.FirstOrDefault()?.Name ?? group.PrimaryVendorId+":"+group.PrimaryProductId} now?\nScore {result?.TotalScore} Reason: {result?.Contributions.FirstOrDefault(c=>c.Triggered)?.Description}", "DuckGuard - Manual block", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
        if (confirm != DialogResult.Yes) return;

        var res = _blocker.DisableGroup(group);
        var ok = res.All(r => r.Success);
        if (ok && result != null)
        {
            _blockedStore.Add(group, result);
            MessageBox.Show($"Blocked {group.Devices.Count} interface(s).", "DuckGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
            RefreshBlocked();
            RefreshSuspicious();
            RefreshAllDevices();
        }
        else
        {
            MessageBox.Show($"Block failed:\n{string.Join("\n", res.Where(r=>!r.Success).Select(r=>r.ErrorMessage))}", "DuckGuard", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    // Blocked
    private void RefreshBlocked()
    {
        _blockedGrid.Rows.Clear();
        foreach (var e in _blockedStore.Entries.OrderByDescending(x => x.BlockedAt))
        {
            var name = e.Names.FirstOrDefault() ?? $"{e.Vid}:{e.Pid}";
            _blockedGrid.Rows.Add(name, e.BlockedAt.ToString("g"), e.Score, e.Reason, "Unblock", "↗ Whitelist");
            var row = _blockedGrid.Rows[_blockedGrid.Rows.Count - 1];
            row.Tag = e;
        }
    }

    private void OnBlockedGridClick(object? sender, DataGridViewCellEventArgs e)
    {
        if (e.RowIndex < 0) return;
        var row = _blockedGrid.Rows[e.RowIndex];
        if (row.Tag is not BlockedDeviceEntry entry) return;

        if (e.ColumnIndex == _blockedGrid.Columns["Unblock"]!.Index)
        {
            var results = entry.DeviceIds.Select(id => _blocker.EnableDevice(id)).ToList();
            var ok = results.All(r => r.Success) || results.Count == 0;
            var toRemove = _blockedStore.Entries.FirstOrDefault(x => x.GroupId == entry.GroupId);
            if (toRemove != null) _blockedStore.RemoveById(entry.GroupId);
            MessageBox.Show(ok ? $"Unblocked {entry.Names.FirstOrDefault()}" : $"Enable returned errors — check log.\n{string.Join("\n", results.Where(r => !r.Success).Select(r => r.ErrorMessage))}", "DuckGuard", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
            RefreshBlocked();
            RefreshAllDevices();
        }
        else if (e.ColumnIndex == _blockedGrid.Columns["UnblockWl"]!.Index)
        {
            var results = entry.DeviceIds.Select(id => _blocker.EnableDevice(id)).ToList();
            if (!string.IsNullOrEmpty(entry.Vid) && !string.IsNullOrEmpty(entry.Pid) && !_whitelist.IsWhitelisted(entry.Vid, entry.Pid))
            {
                _whitelist.Devices.Add(new WhitelistedDevice { VendorId = entry.Vid, ProductId = entry.Pid, Name = entry.Names.FirstOrDefault(), AutoLearned = false });
                _whitelist.Save(_whitelistPath);
            }
            else if (entry.DistinctVidPids.Count > 0)
            {
                foreach (var vp in entry.DistinctVidPids)
                {
                    var parts = vp.Split(':');
                    if (parts.Length == 2 && !_whitelist.IsWhitelisted(parts[0], parts[1]))
                        _whitelist.Devices.Add(new WhitelistedDevice { VendorId = parts[0], ProductId = parts[1], Name = entry.Names.FirstOrDefault(), AutoLearned = false });
                }
                _whitelist.Save(_whitelistPath);
            }
            _blockedStore.RemoveById(entry.GroupId);
            MessageBox.Show($"Unblocked and whitelisted {entry.Names.FirstOrDefault()}", "DuckGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
            RefreshBlocked();
            RefreshWhitelist();
            RefreshAllDevices();
        }
    }

    // Whitelist
    private void RefreshWhitelist()
    {
        _wlGrid.Rows.Clear();
        foreach (var d in _whitelist.Devices.OrderBy(x => x.VendorId).ThenBy(x => x.ProductId))
        {
            _wlGrid.Rows.Add(d.VendorId, d.ProductId, d.Name ?? "", d.SerialNumber ?? "", d.AddedAt.ToString("g"), d.AutoLearned);
            _wlGrid.Rows[_wlGrid.Rows.Count - 1].Tag = d;
        }
    }

    private void OnWhitelistAdd(object? sender, EventArgs e)
    {
        using var dlg = new Form { Text = "Add to whitelist", Width = 380, Height = 240, FormBorderStyle = FormBorderStyle.FixedDialog, StartPosition = FormStartPosition.CenterParent, MaximizeBox = false, MinimizeBox = false, BackColor = Color.White };
        var lblVid = new Label { Text = "VID (4 hex):", AutoSize = true, Location = new Point(20, 24), Font = new Font("Segoe UI", 9f) };
        var txtVid = new TextBox { Location = new Point(130, 20), Width = 210, BorderStyle = BorderStyle.FixedSingle };
        var lblPid = new Label { Text = "PID (4 hex):", AutoSize = true, Location = new Point(20, 64), Font = new Font("Segoe UI", 9f) };
        var txtPid = new TextBox { Location = new Point(130, 60), Width = 210, BorderStyle = BorderStyle.FixedSingle };
        var lblName = new Label { Text = "Name (optional):", AutoSize = true, Location = new Point(20, 104), Font = new Font("Segoe UI", 9f) };
        var txtName = new TextBox { Location = new Point(130, 100), Width = 210, BorderStyle = BorderStyle.FixedSingle };
        var btnOk = new Button { Text = "Add", DialogResult = DialogResult.OK, Location = new Point(170, 150), FlatStyle = FlatStyle.Flat, BackColor = Color.FromArgb(65, 105, 255), ForeColor = Color.White, Padding = new Padding(14, 4, 14, 4) };
        btnOk.FlatAppearance.BorderSize = 0;
        var btnCancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, Location = new Point(250, 150), FlatStyle = FlatStyle.Flat, BackColor = Color.White, ForeColor = Color.FromArgb(70, 80, 110) };
        btnCancel.FlatAppearance.BorderColor = Color.FromArgb(220, 220, 230);
        dlg.Controls.AddRange(new Control[] { lblVid, txtVid, lblPid, txtPid, lblName, txtName, btnOk, btnCancel });
        dlg.AcceptButton = btnOk;
        dlg.CancelButton = btnCancel;

        if (dlg.ShowDialog(this) != DialogResult.OK) return;

        var vid = txtVid.Text.Trim().ToUpperInvariant();
        var pid = txtPid.Text.Trim().ToUpperInvariant();
        if (!IsHex4(vid) || !IsHex4(pid))
        {
            MessageBox.Show("VID and PID must be 4 hex digits (e.g., 046D).", "Invalid input", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        if (_whitelist.IsWhitelisted(vid, pid))
        {
            MessageBox.Show("Already whitelisted.", "DuckGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }
        _whitelist.Devices.Add(new WhitelistedDevice { VendorId = vid, ProductId = pid, Name = string.IsNullOrWhiteSpace(txtName.Text) ? null : txtName.Text.Trim(), AutoLearned = false });
        _whitelist.Save(_whitelistPath);
        RefreshWhitelist();
        RefreshAllDevices();
    }

    private void OnWhitelistRemove(object? sender, EventArgs e)
    {
        if (_wlGrid.SelectedRows.Count == 0)
        {
            MessageBox.Show("Select a row to remove.", "DuckGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }
        var toRemove = _wlGrid.SelectedRows.Cast<DataGridViewRow>().Select(r => r.Tag as WhitelistedDevice).Where(x => x != null).ToList();
        foreach (var d in toRemove) _whitelist.Devices.Remove(d!);
        _whitelist.Save(_whitelistPath);
        RefreshWhitelist();
        RefreshAllDevices();
    }

    private static bool IsHex4(string s) => s.Length == 4 && s.All(c => Uri.IsHexDigit(c));

    // Settings
    private void LoadSettings()
    {
        _numWarning.Value = Math.Clamp(_rules.WarningThreshold, (int)_numWarning.Minimum, (int)_numWarning.Maximum);
        _numBlock.Value = Math.Clamp(_rules.BlockThreshold, (int)_numBlock.Minimum, (int)_numBlock.Maximum);
        _chkAutostart.CheckedChanged -= OnAutostartChanged;
        _chkAutostart.Checked = IsAutostartEnabled();
        _chkAutostart.CheckedChanged += OnAutostartChanged;
        _chkLearning.CheckedChanged -= OnLearningChanged;
        _chkLearning.Checked = _whitelist.LearningMode;
        _chkLearning.CheckedChanged += OnLearningChanged;
        ValidateThresholds();
    }

    private void OnSaveThresholds(object? sender, EventArgs e)
    {
        if (!ValidateThresholds()) return;
        _rules.WarningThreshold = (int)_numWarning.Value;
        _rules.BlockThreshold = (int)_numBlock.Value;
        _rules.Save(_rulesPath);
        MessageBox.Show($"Thresholds saved. Warning={_rules.WarningThreshold} Block={_rules.BlockThreshold}\nNext scoring will use new values.", "DuckGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private bool ValidateThresholds()
    {
        if (_numWarning.Value >= _numBlock.Value)
        {
            _thresholdError.Text = "Warning must be < Block.";
            _thresholdError.Visible = true;
            return false;
        }
        _thresholdError.Visible = false;
        return true;
    }

    private void OnAutostartChanged(object? sender, EventArgs e)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(AutostartRegPath, true) ?? Registry.CurrentUser.CreateSubKey(AutostartRegPath);
            if (_chkAutostart.Checked)
            {
                var exe = Application.ExecutablePath;
                key.SetValue(AutostartValueName, $"\"{exe}\"", RegistryValueKind.String);
            }
            else
            {
                if (key.GetValue(AutostartValueName) != null) key.DeleteValue(AutostartValueName);
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Failed to update autostart: {ex.Message}", "DuckGuard", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private static bool IsAutostartEnabled()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(AutostartRegPath, false);
            return key?.GetValue(AutostartValueName) != null;
        }
        catch { return false; }
    }

    private void OnLearningChanged(object? sender, EventArgs e)
    {
        _whitelist.LearningMode = _chkLearning.Checked;
        _whitelist.Save(_whitelistPath);
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
        }
        base.OnFormClosing(e);
    }
}
